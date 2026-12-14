<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# The EL0 storage service: the kernel's side (K6, K7, K8), step 1

Status: **step 1 built, QEMU only, bench feature `storsvc` (never shipped).** Operator go 2026-12-11.

This is the kernel owners' answer to `docs/storage/kernel-interface-requirements.md` for K6 (block access for an
isolated service), K7 (datagrams on a port the service owns) and K8 (the execution model). It says what exists
today, what the contract is, and what is still open. The ABI itself is `os/kernel/hal/src/storabi.rs`; that file is
the reference, this note explains it.

## What step 1 is

- `hal::storabi`: the call ABI, version 1, with host tests.
- `kernel/src/storsvc.rs`: the kernel's side: the event loop, the datagram path, the block path, the reset.
- `el0-stor`: an **exerciser**, not the storage service. It runs in its own address space and drives every part of
  the ABI on command, so the kernel's side is proven before the real service exists.
- Gate `[P-stor-svc]` (`HEQK_VALIDATE_FEATX=storsvc`).

Not in step 1: the real storage service, a live port in the AP or Mission Control path, IPv6, a real block device
(the gate's volume is RAM), asynchronous device completions, the CM5.

## The contract

**One call is one step (K8).** The kernel calls the service when a datagram is waiting, a block request has
completed or the deadline the service asked for has passed, and at no other time. The call is one bounded EL0
excursion. It returns datagrams to send, block requests to submit and the next deadline. The service's state lives in
its own memory between calls.

**Datagrams (K7).**
- The service owns UDP port 7443. A frame reaches it only after the packet path's verdict, as Mission Control's do.
- Up to 8 datagrams are delivered per call and up to 8 are sent per call. A ninth arrival before the next call is
  dropped and counted; QUIC recovers from that as from any loss.
- **The service may answer only a peer that wrote to it in the last 120 s** (16 peers). It cannot send to an
  address that never wrote to it, so a compromised service is not a traffic source. This fits a node that answers
  clients. A client whose address changes (NAT rebinding, QUIC migration) writes first from the new address and is
  answered there.
- The kernel builds the frame: the source address, the source port and the MAC are the device's, never the
  service's choice.

**Blocks (K6).**
- The service holds one volume. Blocks are 4 KiB, numbered from 0 inside the volume.
- Bulk data lives in 32 block buffers inside the service's window. A request is `(id, operation, first buffer,
  count, first block)`. The kernel never follows a pointer from the service.
- The kernel copies each request out of the shared page, checks the copy, and only then runs it. A request outside
  the volume, outside the buffers or with an unknown operation is completed with an error and never run.
- **Completions are asynchronous by contract:** a request submitted in one call completes in a later call. Step 1
  runs the request on the device right after the call and delivers the completion with the next call; a device
  with real queueing changes the timing, not the contract.
- `flush` completes only when the device has confirmed every earlier write of the service. A device that cannot
  confirm a flush answers `BLK_REFUSED`.
- **`BLK_DEVICE` means only "the medium says this block cannot be read or written"** (eMMC: uncorrectable ECC;
  USB: MEDIUM ERROR). A condition that may pass (a bus or CRC error) is retried three times by the kernel; if it
  does not pass, or the device does not answer in time, the request ends `BLK_UNAVAILABLE` and may be sent again.
  A removed device has its own code. This maps one to one to the storage engine's `IoError::Device` and
  `IoError::Unavailable` (sync file, 2026-12-11).

**Faults.** A fault, an overrun of the call budget or a malformed answer (a count past its table) resets the
service: its writable pages are restored from the signed image, its queues are dropped, and the next call says so
(`EV_START`). What it had written and flushed is on the volume.

## Answers to the points the requirements left open

| Point | Answer in ABI v1 |
|---|---|
| Synchronous or asynchronous completion | Asynchronous: completions arrive as events in a later call. |
| How buffers are pinned and mapped for DMA | They are not, in v1: the buffers are pages of the service's window that the kernel also maps, and the kernel copies between them and the device. A service cannot cause DMA. Zero-copy DMA to those pages is a later step and does not change the request format. |
| How completions reach the service | A table in the control page, at most 32 per call. |
| One block per call is not enough | A request names up to 32 consecutive blocks, and a call submits up to 32 requests. |

## Open, for the storage track and the operator

1. **The reply-only rule.** If the node must ever send first (a replica calling its primary, for example), the rule
   needs an owner-configured list of peers. Say so before the service depends on it.
2. **Budgets.** The call budget is 20 ms in K8; step 1 uses a QEMU-sized budget. The real one is set with the real
   service, measured on the CM5.
3. **Memory.** The window is 1 MiB of image, 64 KiB of stack and 164 KiB shared. The engine's measured need (a
   32-block cache, a 64-entry queue) fits the image part; K11's budget table is not built.
4. **Entropy (K9):** built, see "Entropy for the service" below. The operator allowed the transfer-token secret
   to come from it (2026-12-13); any other storage key is still the operator's decision.

## Step 2: the storage engine under the loop (`[P-stor-engine]`)

The exerciser now links `os/conductor/hpsf` unchanged (no_std, no alloc) and runs it on `hpsf::sansio::CacheDev`
with the engine's measured need: 32 cache blocks and a queue of 64, in the service's own memory (about 400 KiB).

- **One block request per call.** Between two runs of an operation the driver sends the head of the engine's
  queue (a write or a flush), or else reads the first block the undone operation missed. The completion arrives
  in a later call and the operation is run again (`Fs::run`).
- **A commit is answered when the device has confirmed it**, not when the engine returns.
- **A reset loses the service's memory and nothing else.** The service opens the volume again (`Fs::attach`); it
  holds the last commit and no change made after it.
- **Read errors.** `BLK_DEVICE` goes to `CacheDev::fail(block, Device)`, every other failed read to
  `fail(block, Unavailable)`.
- **A device that takes no writes.** A refused write or flush is sent again three times; then the store closes
  and the waiting operation is answered `!`. Nothing is answered as done; the volume holds its last commit.

Measured in QEMU: at most 15 calls for one command, 128 block requests for the whole gate.

**For the storage track:** through `Fs::get` both kinds of failed read are answered `FsError::Corrupt`
(`read_checked` folds every error but `Pending` into it). The scrub and the repair keep the two apart; a plain
read does not, so an owner would be told "corrupt" for a bus error that passes. The gate checks only what holds
either way: an error, and the same read served when asked again.

## Step 3: a real block device with a write cache (`[P-stor-disk]`)

- **The driver.** QEMU's virtio block device, under the arch feature `storvol`: `VIRTIO_BLK_F_FLUSH` is taken
  when offered; `flush` sends the flush command and returns on the device's status; `write_sector` refuses
  sector 0. Without the feature the driver negotiates what it did before.
- **A named volume.** Sector 0 of a storage disk is a label made with the disk (`HQSTORV1`, a volume id, the
  first sector, the number of 4096-byte blocks). The kernel never writes it. The service addresses blocks of the
  volume; the kernel adds the offset after its range check.
- **A device that cannot flush is refused as a volume** (requirements section 2, ADR 0082). QEMU offers the
  flush here, so this path is written but not exercised.
- **Errors.** virtio answers "I/O error" or nothing; it never names the medium. Every failed request is
  therefore retried and then `BLK_UNAVAILABLE`, never `BLK_DEVICE`.
- **The gate: two boots of the kernel on one disk file.** Boot 1 formats, commits two blocks (49 block writes,
  4 confirmed flushes) and leaves a third block uncommitted; the kernel ends with no shutdown of the service.
  Boot 2 opens the volume at the committed generation with both blocks and without the third, and commits
  again. The host then compares the disk file: the label, the sectors before the volume and everything after
  it are as made.

Each 4096-byte block is eight single-sector requests, polled. That is enough for a gate, not for a product.

## Step 4: K3 under QEMU, an NVMe namespace (`[P-stor-nvme]`)

The NVMe driver (until now read-only, for the model disk) gains, under `storvol`: a 4096-byte block write and
read (one command each, through the driver's bounce page), the NVM Flush, Identify's volatile-write-cache bit,
the SMART / health log, and a normal shutdown that waits for the controller's confirmation.

- **The medium's verdict exists here.** A completion with status code type 2h (media and data integrity errors)
  is `BLK_DEVICE`; a timeout is `BLK_UNAVAILABLE`; any other failed status is retried, then `BLK_UNAVAILABLE`.
- **The gate: three boots on one disk file.** Boots 1 and 2 as in step 3; boot 2 also reads the health log and
  shuts the controller down. Boot 3 runs with the host failing every read of one data block: the controller
  answers a media error, the kernel reports `BLK_DEVICE`, the read is an error every time and the other block
  is served.

Still K3's, not built: more than one command in flight, interrupts, completions that do not block the loop,
requests longer than one block, discard, cancel on removal. And on metal the controller sits behind K2.

## Step 5: the port, live, on QEMU (`tools/stor-live-qemu.sh`)

The Mission Control QEMU loop (`mcserve::run`, never built for the CM5) now gives the storage service its turn:

- A received frame passes the ingress verdict first; a datagram for UDP 7443 then goes to the service and not
  to the node's own stack.
- The service's answers pass the same egress verdict as every other frame before the NIC sends them.
- At most 16 service calls per loop turn, so Mission Control is never starved.

The test boots that flavour with `storsvc` and a host UDP client talks to it through QEMU's user-mode network
and the kernel's real NIC driver: echo, state across calls, then format, put, get, commit (answered at
generation 2, confirmed) and a 1285-byte datagram. The volume is the RAM disk. It is a script beside
`mc-e2e.sh`, not a row of validate.sh.

## Step 6: reclaim, with the allocation ledger (`[P-stor-reclaim]`)

The service can keep the engine's allocation ledger (`Fs::keep_ledger`): 4,096 events, 4,096 dead runs and three
scratch blocks, about 170 KiB more of its own memory. The exerciser gains delete, reclaim and the ledger switch.

The gate runs the same 16 rounds of put, delete, commit, reclaim on 24 live blocks twice, with a 32-slot cache:

| | with the walk | with the ledger |
|---|---|---|
| every operation completes | yes | yes |
| used blocks, first round to last | 57 to 135 | 57 to 135 |
| block reads in the 16 reclaims | 694 | 45 |

So 32 slots do not fall short with the ledger on, on this small store. The gate's volume is now 4 MiB: a put
copies its whole tree path and nothing is freed before a reclaim, so 24 puts in one transaction do not fit 1 MiB.

Also checked against the engine of 2026-12-11 night: a read the device did not answer is now answered
`Unavailable` (3) by a plain `get`, no longer `Corrupt`.

## Step 7: IPv6 (`[P-stor-v6]`)

`hal::storabi` gains `udp6_in` / `udp6_out` and IPv6 peers; the kernel side gains `on_frame6`. The ABI did not
change: a datagram descriptor always had 16 address bytes and a family flag.

- **Accepted:** UDP directly after the IPv6 header (no extension header, so no fragment), the two lengths agree,
  the checksum is present (IPv6 makes it mandatory) and right. At most 1452 payload bytes.
- **The same peer rule:** only a peer that wrote within 120 s is answered, and the two families never match each
  other's entries.
- **The answer leaves from the address the peer wrote to.** So the storage host needs no list of the device's
  IPv6 addresses: whoever hands it a frame says which of ours it was for.
- A service that answers an IPv6 peer with more than 1452 bytes is refused that datagram (counted).

The QEMU gate feeds frames to the kernel side directly. No IPv6 stack or NIC is involved yet, and the exerciser
cannot be told to write to an IPv6 address that never wrote to it: that refusal is covered by the host test of the
peer table only.

## Entropy for the service (K9, `[P-stor-seed]`)

The service runs its own DRBG; the kernel only seeds it. This is the pattern el0-wpa uses (operator decision D-c,
2026-11-16), carried in the call page instead of a command:

- **`EV_SEED`:** the call page holds 48 fresh bytes at `H_SEED`. Sent with every start, if the source gave any.
- **`WANT_SEED`** (out, in `H_WANT`): the service asks for a reseed. It arrives in a later call. At most one per
  60 s; an earlier request is refused and counted.
- **Fail closed:** when the source refuses, the service is started without `EV_SEED`. It then has no entropy and
  must generate nothing; it may ask at once.
- The kernel wipes the bytes from the shared page when the call returns, and its own copy before the call.
- **Source:** the hardware TRNG, strict, on the CM5; virtio-rng in the QEMU integration profile. Plain QEMU has no
  entropy source, so the gate there uses a counter-derived test pattern that no key may come from; that branch is
  not compiled into a CM5 build.

The ABI version stays 1: the two header fields and the event bit were unused before, and a service that ignores
them behaves as before. The gate proves the hand-over rules, not the quality of the entropy. The virtio-rng
branch compiles (`qemu-itest,storsvc`) but no row runs it. The CM5 branch is written and has never been
compiled: `storsvc` still refuses a CM5 build.

## Several writes in one call

The engine's driver in `el0-stor` hands the kernel up to 16 queued requests in one call, up to and including the
first flush (`CacheDev::request(i)` / `waiting()`, the Conductor's #2309). The ABI and the kernel side did not
change: a call always carried up to 32 requests, run in order.

- Completions are taken in order. Up to the first failure each one comes off the engine's queue; the failed one
  and everything after it stay queued and go out again. A flush that ran after a failed write is therefore never
  counted as that commit's confirmation.
- Every block the engine lists as missing is read in one call (up to 20). Since the engine's read-ahead
  (the Conductor's #2314) that list holds up to 17: the block an operation stopped at and those it will read
  next. Measured in `[P-stor-hsp]`: reading a 16-block chunk takes 2 service calls instead of 17. The small
  trees of the other gates list one block at a time, so their figures do not move.

The gate has that case: a write fails once with a flush behind it in the same call; the flush runs on the
device, is not taken as the confirmation, the write goes again, and the commit completes and survives a reset.

Measured in `[P-stor-engine]` (QEMU, RAM volume, before that case was added to the gate): the same 128 block
requests take 102 calls instead of 160, at most 13 requests in one call. The most calls for one command (15) and the reclaim figures do not move: those are
bound by reads.

## The HSP command core behind the datagrams (`[P-stor-hsp]`)

A bench step asked for by the storage track (sync file, 2026-12-12): `os/conductor/hsp-core`, linked unchanged,
runs in `el0-stor` behind UDP 7443, so one gate shows the whole path: client datagram, kernel, service, core,
engine, volume.

**There is no session layer, so there is no authentication.** Every datagram is taken as coming from one test
device with every right in namespace 1 and none elsewhere. This is why the step is bench only. The real identity
is the session layer's (QUIC, pairing, ADR 0078).

**The transfer-token secret comes from the kernel's seed** (K9; operator decision 2026-12-13): SHA-256 over a
label and the 48 seed bytes, taken when the kernel hands a seed over. A service started without a seed has no
secret and no core: a control message is answered status 21. A core keeps the secret it started with; a new seed
serves the next open. In plain QEMU the kernel's seed is a test pattern, so the secret there is not secret.

A datagram carries at most 1472 bytes (1452 over IPv6) and a chunk is a whole number of 4 KiB blocks, so bulk
data moves in parts:

| Command | In | Answer |
|---|---|---|
| `B` | offset:u32, bytes | status, the offset after them |
| `H` | data_len:u32, one control message (at most 1400 bytes) | status, the bulk answer's length, the core's answer |
| `D` | offset:u32, len:u16 | status, offset, bytes of the last bulk answer |

- The answer to `H` is sent only once the device has confirmed the commit the core names (`Reply::durable_after`).
- When a store is opened the service runs `Fs::forget_transfers` and starts a fresh core.
- Limits here: chunks of at most 16 blocks, 32 chunk hashes in one commit, one command at a time.
- The service's writable memory grew to about 730 KiB (limit raised from 160 to 224 pages; the 1 MiB window is
  unchanged).

- `Core::tick` runs before each command, with the kernel's clock in seconds: a transfer idle for more than 60 s
  is dropped then. With no command arriving, nothing is dropped until the next one.

The gate also covers `LIST_OBJECTS`, `RESUME_TRANSFER`, the idle drop, one unanswered read in a batch, and a
device that takes no writes during a delete (not answered as done, the store closes, the object stands). Not
covered: chunks above 16 blocks, and the snapshot commands (the test identity has no volume
rights, so they are answered `DENIED`).

## Time for the service: an hourly call and wall time (2026-12-13)

Asked by the Conductor for the command core's snapshot schedule (#2347), which locks a snapshot for 30 days and
runs once a day. Two things were missing; both are in, the schedule itself is **not** turned on.

- **A call with no datagram.** While a store is open with a command core, the service names a deadline one hour
  ahead (`H_DEADLINE_MS`); the kernel calls it then and the service runs `Core::tick`. If a command is under way
  at that moment, the tick runs at the next call. No store or no token secret: no deadline.
- **Wall time.** The call header carries `H_WALL_MS` (milliseconds since 1970) and `H_WALL_FLAGS`: `WALL_KNOWN`
  (the kernel has a time, at least from the board's clock) and `WALL_SYNCED` (set from the network time source).
  The monotonic `H_NOW_MS` starts again at every restart and must not be used for a lock. A lock or a schedule
  uses wall time only when `WALL_SYNCED` is set.
- The serving loop passes Mission Control's clock on every turn (`storsvc::set_wall`).

Gate, in `[P-stor-hsp]`: an hour with no datagram gives one tick; wall time arrives as unknown, then known, then
synced and running.

Limits: the gate sets the wall time itself; the real clock (board clock, then SNTP) is only on the product build,
which `storsvc` does not have yet. The service does not use the wall time for anything yet.

## The node's own snapshots (2026-12-13)

On, in the bench service: `core.set_schedule(Some(Schedule::DEFAULT))` when a core is made. The limits are the
operator's (2026-12-13): daily, 30 kept, each locked for 30 days.

- The core has two clocks. `now` of `handle` and `tick` stays the monotonic time (idle transfers). The schedule
  and the locks use `set_wall_clock`, which the service sets before every `handle` and `tick`: the header's wall
  time in seconds when `WALL_SYNCED` is set, otherwise none.
- With no wall time the core takes no snapshot, expires none and releases no lock.
- The work runs in `Core::tick`: on the hourly call, and before each command.

Gate, in `[P-stor-hsp]`: no snapshot while the clock is not synced; one for the day once it is, in the node's
number range, labelled by the schedule, locked for 30 days; none twice for one day; the next day's on the next
day; a device's delete of a scheduled snapshot is denied.

Limits: the gate sets the wall time. The test identity has no right over the volume, so the denial shown is the
missing right, not the lock. A wall clock set forward runs a lock out early (the core cannot tell; open in the
spec).

**Stack:** the service's stack is 128 KiB (was 64). The command core of #2369 (chunks in parts) overflowed
64 KiB on the first control message: every `[P-stor-hsp]` case failed on main, unseen because CI does not build
`storsvc`. The overflow was a contained fault (the page below the stack is not mapped).

## A chunk in parts; the stack measured (2026-12-13)

- **Parts.** The bulk window stays 16 blocks. A larger chunk goes up as `PUT_CHUNK` with its whole length and
  the block each part starts at, and comes down as `GET_OBJECT` with a start block and a length (hsp-core
  #2369). Nothing changed in the service for it. Gate, in `[P-stor-hsp]`: a 40-block chunk up in parts of 16, 16
  and 8 blocks, a part out of order refused (code 20), the commit, then down in the same parts with every byte
  compared. The RAM volume is 1,024 blocks, so a full 1,024-block chunk is not shown here.
- **Stack.** The kernel fills the service's stack with a fixed byte at load and never again; the deepest byte
  that changed is the high-water mark (`storsvc::stack_high_water`). A floor: a frame whose lowest bytes were
  never written is counted short. The fill also means the service never sees what the frames held before.

  | After | Deepest, bytes |
  |---|---:|
  | `[P-stor-svc]` (the exerciser alone) | 37,152 |
  | `[P-stor-engine]` (the engine, no command core) | 51,824 |
  | `[P-stor-hsp]`, the first put and commit | 65,136 |
  | the rest of `[P-stor-hsp]` (reads, lists, the schedule, parts) | 65,136 |

  One boot, QEMU, the service built for release (size-optimised), main with hsp-core #2376. The stack is 128 KiB;
  `[P-stor-hsp]` fails above three quarters of it. 37 KiB is the service's own code before the engine runs, which
  is more than it should need: not looked into yet.

## The command core started in place (2026-12-14)

`CORE` is a static `Core::idle()` and `hsp::open` calls `Core::start` on it (hsp-core #2390); a flag says whether
it was started for the store now open. Before, `Some(Core::new(..))` passed the 14.5 KiB core over the stack.

Stack, deepest since load, one boot: **53,248 bytes** after all of `[P-stor-hsp]` (65,136 before). The engine
gates alone reach 51,824, so the command core now adds about 1.4 KiB to the deepest path. The figure sits on a
page boundary, so the deepest write is likely a stack probe; it is still a floor.

Not done: the service's own 37 KiB before the engine runs. The binary is stripped and link-time optimised, so
its frames do not show which function it is.

## Next steps

1. The same on the product paths: the AP and Mission Control loops of the CM5 image (both families).
2. K3's remaining items (above), then the CM5: a window for the service and the hardware items of K1 to K3.
