<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# HookProbe Storage: testing and acceptance (baseline v0.1.0, with the evidence that exists)

Status: the criteria are the baseline's. The "evidence today" column is filled only with measured results; an
empty cell means nothing has been measured.

## 1. Two gates that must not be confused (ADR 0082)

1. **Crash consistency of HPSF** by fault injection on a simulated device. Required before HPSF is considered
   suitable for personal data.
2. **Physical power-loss qualification** on real drives and the real board. A separate release gate.

Passing the first says nothing about the second: a simulated device loses only what the simulation is told to lose.

## 2. Storage engine

| Criterion | Accept when | Evidence today |
|---|---|---|
| Power interrupted at any write | The volume holds the last acknowledged commit, or the one in flight if its root was written; never anything else | **Commit machinery only** (`os/conductor/hpsf`, PR #2181): every sequence of up to three operations (put, delete, commit, reclaim on three keys), power cut after every device event. **Full run on the code of PR #2181 (commit `b9b98840`, 2026-12-08): 584 sequences, 18,185 cuts, 669,589 disks mounted, every one at a whole commit (668,305 at the confirmed commit, 1,284 at the commit in flight), 227 s.** Default run in CI: 100 sequences, 2,455 cuts, 93,695 disks, 31 s. Not yet shown for objects, chunks or snapshots, which do not exist |
| Torn writes | A half-written block is detected and never read as good | Covered by the same harness (each unflushed write torn in either half) |
| After a crash the volume still works | A new commit succeeds and a second mount sees it | Checked on one disk in eight in the same harness |
| Corrupted metadata node | Read from the second copy; if both are bad, an error | One test: first copies of all nodes damaged, the key is still read; both copies of one node damaged, mount fails with a damage report. **Scrub** (`hpsf/tests/scrub.rs`): with one copy of every fourth node or record damaged, a scrub repairs each byte for byte. A second scrub finds nothing more. Both copies of one node damaged: reported lost, and the scrub checks the rest |
| No silent step back | A damaged newest state is an error; an older state opens only by explicit recovery | One test: recovery opens generation 1 and reports generation 2 as lost |
| Corrupted chunk | Detected; nothing served as good | One test: one bit of a stored chunk flipped, the read fails with an integrity error. (The client's AEAD check is the second, independent check; no client exists.) **Scrub:** a damaged chunk block and a damaged raw block are reported lost (`first_lost` names the first), never rewritten. A clean store's scrub checks exactly the blocks in use, each once, and writes nothing. Through a 32-block event-loop cache, a damaged disk gets the same report and ends up the same disk, block for block, as with a direct scrub. That includes a 40-block chunk hashed across several runs |
| Space | Reclaimed only when no retained root names it; a full volume says so | One test |
| Repeated mount and unmount | No change of state | Implied by the harness; no long-run test |
| Interrupted upload | No incomplete object is visible | **Object layer:** a commit with a missing or mismatching chunk changes nothing and leaves the staged chunks to resume; staged chunks committed survive a restart; the object crash harness (below) finds no state but a commit's, staged chunks included |
| Duplicate transaction | The same result | **`hsp-core/tests/core.rs`:** a `COMMIT_OBJECT` sent twice answers the same generation; after a restart (transfer forgotten) it is recognised by the object it made and answered the same; one with another manifest is refused, never answered with a made-up result; the object has one generation however often the commit is sent. A delete sent twice succeeds twice |
| Concurrent modification | An explicit conflict | **`hsp-core/tests/core.rs`:** two devices upload the same object from generation 0; the second commit is refused with `CONFLICT` and the generation it is at (1), and changes nothing; a delete and a new upload from the stale base are refused likewise; from generation 1 the change goes through |
| Snapshot restore | The right root | Two tests: after a client rewrites and deletes an object and space is reclaimed 40 times, restoring the locked snapshot gives the old version byte for byte; restoring an older snapshot keeps the newer one. Snapshots and restores are in the object crash harness |
| The engine without I/O (sans-IO) behaves as the direct engine | The device sees the same writes and flushes in the same order; an undone operation leaves no trace; a commit is durable only when the device confirms its flush | **Sans-IO form** (`hpsf/tests/sansio.rs`): 40 random scripts of 31 operations (puts, deletes, chunk staging, object commits and deletes, snapshots, restores, commits, reclaims) run directly and through a cold **32-block** cache served by an event loop, the store attached rather than mounted (its opening survey runs in the event loop): **every device event identical, byte for byte, with 1,485 runs stopped for a block and run again**. So every crash-harness result above carries over to this form. One test: a store with 3,302 blocks in use and three snapshots is attached and reclaimed through the same 32 blocks (2,954 blocks read on a miss), and its space map equals a direct mount's, block for block. One test: an operation that took blocks and queued writes, then missed, gives back its blocks and queues nothing; served, it completes. One test: `durable` reaches a commit exactly when its flush is reported done |
| Secondary removed | The primary stays consistent | A pass only reads the primary, and its uncommitted changes are put back as they were; no removal test (no USB driver, K4, K10) |
| Replication interrupted | Correct catch-up | **Replication** (`hpsf/tests/replica.rs`): a power cut at every one of a pass's 894 device events, the pass building a snapshot besides the objects. Each disk image kept the unflushed writes whole, dropped them, tore or dropped a root write, or kept a sampled subset (4,481 images). Every image holds the previous replica or the new one, whole, snapshots included, with the matching `mirrors`. Every one of the 900 images given a further pass ends at the new replica, reusing 15,924 staged chunks. A drive that drops the new chunks' writes: the read-back fails the pass, the secondary keeps the previous replica, and the next pass on an honest drive copies the chunks again. Snapshots: two snapshots cost only the 4 chunks of versions the current objects lack, a pass with no change builds nothing, and a removal follows. Wrong pairs and a reformatted primary are refused |
| Replication under the event loop (copy, publish, read-back) | Each step fits the budget on each volume; the replica is the commit the pass started from, whatever the primary does meanwhile; a publish leaves the old replica or the new one | **`hpsf/tests/replica_loop.rs`:** a pass copies, publishes and reads back 44 chunks (a 4 MiB one, small ones, and a snapshot's older version) through two event loops with 32 cache blocks and 32 requests each. The secondary then mirrors the primary's generation and holds nothing staged; a synchronous pass after it copies and publishes nothing, and its read-back (every record of both volumes, every snapshot tree) passes. While a pass runs, a client deletes both objects and the snapshot on the primary and writes into the freed space, with commits and reclaims: the replica equals a quiet run's. **With the pin disabled, the copy fails with `Corrupt`.** The synchronous replication tests drive the same steps, including a power cut at every one of 1,190 events of a pass (old replica or new, then the pass resumes) and every event of a restore **`a_drive_that_drops_the_published_record_is_caught_by_the_record_read_back`:** a secondary that acknowledges and drops the block holding a new record fails the pass with `Corrupt` (with the read-back disabled, the pass reports success); the secondary then mounts as `Damaged`, never silently older, and a pass onto its explicit recovery (`mount_recover`) repairs it |
| Repair of a damaged secondary | A chunk the secondary lost is copied again from the primary; a sector it cannot read is repaired, not an error; a loss of power leaves the damaged replica or the repaired one | **`hpsf/tests/replica.rs`:** a flipped bit in a chunk on the secondary survives a plain pass (it copies nothing) and is copied again by a repair, after which the replica reads whole and equals the primary, and a second repair finds nothing. A drive that fails reads of one sector inside an object's chunk: the repair copies that object again (both its chunks) and the replica reads whole. 18 damaged objects: a repair takes 16 and counts 2, the next takes the 2. A power cut at every one of 201 events of a repair (808 images): each mounts with the same records and `mirrors`, either damaged or repaired, and a repair run again ends whole. **`hpsf/tests/replica_loop.rs`:** a repair through two event loops with 32 cache blocks and 32 requests copies again a damaged 4 MiB chunk's object and a small one's; measured, 32 requests and 24 cache blocks |
| Large objects | Every size round-trips; a damaged extent list is repaired; space is kept and freed | **`hpsf/tests/big.rs`:** objects of 1, 62, 63, 85, 86, 170 and 171 chunks round-trip across a remount, with RFC 9162 Merkle roots (the streaming root equals the recursive one for 0 to 300 leaves); 7,991 chunks refused. A 300-chunk object survives 40 reclaims and its blocks are free after its delete. A scrub repairs one copy of each of three extent lists and reports one damaged chunk. A large object and its older version in a snapshot replicate and restore. A power cut at every event of a 120-chunk commit leaves it absent or whole. Under the event loop the commit runs in steps: 1, 8, 9, 62, 63, 85, 86 and 200 chunks commit with 32 cache blocks and 64 requests and read back whole. A commit under way survives a remount and a reclaim, refuses a different chunk count, and ends with the same record as a one-go commit; an abandoned one is freed. |
| Reclaim at scale, from the allocation ledger (`hpsf::ledger`) | A reclaim never frees a block any root in the ring names; it frees all the full walk frees once the ring has moved on; under the event loop the device sees exactly the direct engine's writes; every power cut leaves a whole commit | **`hpsf/tests/ledger.rs`:** 400 rounds of random changes (raw blocks, small and large objects, deletes, abandoned transfers), a fresh full-walk mount after every reclaim as the oracle: no block a root names is ever free; nothing kept that the walk frees once the ring moved on; 194 of 200 reclaims without a walk. Snapshots turn it off (still exact); a too-small ledger falls back to the walk. **`sansio.rs`:** 40 scripts with a ledger on both sides, 4,121 undone runs, every device event identical, the ledger on at the end of all 40. **`crash.rs`:** the harness again with the ledger on a full ring, 93,695 disks, all whole. **Measured** (`scale.rs`, ignored): reads per round of upload + delete + commit + reclaim on 64,000 objects, 131 (ledger) against 67,027 (walk); flat from 1,000 to 64,000 objects. Mount still walks |
| Mount at scale, from the allocation map (`hpsf::map`, format version 2) | A map mount never holds free a block any root names; a mount from a map that cannot be read walks; scrub finds and keeps a block the map lost; under the event loop the device sees exactly the direct engine's writes; every power cut leaves a whole commit | **`hpsf/tests/map.rs`:** 24 mounts on a 2-level map, each against a fresh walk (23 from the map, 23 ledgers resumed); a damaged map makes the mount walk; a map missing a named block (made by hand) is found by scrub and the block kept. **`crash.rs`:** the harness with map and ledger, 112,179 disks, every map mount checked against the walk. **`sansio.rs`:** 40 scripts, 5,164 undone runs, every device event identical. **Measured** (`scale.rs`, ignored): mount reads on 64,000 objects, 146 (map) against 66,964 (walk); about 12 to 16 more writes per round. Open: commit cost and attach time on the bench disk |
| A plain read the device does not answer | `Unavailable`, not `Corrupt`; a mount that meets it fails and is run again, and does not open an older root | **`hpsf/tests/read_errors.rs`:** a data block that does not answer reads as `Unavailable`, one the medium cannot read as `Corrupt`, and reads again once answered; a copy that does not answer is read from the other; a tree top whose copies are one unanswered and one unreadable fails the mount with `Unavailable`; both unreadable mount as `Damaged` |
| Chunks uploaded in steps | An upload of any chunk size fits the event loop's budget; a partial chunk is never taken for a whole one; a loss of power leaves each chunk absent or whole | **`hpsf/tests/upload.rs`:** chunks of 1, 15, 16, 17, 100 and 1,024 blocks staged in steps of 16 hash as staged at once and commit and read back whole. Three 4 MiB chunks upload and commit through the event loop, one step per operation, with **20 cache blocks and 32 requests**. An upload under way is not staged and cannot be committed; its blocks survive a reclaim with 200 other writes, and a scrub loses nothing; an upload begun again frees the first reservation. A handle whose upload was begun again, abandoned or finished writes nothing. A power cut at every event of a stepped upload (with commits mid-chunk) leaves each chunk staged with its own hash or not at all, a scrub loses nothing, and the upload starts over and completes |
| Recovery from the secondary | A replacement primary holds the last verified replica, and the pair works again | **Restore** (same file): a replacement primary gets exactly the replica with its locked snapshot (the lock refuses an early delete), not the commit the replica never saw; it refuses a second restore and replicates again. A power cut at every one of a restore's 274 events: each disk holds nothing or everything (820 and 5 disks); every sampled empty disk restores fully. Wrong identities, an unreplicated secondary and a non-empty replacement are refused |

Limits of the evidence, stated plainly: it is a test, not a proof; with more than eight unflushed writes the
surviving subsets are sampled; the simulated device is honest about flush (a lying drive is the second gate's
subject); the store has no objects yet.

## 3. Cryptography

RFC test vectors; key-derivation vectors; HPKE interoperability; tampering of every authenticated field; key and
nonce uniqueness; replayed enrolment; revocation; recovery from the recovery key alone; fuzzing of encrypted
manifests; zeroisation. **Evidence today: none; nothing is implemented.**

## 4. Protocol

Invalid lengths and encodings; malformed commands; stream and connection exhaustion; replayed requests; expired
capabilities; invalid transfer tokens; connection migration; interruption and resumption; false discovery
announcements; resource limits under attack.

**Evidence today: the control-message encoding only** (`os/conductor/hsp-wire`, 2026-12-08). Deterministic CBOR in
a strict profile, no alloc, no unsafe: the RFC 8949 examples in the profile read as the RFC says; 28 refusal cases
(non-shortest integers and lengths, indefinite lengths, tags, floats, other simple values, keys out of order,
duplicate keys, key types, invalid UTF-8, trailing bytes, lengths far past the input) each refused with its own
error; size, nesting and item limits; a writer that refuses keys out of order; 300,000 arbitrary inputs with no
panic, and every accepted one re-encoded byte for byte (one encoding per value).

**The command core, first slice** (`os/conductor/hsp-core`, 2026-12-12; draft schema in `hsp-v1-spec.md` section
6a). Eight data commands on the engine, sans-IO. Tests (`hsp-core/tests/core.rs`):
- uploads of chunks from 1 to 1,024 blocks, read back whole; a second generation; listing in pages, one
  namespace only; status;
- duplicate commits and a concurrent modification (rows above);
- a resumed transfer told exactly its missing ranges, and a commit before it is complete refused;
- rights, tokens and the device a transfer belongs to; eight transfers per device; the idle time-out;
- malformed envelopes, unknown commands and keys, a critical extension, every prefix of a good message and 20,000
  mutated ones: each answered in the profile, never a panic;
- snapshots: taken (and sent again), listed, restored by the owner only, refused while locked with the lock's
  time, deleted after; the same answers through the event loop;
- `VERIFY_OBJECT`: an object of five 4 MiB chunks and a small one is checked in two commands; after one bit
  flips on the disk, the damaged chunk is named, the chunks after it still check, and a read of it is refused; no
  data is sent; the same answers through the event loop;
- a full volume: uploads fill it (at 71% or more of its size in chunks); with nothing deleted the answer stays
  `FULL`; after twelve deletes, and no one asking for a reclaim, the next uploads succeed and an object that was
  not deleted reads back whole; the same answers through the event loop;
- the node's own snapshots: none until a schedule is set; one a period, locked and labelled; nothing more in the
  same period, also after the core forgot what it did; a device can neither take one of the node's numbers nor
  delete a locked one; with no wall clock nothing is taken, a locked snapshot is refused with code 19 and one
  never locked can go; with three kept, the oldest goes when the fourth is taken; the owner restores one and reads
  the version of that period; the same answers through the event loop;
- a transfer given up: a wrong token is refused; another device's request changes nothing; given up, the transfer
  is gone and so it is when asked again; its space comes back (the volume then takes 85 or more objects, where it
  took 50 before the engine undid failed operations); the same answers through the event loop;
- a chunk in parts: 1,024 blocks go up 16 at a time and in parts of unequal size, and come down 16 at a time, the
  same bytes and hash as whole; a part out of order is refused with the block the node takes next; a part sent
  again gets the same answer, also the last; the chunk is not staged until its last part; begun again from 0; a
  part past the end is refused; the same answers through the event loop;
- lists in a 1,400-byte answer (one datagram of the kernel's service): ten objects with manifests up to 1,000
  bytes and three snapshots with full labels are each listed once, over several pages; 150 missing ranges are
  answered in part, with `more`; the same pages through the event loop;
- the same script through the event loop (32-slot cache, queue of 64): the same 17 answers as the direct engine,
  with 1,236 waits served, and no answer released before its commit was durable.

Not built: the kernel's service on an HTP v2 session, and capabilities. (QUIC is withdrawn: ADR 0078
amendment 1. The exchange layer under HSP is `hsp-link`, tested on a simulated lossy link.)

## 5. Performance (targets to be measured, not capabilities)

| Metric | Target | Evidence today |
|---|---|---|
| Sequential transfer, 1 GbE | 100 MB/s | |
| Sequential transfer, 2.5 GbE | 250 MB/s | |
| Large-file integrity | 100 % verified | |
| Resumed transfer | No verified chunk sent again | |
| CPU per Gbit/s, memory under concurrent transfers | Measured and bounded | |
| Storage next to on-device inference | Both measured alone and together | Inference alone: an answer token uses about 85 % of the CM5's read bandwidth on three cores (`os/conductor/README.md`). Together: not measured by anyone |

The cost of each layer is measured apart: the HTP v2 session and the exchange layer, the end-to-end layer on clients, Merkle verification, HPSF
transactions, NVMe and USB I/O. A transfer rate reached by acknowledging early does not count.

## 6. Hardware qualification

A 72-hour soak on the CM5 appliance; a power-cut loop per drive model and firmware; a list of qualified drives.
**Evidence today: none. No board runs any of this.**

## 7. Blockers known today

1. No kernel interface gives an isolated service blocks or datagrams (requirements K6, K7, K8).
2. No writable NVMe on real hardware, no USB host stack, no memory above 4 GiB on the CM5 (K1 to K4).
3. ~~No production-grade QUIC implementation has been chosen or evaluated for heqk~~: withdrawn 2026-12-16
   (ADR 0078 amendment 1). In its place: `hsp-link`, the resend layer under HSP, has had no external review
   and has run on one quiet Wi-Fi link only (HSP specification 3a).
4. No client exists; the Finder, Files and Explorer integrations each need platform signing and distribution.
5. No power-cut rig exists.
