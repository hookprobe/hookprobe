<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# HookProbe Storage: what it asks of the heqk kernel (requirements for review, v0.1.0)

**To the kernel's owners.** These are requirements, submitted for review and implementation planning. They decide
nothing in `os/kernel`: how each is met, and when, is yours. Nothing here asks for a change to secure-boot fuses,
root-key custody or any existing decision. Corrections to the "today" column are wanted; it comes from a read-only
survey of main at `dad19d37` (2026-12-08).

## 1. Summary (the "today" column corrected by the kernel's owners, 2026-12-08 18:15Z)

| # | Requirement | Today | Needed for |
|---|---|---|---|
| K1 | Memory above 4 GiB mapped on the CM5 | Not mapped: memory ends at 4 GiB. **The bench CM5 is a 4 GB module**, so K1 also needs an 8 GB CM5 on the bench (a hardware item for the operator) | The first hardware is the 8 GB CM5 |
| K2 | PCIe root complex for the M.2 slot (pcie1) | The kernel already reaches RP1 (Ethernet, GPIO) through the firmware's PCIe outbound window (`arch-aarch64/src/rp1.rs`), but does no link training, enumeration or inbound/IOMMU set-up of its own. **The bench CM5 has no NVMe drive or M.2 carrier** (a hardware item) | NVMe on the CM5 |
| K3 | NVMe: writes, flush, queueing, clean shutdown, the health log | Read-only, polled, one command in flight, QEMU only; it already does the A76's cache maintenance for non-coherent DMA | The primary volume |
| K4 | USB host (xHCI) with mass storage (bulk-only and UAS) | None (the only USB code is a device-mode model in the flasher's tests) | The secondary volume |
| K5 | GPT | MBR only; GPT refused by design for the boot eMMC | Volumes of 2 TiB and above |
| K6 | Block access for an isolated service, capability-checked per volume | None; every block consumer is in the kernel, one owner per region | The storage engine outside the kernel |
| K7 | Datagrams (UDP) for an isolated service, on a port the service owns | **The kernel speaks UDP** (DHCP client and server, DNS for Shield, SNTP, syslog export, the mDNS responder), but none of it is exposed to EL0 and no EL0 server owns a port. TLS on 443 terminates in the EL0 TLS host over the kernel's TCP | QUIC |
| K8 | An execution model for a long-lived storage service | **Answered: an event loop.** EL0 servers are persistent address spaces whose state lives across calls (el0-wpa already keeps handshakes and timers this way); only one call is bounded (per server: 20 ms, 50 ms for hsh). See section 4 | Bulk transfer and QUIC timers |
| K9 | Monotonic time and entropy for an isolated service | **Time: yes** (EL0 reads the counter, gate `[P17]`). **Entropy:** el0-wpa runs a DRBG seeded by the kernel; the same seed path can serve storage; no general call yet | QUIC, key generation |
| K10 | Device discovery and removal events | None | Safe detach of the secondary |
| K11 | A memory budget for storage beside the models | None: the models reserve their windows before the workers start; no table names consumers | Buffers and the block cache. The engine's own need, measured: a 32-block cache (128 KiB) and a 64-entry queue (256 KiB) whatever the volume size, plus the space bitmap (1 bit per block) (HPSF spec 11a). An object commit and a chunk upload now run in bounded steps: every operation, at every object and chunk size (4 MiB included), completes with a 32-entry queue and 20 cache blocks (spec 11a). A whole replication pass (copy, publish, read-back) runs in bounded steps too, one volume per step: 32 requests and 24 cache blocks on each volume (spec 10). A repair (a pass that also reads back what the secondary holds) needs the same. A storage step may ask the device to drop its cache (`BlockDev::forget`), so a read-back reads the medium |
| K12 | Local discovery (DNS-SD `_hsp._udp`) | **Partly there:** an mDNS responder for the device's own names (`heqk.local`, policy-gated, rate-limited); no service records. Adding them is small | Clients finding the node |

**Corrected 2027-01-02: the bench has an NVMe drive.** The line that stood here (2026-12-08) asked for one with an M.2 carrier for the CM5. Two days later the NanoPi M5 arrived with a 512 GB NVMe
drive in its own slot, which was measured under Linux (`docs/design/heqk-nanopi-m5-bench-runbook-2026-11-26.md`). So K3 on a real drive needs no purchase. It needs heqk on that board: its
boot chain, its PCIe controller, and then the NVMe driver that runs in QEMU today. By ADR 0064 A1 that port waits for H0, which is the operator's to change. The drive holds a Linux partition, so nothing
writes to it without the operator's word. An 8 GB CM5 is needed only for K1 on a CM5.

**Decided by the operator, 2027-01-02: an NVMe drive on the CM5 is not a viable option, because of its cost.** So no gate may wait for one. K2 on the CM5 is not pursued, and K3 on
a real drive belongs to a board that has a slot of its own. H0 (ADR 0064) never asked for NVMe and is unchanged. What the CM5 stores on, its eMMC or a USB disk (K4), is open.

**The operator, 2027-01-02: "m5 is the way forward for now."** So HPSF meets its first real NVMe drive on the NanoPi M5. `os/conductor/disk-proof` is the program for it: no
operating system, the kernel's own NVMe driver, started by U-Boot. It reads only, unless someone types `ERASE` at its console. It passes in QEMU (reading, 1,000 commits, the
emulator stopped at four moments, each followed by a whole volume; no write was lost there, so that is no power cut). **It has not run on the board.** It is not a port of heqk: what ADR 0064 A1 says about H0 and
the RK3576 drivers stands until the operator changes it.

## 2. Block interface (K6), stated as behaviour

Illustrative only; the form (rings, pages, synchronous or not) is yours.

```rust
trait BlockDevice {
    fn geometry(&self) -> DeviceGeometry;                       // block size, block count, a stable identity
    fn read(&self, lba: u64, blocks: u32, buf: &mut IoBuffer) -> Result<IoCompletion, BlockError>;
    fn write(&self, lba: u64, blocks: u32, buf: &IoBuffer, flags: WriteFlags) -> Result<IoCompletion, BlockError>;
    fn flush(&self) -> Result<(), BlockError>;                  // returns only when the device has confirmed
    fn discard(&self, lba: u64, blocks: u32) -> Result<(), BlockError>;
    fn health(&self) -> DeviceHealth;
}
```

What storage needs to be true:
- A service holds a capability for **one named volume** and can address nothing outside it.
- The kernel checks buffer ownership and range on every request; a service cannot cause arbitrary DMA.
- `flush` returning success means the device confirmed it. If the device cannot flush, the kernel says so and the
  volume is not qualified (ADR 0082).
- A request can time out and be cancelled; removal of the device fails outstanding requests with a distinct error.
- **A failed read is one of two answers, and the storage engine acts on the difference** (`hpsf::IoError`):
  - `Device`: the medium says this block cannot be read. A scrub counts the block lost, and a repair copies its
    object again from the other volume.
  - `Unavailable`: no answer. This covers a timeout, bus errors (a CRC on the data lines, say) that the driver's
    own retries did not clear, or a removed device. Nothing is known about the block, so nothing is counted lost:
    the operation fails and is run again later.

  A driver that answers `Device` for a bus glitch makes the engine report damage that is not there and copy data
  that needs no copy. A bounded retry in the driver is the driver's choice. Its count is not part of this
  interface, but a few attempts are enough to clear a glitch without hiding a dying device for long. Examples of
  the line, to check against the specifications:
  - eMMC: an error the card reports in its status for the read (an uncorrectable ECC error) is `Device`; a data
    CRC error or a timeout on the host side is a retry, then `Unavailable`.
  - USB mass storage: a sense key of MEDIUM ERROR is `Device`; a transport error, a reset or a stall is a retry,
    then `Unavailable`.
- Under the event loop, the kernel passes a failed read to the engine with `CacheDev::fail(block, answer)`. It
  must not leave the block missing, or the operation that needs it waits for ever.
- Multi-block transfers: a 4 MiB chunk is 1,024 blocks of 4 KiB; one block per call is not enough.

To be settled with you: synchronous or asynchronous completion; how buffers are pinned and mapped for DMA; how
completions reach the service.

## 3. Datagram interface (K7)

```rust
trait DatagramEndpoint {
    fn receive(&mut self, buf: &mut PacketBuffer) -> Result<ReceiveResult, NetworkError>;   // with the peer's address
    fn send(&mut self, packet: &PacketBuffer, to: NetworkAddress) -> Result<SendResult, NetworkError>;
}
```

- **Changed 2026-12-16 (ADR 0078 amendment 1): HSP is carried inside HTP v2.** The service then owns no port:
  its frames are the plaintext of type `0x03` records of the device's HTP v2 session, which the kernel's
  channel opens and seals. The session gives the service the device. The two lines below are the text of
  2026-12-08 and describe the bench path of today.
- The service owns one UDP port (7443 by default) on every interface the owner allows (Ethernet, Wi-Fi).
- Every frame still passes the packet path's verdict before the service sees it, as Mission Control's do.
- The QUIC state machine runs in the service; the driver and IP stay in the kernel. This is what lets HSP be
  tested on an ordinary computer and then moved.

## 4. The execution model (K8): answered, an event loop over a sans-IO core

The kernel's owners' answer (2026-12-08), which storage adopts:

- The kernel calls the service on one of three events: **a datagram arrived, a block request completed, or the
  deadline the service asked for has passed.**
- Each call does a bounded amount of work and returns its outputs: datagrams to send, block requests to submit,
  and its **next deadline** (the resend wait of `hsp-link` and the idle timers become that deadline).
- **Bulk data does not pass through the call.** Block reads and writes are DMA to and from pages the service owns,
  pinned, with range and ownership checked per request; a 4 MiB chunk is a handful of requests whose completions
  arrive as events. Datagrams use a shared ring of packet buffers, so one call takes a batch.
- This keeps storage inside the data plane's single-writer model on core 0 (ADR 0060, 0061): no new kind of kernel
  thread, no scheduler.
- **The HSP core and the HPSF engine are sans-IO**: they never call a socket, a disk or a clock. They take events
  (bytes in, a completion, the current time) and return actions (bytes out, block requests, the next deadline).
  The same core then runs on a host with a test driver, under the kernel's event loop on core 0, and, only if it
  ever needs more CPU than core 0 can spare, on a worker core behind rings (not planned for v1: the worker cores
  are the models', which K11 must settle).
- The node's per-byte work is checksums and copies (clients encrypt, ADR 0076); that it fits the event loop is to
  be measured, not assumed.

## 5. Memory (K1, K11)

On the 4 GiB CM5 two models and their arena take 2,678 of 3,072 MiB. Storage needs a stated budget (buffers for
concurrent 4 MiB chunks, a block cache). The first hardware is the 8 GB CM5, which needs K1. The job dispatcher's
budget should be able to name storage as a consumer, so that an explanation the owner asked for and a bulk
transfer do not starve each other; the rule itself is measured before it is fixed.

**What the engine and the command core use (2026-12-13).** Found when a larger `Core` overflowed the bench
service's 64 KiB stack (#2369; HomePods' note of 2026-12-13 19:01Z).

| What | Size | Where |
|---|---:|---|
| The `Core` | 14.5 KiB (64 transfers, each with room for a chunk open in parts) | The caller's; a static in the service. `Core::new` returns it by value, once |
| Stack, a command through the event loop | under 20 KiB on the build host (each of the eight test scripts passes on a 20 KiB stack; 16 KiB is the smallest a thread can be asked for there) | The service's stack |
| Before this change | up to 36 KiB (a chunk in parts, a snapshot list) | |
| Stack, starting a store (format or mount, then the `Core` by value) | more: mount alone has a 13.8 KiB frame | The service's stack, while it is still shallow |

- **The kernel's own measurement (HomePods, 2026-12-13 21:02Z; release, size-optimised, aarch64 softfloat, QEMU,
  main with #2376):** deepest 65,136 bytes of the service's stack. Of that, 37,152 are the service before any
  storage code runs, about 15 KiB the engine, about 13 KiB the command core on top. The deepest point is the
  first `BEGIN_PUT`, `PUT_CHUNK`, `COMMIT_OBJECT`; reads, lists, the schedule and a chunk in parts go no deeper.
  The service's stack is 128 KiB and its gate fails above 96 KiB.
- **The `Core` need not cross the stack:** `Core::idle()` is a `const` for a `static`, and `Core::start` sets it
  up in place. Until it is started every command is answered `UNAVAILABLE`.
- The figures in the table are the host's release build (aarch64), not the kernel's. They are a floor for the kernel's own
  measurement, not a bound on it.
- **Kept off the stack:** a list page's manifests and labels are built in the caller's `data_out` (a list sends
  no bulk data); the record of a finished upload is built from the engine's own scratch block.
- **Enforced:** `hsp-core`'s test `the_core_runs_on_a_small_stack` runs every script through the event loop on a
  32 KiB stack, and checks the `Core` is at most 16 KiB.
- **The test runs on aarch64 hosts only, so CI (x86-64) does not run it.** On CI's x86-64 host the same scripts
  overflow 32 KiB; what x86-64 needs is not measured. Until it is, the guard is a local one: run
  `cargo test --release -p hsp-core` on an aarch64 machine before a change to `hsp-core` or `hpsf` is pushed.

## 6. What storage does not ask

No change to the DataVolume, the artifact store, the evidence log or the model volumes. No new key in the kernel:
the node's storage identity key is a use of existing custody, to be designed with you. No kernel parsing of HSP.

## 7. Suggested order, for planning only

K7 and K8 (they shape HSP's core; K8 is answered) → K6 on QEMU's virtio block device (the one-owner rule becomes
"one volume per capability") → K3 under QEMU → K1, K2 and K3 on the CM5, once the two hardware items exist → K5 →
K4 and K10 → K12. Agreed by the kernel's owners as an order; nothing is scheduled.
