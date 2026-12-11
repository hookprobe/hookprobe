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
4. **Entropy (K9)** has no call yet.

## Next steps

1. A real block device under the volume on QEMU (virtio-blk), with a write cache flush.
2. The storage engine (`hpsf`, sans-IO) under this loop: format, commit, durable, reopen after a reset.
3. The live port: UDP 7443 from the AP and Mission Control paths, IPv6.
4. The CM5: a window for the service, then the hardware items of K1 to K3.
