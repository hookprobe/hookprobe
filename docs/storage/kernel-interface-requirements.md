<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# HookProbe Storage: what it asks of the heqk kernel (requirements for review, v0.1.0)

**To the kernel's owners.** These are requirements, submitted for review and implementation planning. They decide
nothing in `os/kernel`: how each is met, and when, is yours. Nothing here asks for a change to secure-boot fuses,
root-key custody or any existing decision. Corrections to the "today" column are wanted; it comes from a read-only
survey of main at `dad19d37` (2026-12-08).

## 1. Summary

| # | Requirement | Today | Needed for |
|---|---|---|---|
| K1 | Memory above 4 GiB mapped on the CM5 | Not mapped | The first hardware is the 8 GB CM5 |
| K2 | PCIe root complex on the BCM2712 | Does not exist (ECAM is QEMU's) | NVMe on the CM5 |
| K3 | NVMe: writes, flush, queueing, clean shutdown, the health log | Read-only, polled, one command in flight, QEMU only | The primary volume |
| K4 | USB host (xHCI) with mass storage (bulk-only and UAS) | Not found | The secondary volume |
| K5 | GPT | MBR only; the guard refuses GPT | Volumes of 2 TiB and above |
| K6 | Block access for an isolated service, capability-checked per volume | No block or file call for EL0 | The storage engine outside the kernel |
| K7 | Datagrams (UDP) for an isolated service, on a port the service owns | TCP only, in the kernel, on ports 80 and 443 | QUIC |
| K8 | A way for an isolated service to run longer than one bounded excursion, or to be driven as an event loop | One command is one excursion of 20 ms | Bulk transfer and QUIC timers |
| K9 | Monotonic time and entropy for an isolated service | To be confirmed by you | QUIC, key generation |
| K10 | Device discovery and removal events | Not found | Safe detach of the secondary |
| K11 | A memory budget for storage beside the models | Not defined | Buffers and the block cache |
| K12 | Local discovery (mDNS/DNS-SD) | Not found | Clients finding the node |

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

- The service owns one UDP port (7443 by default) on every interface the owner allows (Ethernet, Wi-Fi).
- Every frame still passes the packet path's verdict before the service sees it, as Mission Control's do.
- The QUIC state machine runs in the service; the driver and IP stay in the kernel. This is what lets HSP be
  tested on an ordinary computer and then moved.

## 4. The execution model (K8): the first question

An isolated server is called for one bounded excursion per command. A storage server has long-lived state, timers
(QUIC loss detection), and transfers of gigabytes. Either it is driven as an event loop by the kernel (called on
each datagram, each block completion and each timer, doing a bounded amount per call), or the model gains a
longer-running kind of service. Storage can be written for the first; say which you prefer before HSP's core is
designed around it.

## 5. Memory (K1, K11)

On the 4 GiB CM5 two models and their arena take 2,678 of 3,072 MiB. Storage needs a stated budget (buffers for
concurrent 4 MiB chunks, a block cache). The first hardware is the 8 GB CM5, which needs K1. The job dispatcher's
budget should be able to name storage as a consumer, so that an explanation the owner asked for and a bulk
transfer do not starve each other; the rule itself is measured before it is fixed.

## 6. What storage does not ask

No change to the DataVolume, the artifact store, the evidence log or the model volumes. No new key in the kernel:
the node's storage identity key is a use of existing custody, to be designed with you. No kernel parsing of HSP.

## 7. Suggested order, for planning only

K7 and K8 (they shape HSP's core) → K6 on the existing virtio block device under QEMU → K3 under QEMU → K1, K2 and
K3 on the CM5 → K5 → K4 and K10 → K12.
