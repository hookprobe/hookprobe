# onboarding/enrollment — joining a control plane (optional)

A device enrolls over a **PQ-hybrid Noise** channel (ML-KEM + X25519). Each side authenticates the
other: the device signs with its SRK-derived Ed25519 identity, and the control plane is pinned by a
key baked into the image. Once enrolled, the device can export evidence and receive signed reach
policy. Without enrollment it keeps running as a full local SOC.

| What | Where |
|---|---|
| Device side | [`enroll.rs`](../../os/kernel/kernel/src/enroll.rs), [`securechannel.rs`](../../os/kernel/kernel/src/securechannel.rs), [`controlplane.rs`](../../os/kernel/kernel/src/controlplane.rs), [`exportwire.rs`](../../os/kernel/kernel/src/exportwire.rs) |
| **Control-plane responder** (host) | [`responder-sim/`](responder-sim/): it links the kernel's own `securechannel.rs`, so the wire bytes are identical; it also receives the sealed evidence stream (de-duplicated on the log cursor, acked) |
| **Sealed evidence export** (library, not wired yet) | [`evidence-export/`](evidence-export/): reads the sealed evidence log, strips internal addresses, sends HQX3 batches with acks and an offline queue ([ADR 0066](../../docs/adr/0066-sealed-evidence-export.md)) |
| **G19 tunnel**, optional | [`g19.rs`](../../os/kernel/kernel/src/g19.rs): the same Noise channel carries traffic to a tunnel server. [What is sent](../../docs/design/g19-wire-format.md). The server is not part of this repository |
| Design | [heqk-control-plane](../../docs/design/heqk-control-plane.md) |

```sh
cd onboarding/enrollment/responder-sim
cargo run --release -- --selftest                                   # no hardware
cargo run --release -- --live --dev-pk <pk printed at boot> --evidence-out ev.jsonl
```
