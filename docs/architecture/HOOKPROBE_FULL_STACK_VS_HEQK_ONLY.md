<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# HookProbe Full Stack and heqk Only: two profiles of one system

**Status:** proposal for review, 2026-12-24. Baseline: `main` at `dbe43b8`.

> **Update 2026-12-24.** The operator has since decided the naming and the mechanism (DEC-01): the two deployment
> profiles are `heqk-only` and `hookprobe-full`, on one image and build lineage, selected by signed, versioned
> capability manifests ([`adr-proposals/RATIFICATION_2026-12-24.md`](adr-proposals/RATIFICATION_2026-12-24.md)).
> Read "core profile" below as `heqk-only` and "full profile" as `hookprobe-full`. The capability and dependency
> matrix, the gaps and the first build-and-boot results are in
> [`PROFILE_CAPABILITY_MATRIX.md`](PROFILE_CAPABILITY_MATRIX.md).

Proof levels P0 to P4 are defined in
[`../hardware/HARDWARE_CAPABILITY_ASSESSMENT.md`](../hardware/HARDWARE_CAPABILITY_ASSESSMENT.md).

## 1. The main finding

The request asks for a standalone, Linux-free heqk mode. **That is not something to build: it is what ships
today.** ADR 0044 and ADR 0047 put heqk on the CM5 with no Linux, not even as a guest, and the zero-Linux factory
image passed acceptance on metal on 2026-11-04. Mission Control is a static bundle embedded in the image and served
by the kernel's own HTTP server; there is no Node, Python or Docker on the device, and a standalone unit exports
nothing to a cloud (`os/kernel/SECURITY.md:291`).

So the design question is the reverse of the one asked: **how do the new capabilities (RF sensing, graph
correlation, on-device inference, mesh) get added without the base depending on them?**

### A wording conflict to settle

The project guide says "one system" and "capabilities, not branches". "Two operating modes" can be read as two
products. This document proposes **two named profiles of the same image family**, expressed with the mechanisms
that already exist, and flags the wording for the operator to settle (since settled: ADR 0102).

| Term in the request | Proposed meaning | Existing mechanism |
|---|---|---|
| heqk Only | The **core profile**: the smallest feature set that is a useful, self-healing appliance | A feature list like `tools/ci/shipping-features.txt` |
| HookProbe Full Stack | The **full profile**: core plus optional planes | The same, with more features, and capability grants per ADR 0003 (`grant = presence ∧ known-good ∧ policy`) |

Neither profile contains Linux.

## 2. What "no Linux" honestly covers

Per ADR 0047 D4, a platform may be called zero-Linux only after heqk passes that platform's metal gate.

| Platform | Linux-free claim | Closed or third-party code still required |
|---|---|---|
| CM5 | **Allowed** (metal gate passed) | VideoCore/EEPROM boot firmware (closed, and it loads HBoot unverified until gate TC-03); CYW43455 Wi-Fi firmware, CLM and NVRAM (licence question CMP-02) |
| HookProbe board (RK3588) | **Not allowed yet**: no port, no metal | Closed DDR training blob (ADR 0064 D5) |
| Wi-Fi 7 card (QCN9274) | Not allowed: no heqk driver; the only existing driver is Linux's | Vendor firmware blobs |
| 5G modem (EM9293) | Not allowed: needs xHCI and MBIM, neither written | Modem firmware |
| RK3588 NPU | Not allowed: no heqk code; the vendor runtime is Linux-only *(memory)* | Vendor runtime, if used at all |

## 3. Boot flow (CM5, today)

| Stage | What runs | Verification | Proof |
|---|---|---|---|
| 1 | Boot ROM, then the EEPROM bootloader | **None on HBoot** (gate TC-03 blocked) | P3 |
| 2 | HBoot at EL2 | Checks the kernel's SHA-256, Ed25519 and SLH-DSA signatures; anti-rollback floor in OTP; stays resident as watchdog and fault gate | P3 |
| 3 | heqk kernel at EL1 on core 0 | Measured boot; device identity from the OTP key | P3 |
| 4 | Supervisor starts services from a fixed table signed into the image | — | P3 |
| 5 | Trial boot commits on health, or the watchdog rolls back to the other slot | A/B via firmware `tryboot` | P3 |

Both profiles share stages 1 to 3. They differ only in the supervisor's table (stage 4).

## 4. Functions by profile

"Core" is what must work with every optional plane absent or failed.

| Function | Core | Full | Where it lives | Proof today |
|---|---|---|---|---|
| Verified boot, A/B update and rollback | Yes | Yes | HBoot, `ota.rs`, `abboot.rs` | P3 |
| Device identity, sealing, attestation | Yes | Yes | `os/device-identity`, `seal.rs` | P3 |
| Routing, NAT, IPv6 firewall, DHCP, DNS sinkhole | Yes | Yes | Kernel | P3 |
| Rule plane (BPF verifier and JIT), `decide()` | Yes | Yes | Kernel | P3 |
| Detectors: TLS fingerprint, DGA, IOC, beacon, lateral | No (ADR 0102 D2, 2027-01-02; until they can be taken out they are in both) | Yes | Kernel and EL0 parsers | P3 (see parity register) |
| Wi-Fi access point | Yes, where a radio is granted | Yes | `cyw43.rs`, `el0-wifi`, `el0-wpa` | P3 |
| Supervisor, recovery journal, watchdog | Yes | Yes | `superv.rs`, `rtwdog.rs` | P3 (1,000 injected faults, 0 unrecovered) |
| Sealed evidence log, owner journal | Yes | Yes | `evlog.rs`, `ownerjournal.rs` | P3 |
| Local management: Mission Control over TLS 1.3, health and recovery APIs | Yes | Yes | `http.rs`, `os/mission-control` | P3 |
| Diagnostic console | Output only; no shell | Same | UART | P3 |
| Behavioural memory (`neuro`) | Optional | Yes | `el0-neuro` | P3 |
| Evidence graph | No | Yes | `os/neuro`, `graphsrv` | P2; fed from one real client on CM5; bench-gated |
| Explanations from a local model | No | Yes | `os/conductor` | Bench only; about 94 s per explanation on CM5 |
| RF sensing from onboard radios | No | Yes | Not written | — |
| RF sensor ingest (network-attached unit) | No | Yes | Not written | — |
| Node-to-node mesh | No | Yes | Design only (ADR 0004); `htp-noise` handshake is P2 | — |
| NPU or accelerator inference | No | Yes | Not written | — |
| Enrolment to a control plane | No | Optional | `enroll.rs`, `controlplane.rs` | P2 to P3 |

## 5. Independence rules

These make the core a genuine standalone environment and are proposed as testable requirements.

| # | Rule | How it is tested | Already true? |
|---|---|---|---|
| I1 | The core profile builds with none of the optional crates linked | A CI build of the core feature list | To be added |
| I2 | The core profile boots and passes its acceptance set alone | `validate.sh` markers and the metal gate on the core image | The shipping image is close to this today |
| I3 | Nothing in the packet path or in `decide()` reads the graph, a model or an RF record | Code rule from ADR 0089 D4 and D2 rule 3 | Yes for the graph |
| I4 | An optional plane that crashes, stalls or is absent degrades to "capability not granted", never to a reboot | Fault injection per plane; none of them is marked critical in the supervisor table | Mechanism exists |
| I5 | Optional planes hold fixed memory budgets declared in advance | Budgets in the supervisor table; ADR 0089 D5 is the model (1,152 KiB for the graph) | Yes for the graph |
| I6 | No profile needs an account, a cloud or another node | Existing "standalone by default" invariant | Yes |

## 6. Memory and resources

| Item | Figure | Source |
|---|---|---|
| Kernel heap | 1 MiB, never frees, plus a 256 KiB resettable arena | `kernel/src/heap.rs` |
| Threads | 40, single-core priority scheduler; three worker cores run no kernel code | `scheduler.rs`, `smp.rs` |
| Evidence graph | 1,152 KiB fixed tables: 16,384 nodes, 40,960 edges | ADR 0089 D5 / A2 |
| Local explanation models | Two files of about 1.1 GB | `os/conductor/README.md` |
| Core profile total RAM | **Not measured for this document** | — |

The core profile's real footprint should be measured on the CM5 before any number is published.

## 7. What the core profile still lacks

| Gap | Detail |
|---|---|
| Local diagnostic input | No shell and no UART input in production; management is the web interface only |
| Verified first stage | TC-03 |
| Production signing keys and fuse provisioning | TC-01, TC-02 |
| A profile definition | There is one shipping feature list, not a named core and full pair |
| Per-plane restart with memory reclaim | The frame allocator with free is bench-only |
