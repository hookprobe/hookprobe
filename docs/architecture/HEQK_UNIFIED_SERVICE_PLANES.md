<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Unified service planes of heqk

**Status:** proposal for review, 2026-12-24. Nothing here is decided. Baseline: `main` at `dbe43b8`.
Companion to [`HOOKPROBE_FULL_STACK_VS_HEQK_ONLY.md`](HOOKPROBE_FULL_STACK_VS_HEQK_ONLY.md).

"Service plane" is not a term the repository uses today. It is proposed here as a way to group what already
exists and to place the new work. No plane is a new privileged component.

## 1. The fourteen planes against what exists

| # | Plane | Exists today | Proof | Gap for the spectrum-aware goal |
|---|---|---|---|---|
| 1 | Boot and hardware initialisation | HBoot (EL2), `boot-abi` verifier, A/B | P3 on CM5 | Verified first stage (TC-03); a second platform |
| 2 | Hardware abstraction | `hal` crate; `arch-aarch64`; platform manifest (ADR 0003) | P3 on CM5 | Kernel is coupled to one architecture crate and one board feature (gate H1) |
| 3 | Memory and DMA | Bump heap; capability-based untyped memory; stage-1 and stage-2 MMU; kernel-owned static DMA rings | P3 | No free in the shipped frame allocator; IOMMU on BCM2712 is a ceiling only |
| 4 | Network interfaces | GEM, RTL8111H, CYW43455; smoltcp; NAT and firewall | P3 | Drivers are privileged (ADR 0065 proposes moving the Wi-Fi driver out) |
| 5 | RF acquisition interfaces | None | — | New: scan-result and advertising taps on existing radios; ingest of a network-attached sensor |
| 6 | Sensor management | Temperature (`soctemp.rs`, code only) | P2 | New: sensor identity, calibration reference, health |
| 7 | Security policy engine | `decide()`, BPF rule plane, operator-signed policy files (ADR 0023, 0049, 0057, 0058) | P3 | None; RF must not enter it in the first phase |
| 8 | Graph and ontology | Evidence graph (ADR 0089), `graphsrv` at EL0 | P2, bench-gated | RF vocabulary (an amendment, not a second graph) |
| 9 | Evidence journal | Sealed evidence ring, owner journal, sealed export HQX3 (ADR 0066, proposed) | P3 for the ring | Export is not wired into the kernel |
| 10 | Distributed mesh | Noise handshake `htp-noise`; device-to-control-plane link; ADR 0004 consensus is design-only | P2 | Node-to-node exchange of observations: nothing exists |
| 11 | AI inference | `neuro` behavioural memory (ships); Conductor integer engine (bench); signed model packages | P3 / bench | No accelerator path; small-model classification of RF features is new |
| 12 | Service supervision | `superv.rs`: failure kinds, recovery rungs, signed fixed table, recovery journal | P3 | Dependency-aware journaling (KN-3) is shadow only |
| 13 | Self-healing and recovery | Wi-Fi heal ladder, watchdog, A/B rollback; CI heal loop (ADR 0063) | P3 | See section 5 |
| 14 | Secure updates | OTA with hybrid signatures and anti-rollback | P3 | Firmware and bitstream of an external sensor are a new update target |

## 2. Privileged versus isolated

heqk is a capability microkernel in design, but today much of the appliance runs in one privileged image
(the Ethernet, storage and NAT code are kernel modules; `os/kernel/SECURITY.md:226` lists what stays in EL1 by decision). The rule proposed for all new work:

| Must be privileged (EL1 or EL2) | Should be isolated (EL0 service) |
|---|---|
| Boot verification, watchdog, fault gate (HBoot) | Every parser of data from the air or the wire: Remote ID messages, beacon elements, sensor records |
| Scheduler, capabilities, address spaces, IPC | RF sensor ingest (authentication, sequence checking, quarantine) |
| Interrupt entry and the minimum of each DMA driver | Graph server (already so) |
| Sealing and key derivation from the device root key | Inference (already so for `el0-neuro`) |
| The single enforcement point `decide()` | Mesh exchange |
| | Time-uncertainty estimation above the raw clock read |

**No new code is proposed for EL1** beyond: capability tokens for the new services, one counter-backed ring per
service, and a raw timestamp read. This is checkable at review: a change set for planes 5, 6, 10 or 11 that adds
a kernel module outside those three items should be refused.

## 3. Memory, DMA and buffer ownership

| Topic | Rule | Basis |
|---|---|---|
| Allocation in new services | Fixed-capacity tables and rings sized at build time; no growth at run time | The heap never frees; ADR 0089 D5 already works this way |
| Overflow | A full table refuses and counts; the counters are part of the service's contract | ADR 0089 D5 |
| Queue between kernel and a service | Single-producer single-consumer ring with explicit loss counters | Existing zero-copy rings |
| DMA buffers | Owned by the kernel driver for the device's whole life; a service sees copies or mapped read-only slices, never descriptors | Existing GEM pattern |
| New DMA devices | **None in the first phase.** The RF receiver is network-attached, so the only DMA device involved is the Ethernet controller already trusted | Assessment bottleneck B7 |
| `unsafe` | Confined to driver and MMIO wrappers; each new block carries a written safety argument reviewed by the security role | Existing practice to be stated as a rule |

## 4. Rust discipline for the new planes

| Requirement | Status |
|---|---|
| `no_std` | The whole tree already is |
| No allocation in acquisition, ingest and parse paths | Proposed rule; `htp-noise` is the in-tree example of a crate with no `alloc` |
| Parsers fuzzed before they ship | Existing practice (ten libFuzzer targets); each new parser adds one |
| State machines property-tested | Proposed |
| Interrupt latency | Measured on CM5 for the existing loop (2.2 ms longest iteration after `conring`); a budget for new work must be set from measurement |
| Reproducible builds | ADR 0036 is retired; this is an open gap, not a strength to claim |

## 5. Self-healing

What the request lists, mapped to what exists:

| Step | Existing mechanism | Gap |
|---|---|---|
| 1. Detect a fault | Failure kinds: exception, budget, init refused, complaint, probe, planned | Buffer-overflow and clock-drift complaints from new services |
| 2. Preserve evidence | Recovery journal ring; previous boot's snapshot kept across warm reset | Journal entries are not confirmed here to be signed; to check |
| 3. Identify dependencies | Build-time acyclic dependency graph and service probes (ADR 0089 D3, KN-1, KN-2 on metal) | KN-3: `Blocked` and `cause` are computed but not journaled and withhold no rung |
| 4. Decide whether recovery is safe | Per-row policy in the signed table: critical, exhausted, backoff, budget | — |
| 5. Restart or isolate | Rungs: restart, kick, bounce, reload, reboot, degrade, throttle, wipe | Memory reclaim on restart needs the frame allocator with free |
| 6. Restore known-good configuration | Live config with rollback is QEMU-only (`os/kernel/SECURITY.md:195`) | Metal proof |
| 7. Verify recovery | Probes | Re-validation of an external sensor's firmware and bitstream measurement |
| 8. Record a signed recovery event | `/api/recoveries` | Export through the sealed evidence stream |
| 9. Escalate | "Exhausted" state per row | Operator-visible reason in Mission Control |

What the system should know, and where it would come from:

| Question | Source |
|---|---|
| Which services run or are degraded | Supervisor table and probes (exists) |
| Which hardware is unavailable | Capability grants (exists) |
| Which dependencies failed | `svcdeps` (exists, shadow for journaling) |
| Which buffers overflow | Per-ring loss counters (to add for new rings) |
| Whether the clock drifts | New time service (ADR draft `evidence-time`) |
| Whether sensor calibration is valid | Sensor management plane (new) |
| Whether firmware or FPGA configuration changed | Measurement reported at sensor enrolment (new) |

**Hard limit, already in force:** no agent, on the device or in the factory, may change boot trust roots,
signing identities or secure-boot configuration (ADR 0084 D5 and the protected-paths list). On the device a model
can only propose, and only a tightening, through one signed record applied with the owner's authorisation
(ADR 0089 D8). Nothing in this proposal weakens either rule.

## 6. AI placement

| Use | Where | Constraint |
|---|---|---|
| Network anomaly evidence | `el0-neuro` (ships) | Evidence only: never an alert, verdict or action |
| RF feature classification | New EL0 service, small fixed-point model, CPU first | Output is an `Inferred` edge (ADR 0089 D2), which cannot open an incident or feed `decide()` |
| Sensor fault prediction | Same service | Advisory to the supervisor's complaint input, not a recovery trigger by itself |
| Explanations | Conductor (bench) | About 94 s on CM5; not in the core profile |
| NPU or accelerator | Not available under heqk | Requires its own investigation after gate H2 |

Models are loaded only as signed packages (`modelsig.rs`), never trained on the device (ADR 0089 D6).
