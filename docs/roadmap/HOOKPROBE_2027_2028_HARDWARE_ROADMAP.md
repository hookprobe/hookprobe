<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# HookProbe 2027 to 2028 hardware and RF roadmap

**Status:** proposal for review, 2026-12-24. Nothing here is decided, and no date below is a commitment.
Baseline: `main` at `dbe43b8`. Live status stays in [`BuildPlan.md`](BuildPlan.md); this file does not replace it.

## 1. Principle

RF work must not delay or weaken the gates the project already has. The release gate is at 65 % and the
hardware program (ADR 0064) is gated behind CM5 validation (H0). So the roadmap has two tracks that meet late:

| Track | Gates | Depends on |
|---|---|---|
| Platform (existing) | H0 CM5 validated → H1 hardware-layer split → H2 heqk on an off-the-shelf RK3588 board → H3 board routed → H4 prototype measured → H5 release | ADR 0064 |
| RF (proposed) | R0 onboard radios → R1 board's own 802.15.4 radio → R2 Ethernet receiver unit | R0 and R2 need only the CM5; R1 needs H4 |

## 2. Phases

Quarter labels follow the owner's 2028 plan and are targets to be confirmed.

| Phase | Target | Platform track | RF track | Exit criteria |
|---|---|---|---|---|
| 0. Legal and requirements gate | Q1 2027 | Continue H0 | Counsel memo on the receive-only boundary and on decoding Remote ID; band list from a use-case matrix; privacy screening | Written sign-off; band list exists; no RF hardware is ordered for product use before this |
| 1. Sense with what exists | Q1 to Q2 2027 | H0 closes; H1 starts | R0 on CM5: Bluetooth advertising payload kept, Remote ID parser at EL0, Wi-Fi scan-result elements, environment-change records; RF vocabulary amendment to ADR 0089; core-profile CI build | Remote ID test messages (valid, invalid, missing, malformed) parsed on CM5 metal; parser fuzzed; core profile builds without the RF crates |
| 2. Receiver bench | Q2 2027 | H1 | Evaluation boards for architectures A and B; the conducted tests in the RF document; ingest service against a simulated unit under QEMU; time service design | Measured noise figure, blocker behaviour, sample loss and timestamp repeatability for both; one architecture chosen from the data |
| 3. Two-node evidence | Q3 2027 | H2 | Sealed export wired (ADR 0066); two CM5 nodes exchange aggregate observations; cross-node Inferred correlation with time uncertainty | Same controlled test event correlated by two nodes with no central link; signatures and ordering survive a partition; replays rejected |
| 4. Fieldable prototype | Q4 2027 | H3 | RF Scout prototype: enclosure, PoE, signed firmware and bitstream with recovery, tamper and health records | Power-loss and corrupted-update drills pass; no unexplained record loss; emissions scan shows no intentional transmission from the sensing unit |
| 5. Pilot and compliance | 2028 | H4, H5 | Controlled pilot at consenting sites with lawful test emitters; RED and EMC assessment for the unit; CRA documentation | Detection quality measured on labelled data; conformity route documented; release decision |

The band list and use-case matrix that phase 0 asks for now exist as a draft for review,
[`PERIMETER_USE_CASE_MATRIX.md`](PERIMETER_USE_CASE_MATRIX.md) (2026-12-27): vehicle, home, boat and airfield,
with each row screened for privacy. Counsel's sign-off, the other half of the exit criterion, is unchanged.

The Cyber Resilience Act applies generally from 11 December 2027 (per the owner's research baseline, not
re-checked here); `docs/compliance/cra-matrix.md` currently states that no row is compliant.

## 3. Dependencies

| Item | Blocks |
|---|---|
| Counsel sign-off (phase 0) | Storing Remote ID fields; any product use of a receiver |
| ADR 0089 RF vocabulary amendment | Anything that writes RF nodes to the graph |
| Frame allocator with free, shipped | Restartable optional services with memory reclaim |
| KN-3 (dependency-aware journaling) | Honest "why was this service not restarted" records |
| ADR 0066 kernel hooks | Phases 3 onward |
| A time service with uncertainty | Cross-node correlation claims |
| Gate H1 | Any second platform, including the HookProbe board |
| ~~Decision on slot J2~~ decided 2026-12-24 (DEC-03): AI acceleration | An RF card in that slot is not an option; RF uses the Ethernet unit |

## 4. Risks

| Risk | Mitigation |
|---|---|
| RF work diverts effort from the 65 % release gate | Phase 1 is small and software-only; phases 2 onward are bench work that does not touch the shipping image |
| "Receive-only" overstated | Scope the claim to the sensing subsystem; measure oscillator leakage; counsel decides on transceiver parts |
| Privacy creep | Keyed hashes by default; no address storage; no cellular identity parser in the tree |
| The HookProbe board never gets built | Every RF step except R1 works on the CM5 |
| Graph budget exhausted by RF data | Aggregation before the graph; quota from measurement |
| Sensor unit becomes an attack path | Untrusted until enrolled; no path from its records to enforcement; EL0 ingest with fuzzed parsers |
| Second firmware base (bare-metal unit) | Shared Rust crates with heqk; its own secure boot, SBOM and CRA entry |
| Second-hand component data | Every figure confirmed in the datasheet before a part is committed |

## 5. What can start now, with no hardware change

See the backlog, [`SPECTRUM_AWARE_BACKLOG.md`](SPECTRUM_AWARE_BACKLOG.md), items marked "now".

## 6. Approval points

Per the governance rules, the following are not to be changed without the operator's explicit approval, and this
roadmap proposes no change to them: boot chain, trust roots and signing identities; `decide()` and the enforcement
separation; kernel interfaces in `os/kernel` (owned by HomePods per ADR 0089); the HookProbe board's hardware
interfaces.
