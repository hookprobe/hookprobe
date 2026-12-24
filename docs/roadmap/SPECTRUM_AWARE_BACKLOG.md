<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Spectrum-aware platform: backlog and validation plan

**Status:** proposal for review, 2026-12-24. Nothing here is scheduled. Baseline: `main` at `dbe43b8`.

## 1. Validation levels

Every item is closed three times, and the three are never merged into one claim (ADR 0084):

| Level | Meaning | Evidence |
|---|---|---|
| V1 | Static analysis and unit tests | Host tests, fuzz targets, the g0/g1 gates |
| V2 | Emulated | `os/kernel/validate.sh` markers under QEMU, or a simulated sensor |
| V3 | Physical hardware | A dated record under `docs/design/metal-evidence/` |

An item with V1 and V2 only is reported as "not validated on hardware".

## 2. Backlog

"Start" is **now** when the item needs no hardware change and no pending decision other than the one named.

| ID | Item | Depends on | Acceptance (measurable) | V1 | V2 | V3 | Start |
|---|---|---|---|---|---|---|---|
| P-1 | `heqk-only` feature list, manifest and CI build (first local result: [`PROFILE_CAPABILITY_MATRIX.md`](../architecture/PROFILE_CAPABILITY_MATRIX.md) section 8) | ADR draft 0090 | Image builds with no RF, graph, conductor or mesh crate linked; symbol check in CI | Build check | Boots to the core marker set | Core image passes the CM5 metal gate | now |
| P-2 | Measure the `heqk-only` profile's RAM and image size | P-1 | Figures recorded with method | — | QEMU figure | CM5 figure | now |
| R0-1 | Keep Bluetooth advertising payload in the scan path | — | Payload bytes delivered to an EL0 consumer; bounded ring; loss counter | Unit test on recorded HCI events | QEMU with injected events | CM5 scan shows payloads | now |
| R0-2 | Remote ID message parser (isolated, no allocation) | R0-1; counsel for storage of fields | Parses valid messages; rejects invalid, truncated and malformed without panic | Unit tests + fuzz target with a seed corpus | QEMU injection | CM5 with a compliant test source | now (parse only) |
| R0-3 | Wi-Fi scan-result element tap for Remote ID beacons | Confirmation that the vendor element is present in firmware scan results | Element extracted when present; absent case counted | Unit test on recorded scan replies | QEMU | CM5 with a test beacon | now |
| R0-4 | Radio-environment change records (counts by type, no addresses) | — | Record emitted on change beyond a set threshold; no hardware address stored | Unit test | QEMU | CM5 | now |
| G-1 | RF vocabulary amendment to ADR 0089 | Operator | Amendment accepted; node and edge types listed; quota set from G-2 | — | — | — | now (draft) |
| G-2 | Measure graph cost of RF aggregates | G-1 | Nodes and edges per hour for a stated scenario; refusals counted | Host model | QEMU bench feature | CM5 | after G-1 |
| T-1 | Time service: uncertainty and source attached to every evidence timestamp | ADR draft 0092 | Uncertainty field present; value widens when unsynchronised | Unit test | QEMU with a skewed clock | CM5 against a reference | now (design) |
| S-1 | Journal `Blocked` and `cause` (KN-3) | HomePods | Withheld recovery is journaled with its cause | Existing probe tests | QEMU fault injection | CM5 fault injection | now |
| S-2 | Ship the frame allocator with free | HomePods | A restarted EL0 service returns its frames; no growth over 1,000 restarts | Unit test | QEMU soak | CM5 soak | now |
| I-1 | Sensor-ingest service (EL0) against a simulated unit | ADR draft 0091 | Accepts authentic records; rejects replayed, out-of-quota and malformed ones; never blocks the packet path | Unit tests + fuzz | QEMU with a host-side simulator | CM5 with an evaluation board | after 0091 |
| I-2 | Ingest failure isolation | I-1 | Killing or flooding the service changes no forwarding counter and causes no reboot | — | QEMU fault injection | CM5 | after I-1 |
| E-1 | Wire sealed evidence export (ADR 0066) | Operator ratification; kernel hooks | Evidence delivered after a link outage with cumulative acknowledgement; nothing deleted | Library tests exist | QEMU with `responder-sim` | CM5 | after ratification |
| M-1 | Two-node exchange of aggregate observations | E-1 | A peer's record enters as declared-by-peer; replays rejected; partition recovery | Unit | Two QEMU nodes | Two CM5 units | after E-1 |
| B-1 | Receiver bench, architectures A and B | Phase 0 sign-off; evaluation boards | The seven measurements in the RF document, with setups | — | — | Bench record | after sign-off |
| B-2 | Unit firmware skeleton (bare-metal Rust, shared `htp-noise`) | ADR draft 0091 | Handshake and record sealing on the chosen core; code and stack size recorded | Host tests | Emulated core (first result exists: see the RF document) | Evaluation board | after 0091 |
| B-3 | Bitstream and firmware signing with recovery image | Key decision | Tampered image refused; recovery image boots; rollback refused | Verifier tests | Simulation | Evaluation board | after B-2 |
| H-1 | Rev A schematic edits U1 to U5 | Operator; hardware lead | `validate.py` and `allocation_check.py` still pass | Design checks | — | Gate H4 | after approval |

## 3. Fault and abuse cases to cover

| Case | Where it is exercised | Status today |
|---|---|---|
| Service fault injection | Supervisor | Exists: 1,000 injections on CM5 |
| Power interruption | Storage and update | Exists: power-loss torture on CM5 |
| Firmware rollback | OTA | Exists on CM5 |
| Driver restart | Wi-Fi heal ladder | Exists on CM5 |
| Malformed event inputs | New parsers and ingest | To add (fuzz + injection) |
| Memory exhaustion | Fixed tables refuse and count | Exists for the graph; to add per new ring |
| Network partition | Sealed export, two-node exchange | To add |
| Clock drift | Time service | To add |
| Sensor disconnection | Ingest: absence of health records is an event | To add |
| FPGA configuration failure | Unit recovery image | To add (unit) |
| DMA corruption | No new DMA device is added to heqk; applies inside the unit | To add (unit) |

## 4. Hardware compatibility and validation matrix

To be maintained as a table with one row per capability and one column per platform, each cell holding the
highest of V1, V2, V3 with a link to its evidence. The current content is the two capability matrices in
[`../hardware/HARDWARE_CAPABILITY_ASSESSMENT.md`](../hardware/HARDWARE_CAPABILITY_ASSESSMENT.md); the existing
feature matrix in `os/kernel/README.md` should remain the single source for shipped features.
