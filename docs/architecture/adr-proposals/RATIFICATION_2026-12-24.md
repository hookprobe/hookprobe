<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Operator decisions of 2026-12-24 and the existing ADRs they touch

**Status:** record and conflict register, 2026-12-24. The operator gave the four decisions below as binding
direction for the next design iteration. Under this repository's rules a decision is in force when the operator
merges the ADR text that carries it, and `docs/adr/` is a protected path, so this file **proposes** the ADR
changes and changes none. Baseline: `main` at `dbe43b8`.

## 1. The decisions, as given

| ID | Decision (shortened; the operator's full text governs) |
|---|---|
| DEC-01 | One system architecture and one image and build lineage. Two named deployment profiles, `hookprobe-full` and `heqk-only`, implemented through signed, versioned capability manifests; never separate operating systems or codebases. `heqk-only` is a genuine standalone environment; HookProbe services are not mandatory for HEQK boot or operation |
| DEC-02 | Raw RF observations never create a security or threat alert by themselves. Enumerated sensor-health and operational conditions may create **operational** alerts directly from observations. A deterministic RF detection may create a **provisional** threat alert only through an authorised rule that records evidence, confidence, provenance and uncertainty. No RF fingerprint establishes identity, intent or attribution. Progression: Observation → Detection → Hypothesis → Assessment → Alert, plus the narrow path Observation → OperationalAlert. No general Observation → ThreatAlert path |
| DEC-03 | The primary M.2 expansion purpose is local AI acceleration. RF acquisition uses a separate, independently validated receiver and FPGA path. Both integrate through standard HEQK service interfaces and the common evidence graph. The main M.2 slot is never a mandatory dependency for RF sensing |
| DEC-04 | A dedicated Ethernet sensor unit may run small, signed, fixed-function bare-metal firmware, limited to acquisition, filtering, timestamping, bounded buffering, metadata extraction, authenticated telemetry, watchdog supervision and secure firmware updates. It is not a second operating system, policy authority, application runtime or attribution engine. HEQK stays the coordination layer; HookProbe services keep detection, correlation, policy and alert authority. Requires a threat model, memory and DMA constraints, update-signature requirements, a telemetry contract, recovery behaviour and physical hardware validation |

## 2. Conflicts and gaps, by decision

"Conflict" means existing accepted text says something else. "Gap" means nothing exists yet. "Naming" means a
word is already taken.

### DEC-01

| # | Kind | Existing text | Issue | Proposed handling |
|---|---|---|---|---|
| 1.1 | Naming | ADR 0003: `platform.profile` is the **hardware** profile (`"rk3588"`); `appliance/` calls its entries hardware profiles | "Profile" would mean two things | Call the new thing the **deployment profile** everywhere; manifest key `deployment_profile` (additive, so no schema bump under ADR 0003's versioning rule) |
| 1.2 | Naming | Project guide: the software name is always HookProbe OS; ADR 0047 D1: heqk is the operating system on every platform | `heqk-only` can be misread as "the profile that runs heqk", when both do | Keep the operator's names; define them once: both profiles are HookProbe OS on heqk; `heqk-only` starts no HookProbe service plane |
| 1.3 | Conflict in mechanism | `tools/ci/shipping-features.txt` calls itself the one source of truth for the shipping flavour; optional parts are **build-time** Cargo features | DEC-01 asks for signed capability **manifests** | Keep one feature list per release as today; add a signed deployment-profile manifest that tells the supervisor which optional rows may start. See draft `two-profiles` |
| 1.4 | Gap | ADR 0003's manifest is written by the device at first boot from detected facts; heqk serves `/api/capabilities` from build and run-time facts | Nothing signs or versions a deployment profile, and nothing says who signs it (release key, or the owner's key of ADR 0058) | Open decision in draft `two-profiles` |
| 1.5 | Constraint | The shipping image is 3,104,072 B against a 3,137,736 B boot-loader window (`os/kernel/rust-toolchain.toml`) | One image carrying every optional plane may not fit | Measure before choosing between one image and two feature lists of one lineage; both satisfy DEC-01 |
| 1.6 | Gap | The boundary between "HEQK" and "HookProbe services" is not defined anywhere; routing, firewall and detectors are kernel code today | DEC-01 cannot be tested until the line is drawn | Proposed line in [`../PROFILE_CAPABILITY_MATRIX.md`](../PROFILE_CAPABILITY_MATRIX.md) |
| 1.7 | Existing decision | `neuro` joined the shipping list by operator decision on 2026-11-23 | Under DEC-01 it is a HookProbe service, present in `hookprobe-full` only | Confirm; no text conflict |

No conflict with ADR 0047 or ADR 0089 D4 ("nothing in the reflex or in the supervisor depends on" the graph).

### DEC-02

| # | Kind | Existing text | Issue | Proposed handling |
|---|---|---|---|---|
| 2.1 | Compatible, needs wording | ADR 0089 D2 rule 3: an `Inferred` edge never opens an incident, raises an alert or a notification, or feeds `decide()` | A "deterministic RF detection" must therefore **not** be an Inferred edge | Treat it as what ADR 0023 D1 already defines: a signed rule firing, which is an alert carrying a finding class. Model conclusions about RF stay Inferred and cannot alert |
| 2.2 | Conflict | ADR 0089 D2: `Observed` means "the data plane or the supervisor saw it" and only the kernel may write it | A record from an external sensor unit is neither | Amend D2: the kernel may also write `Observed` for a record received over an enrolled sensor's authenticated channel, the edge naming that sensor. Draft draft `rf-vocabulary` |
| 2.3 | Gap | ADR 0089 D1: closed vocabulary; adding a kind is an amendment | No RF node or edge kinds exist; no operational-alert kind exists | Draft draft `rf-vocabulary` lists them |
| 2.4 | Gap | ADR 0023: finding classes are network classes (`MalformedFrame` … `RaGuard`) | No RF finding class | Add RF classes to the **observe-only** list of ADR 0023 D4: an RF detection has no enforcement consumer |
| 2.5 | Gap | Detections and incidents have no "provisional" state | DEC-02 needs one | Schema in [`../RF_EVIDENCE_AND_ALERT_SCHEMA.md`](../RF_EVIDENCE_AND_ALERT_SCHEMA.md) |
| 2.6 | Question | Existing network detections open incidents without an assessment step | DEC-02's five-step progression is stated for RF | Assumed to apply to RF only; the network path is unchanged. To confirm |
| 2.7 | Supersedes a draft | Draft draft `rf-vocabulary` asked whether an RF observation may ever alert and proposed "no" | DEC-02 answers it | Draft draft `rf-vocabulary` rewritten |

### DEC-03

| # | Kind | Existing text | Issue | Proposed handling |
|---|---|---|---|---|
| 3.1 | Wording | ADR 0064 context table and the README: the M.2 M-key slot is "for an AI accelerator (NPU) or FPGA card" | Compatible, but leaves room to read the slot as the RF path | Add one sentence to ADR 0064: the slot's primary purpose is AI acceleration and RF sensing never depends on it. ADR 0064 is still Proposed, so this is an edit, not an amendment |
| 3.2 | Gap | ADR 0071 and `os/conductor`: one integer engine on CPU worker cores, "no tensor work in the kernel", no external model tier | **No software uses an accelerator card.** The slot's primary purpose has no consumer yet | Record as an open item. The Conductor session answered on 2026-12-24: the engine is CPU-only today and it knows of no decision either way |
| 3.3 | Gap | No "standard HEQK service interface" for an accelerator or a sensor is defined | DEC-03 requires both to integrate through one | Sensor side: the telemetry contract in the trust-boundary document. Accelerator side: not designed |

### DEC-04

| # | Kind | Existing text | Issue | Proposed handling |
|---|---|---|---|---|
| 4.1 | Conflict | ADR 0047 D1: heqk is the operating system on every platform | The sensor unit is a HookProbe device that does not run heqk | Draft `rf-sensing` D4 states the exception and its limits; add a dated note under ADR 0047 D1 pointing to it, as was done for ADR 0064 |
| 4.2 | Compatible | ADR 0071: compute beyond the device comes from other heqk nodes only | The sensor is not a compute worker and runs no model | State it in draft `rf-sensing` so the exception cannot be stretched |
| 4.3 | Authorisation needed | ADR 0084 D5 and the protected-paths list: signing identities are never changed by an agent | Signed sensor firmware needs a signing identity | Human decision; nothing is created by this proposal |
| 4.4 | Gap | `docs/compliance/cra-matrix.md` covers one product | The unit is a second firmware product | Add rows when the unit exists |
| 4.5 | Gap | — | DEC-04's required documents do not exist | First versions: [`../../hardware/RF_SENSOR_FIRMWARE_TRUST_BOUNDARY.md`](../../hardware/RF_SENSOR_FIRMWARE_TRUST_BOUNDARY.md). Physical validation cannot be claimed: no hardware exists |

## 3. Market addressing (operator, 2026-12-24)

The operator said the two models are addressed one to businesses and one to the military, asked for alignment
with the Conductor work, and then confirmed: `heqk-only` is for both military and business customers, and **the
difference is in the hardware**.

| | Business model | Military model |
|---|---|---|
| Deployment profile | `heqk-only` | `heqk-only` |
| Difference | Hardware | Hardware |

Who `hookprobe-full` is addressed to has not been stated. An earlier version of this file read the split as one
profile per customer group; that reading was wrong and is removed.

Existing text this must respect:

| Text | Effect |
|---|---|
| Project guide: hardware only unlocks capabilities; capabilities, not branches | The two models differ by hardware profile and grants, never by a code branch |
| ADR 0086, `LICENSING.md` | Businesses and governments both need a commercial licence |
| ADR 0064 D1, D3 | The CM5 is the only target until validated; a second hardware model does not skip gates H0 to H5 |
| ADR 0064 D6 | HookProbe hardware designs are published under CERN-OHL-S-2.0. Whether a military model's design is published is an operator decision this raises |
| ADR 0064 D7 | No "has" or "ships" claim, and no performance claim, before the hardware gate |
| Draft `rf-sensing` D1 | Receive-only on both models |

The Conductor session answered on 2026-12-24 that the operator had told it nothing about a business and military
split; nothing in `os/conductor` depends on it. Proposed hardware differences:
[`../../hardware/HARDWARE_MODELS_BUSINESS_AND_MILITARY.md`](../../hardware/HARDWARE_MODELS_BUSINESS_AND_MILITARY.md).

## 4. ADR changes proposed, in order

| Order | Change | Carries |
|---|---|---|
| 1 | New ADR from draft `two-profiles` | DEC-01 |
| 2 | The amendment to ADR 0089 from draft `rf-vocabulary` | DEC-02, items 2.2 and 2.3 |
| 3 | Amendment to ADR 0023 D4 (RF classes are observe-only) | DEC-02, item 2.4 |
| 4 | New ADR from draft `rf-sensing` | DEC-03 (RF path), DEC-04 |
| 5 | One-sentence edit to ADR 0064; dated note under ADR 0047 D1 | DEC-03, DEC-04 |
| 6 | New ADR from draft `evidence-time` (time with uncertainty) | Needed by DEC-02's "uncertainty" |
