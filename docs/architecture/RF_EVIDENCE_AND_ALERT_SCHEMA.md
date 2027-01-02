<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# RF observation, detection and alert schema

**Status:** proposal for review, 2026-12-24; its rules and its list of conditions are in force with ADR 0089 Amendment A9
(2027-01-02), the field sizes are not fixed. It implements the operator's decision DEC-02 of 2026-12-24 (see
[`adr-proposals/RATIFICATION_2026-12-24.md`](adr-proposals/RATIFICATION_2026-12-24.md)) on top of ADR 0089 and
ADR 0023. No code exists for any of it. Field sizes are proposals to be fixed when the record formats are written
by the kernel owner (ADR 0089 D4).

## 1. The rule in one table

| From | To | Allowed? | Through what |
|---|---|---|---|
| Observation | Operational alert | Yes | Only for a condition in the closed list of section 4 |
| Observation | Detection | Yes | A deterministic, authorised rule (section 5) |
| Detection | Provisional threat alert | Yes | An authorised alert rule that records evidence, confidence, provenance and uncertainty |
| Detection | Hypothesis | Yes | A correlator or a model; the result is `Inferred` |
| Hypothesis | Assessment | Yes, as the question and never as a support | An authorised assessment rule with two other supports, or the owner |
| Assessment | Threat alert | Yes | The assessment's outcome |
| Observation | Threat alert | **No** | No path exists |
| Hypothesis | Any alert | **No** | ADR 0089 D2 rule 3 (an `Inferred` edge never alerts) |
| RF fingerprint | Identity, intent or attribution | **No** | No node, edge or field can express it (section 7) |

## 2. The five stages and their evidence class

ADR 0089 D2 sets a record's class from the writer's capability, never from the record.

| Stage | What it states | Example | ADR 0089 class | Writer |
|---|---|---|---|---|
| Observation | A measurement | "Power in 2,400 to 2,483 MHz rose 18 dB above the calibrated floor from T1 to T2, uncertainty ±40 ms" | `Observed` | The kernel, from an onboard radio tap or from a record received over an enrolled sensor's authenticated channel (ADR 0089 Amendment A9) |
| Detection | An authorised rule fired on observations | "Rule RF-0003 v2 fired: sustained wideband power rise" | As existing detections: a rule firing recorded by the kernel (ADR 0023 D1) | The kernel's rule path |
| Hypothesis | A candidate explanation, with alternatives | "Nearby transmitter, faulty equipment, or a moved antenna" | `Inferred`, an `explanation` node (ADR 0089 D8) | A correlator or model at EL0 |
| Assessment | A weighed conclusion with its confidence and what contradicts it | "Two sensors agree and a network detection overlaps; confidence 70" | `Declared` when the owner made it. Made by a rule, it has no class: it is the kernel's record that a rule fired, like a detection, and never `Observed` (ADR 0089 A9.1 rule 3) | The kernel's rule path, or the owner |
| Alert | A notice to a person | Section 3 | Same class as what produced it | The kernel |

A Remote ID message whose authentication checked is `Verified`. A record relayed by another node is `Declared` by
that peer and never `Observed` here.

## 3. Alert kinds

| Kind | Opened by | State when opened | May it feed `decide()`? | May it change QSecBit? |
|---|---|---|---|---|
| `OperationalAlert` | A listed condition on an observation or on sensor health | open | No | No |
| `ProvisionalThreatAlert` | A detection, through an authorised alert rule | provisional | No (section 6) | No, while provisional |
| `ThreatAlert` | An assessment | open | No (section 6) | Proposed: yes, as other alerts |

A provisional alert moves to exactly one of: **confirmed** (an assessment supports it; it becomes a `ThreatAlert`),
**dismissed** (an assessment or the owner rejects it), or **expired** (its time limit passed with no assessment).
Nothing is promoted in place (ADR 0089 D2 rule 2): confirmation writes a new record that points at the provisional
one.

## 4. Conditions that may raise an operational alert directly (closed list, version 1)

Each states a fact about the sensor or about reception. None states a cause or an actor.

| ID | Condition | Source of the fact |
|---|---|---|
| OP-01 | Sensor silent: no heartbeat within the contract's limit | heqk ingest |
| OP-02 | Telemetry failed authentication, or a replayed or out-of-order record was refused | heqk ingest |
| OP-03 | Firmware or bitstream measurement differs from the enrolled one | boot report |
| OP-04 | Sensor clock unsynchronised, or time uncertainty above the configured bound | observation time fields |
| OP-05 | Converter overload or saturation | sensor health |
| OP-06 | Front-end or board temperature outside limits | sensor health |
| OP-07 | Calibration expired or missing | sensor health |
| OP-08 | Records dropped: buffer overrun on the sensor or quota reached on heqk | counters on both sides |
| OP-09 | Self-test failed | sensor health |
| OP-10 | Tamper input asserted, where the hardware has one | sensor health |
| OP-11 | GNSS fix lost or antenna fault, where the hardware has a receiver | sensor health |
| OP-12 | Reception degraded: the noise floor in a band is outside its calibrated range for longer than a set time | observation |
| OP-13 | Sensor configuration differs from the commanded one | sensor health |
| OP-14 | Sensor restarted, with the recorded reason | boot report |

OP-12 is the only one driven by the radio environment. Its wording is fixed as "reception degraded in band X"; it
must not say "jamming" or "interference source". Adding a condition is a change to this list under ADR 0089's
amendment rule.

## 5. What makes a rule authorised

A rule may produce a detection, a provisional alert or an assessment only if all of these hold:

1. It is in a rule set signed by the release key or by the owner (ADR 0058), and the device verified that signature.
2. It has an identifier and a version, and every record it writes carries both.
3. It is deterministic: fixed arithmetic over declared inputs, no model, no randomness, and the same inputs replay
   to the same output.
4. It declares its inputs (observation kinds, bands, minimum number of sensors), its finding class, the highest
   confidence it may assign, and its known false-positive cases.
5. It ships with test vectors, and a gate replays them.
6. It is named in the active deployment-profile manifest (draft `two-profiles`).

An assessment rule has one more condition: it needs at least two independent supports, for example two sensors, or
an RF detection and a network detection that overlap in time. **A hypothesis never counts as a support** (ADR 0089 A9.1
rule 3). One detection alone can reach a provisional alert
and no further without the owner.

## 6. Enforcement

RF finding classes are added to ADR 0023 D4's observe-only list: `decide()` maps every RF class to `Observe`, and
no responder consumes them. An RF alert of any kind therefore changes nothing on the wire. This keeps the
operator's hard rule of ADR 0023 (a legitimate connection always passes) independent of anything a radio reports.

## 7. Fingerprints, identity and attribution

- A fingerprint is a set of measured signal features. It may be stored on an observation and used as a similarity
  feature inside a hypothesis.
- It is never a key that creates, selects or merges a `device` node.
- The vocabulary has no node or edge for a person, an organisation, an intent or "hostile".
- Alert text comes from a closed template list that describes what was measured and which rule fired.

## 8. Record contents

Common header, on every record:

| Field | Content |
|---|---|
| Schema version | Integer |
| Record identifier | Sensor identity, boot counter, sequence number |
| Sensor identity | Key reference of the enrolled sensor, or the onboard radio's name |
| Time | Sensor monotonic time; wall-clock estimate; **uncertainty**; synchronisation source (draft `evidence-time`) |
| Privacy class | Public broadcast, device identifier, or raw samples |

Observation, in addition:

| Field | Content |
|---|---|
| Kind | Band power aggregate, burst, protocol message (for example Remote ID), environment change |
| Band | Centre frequency and width |
| Window | Start and length; observations are aggregates, never single samples |
| Measurement | Value, unit, and measurement uncertainty |
| Hardware state | Gain state, sample rate, calibration reference and age, temperature |
| Features | Optional fixed-size feature vector (the fingerprint), privacy class "device identifier" |

Detection, in addition:

| Field | Content |
|---|---|
| Rule | Identifier and version |
| Finding class | An RF class (observe-only) |
| Evidence | References to the observations it fired on |
| Confidence | 0 to 100, capped by the rule's declared maximum |
| Uncertainty | Time and measurement uncertainty carried from the inputs |

Hypothesis, in addition: the candidate, the alternatives considered, the edges it rests on (required by ADR 0089
D2 for `Inferred`), the method and model version, and its own confidence field (ADR 0089 D2 rule 4 keeps
confidences separate).

Assessment, in addition: the rule or the owner, supports and contradictions as references, outcome (confirm,
dismiss, undetermined), confidence, and the limits of the conclusion in fixed wording.

Alert, in addition: kind, state, the detection or assessment or condition that opened it, the four items DEC-02
requires for a provisional alert (evidence, confidence, provenance, uncertainty), and an expiry time for
provisional alerts.

## 9. How this will be tested

| Test | Level |
|---|---|
| No function can construct a threat alert without a rule identifier (type-level: the constructor takes a rule token only the rule path can make) | Build |
| Every RF finding class maps to `Observe` in `decide()` | Unit, and a row in the separation-matrix gate |
| A hypothesis record cannot open an alert (existing ADR 0089 rule, extended to RF kinds) | Unit |
| Replaying a rule's test vectors gives identical detections | Gate |
| A provisional alert with a missing evidence, confidence, provenance or uncertainty field is refused | Unit |
| Each OP condition raises an operational alert and no threat alert | QEMU with a simulated sensor, then hardware |
| Two fingerprints that match never merge two `device` nodes | Unit |

None of these has run: there is no code.

## 10. Open decisions

1. ~~Does the five-stage progression apply to RF only?~~ **Yes, RF only** (operator, 2027-01-02).
2. ~~Does a provisional RF alert change QSecBit?~~ **No** (operator, 2027-01-02).
3. Default expiry of a provisional alert.
4. Who signs RF rule sets: the release key only, or also the owner?
5. Where the rule path runs. ADR 0089 lets only the kernel write `Observed`; evaluating RF rules in an EL0 service
   that returns results for the kernel to record follows the existing DNS and TLS parser pattern, and is the
   proposal here.
