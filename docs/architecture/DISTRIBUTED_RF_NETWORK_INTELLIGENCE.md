<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Distributed RF and network intelligence: event model, graph vocabulary, provenance, mesh

**Status:** proposal for review, 2026-12-24; section 2 revised the same day after the operator's decision DEC-02
([`adr-proposals/RATIFICATION_2026-12-24.md`](adr-proposals/RATIFICATION_2026-12-24.md)). Baseline: `main` at `dbe43b8`.

## 1. Do not build a second model

ADR 0089 (accepted 2026-12-17) already decides: one evidence graph, a closed vocabulary, four evidence classes,
fixed budgets, and one record through which reasoning may propose. The request's entity list and relationship
list overlap it heavily. This document therefore proposes **additions to ADR 0089's vocabulary**, to be made as an
amendment by the operator, and nothing parallel to it.

## 2. Observation, detection, hypothesis, assessment, alert

**Revised 2026-12-24** after the operator's decision DEC-02. The first version of this section mapped a detection
to `Inferred` and concluded that RF could never alert; it also let a sensor path write `Observed`, which ADR 0089
D2 reserves for the kernel. Both are corrected. The full schema is in
[`RF_EVIDENCE_AND_ALERT_SCHEMA.md`](RF_EVIDENCE_AND_ALERT_SCHEMA.md); in short:

| Stage | ADR 0089 class | Writer | May it alert? |
|---|---|---|---|
| Observation | `Observed` | The kernel, from an onboard radio tap or an enrolled sensor's authenticated record (needs the amendment draft `rf-vocabulary`) | Operational alert only, for a listed sensor-health or reception condition |
| Detection | A signed rule firing, as existing detections (ADR 0023 D1) | The kernel's rule path | Provisional threat alert, through an authorised alert rule recording evidence, confidence, provenance and uncertainty |
| Hypothesis | `Inferred`, an `explanation` node | A correlator or model at EL0 | Never (ADR 0089 D2 rule 3) |
| Assessment | `Observed` from an authorised assessment rule, or `Declared` by the owner | The kernel's rule path, or the owner | Threat alert |
| Verified fact | `Verified` | The kernel, after a cryptographic check | As an observation |
| Attribution to a person or organisation | Not representable | Nobody on the device | — |

There is no path from an observation to a threat alert, and no RF fingerprint establishes identity, intent or
attribution. RF finding classes are observe-only in `decide()`: no RF record changes what the device forwards.

## 3. Proposed vocabulary additions

Existing node and edge types are in ADR 0089 D1 and A1; they are not repeated here. Names below are proposals.

| Requested entity | Proposal |
|---|---|
| Sensor | New node `sensor`: an onboard radio tap or an enrolled RF unit, with identity key reference and firmware measurement |
| RFObservation | New node `rf_observation`, always an aggregate over a time window (see budget) |
| SpectrumBand, Channel | New node `band` with centre and width; a channel is a band with a protocol label |
| DeviceClass | Use the existing device vocabulary if it has a class notion; otherwise new node `emitter_class` holding a protocol family only |
| UASRemoteIDMessage | New node `remote_id`, storing a keyed hash of the serial and operator fields by default (section 6) |
| Anomaly | Not a new kind: a deterministic finding is a `detection`; a model's reading is an `explanation` (Inferred) |
| EvidenceArtifact | Existing sealed-evidence reference, if D1 has one; otherwise new node `artifact` holding a hash and a storage reference |
| Detector | Carried as fields on the Inferred node (name, version), as ADR 0089 does for writers |
| PolicyDecision, SecurityIncident | Existing; unchanged |
| HookProbeNode, MeshPeer | New node `peer` for another enrolled node |
| NetworkObservation | Existing network nodes; unchanged |
| ServiceHealth | Not a graph node: stays in the supervisor and `/api/health` (ADR 0089 D3 keeps contracts in the supervisor) |

| Requested relationship | Proposal |
|---|---|
| OBSERVED_BY | New edge `rf_observation → sensor` (Observed, written by the kernel) |
| OCCURRED_DURING | Not an edge: every node already needs a time interval field |
| CORRELATED_WITH | New edge, **always Inferred**, between an RF node and a network node, carrying the overlap interval and the method |
| SUPPORTED_BY, CONTRADICTED_BY | New edges from an `anomaly` or `explanation` to the observations for and against it |
| DERIVED_FROM | New edge from any Inferred node to its inputs |
| REVIEWED_BY | Covered by the owner's Declared label on the node |

Which of these already exist under another name has to be checked against the graph code
(`os/neuro/neuro-core/src/graphtab.rs`) before the amendment is written.

## 4. Fields every RF event carries

| Field | Content | Note |
|---|---|---|
| Identifier | Sensor identity + boot counter + sequence number | Unique without a central allocator |
| Schema version | Integer | |
| Sensor identity | Key reference; front-end identity | |
| Time | Sensor monotonic time, wall-clock estimate, **uncertainty**, synchronisation source | heqk has no uncertainty value today (ADR draft `evidence-time`) |
| Hardware configuration | Band, gain state, sample rate, calibration reference and age, temperature | |
| Detector version | Name and version, for Inferred records | |
| Confidence | 0 to 100, as ADR 0089 D2; the calibration method must be documented per detector | An uncalibrated detector reports 0 |
| Evidence reference | Hash and location of the supporting window, if kept | |
| Provenance | Signature by the producing key; for ingested records, the receiving node's sequence and receipt time | |
| Loss counters | Samples and records dropped since the previous record | Makes "continuous monitoring" falsifiable |
| Privacy class | None / device identifier / person-related | Section 6 |
| Retention class | Maps to the existing 7-day expiry or a shorter one | |

## 5. Budget

The graph holds 16,384 nodes and 40,960 edges in 1,152 KiB (ADR 0089 D5, A2), with per-device quotas and
refusal counters. A spectrum sensor can emit thousands of measurements a second. Therefore:

| Rule | Reason |
|---|---|
| Raw observations never enter the graph | Budget |
| The ingest service keeps its own fixed ring of recent observations and writes at most one aggregate node per band per window | Budget and bounded memory |
| RF nodes get their own quota inside the existing budget, or the budget is raised by amendment after measurement | D5 says budget before schema |
| Refusals are counted and exposed | Already part of the D5 contract |

No quota value is proposed here; it must come from a measurement with a real or simulated sensor.

## 6. Privacy and lawful limits

| Data | Class | Default handling |
|---|---|---|
| Band power, occupancy, interference statistics | None | Kept per retention class |
| Counts of Bluetooth or Wi-Fi emitters by type | None | Kept |
| Bluetooth and Wi-Fi hardware addresses | Device identifier, possibly personal data | Not stored for sensing; counted only |
| Remote ID serial number, operator identifier, operator position | Person-related | Stored as a keyed hash by default; clear text only where the operator of the site has a documented legal basis |
| Cellular subscriber or equipment identities | — | **Never collected.** No parser for them is to exist in the tree |
| Raw sample captures | Potentially communications content | Off by default, bounded, access-controlled, logged in the owner journal |

Whether decoding and retaining Remote ID fields is lawful for a given customer is a question for counsel
(Romanian Law 506/2004 and GDPR), not for this document.

## 7. Mesh: what exists and the smallest next step

| Piece | State |
|---|---|
| Handshake and record protection (`htp-noise`: X25519 + ML-KEM-768, anti-replay window, rekey) | Code, tested under QEMU; device-to-control-plane use proven further |
| Device-to-control-plane link and enrolment | Code; partly on metal |
| Node-to-node exchange of observations | A host library for radio aggregates, tested on a made-up link and called by nothing (`os/rf/node-exchange`, 2026-12-28). No two nodes have exchanged anything |
| Comparison of two nodes' records | The arithmetic for occupied spans, in the same library: for how long both were surely on air at once, with both nodes' time uncertainty against it. It writes no edge. The two nodes' clocks can be measured against each other over their channel, so it needs no source of common time. One node's whole side is there too, and two of them have found on made-up air what both heard, through breaks in a made-up link and restarts. What a node keeps across a restart is there as bytes for two copies of a store, and has been written to none. All of it is a host library and called by nothing |
| Consensus (DSM) and node identity scheme (NEURO) of ADR 0004 | Design only |
| Conductor (ADR 0071): workers compute under single-use capabilities | Bench only; not an observation mesh |

Proposed order, each step useful alone:

| Step | What | Depends on |
|---|---|---|
| M1 | Wire ADR 0066's sealed export so a node can deliver signed evidence to one receiver, surviving disconnection | The kernel hooks ADR 0066 lists |
| M2 | Two enrolled nodes exchange **aggregate** RF and network observations over the existing channel, each record signed by its origin and re-sequenced by the receiver | M1; an identity both nodes accept |
| M3 | A received observation enters the local graph as **Declared by peer**, never as Observed, so a lying peer cannot fabricate local facts | The amendment in section 3 |
| M4 | Cross-node correlation produces Inferred edges with the time uncertainty of both sides | Time service |
| M5 | Consensus | Only if M2 to M4 show a need; ADR 0004 stays the reference |

Mesh poisoning controls at M2: per-peer rate limits and quotas, replay rejection by sequence, quarantine of
malformed records, and no path from a peer's record to enforcement.

## 8. What AI may do here

It may write Inferred nodes and edges and propose through the single proposal record. It may not change policy,
firmware or trust material, start any radio transmission, or cause a recovery action by itself. These limits are
already in ADR 0023, ADR 0084 D5 and ADR 0089 D2 and D8.
