<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0089, amendment draft `rf-vocabulary` — RF records in the evidence graph, and how they may alert

**Status:** 🟡 **Draft for the operator (revised 2026-12-24 after the operator's decision DEC-02).** An amendment
is made in ADR 0089 itself by the operator; this file only carries the proposed text. Detail:
[`../RF_EVIDENCE_AND_ALERT_SCHEMA.md`](../RF_EVIDENCE_AND_ALERT_SCHEMA.md).

## Proposed text

1. **No second graph.** RF sensing writes to the one graph of D1.

2. **D2, class `Observed`, is widened by one case.** The kernel may write `Observed` for a record received over
   an enrolled sensor's authenticated channel, after an EL0 ingest service has validated its fields. The edge
   names the sensor. The sensor itself holds no class-writing capability. A record relayed by another node stays
   `Declared` by that peer.

3. **New node kinds** (names provisional, to be reconciled with the graph tables): `sensor`, `band`,
   `rf_observation`, `remote_id`, `assessment`, `operational_alert`, `peer`. An RF detection uses the existing
   `detection` kind; a hypothesis uses the existing `explanation` kind; a threat alert uses the existing
   `incident` path with a `provisional` state.

4. **New edge kinds:** observed-by, fired-on (detection to its observations), supported-by, contradicted-by,
   assessed-by, correlated-with (always `Inferred`).

5. **Alerting, replacing the question of the first draft.**
   - An `Observed` RF record never opens a threat alert.
   - An `Observed` record may open an **operational** alert only for a condition in the closed list of the schema
     document, section 4. Adding a condition is an amendment.
   - A detection produced by an authorised deterministic rule may open a **provisional** threat alert, and only
     through an authorised alert rule that records evidence, confidence, provenance and uncertainty.
   - D2 rule 3 is unchanged: an `Inferred` record never opens an alert of any kind.

6. **No attribution kind.** The vocabulary has no node or edge that binds an RF record to a person, an
   organisation or an intent. A fingerprint is a field on an observation; it is never a key that creates, selects
   or merges a `device` node.

7. **Aggregation and budget.** Only per-band, per-window aggregates enter the graph. RF kinds take a quota inside
   the D5 budget, set from measurement before the kinds ship.

8. **Privacy field.** RF nodes carry a privacy class; `remote_id` stores keyed hashes by default.

## Companion change outside ADR 0089

ADR 0023 D4 gains the RF finding classes in its observe-only list: `decide()` maps each to `Observe`.

## Open items
1. Whether the five-stage progression applies to network detections as well. This draft assumes RF only.
2. Whether a provisional RF alert changes QSecBit. Proposed: no.
