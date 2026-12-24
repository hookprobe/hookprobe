<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0089, Amendment A3 (draft) — RF vocabulary in the evidence graph

**Status:** 🟡 **Draft for the operator (2026-12-24).** An amendment is made in ADR 0089 itself by the operator;
this file only carries the proposed text.

## Proposed text

1. **No second graph.** RF sensing writes to the one graph of D1.
2. **New node types** (names provisional, to be reconciled with `graphtab.rs`): `sensor`, `band`,
   `rf_observation`, `remote_id`, `anomaly`, `peer`.
3. **New edge types:** observed-by, correlated-with, supported-by, contradicted-by, derived-from.
4. **Classes.** A sensor path writes *Observed*. A detector or correlator writes *Inferred*; `correlated-with` is
   always Inferred. A record received from another node enters as *Declared* by that peer, never as Observed.
   A cryptographically checked Remote ID message may be *Verified*.
5. **No attribution type.** The vocabulary has no node or edge that binds an RF observation to a person or
   organisation.
6. **Aggregation.** Only per-band, per-window aggregates enter the graph. RF nodes take a quota inside the D5
   budget; the quota is set from measurement before the types ship.
7. **Privacy field.** RF nodes carry a privacy class; `remote_id` stores keyed hashes by default.

## Question this amendment must answer
Under D2 an Inferred edge never alerts. Should any RF *Observed* fact be allowed to alert, in the way ADR 0023
lists four suspicion-free classes for dropping? The draft proposes **no** for the first release.
