<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR draft `evidence-time` — Evidence time carries its uncertainty

**Status:** 🟡 **Draft for the operator (2026-12-24).**
**Deciders:** operator; os-architect; HomePods (kernel).
**Relates to:** ADR 0066 (sealed export), ADR 0089 (evidence graph).

## Context

heqk has a firmware RTC marked provisional, strict SNTP and a `clock_synced` flag **[realized]**. It has no PTP
and no numeric uncertainty. Correlating events from two sensors, or an RF event with a network event, is only as
good as the worse clock, and a correlation that hides that is a false claim.

## Decision

### D1 · Every evidence timestamp has an uncertainty and a source **[vision]**
A monotonic time, a wall-clock estimate, an uncertainty bound and the synchronisation source (none, RTC, SNTP,
PTP, GNSS).

### D2 · Uncertainty only widens without fresh synchronisation **[vision]**
It grows with a stated drift bound and resets only on a successful, authenticated synchronisation.

### D3 · Correlation uses the bounds **[vision]**
Two events are "during the same interval" only if their uncertainty intervals overlap; the resulting edge records
both bounds.

### D4 · Precise time is optional hardware **[vision]**
Hardware timestamping on the CM5 Ethernet controller, or a pulse-per-second input, improve the bound when
present. Nothing requires them.

## Open items
1. Where the drift bound comes from (measurement on CM5).
2. Whether the estimator runs at EL0 over a raw kernel clock read.
