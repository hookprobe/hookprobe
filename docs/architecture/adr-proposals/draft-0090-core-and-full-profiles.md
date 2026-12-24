<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0090 (draft) — Core and full profiles of one system

**Status:** 🟡 **Draft for the operator (2026-12-24).** Not proposed in `docs/adr/` yet.
**Deciders:** operator; os-architect; HomePods for anything in `os/kernel/**`.
**Relates to:** ADR 0003 (platform manifest), ADR 0044, ADR 0047 (heqk everywhere), ADR 0089 D3/D4.

## Context

heqk already runs on the CM5 with no Linux and serves Mission Control itself **[realized]**. New optional
capabilities are planned (RF sensing, evidence graph, local explanation, mesh). The project guide requires "one
system" and "capabilities, not branches". A request for two "operating modes" must not create two products.
Background: `docs/architecture/HOOKPROBE_FULL_STACK_VS_HEQK_ONLY.md`.

## Decision

### D1 · Two named profiles, one image family **[vision]**
The **core profile** is the smallest feature list that is a self-healing security gateway. The **full profile** is
core plus optional planes. Both are feature lists in the style of `tools/ci/shipping-features.txt`; run-time
availability stays a capability grant (ADR 0003). "Mode" is not used as a product term.

### D2 · The core depends on nothing optional **[vision]**
The core profile builds with no optional crate linked, boots alone, and is gated in CI and on metal as its own
image. Nothing in the packet path or `decide()` reads the graph, a model, or an RF record (extends ADR 0089 D4).

### D3 · Optional planes are isolated services with declared budgets **[vision]**
Each runs at EL0, holds a fixed memory budget in the supervisor table, is never marked critical, and degrades to
"capability not granted" on failure.

### D4 · No new privileged code for optional planes **[vision]**
Beyond capability tokens, one ring per service and a raw timestamp read.

### D5 · Linux-free claims stay per platform **[realized: ADR 0047 D4]**
Restated only: no such claim for the RK3588 board, the Wi-Fi 7 card, the 5G modem or the NPU until each passes a
metal gate under heqk.

## Consequences
- A second image to build and gate.
- A place to say "no" to features that would make the core depend on them.

## Open items (for the operator)
1. Is "profile" the right word, or should this be expressed only as capability grants on one image?
2. Which current shipping features are core? (`neuro` is in the shipping list today.)
