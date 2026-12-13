---
id: 0002
title: Every script a gate executes must be a protected path, or an agent can turn the gate green by editing the script
status: candidate
date: 2026-12-13
paths:
  - tools/ci/gates.sh
  - tools/ci/heal/protected-paths.txt
  - tools/ci/g0_wiring.py
evidence:
  - PR #2328
gate: g0
enforced_by: tools/ci/g0_wiring.py W7 (every script gates.sh references must be protected)
---
**What happened.** `gates.sh` ran the Mission Control UI runner, `npm run test:unit`, the HTTP-lens parity
checkers and the browser-flasher tests. None was in `protected-paths.txt`, so an autofix could make g3 green
by editing the runner or the `test:unit` script.

**Rule.** A new script called from `gates.sh` is added to `protected-paths.txt` in the same change. So is
anything that script executes in turn.

**How to apply.** g0 W7 now fails when a referenced script is unprotected. Still open: the Mission Control UI
specs and unit tests themselves are editable by a run (ADR 0084 D7).
