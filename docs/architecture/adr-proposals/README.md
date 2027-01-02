<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR drafts awaiting the operator

These are **drafts, not ADRs**. `docs/adr/` is a protected path that needs a person-authored change
(`tools/ci/heal/protected-paths.txt`), so they are kept here until the operator decides whether to adopt them. They
have names and no numbers: the numbers they had were given to other ADRs in the meantime (0090 and 0091 are about the
brand, 0092 about identity). Adopting one means giving it the next free number, moving it to `docs/adr/`, adding
its row to `docs/adr/README.md`, and merging: an ADR is in force when the operator merges it.

| Draft | Title | Existing ADRs it builds on |
|---|---|---|
| [`two-profiles`](draft-two-profiles.md) | One system, two deployment profiles: `heqk-only` and `hookprobe-full` | 0003, 0044, 0047, 0058, 0074 |
| [`evidence-time`](draft-evidence-time.md) | Evidence time carries its uncertainty | 0066, 0089 |

Adopted: `rf-sensing` is [ADR 0099](../../adr/0099-receive-only-rf-sensing.md) (accepted by the operator 2027-01-02), and
`rf-vocabulary` is [Amendment A9 of ADR 0089](../../adr/0089-evidence-graph-and-service-contracts.md) with a line in ADR 0023 D4 (the same day).

The operator gave four decisions on 2026-12-24. They, the existing ADR text they conflict with, and the order of
the proposed changes are in [`RATIFICATION_2026-12-24.md`](RATIFICATION_2026-12-24.md). The drafts above were
revised to match.
