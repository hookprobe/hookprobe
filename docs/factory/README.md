<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# The HookProbe software factory

Design: [ADR 0084](../adr/0084-software-factory-and-lessons.md) (accepted 2026-12-13). Research:
[software-factory-2026-12.md](../research/software-factory-2026-12.md). This directory holds what factory runs
read and write.

## Lessons (`lessons/`)

One file per lesson, named `NNNN-short-slug.md`. A lesson is something a past run or review showed, with the
evidence, scoped to the paths where it applies. A run starts from the **active** lessons whose paths match the
files it will touch:

    tools/factory/lessons.py match tools/ci/heal/heal.py     # active lessons for these paths
    tools/factory/lessons.py match --all-states <paths>      # include candidates
    tools/factory/lessons.py match --gate g1 --signature S   # active lessons recorded against a gate or signature
    tools/factory/lessons.py check                           # validate every lesson file (runs in gate g0)

The heal loop (ADR 0063 L2) gives its agent the active lessons whose `gate` or `signature` equals the failure's,
read from the trusted checkout. `docs/factory/` and `tools/factory/` are protected paths: an autofix cannot
write or change a lesson.

### Format

    ---
    id: 0001
    title: One sentence, the rule itself
    status: candidate
    date: 2026-12-13
    paths:
      - tools/ci/heal/**
    evidence:
      - PR #2328
    gate: g0
    signature: some-failure-signature
    enforced_by: tools/ci/g0_wiring.py W7
    supersedes: 0000
    ---
    **What happened.** …
    **Rule.** …
    **How to apply.** …

Required: `id` (matches the file name), `title`, `status`, `date`, `paths` (at least one glob), `evidence` (at
least one PR, issue, gate run or log). Optional: `gate`, `signature`, `enforced_by`, `supersedes`.

### States

| State | Meaning | Who sets it |
|---|---|---|
| `candidate` | proposed, not yet given to runs | an agent or a person |
| `active` | given to every run whose paths match | **a person only**, in a reviewed PR |
| `superseded` | replaced; the newer lesson names it in `supersedes` | a person |
| `rejected` | reviewed and found wrong; kept so it is not proposed again | a person |

### Rules

- No evidence, no lesson. QEMU evidence and metal evidence are stated separately.
- Keep it short: the rule, what showed it, how to apply it. A lesson is not a postmortem.
- If the rule can be a check (a guard rule, a g0 wiring check, a classifier rule, a test), make it one and
  record it in `enforced_by`. An enforced lesson is reference; it is no longer worth injecting.
- No customer data, no host names or addresses, no secrets.
