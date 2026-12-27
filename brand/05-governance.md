<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Governance

## Who decides

| Change | Who approves |
|---|---|
| Using the approved tokens, text and logos | Nobody; the check has to pass |
| New text in `rules.json`, a new recipe | The reviewer of the pull request |
| Palette, logo, brand line, name, fonts, licence wording | The operator |

An agent may propose any of these and may approve none of them. When a brand decision is missing: stop that piece of work, write
down what is missing, propose an answer, and wait.

## The check

`python3 tools/brand/lint.py` runs in gate g0.

| Rule | Fails when |
|---|---|
| **G1** | A generated file is out of date |
| **T1 to T4** | `tokens.json` is not valid or points to a missing token |
| **C1** | A text, button or status pair is below its WCAG 2.2 contrast |
| **C2** | Two colours that must be told apart are too close, including for colour-blind readers |
| **R1** | A component recipe uses a raw value where a token belongs |
| **V1** | Public text uses a wrong name |
| **V2** | Public text uses a banned word |
| **L1** | A logo is used that is not an approved asset |
| **D1** | Mission Control gains a hard-coded colour. The count may fall and never rise |

Public text means `README.md`, `DESIGN.md`, `brand/` and `docs/getting-started/`. Words in backticks, straight or curly quotation
marks, code blocks and generated tables are not checked, so that a rule can name what it bans.

## Before you publish

The check cannot judge these. A person answers yes to all of them.

- [ ] A stranger can say what it is after five seconds.
- [ ] There is one clear next step.
- [ ] Each claim carries its true status and could be checked today.
- [ ] It can be understood in black and white, and with the keyboard alone.
- [ ] Screens are real, simulated data is labelled, and nothing private is visible.
- [ ] It looks right in both themes and on a phone.

For contractors: send this folder, ask for the source files, and run the check on what comes back.

## Not built yet

- Checks for off-scale font sizes, radii, spacing, `z-index` and durations, and for emoji used as icons, in Mission Control.
- The word check on `docs/` beyond `docs/getting-started/`, and on interface text.
- Templates: a sheet of every component, a social card, a one-pager.
- The first run of the [golden tests](golden-tests.md).

What is wrong today, and the decisions that are waiting, are in [`06-audit-and-benchmark.md`](06-audit-and-benchmark.md).
