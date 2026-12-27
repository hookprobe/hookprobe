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

## Known brand debt

Found on 27 December 2026. This change does not fix them, except where it says so.

| # | Where | Problem | Next step |
|---|---|---|---|
| 1 | hookprobe.com | Sells v5.0.2 with five product tiers and legacy protocols; the repository is HookProbe OS v0.0-26, one system | Operator decides the new product story, then rewrite the site |
| 2 | hookprobe.com | Tells visitors to run `./install.sh` after cloning; that file is no longer at the root | Remove the instruction or point to a working one |
| 3 | hookprobe.com | Uses emoji as icons, and "AI-native" as the lead claim | Replace during the rewrite |
| 4 | Mission Control | Hard-coded colours outside the tokens (count in `tools/brand/baseline.json`) | Move to tokens a screen at a time |
| 5 | Mission Control | Critical and high severity colours are hard to tell apart | Adopt the severity roles through `dist/legacy-bridge.css` |
| 6 | Mission Control | About 30 emoji and pictographs used as icons | Draw stroke icons |
| 7 | Mission Control | No light theme | Decide if the product needs one; the tokens are ready |
| 8 | README | White logo cannot be seen on GitHub's light theme | Fixed in this change |
