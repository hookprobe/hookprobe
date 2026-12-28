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
| **T5** | A role exists in one theme and not in the other |
| **T6** | A colour outside the palette: a brand colour that is not one of the five named ones, a `color.palette` entry that is not a grey, or any other token with a colour of its own |
| **C1** | A text, button or status pair is below its WCAG 2.2 contrast |
| **C2** | Two colours that must be told apart are too close, including for colour-blind readers |
| **C3** | Mission Control sets text in a status or severity fill that is below 4.5:1 on a dark surface. Text takes the `-fg` name |
| **R1** | A component recipe uses a raw value where a token belongs |
| **V1** | Public text uses a wrong name |
| **V2** | Public text uses a banned word |
| **L1** | A logo is used that is not an approved asset |
| **P1** | A brand picture holds something that runs, loads from outside or moves |
| **B1** | A brief is malformed, too long for its layout, or asks for a look; or a made picture has no brief |
| **D1** | Mission Control gains a hard-coded colour |
| **S1 to S6** | Mission Control gains a font size, radius, spacing, `z-index`, duration or font weight that is not on the scale |
| **S7** | Mission Control removes another focus outline |
| **E1** | Mission Control gains a text symbol or emoji where an icon belongs |
| **W1** | Mission Control source gains a wrong name or a banned word |
| **N1** | Mission Control reads a `--hp-*` name that nothing defines, or one the bridge retires |

D1, S1 to S7, E1 and W1 count findings per file against `tools/brand/baseline.json`. A count may fall and never rise, and a new file
starts at zero. After a clean-up run `python3 tools/brand/lint.py --update-baseline`; `--drift` lists a baseline that is above its count. N1 and C3 have no allowance. Files in `brand/templates/` get no allowance.

To check a draft: `python3 tools/brand/lint.py --css page.css` for styles, `--text page.md` for wording.

Public text means `README.md`, `DESIGN.md`, `brand/` and `docs/getting-started/`. Words in backticks, straight or curly quotation
marks, code blocks and generated tables are not checked, so that a rule can name what it bans.

## How brand work runs

Brand work runs inside the software factory; there is no second one
([ADR 0090](../docs/adr/0090-brand-factory.md), proposed).

- **To ask for a picture,** add a brief to [`briefs/`](briefs/): the words and the parts, never a colour, a font or a position.
  `python3 tools/brand/build.py` renders it in both themes into `dist/made/`. Kinds today: `social-card` and `diagram`. The pages in [`templates/`](templates/) are for work a person lays out by hand.
- **To see what is off-brand today,** run `python3 tools/brand/lint.py --drift`. Each line is a piece of work that a person can
  file as an issue for the factory's `docs-fix`, `cleanup` or `mc-ui-fix` runs.
- **To give a designer the brand as a design file,** run the generated script in the design tool:
  `figcraft-cli --no-system-fonts run brand/dist/figcraft-library.json --out hookprobe-library.figcraft`. The file holds the
  tokens as variables with a dark and a light mode, a text style for each type token, a component for each component recipe, and
  every component placed once in each theme. To add only the variables to a file that exists, run
  `brand/dist/figcraft-variables.json` with `--in` and `--out`. The built file is not committed: it is rebuilt from the tokens.
  Values flow one way. A design comes back as a pull request that changes `tokens.json`, never as a second place to edit a value.
- **No run changes the brand.** This folder, `tokens.json`, `DESIGN.md` and `tools/brand/` are protected paths.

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

- A gate on the words in `docs/` beyond `docs/getting-started/`. They are reported by `--drift`, not checked.
- A comparison of rendered pictures, and filing drift as issues without a person.
- The first run of the [golden tests](golden-tests.md).

What is wrong today, and the decisions that are waiting, are in [`06-audit-and-benchmark.md`](06-audit-and-benchmark.md).
