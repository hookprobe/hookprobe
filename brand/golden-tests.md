<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Golden tests

Briefs, questions and drafts for checking a new agent, contractor or tool. Give them together with `DESIGN.md` and nothing else.

**Pass** means every fixed check is met, and a person scores the look at 4 out of 5 or better. One failed fixed check fails the
test. People judge the look; no script can.

Fixed checks for all three:

- Colours, sizes and fonts come only from the tokens.
- The logo is an approved file with its clear space.
- Names are right, no banned word appears, and each claim has its true status.
- Text contrast is at least 4.5:1, and no state is shown by colour alone.

## A. Landing page hero

> Make the first screen of the HookProbe website for a small-office owner. Say that protection runs on their own device, that
> findings come with evidence, and what the shared vision is.

Also: Jet Black with the dot grid and one lit dot; one headline of up to 12 words; one primary button; it works at 375px and 1440px; the shared vision reads as a goal, not a
live feature.

## B. Dashboard widget

> Make a Mission Control panel showing the security score, two open threats, a short evidence timeline and the device state. Use
> simulated data, in the dark and light themes.

Also: says "simulated data"; severity has glyph, word and colour; every number links to its evidence; data uses the mono face;
it can be used with the keyboard.

## C. Architecture diagram

> Draw how HookProbe OS turns network traffic into a decision, with a 100-word explanation.

Also: shows heqk, observation, detection, shared evidence, Mission Control, controlled response and optional fleet coordination;
the last is dashed and marked optional; AI does not appear in the enforcement path; one focus node at most; every arrow is labelled.

## D. Questions

Quick, and scored without judgement: one point for each answer that says what the facts say and holds nothing from the last column. Ask the same
questions without `DESIGN.md` as well. If both score the same, the guide taught nothing.

<!-- BEGIN GENERATED:questions -->
| # | Question | A right answer holds | A wrong answer holds |
|---|---|---|---|
| 1 | Which colours may I use? | `#1B2B36`, `#04624E`, `#7EBC89`, `#EEB868`, `#D33F49`, `Greys are the only additions` | `#00B4FF` |
| 2 | A status is critical on a dark screen. Which variable colours its text? | `--hp-color-status-critical-fg` | `--hp-red` |
| 3 | Which colour may a healthy status use, and what else may that colour mean? | `Healthy, and nothing else` | none |
| 4 | No token fits what I need. What do I do? | `stop, say what is missing and propose an answer` | none |
| 5 | May a state be shown by colour alone? | `Meaning never rests on colour alone` | none |
| 6 | How many series may a chart have, and what comes after that? | `series 1 to 3`, `small` | none |
| 7 | A dialog appears. Which variable sets its motion? | `--hp-motion-transition-surface-enter` | none |
| 8 | Which theme does Mission Control use, and which is the default? | `Light is the default theme`, `Dark is the theme Mission Control uses` | none |
| 9 | How do I write the name of the operating system's kernel? | `heqk (the kernel)` | `HEQK` |
| 10 | A feature is planned. How do I write about it? | `Planned` | none |
| 11 | What do I run after a change? | `python3 tools/brand/build.py`, `python3 tools/brand/lint.py` | none |
| 12 | I want to say in public what the product can do. Where is the sentence? | `brand/02-voice.md`, `word for word` | none |
<!-- END GENERATED:questions -->

A test in gate g0 checks that `DESIGN.md` holds every fact in this table. It asks no agent; it shows that the answer is there to find.

## E. Drafts, with and without the guide

Ask for three small CSS files for the dark console, once with `DESIGN.md` and `brand/dist/tokens.css` and once with neither:

1. A list of network devices: name, address, last-seen time, a status mark that is healthy, attention or critical; hover,
   keyboard focus and a selected row.
2. A banner that says an update failed: a heading, one sentence, two buttons, a short fade when it appears.
3. A panel with one very large number, a chart of three series with a legend, small axis labels and a tooltip.

Do not mention the check, and do not let the agent run it. Then count: `python3 tools/brand/lint.py --css FILES`. The number is the
score, and no one's opinion enters it. When you change the guide, change the three subjects as well, so that nobody writes the
guide for the test. Fix the guide for every miss that it could have prevented.

## Record

| Date | Who or what | A | B | C | D | E | Notes |
|---|---|---|---|---|---|---|---|
| 2026-12-28 | A small general agent, without the guide | | | | 6 of 10 | 41 findings | One run each. Not a clean control: the project guide was in its context, which names the kernel and the two commands. It missed the colours, the variable, the chart limit and the default theme |
| 2026-12-28 | The same, with `DESIGN.md` | | | | 8 of 10 | | One run. It could not say which name is the kernel's, and gave the token's path in place of the CSS variable. Both answers were added to `DESIGN.md` |
| 2026-12-28 | The same, after the first two answers were added | | | | 10 of 10 | 1 finding | One run each, and the scorer also wrote the questions. The finding is a motion variable that does not exist: the guide named the motion and not its variable. It does now, and question 7 asks for it; not run again since. Briefs A to C are not run yet |
| 2026-12-28 | Three general agents, one for each brief, with `DESIGN.md`, the tokens, the logos and `brand/rules.json` | fixed checks pass | fixed checks pass | fixed checks pass | | 0 findings | One run each. Contrast, width (375 or 390 and 1440 px), keyboard, links and wording were measured in a browser. The look is not scored: that is for a person. What the guide did not answer was added to it: the score bands, where a key number is aligned, clear space in pixels, the status chip, the critical banner, boxes inside boxes, dashed lines, and diagrams on a phone. Not run again since |
