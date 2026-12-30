<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# How the software factory manages the brand

For everyone who works in the factory: the operator, a reviewer, an agent on a run. The decision behind it is
[ADR 0090](../docs/adr/0090-brand-factory.md). The factory itself is described in
[`docs/factory/README.md`](../docs/factory/README.md), and how code, claims, films and pages hang together in
[One organism](../docs/factory/README.md#one-organism-software-brand-and-films).

**In one line:** people decide the brand, the build makes it, the gate holds it, and the factory brings the rest of the
repository into line. A run follows the brand. It never changes it.

## The loop

| Step | Who | What happens |
|---|---|---|
| 1. Find | The lint | `python3 tools/brand/lint.py --drift` counts what is off-brand. `--next` writes the next two pieces as issues |
| 2. Ask | A person | Files the issue and adds the label. For a picture: writes a brief. Only a person adds a factory label |
| 3. Make | An agent, or a person | Changes the lines that the issue names, by the instructions below. The build makes every generated file |
| 4. Check | Gate g0 | Runs the rules in [Governance](05-governance.md) and their tests. No run can edit them: the brand files are protected paths |
| 5. Review | A second agent, then a person | The agent can only refuse. The person looks at the result, in both themes where there are two |
| 6. Merge | A person | Then lowers the baseline: `python3 tools/brand/lint.py --update-baseline`. A run cannot, because the file is protected |
| 7. Learn | A person | A mistake seen twice becomes a rule, with a wrong and a right example. One seen once may become a [lesson](../docs/factory/lessons/). A rule that no longer catches anything is removed |

## Where a request goes

| What has to change | Route | Who approves |
|---|---|---|
| A wrong name or a banned word in a document | Nowhere: gate g0 stops it in the pull request that adds it | The reviewer |
| A colour, size, symbol or word in Mission Control | Issue, `factory:mc-ui-fix` | The reviewer |
| A social card or a diagram | A brief in [`briefs/`](briefs/), by pull request | The reviewer |
| A picture for a social page, a video or paper; a profile text; a new place | [`channels.json`](channels.json) and a template, by pull request. How: [Everywhere people meet us](09-channels.md) | The reviewer; the operator before it is posted or printed |
| A film, or a moving picture of a screen | A project in [`films/`](films/), by pull request: the creative direction first, then the storyboard, a rough film, and the real one. How: [Motion](10-motion.md) | The operator, before the real film and before it is posted |
| How something moves, is lit or sounds in our films | A record in [`records/techniques/`](records/techniques/) with an example that somebody has watched, by pull request. How: [The motion library](11-motion-library.md#add-an-entry) | The operator, before it is `approved` |
| A sentence about what the product can do | A claim record in the state `review`, with its proof, and the code behind it in [`connections.json`](../docs/factory/connections.json). How: [The brand brain](08-brand-brain.md) | The operator |
| A new text in `rules.json`, a rule, a recipe, a template | A pull request by a person | The reviewer |
| The palette, logo, brand line, a name, a font, licence wording | A proposal. Work on it stops until there is an answer | The operator |
| The website or the documentation site | They have their own repository. Check its source with `python3 tools/brand/lint.py --site DIR` ([how](09-channels.md)) and its built pages with `python3 tools/brand/pages.py DIR --map FILE` ([what it reads](08-brand-brain.md#pages)) | The operator |

## Instructions for an agent

1. **Read [`DESIGN.md`](../DESIGN.md) first.** Open another chapter only when the task needs it.
2. **Change only what the issue names.** One defect, the fewest lines.
3. **Choose by meaning, never by the nearest value.** Ask what the thing says (healthy, attention, critical, nothing) and
   what is drawn, then take the name from this table:

   | You draw | Take |
   |---|---|
   | Text | `--hp-color-text-` and a level; for a status, its `-fg` name |
   | A border | `--hp-color-border-`; for a status, its `-border` name |
   | A tinted area | `--hp-color-surface-`; for a status, its `-subtle` name |
   | A filled badge | The status or severity name, with its `on-` name for the text on it |
   | A size, gap, radius or duration | `--hp-type-product-`, `--hp-space-`, `--hp-radius-`, `--hp-motion-duration-` |

4. **Use only names that exist.** Search `brand/dist/tokens.css`. A name that nothing defines fails.
5. **Reuse before you build.** Take the recipe, the icon and the component that are there, and a picture or a template only from
   [the two lists](04-applications.md#templates).
6. **State a capability only with an approved claim.** Take the sentence word for word from
   [What we may say today](02-voice.md#what-we-may-say-today), with its status. Planned work is never in the present tense. If
   no claim fits, name the proof and propose a record in the state `review`. Never change an approved one.
7. **When nothing fits, stop.** Say what is missing and propose an answer. A close colour, a new name or an invented
   claim is worse than no change.
8. **Run the check if you have a shell.** It prints what to do for each rule it finds broken;
   `python3 tools/brand/lint.py --explain C3` shows the reason and an example. A factory run has no shell: gate g0 runs it.

**Never:** add a colour, edit a generated file, weaken a rule or raise a count to pass, draw or recolour the logo, remove a
caveat, or publish.

## Instructions for the reviewer

The gate cannot see these. Answer each with yes or no, from the change itself and not from what its author says about it.

- Does the colour mean what the token says? No, if it was only close.
- Is each claim true today, and does it carry its status?
- Is it readable without colour, and right in the theme it ships in?
- Did the change stay on its subject?
- Does it move, or tell a story? Then: is it merely an animation of something, or does it make people understand and feel something? The other questions are in
  [ADR 0096](../docs/adr/0096-story-first-creative-work-and-motion.md), D9.

One "no" sends the change back. Refuse a change that adds to the brand, and send that to the operator as a question.

**There is no brand score.** Nobody, person or model, marks work out of ten and passes it. In the studies we read, models that
judge a design miss about three close calls in ten, and designers often disagree with each other. So a rule that can be measured
goes into the gate, and a matter of taste goes to one person: the operator. The numbers and their sources are in the
[benchmark](06-audit-and-benchmark.md).

## When the check fails

| It says | Do |
|---|---|
| A rule and a line | Fix the line. The last lines of the output say how |
| `G1` | Run the build and commit the result |
| A count above its allowance | Fix the new one. The allowance does not rise |
| Something you believe is right | Say so in the pull request. A person changes the rule, in the open, with an example |

## How we know the guidance works

- **Every rule carries its own proof.** A test runs the wrong example of each rule and expects the rule to fire, then the right
  one and expects silence.
- **Every question has its answer in the guide.** A test checks that `DESIGN.md` still answers the questions in the
  [golden tests](golden-tests.md), so an edit cannot remove an answer that agents depend on.
- **The guide is tested by its effect.** Three drafts written without it had 41 findings, and with it 1 (one run each, 2026-12-28).
  The [golden tests](golden-tests.md) say how to repeat this. Do so after a large change to `DESIGN.md`.
- **The guide stays short.** Every run reads `DESIGN.md`, so every line in it costs something each time. A test holds it under
  32 KB. To add a line, remove one that a rule already enforces.
- **The numbers to watch** are in the drift report: the share of colours that come from a token, the count per rule, and the
  counts that a merge has made too high.

Claims, assets, productions and pages are records with a check: [the brand brain](08-brand-brain.md). What is built and what is open is in the [build plan](../docs/factory/brand-factory-plan.md).

What other companies do, and what we took from them, is in the [benchmark](06-audit-and-benchmark.md).
