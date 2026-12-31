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

`python3 tools/brand/lint.py --explain D1` prints one rule. The rules are written in [`rules.json`](rules.json), `checks`.

<!-- BEGIN GENERATED:checks -->
| Rule | Fails when | Why | Do this instead | Exception |
|---|---|---|---|---|
| **G1** | A generated file is out of date, or `brand/dist/` holds a file that the build does not make | Two copies of one value drift apart | Run `python3 tools/brand/build.py` and commit the result | None |
| **T1** | A name or a group in `tokens.json` has a shape the format does not allow | Other tools read this file | Use a name without braces or dots; a token is not also a group | None |
| **T2** | A token has no type, or an unknown one | The build cannot write a value without its type | Set `$type` on the token or on its group | None |
| **T3** | A token points to one that does not exist, to itself or to another type | The value would be empty on the page | Point to an existing token of the same type | None |
| **T4** | A token's value does not fit its type, or its hex and its components differ | One colour would have two values | Correct the value | None |
| **T5** | A role exists in one theme and not in the other | A screen would fall back to the other theme's value | Give the role a value in both themes | None |
| **T6** | A token holds a colour that is not one of the five or a grey | The palette is five colours, fixed by the operator | Point the token to one of the five or to a grey | `outsidePalette` in `tokens.json`, with the reason. The operator decides |
| **C1** | A text, button or status pair is below its WCAG 2.2 contrast | It cannot be read | Use a pair that passes, or change the role | None. The pairs are the contract in `tokens.json` |
| **C2** | Two colours that must be told apart are too close, also for colour-blind readers | Two states would look the same | Choose another of the five, or tell them apart by shape and word | A named pair in `separation`, with who decided it and why. It is itself a limit |
| **C3** | Mission Control sets text in a colour that is below 4.5:1 on a surface of either theme | A fill is made for areas; as text it is too faint | Take the `-fg` name of the status, or a `--hp-color-text-` name | A disabled control may use `--hp-color-text-disabled` |
| **R1** | A component recipe uses a raw value, an unknown property or a missing token | A recipe is how a token reaches a component | Name a token | None |
| **V1** | A document uses a wrong name | One thing has one name | Take the spelling from `terms` in `brand/rules.json` | A word in backticks or quotation marks is named, not used. A dated record keeps its words |
| **V2** | A document uses a banned word | An empty or false claim costs trust | Say what it does and how that is checked | A word in backticks or quotation marks is named, not used. A dated record keeps its words |
| **V3** | A text says one of our approved lines in other words | A line is remembered only if it is always the same | Copy the line from `taglines` in `brand/rules.json` | A dated record keeps its words |
| **L1** | A logo is used, or lies in `brand/logo/`, that is not an approved asset; or the emblem drawn in Mission Control differs from it | A wrong logo is the most visible fault a brand can have | Use a file from `brand/assets.json`. Copy the emblem's path exactly | None |
| **P1** | A brand picture runs, moves or loads something, or a template loads from another host | A picture is opened by strangers, and a device may have no network | Draw it with plain shapes and keep every part in the file | None |
| **P2** | A picture in `assets/` or `docs/`, or a template, has no record in `brand/records/assets/`; a bitmap has changed since a person looked at it; or a page shows a picture that is replaced or retired | A picture without a known owner and licence may not be ours to use. And the check cannot read a bitmap: the README showed a logo that is not ours for weeks | Write a record: whose it is, under which licence and where it came from. Draw a bitmap as an SVG, or look at its logo, colours, names and claims first. The format is in `brand/08-brand-brain.md` | Dated records: decisions, research, factory traces and metal evidence |
| **K1** | A piece, a profile text or a place in `brand/channels.json` does not agree with its template, with the room there is for it or with our words | A banner of the wrong size is cut off, and an old text on one page undoes the right ones on all others | Correct the entry in `brand/channels.json`, or the `id` in the template | None |
| **K2** | A record in `brand/records/` misses a field, has a state without what the state needs, names a record that does not exist or may not be used, was changed after its approval, is not one plain sentence in our words, or is an asset in use without rights | People and agents copy a claim word for word | Correct the field it names. To change an approved claim, write a new record that replaces it. The format is in `brand/08-brand-brain.md` | None |
| **K3** | The proof of a claim is gone, reports a failure, or is weaker than the status of the claim | One claim that nobody can check costs the trust in all others | Name the new place of the proof. If there is none, replace the claim with a new record of a lower status, and change every text that uses it | None |
| **K4** | A page of a site has no record, or is about to go out without an approval or with a claim that nobody has checked for too long | An article that nobody approved told visitors about features we do not have | Write the page record, and let a person approve it. The format is in `brand/08-brand-brain.md` | A page that search engines may not show needs no record |
| **A1** | A film has no complete creative direction or storyboard, a scene stands on nothing we can prove or does not say how it passes into the next, or words are too long or too short on screen | A film without an idea is decoration, and a beautiful picture of something that does not exist is a false claim | Answer the question it names in `brand/films/NAME/film.json`. What each field means is in `brand/10-motion.md` | A moving picture of one screen (`small`) needs only the idea, the takeaway and its proof |
| **A2** | The code or the picture of a tested or approved entry of the motion library is not the one that somebody looked at, a picture there belongs to no entry, a scene names a technique that is gone, or an approved movement of `brand/motion.json` has other words or times than the operator approved | An approved way of moving must not change its meaning without anybody noticing | Draw it again with `tools/brand/library.py render`, look at it, and `record` what you saw. For an approved entry, write a new version | An entry that is only `proposed` needs no picture |
| **M1** | An address of a site vanished, a page does not name itself as its canonical address, or a link of ours leads nowhere | Every address that a search engine knows was earned over months, and it is lost in a day | Bring the page back, or say in the site's map where the address leads now. Correct the link | Counts that the site's repository records. They may only fall |
| **M2** | A page has no title or description of its own, not exactly one main heading, structured data that cannot be read, or a picture without a text alternative | This is all that a search result or a screen reader has of the page | Write what it lacks in our words | Counts that the site's repository records. They may only fall |
| **B1** | A brief is malformed, too long for its layout, claims an unknown status or asks for a look; or a made picture has no brief | A brief says what to show; the build decides how | Shorten the text, or remove the field | None |
| **D1** | Mission Control gains a hard-coded colour; any picture, page or stylesheet of ours, or a Mission Control spec, has a colour outside the palette; a script that draws a page writes one by hand | A colour written by hand does not follow the palette | Choose a variable by what the colour means, never by the nearest value. For a script, name the role in `SCRIPTS` in `tools/brand/build.py` | Debt recorded in `tools/brand/baseline.json`. It may only fall. The `theme-color` of the page is written out, because a browser cannot read a variable there; it must be the canvas |
| **F1** | A page, a picture, a stylesheet or Mission Control names a font that is not in `tokens.json`, or the product uses the headline face | The type is half of how we are recognized, and a missing font falls back to a stranger's choice | Use `var(--hp-font-family-...)`. In a picture, copy the list from `tokens.json` | None |
| **S1** | Mission Control gains a font size that is off the scale | Too many sizes read as noise | Use a type token | Debt recorded in `tools/brand/baseline.json`. It may only fall |
| **S2** | Mission Control gains a radius that is off the scale | Corners should look related | Use `--hp-radius-` | Debt recorded in `tools/brand/baseline.json`. It may only fall |
| **S3** | Mission Control gains a margin, padding or gap that is off the scale | Even spacing is most of what looks designed | Use `--hp-space-` | Debt recorded in `tools/brand/baseline.json`. It may only fall |
| **S4** | Mission Control gains a `z-index` that is off the scale | Layers fight each other | Use `--hp-layer-` | Debt recorded in `tools/brand/baseline.json`. It may only fall |
| **S5** | Mission Control gains a duration that is off the scale | Motion tokens stop for people who ask for less motion | Use `--hp-motion-duration-` | Debt recorded in `tools/brand/baseline.json`. It may only fall |
| **S6** | Mission Control gains a font weight that is off the scale | The type has four weights | Use 400, 500, 600 or 700 | Debt recorded in `tools/brand/baseline.json`. It may only fall |
| **S7** | Mission Control removes another focus outline | A keyboard user loses their place | Keep the outline, or draw a clearer one | Debt recorded in `tools/brand/baseline.json`. It may only fall |
| **E1** | Mission Control gains a text symbol or an emoji where an icon belongs | Each system draws them differently, and a screen reader reads them out | Use an icon with a label | Debt recorded in `tools/brand/baseline.json`. It may only fall |
| **W1** | Mission Control source gains a wrong name or a banned word | The product is where names are learned | Take the word from `brand/rules.json` | Debt recorded in `tools/brand/baseline.json`. It may only fall |
| **N1** | Mission Control or a template reads a `--hp-*` name that nothing defines or that is retired | The browser drops the line without a word | Search `brand/dist/tokens.css` for the name | None |
<!-- END GENERATED:checks -->

An example of each rule that judges written work. The tests run every one of them.

<!-- BEGIN GENERATED:examples -->
| Rule | Wrong | Right |
|---|---|---|
| **C3** | `.x { color: var(--hp-color-status-critical); }` | `.x { color: var(--hp-color-status-critical-fg); }` |
| **V1** | `Hookprobe runs on HEQK.` | `HookProbe OS runs on heqk.` |
| **V2** | `An unhackable device.` | `Every boot image is signed and checked.` |
| **V3** | `One node's detection becomes everyone's protection.` | `One node's detection. Everyone's protection.` |
| **L1** | `![HookProbe](../assets/hookprobe-logo.svg)` | `![HookProbe](logo/hookprobe-logo-ink.svg)` |
| **P1** | `<style>rect { fill: url(https://example.com/p); }</style>` | `<style>rect { fill: url(#p); }</style>` |
| **B1** | `{"kind": "social-card", "request": "example", "headline": "Read every line.", "colour": "red"}` | `{"kind": "social-card", "request": "example", "headline": "Read every line.", "status": "Pre-release"}` |
| **D1** | `.x { border-color: rgba(255, 107, 107, .4); }` | `.x { border-color: var(--hp-color-status-critical-border); }` |
| **F1** | `.x { font-family: Orbitron, sans-serif; }` | `.x { font-family: var(--hp-font-family-ui); }` |
| **S1** | `.x { font: 700 11.5px/1 var(--hp-font-mono); }` | `.x { font: var(--hp-type-product-label); }` |
| **S2** | `.x { border-radius: 6px; }` | `.x { border-radius: var(--hp-radius-md); }` |
| **S3** | `.x { padding: 7px 0.7rem; }` | `.x { padding: var(--hp-space-8) var(--hp-space-12); }` |
| **S4** | `.x { z-index: 250; }` | `.x { z-index: var(--hp-layer-modal); }` |
| **S5** | `.x { transition: opacity .15s; }` | `.x { transition: opacity var(--hp-motion-duration-fast); }` |
| **S6** | `.x { font-weight: 800; }` | `.x { font-weight: 700; }` |
| **S7** | `.x:focus { outline: none; }` | `.x:focus-visible { outline: 2px solid var(--hp-color-border-focus); }` |
| **E1** | `<span>✓ Saved</span>` | `<span><Icon name="check" /> Saved</span>` |
| **W1** | `<p>Add to the whitelist</p>` | `<p>Add to the allowlist</p>` |
| **N1** | `.x { color: var(--hp-danger); }` | `.x { color: var(--hp-color-status-critical-fg); }` |
<!-- END GENERATED:examples -->

D1, S1 to S7, E1 and W1 count findings per file against `tools/brand/baseline.json`. A count may fall and never rise, and a new file
starts at zero. A rule stays in the file at zero, so a debt that was paid cannot be recorded again. After a clean-up run `python3 tools/brand/lint.py --update-baseline`; `--drift` lists a baseline that is above its count. N1 and C3 have no allowance. Files in `brand/templates/` get no allowance.

Two checks run with Mission Control's own tests in gate g3. `every-page` fails when a page is wider than the screen,
when a fixed control is covered, or when a mark disappears under forced colours. `pictures.sh` compares every page with
the base commit and shows both side by side in the job summary and the `gates-g3` artifact. It never fails: a person says whether a
change was meant.

To check a draft: `python3 tools/brand/lint.py --css page.css` for styles, `--text page.md` for wording.

The word rules (V1, V2) read every document we write, wherever it is. They leave out the dated records that
`RECORDS` in `tools/brand/lint.py` lists, `legacy/`, copied files and licence notices. Words in backticks, straight or curly quotation
marks, code blocks and generated tables are not checked, so that a rule can name what it bans.

## How brand work runs

[How the software factory manages the brand](07-factory.md) has the steps, the routes and the instructions for an agent.

- **To ask for a picture,** add a brief to [`briefs/`](briefs/): the words and the parts, never a colour, a font or a position.
  `python3 tools/brand/build.py` renders it in both themes into `dist/made/`. Kinds today: `social-card` and `diagram`. The pages in [`templates/`](templates/) are for work a person lays out by hand.
- **To give a designer the brand as a design file,** run the generated script in the design tool:
  `figcraft-cli --no-system-fonts run brand/dist/figcraft-library.json --out hookprobe-library.figcraft`. The file holds the
  tokens as variables with a dark and a light mode, a text style for each type token, a component for each component recipe, and
  every component placed once in each theme. To add only the variables to a file that exists, run
  `brand/dist/figcraft-variables.json` with `--in` and `--out`. The built file is not committed: it is rebuilt from the tokens.
  Values flow one way. A design comes back as a pull request that changes `tokens.json`, never as a second place to edit a value.

## What others may do with our name

Approved by the operator on 2026-12-29.

| Who | What |
|---|---|
| Anybody may | Name HookProbe in a sentence that is true, such as "runs HookProbe OS" |
| Only with our written yes | Show the logo, the emblem or the dot grid |
| Nobody may | Put the name into their own product, company, address or profile |

A partner keeps their own look and says who they are. The operator gives the written yes. The licence of the software gives no right to the name or the logo ([LICENSE](../LICENSE), section 8).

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

- Filing drift without a person. `--next` writes the issue; a person files and labels it.
- An icon for the home screen of a phone. The browser icon exists, and rule L1 holds its shape and its colour.

What was wrong on 2026-12-27, and the decisions that are waiting, are in [`06-audit-and-benchmark.md`](06-audit-and-benchmark.md).
