<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# HookProbe brand

One source, checked on every change.

| File | What it is | Who edits it |
|---|---|---|
| [`tokens.json`](../tokens.json) | Colour, type, space, shape, motion and component recipes (W3C Design Tokens 2025.10) | People |
| [`rules.json`](rules.json) | Names, banned words, approved text, personas, scenarios, the rules of the check | People |
| [`DESIGN.md`](../DESIGN.md) | The short brief that people and agents read first | People; its tables are generated |
| [`01-strategy.md`](01-strategy.md) | Mission, vision, values, audience, messages | People; tables generated |
| [`02-voice.md`](02-voice.md) | How we write | People; tables generated |
| [`03-visual-identity.md`](03-visual-identity.md) | Logo, colour, type, space, charts | People; tables generated |
| [`04-applications.md`](04-applications.md) | Website, product, decks, social, docs, diagrams, command line | People; tables generated |
| [`05-governance.md`](05-governance.md) | Checks, who approves, what is not built yet | People |
| [`06-audit-and-benchmark.md`](06-audit-and-benchmark.md) | What was wrong, what others do, decisions waiting for the operator | People |
| [`07-factory.md`](07-factory.md) | How the software factory manages the brand: the steps, the routes, instructions for an agent | People |
| [`08-brand-brain.md`](08-brand-brain.md) | What we know about ourselves: the format of claims, assets, productions and pages, states and roles. Claims, assets, productions and pages, each with its check | People |
| [`09-channels.md`](09-channels.md) | Every place people meet us: pages, posts, video, television, paper, events. Sizes, texts, and what is ready | People; tables generated |
| [`10-motion.md`](10-motion.md) | How we move and sound, in films, on pages and in the product. The nine movements are approved, the rest is **proposed** | People; tables generated |
| [`11-motion-library.md`](11-motion-library.md) | How we make moving pictures: techniques with what they say, when to use them, and their code; what we learn from others. Accepted; ten techniques are approved | People; tables generated |
| [`motion.json`](motion.json) | The same as data: times, movements, sounds, limits of the platforms | People |
| [`films/`](films/) | Film projects: story, storyboard, words and times in one file each. The page beside it is generated | People |
| [`storyboards/`](storyboards/) | Which story we tell next: the visual lexicon, the five acts, and a pool of thirty-eight scenarios, each on an approved claim, and twelve worked out shot by shot. **Proposed** | People |
| [`motion-library/`](motion-library/) | The picture of each tested technique. `tools/brand/library.py record` puts it there | Nobody: recorded |
| [`channels.json`](channels.json) | The same as data: the pieces, our profiles, the places | People |
| [`templates/`](templates/) | Component sheet, web page, slides, social pictures, video, paper, one-pager. Open in a browser | People |
| [`golden-tests.md`](golden-tests.md) | Briefs, questions and drafts that test a new contributor, an agent or the guide itself | People |
| [`briefs/`](briefs/) | Requests for pictures: what to show, never how it looks | People |
| [`assets.json`](assets.json), `logo/`, `dist/` | Approved assets with checksums, logo files, CSS, pictures made from briefs, the design-tool script | Nobody: generated |

## Use it

```html
<link rel="stylesheet" href="brand/dist/tokens.css">
<link rel="stylesheet" href="brand/dist/type.css">
<link rel="stylesheet" href="brand/dist/components.css"> <!-- .hp-button-primary, .hp-card, ... -->
```

```css
.panel { background: var(--hp-color-surface-raised); border: 1px solid var(--hp-color-border-default); }
```

Light is the default. Add `data-theme="dark"` to any element for the dark theme.

## What changed

Work that is finished may stay as it is. New work follows the newest line. The full history is in git.

| Day | Change |
|---|---|
| 2026-12-29 | [The motion library](11-motion-library.md): twelve ways of moving with working examples, and rule A2. Accepted by the operator, and ten techniques approved on 2026-12-30 |
| 2026-12-29 | One measure lays out a new piece. Two rules as pictures: [the logo](dist/guide-logo.svg) and [the layout](dist/guide-layout.svg). The dot grid has a smallest size. Records for pages and productions, and facts about other products. [What others may do with our name](05-governance.md#what-others-may-do-with-our-name) |
| 2026-12-28 | The dot grid with one lit dot is a brand element. The logo ink is Jet Black. Claims and pictures have records. The operator approved the system |
| 2026-12-27 | Five colours and the greys, and nothing else. The light theme is the default |

## Change it

```sh
python3 tools/brand/build.py
python3 tools/brand/lint.py
```

Edit `tokens.json` or `rules.json`, run both, and commit the inputs and outputs together.

**Status: approved by the operator, 2026-12-28.** That covers the palette, the taglines, the messages and the decisions in
[the audit](06-audit-and-benchmark.md#6-decisions-for-the-operator); what is left for the operator is listed under that table. Mission Control has loaded these tokens since 2026-12-28; `python3 tools/brand/lint.py --drift` counts what is left.
