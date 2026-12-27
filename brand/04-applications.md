<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Applications

## Component recipes

<!-- BEGIN GENERATED:components -->
| Recipe | Use | Specification (token references) |
|---|---|---|
| `button-primary` | The one primary action of a view. | backgroundColor `color.brand.primary`; textColor `color.brand.on-primary`; typography `type.product.h3`; rounded `radius.sm`; height `size.control-md`; padding `space.16` |
| `button-primary-hover` | Primary action under the pointer. | backgroundColor `color.brand.primary-hover` |
| `button-primary-pressed` | Primary action while pressed. | backgroundColor `color.brand.primary-pressed` |
| `button-secondary` | Every other action. Outline, no fill. | backgroundColor `transparent`; textColor `color.text.primary`; borderColor `color.border.control`; typography `type.product.h3`; rounded `radius.sm`; height `size.control-md`; padding `space.16` |
| `button-danger` | Destructive action, after a confirmation step. | backgroundColor `color.status.critical`; textColor `color.status.on-critical`; typography `type.product.h3`; rounded `radius.sm`; height `size.control-md`; padding `space.16` |
| `input` | Text field. Label above, helper text below. | backgroundColor `color.surface.sunken`; textColor `color.text.primary`; borderColor `color.border.control`; typography `type.product.body`; rounded `radius.sm`; height `size.control-md`; padding `space.12` |
| `input-focus` | Focused field: 2px ring, offset 2px. | borderColor `color.border.focus` |
| `input-error` | Invalid field. The message below says what to do. | borderColor `color.status.critical` |
| `card` | Panel on the canvas. Tonal step plus hairline; no shadow in the dark theme. | backgroundColor `color.surface.raised`; textColor `color.text.primary`; borderColor `color.border.default`; rounded `radius.md`; padding `space.16` |
| `kpi-tile` | One number that matters, its label above, its trend below. | backgroundColor `color.surface.raised`; textColor `color.text.strong`; borderColor `color.border.default`; typography `type.product.kpi`; rounded `radius.md`; padding `space.16` |
| `kpi-label` | Label of a KPI tile and of any field. | textColor `color.text.muted`; typography `type.product.label` |
| `severity-badge` | Level glyph, then the word. Fill from color.severity, text from the matching on- token. | backgroundColor `color.severity.critical`; textColor `color.severity.on-critical`; typography `type.product.label`; rounded `radius.sm`; height `space.20`; padding `space.8` |
| `status-banner` | Inline message. Icon, one sentence, one action. | backgroundColor `color.status.info-subtle`; textColor `color.text.primary`; borderColor `color.status.info-border`; typography `type.product.body`; rounded `radius.md`; padding `space.12` |
| `chip` | Filter or attribute. Pill shape. | backgroundColor `color.surface.overlay`; textColor `color.text.secondary`; borderColor `color.border.default`; typography `type.product.caption`; rounded `radius.full`; height `space.24`; padding `space.8` |
| `table-row` | Dense evidence table. Numbers in the data face, right-aligned. | textColor `color.text.primary`; borderColor `color.border.subtle`; typography `type.product.body-sm`; height `size.control-md`; padding `space.12` |
| `nav-item` | Workspace navigation entry: icon and label. | textColor `color.text.secondary`; typography `type.product.body`; rounded `radius.sm`; height `size.control-md`; padding `space.12` |
| `nav-item-active` | Current workspace. | backgroundColor `color.state.selected`; textColor `color.text.primary` |
| `tooltip` | Short hint on hover or focus. Never essential content. | backgroundColor `color.surface.inverse`; textColor `color.text.inverse`; typography `type.product.caption`; rounded `radius.sm`; padding `space.8` |
| `dialog` | Blocking decision. One primary action. | backgroundColor `color.surface.overlay`; textColor `color.text.primary`; borderColor `color.border.default`; rounded `radius.lg`; padding `space.24` |
| `code-block` | Commands, logs, configuration. | backgroundColor `color.surface.sunken`; textColor `color.text.primary`; borderColor `color.border.subtle`; typography `type.product.code`; rounded `radius.md`; padding `space.16` |
| `hero` | Marketing hero: eyebrow, headline, lead, one primary action. | backgroundColor `color.surface.canvas`; textColor `color.text.strong`; typography `type.expressive.display`; padding `space.96` |
| `diagram-node` | A part of the system in an architecture diagram. Rectangle, 1px line, label inside. | backgroundColor `color.surface.raised`; textColor `color.text.primary`; borderColor `color.border.control`; typography `type.product.label`; rounded `radius.sm`; padding `space.12` |
| `diagram-node-focus` | The one node the diagram is about. At most one per diagram. | backgroundColor `color.surface.raised`; textColor `color.text.strong`; borderColor `color.brand.primary`; typography `type.product.label`; rounded `radius.sm`; padding `space.12` |
| `section` | Marketing section: eyebrow, h2, body. Alternate canvas and raised. | backgroundColor `color.surface.canvas`; textColor `color.text.primary`; typography `type.expressive.body`; padding `space.96` |
<!-- END GENERATED:components -->

## Website

- **Hero:** eyebrow, headline of up to 10 words, one sentence, one primary button, one real screen.
- **Section order:** what it is, how it works, proof, what it does not do yet, one next step.
- **Social card:** 1200 x 630px, with text inside a 60px margin. Headline up to 8 words, and the logo.

## Mission Control

- One question per panel. Label above, number large, trend below. Every number opens its evidence.
- Severity is the level glyph, the word and the colour, in that order.
- A missing capability is grey, with the reason. It is not an error.
- An AI explanation always carries why, confidence, evidence, model and related events, and uses the purple role.
- Data in JetBrains Mono, aligned right in tables.

## Decks

16:9, one idea a slide. The title states the conclusion.

| Slide | Holds |
|---|---|
| Cover | Logo, title, date, presenter |
| Statement | One sentence, nothing else |
| Problem | One number with its source, and what it means |
| Product | One real screen with up to three callouts |
| Proof | A test, a date and a link |
| Roadmap | Proven, tested in QEMU, planned. Three columns, never mixed |
| Close | The next step and one contact |

One-pager: problem, product, proof, limits, contact. Case study: situation, what we did, what changed (with numbers), what did
not work.

## Documents

- A4 with 25 mm margins, or US Letter with 1 inch. Light theme. Add 3 mm bleed for print.
- Order: what this is, what you need, steps, how to check it worked, what can go wrong.
- State what was tested, where and when.

## Architecture diagrams

- Boxes with 1px lines and small radii, from the `diagram-node` recipe. One `diagram-node-focus` at most.
- Solid line for data, dashed for optional. Every arrow has a label. Flow goes left to right or top to bottom.
- Anything optional, such as fleet coordination, is dashed and says "optional".

## Command line

This shows the style; it is not real output.

```text
heqk> show flows
flows: 214 active, 3 flagged
error: config not saved: signature missing
  still running the last saved config
  sign the bundle with the owner key, then retry
```

Lower case, one fact a line, no emoji. Colour is an extra, never the only sign. Respect `NO_COLOR`.

## Social

One true thing, one link, one picture. Say "we". No threat news used as bait.

## Email

600px wide, light theme, system fonts, one button, and a plain-text version.
