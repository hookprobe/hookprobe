<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Applications

## Templates

Start from one of these. They use the generated CSS, so a token change reaches them. Replace every box marked "Real screenshot".

Social pages, video, paper and events have their sizes in [Everywhere people meet us](09-channels.md).

<!-- BEGIN GENERATED:asset-templates -->
| What | File | For | Rights | State |
|---|---|---|---|---|
| Business card, letter, envelope, leaflet, poster, roll-up, badge | [`print.html`](templates/print.html) | Paper and events | Ours, HRL-1.0 | restricted: for drafts only. Nothing is printed or sent until the operator takes it up again |
| Card that holds the metal pin, 55 by 85 mm | [`pin-card.html`](templates/pin-card.html) | The pin we give to people we meet | Ours, HRL-1.0 | approved |
| Every part of an interface, in both themes | [`sticker-sheet.html`](templates/sticker-sheet.html) | Anyone who builds a screen | Ours, HRL-1.0 | approved |
| First picture, name line and last picture of a video | [`video.html`](templates/video.html) | Video and television | Ours, HRL-1.0 | approved |
| One-pager, A4 or Letter | [`one-pager.html`](templates/one-pager.html) | A first reading, on paper or as a PDF | Ours, HRL-1.0 | approved |
| Page of a device that has no owner yet | [`not-claimed.html`](templates/not-claimed.html) | The kernel serves it; the build puts it there | Ours, HRL-1.0 | approved |
| Profile picture, covers, posts, story, thumbnail | [`social.html`](templates/social.html) | LinkedIn, YouTube, Instagram, F6S and GitHub | Ours, HRL-1.0 | approved |
| Sign-in page of the device | [`sign-in.html`](templates/sign-in.html) | The kernel serves it; the build puts it there | Ours, HRL-1.0 | approved |
| Slides, six layouts | [`slides.html`](templates/slides.html) | Talks and meetings | Ours, HRL-1.0 | approved |
| Social card, 1200 by 630 px | [`social-card.html`](templates/social-card.html) | The picture a shared link shows | Ours, HRL-1.0 | approved |
| The dot grid that moves, for a web page | [`motion.html`](templates/motion.html) | The top of a page; the web version of brand/10-motion.md | Ours, HRL-1.0 | review |
| Web page | [`landing.html`](templates/landing.html) | A page on the website | Ours, HRL-1.0 | approved |
<!-- END GENERATED:asset-templates -->

## Pictures

What we show today, besides the logo files in [`assets.json`](assets.json) and the pictures made from a brief. Use a picture or a template only if it is in
one of these two tables, and only as its last column says. `review` waits for the operator. A new one gets a record first ([the format](08-brand-brain.md#assets)).

<!-- BEGIN GENERATED:asset-pictures -->
| What | File | For | Rights | State |
|---|---|---|---|---|
| How far the release gate is, in percent | [`readiness-slider.svg`](../docs/assets/readiness-slider.svg) | README, near the top. A nightly job draws it again | Ours, HRL-1.0 | approved |
| One factory run, then the same steps in an equipment case. The case is a plan | [`software-factory-in-a-box.gif`](../assets/software-factory-in-a-box.gif) | README, the section on the software factory | Ours, HRL-1.0 | approved |
| The HookProbe board: an illustration, not the layout | [`hookprobe-board-illustration.svg`](../assets/hookprobe-board-illustration.svg) | README, the section on our own board | Ours, HRL-1.0 | approved |
| The layers of heqk: the target, not all of it is built | [`hookprobe-heqk-low-level-design.svg`](../docs/design/images/hookprobe-heqk-low-level-design.svg) | The low-level design document | Ours, HRL-1.0 | approved |
| The parts of HookProbe OS and how they connect | [`hookprobe-os-architecture.svg`](../assets/hookprobe-os-architecture.svg) | README, the section on the architecture | Ours, HRL-1.0 | approved |
<!-- END GENERATED:asset-pictures -->

`python3 tools/brand/records.py --used` lists the pages that show each one.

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
| `severity-badge` | Level glyph, then the word. Fill from color.severity, text from the matching on- token. Medium always carries a hairline in severity.medium-border. | backgroundColor `color.severity.critical`; textColor `color.severity.on-critical`; typography `type.product.label`; rounded `radius.sm`; height `space.20`; padding `space.8` |
| `status-banner` | Inline message. Icon, one sentence, one action. | backgroundColor `color.status.info-subtle`; textColor `color.text.primary`; borderColor `color.status.info-border`; typography `type.product.body`; rounded `radius.md`; padding `space.12` |
| `chip` | Filter or attribute. Pill shape. | backgroundColor `color.surface.overlay`; textColor `color.text.secondary`; borderColor `color.border.default`; typography `type.product.caption`; rounded `radius.full`; height `space.24`; padding `space.8` |
| `table-row` | Dense evidence table. Numbers in the data face, right-aligned. | textColor `color.text.primary`; borderColor `color.border.subtle`; typography `type.product.body-sm`; height `size.control-md`; padding `space.12` |
| `nav-item` | Workspace navigation entry: icon and label. | textColor `color.text.secondary`; typography `type.product.body`; rounded `radius.sm`; height `size.control-md`; padding `space.12` |
| `nav-item-active` | Current workspace. | backgroundColor `color.state.selected`; textColor `color.text.primary` |
| `tooltip` | Short hint on hover or focus. Never essential content. | backgroundColor `color.surface.inverse`; textColor `color.text.inverse`; typography `type.product.caption`; rounded `radius.sm`; padding `space.8` |
| `dialog` | Blocking decision. One primary action. | backgroundColor `color.surface.overlay`; textColor `color.text.primary`; borderColor `color.border.default`; rounded `radius.lg`; padding `space.24` |
| `code-block` | Commands, logs, configuration. | backgroundColor `color.surface.sunken`; textColor `color.text.primary`; borderColor `color.border.subtle`; typography `type.product.code`; rounded `radius.md`; padding `space.16` |
| `hero` | Top of a web page: the brand block with the dot grid, a small line, headline, lead, one primary action. Product, use-case and price pages set the headline in expressive.h1. | backgroundColor `color.surface.brand`; textColor `color.text.on-brand`; typography `type.expressive.display`; padding `space.96` |
| `diagram-node` | A part of the system in an architecture diagram. Rectangle, 1px line, label inside. | backgroundColor `color.surface.raised`; textColor `color.text.primary`; borderColor `color.border.control`; typography `type.product.label`; rounded `radius.sm`; padding `space.12` |
| `diagram-node-focus` | The one node the diagram is about. At most one per diagram. | backgroundColor `color.surface.raised`; textColor `color.text.strong`; borderColor `color.brand.primary`; typography `type.product.label`; rounded `radius.sm`; padding `space.12` |
| `section` | Section of a web page: h2, body, no small line above. Alternate canvas and raised. | backgroundColor `color.surface.canvas`; textColor `color.text.primary`; typography `type.expressive.body`; padding `space.80` |
<!-- END GENERATED:components -->

## Website

The operator approved this look on 2026-12-29. [`landing.html`](templates/landing.html) shows it with every part. The website's own code builds each page from the same parts.

- **Header:** the logo, the release with the word pre-release, the main pages, one quiet button.
- **Top of a page:** Jet Black, from edge to edge. A small line, a headline of up to 12 words, one or two sentences, one primary button and at most one quiet one. The dot grid with one lit dot
  stands at the right, from top to bottom; on a phone it is a band below the words. No picture and no photo.
- **Sections:** light, in turn raised and canvas, without a small line above the heading. The first one shows a real screen of Mission Control, marked as sample data.
- **Several points side by side:** columns under a strong line, not cards. A card is only for something a reader picks or fills in: a plan, a form.
- **Section order:** what it is, how it works, proof, what works today and what does not yet, one next step, questions.
- **Footer:** Jet Black, with the white logo, the brand line, links in columns and the release.
- **Themes:** a public page has one theme, light. The dashboard is dark, like Mission Control.

| Kind of page | Top | Below it |
|---|---|---|
| Home | The headline in the `display` size | Sections, a table with the status of each part, questions |
| Product, use cases, prices | The headline in the `h1` size | The same |
| Blog list, contact, legal | Title and one sentence, no button | A list, a form or long text |
| Article, guide, comparison | The way back, the title, author and day | Long text at reading width; the contents beside it, on a phone above it |
| Error | Title, one sentence, one way on | Nothing |

- **Social card:** 1200 x 630px, with text inside an 80px margin. Headline up to 8 words, and the logo.
- **Card of an article:** Jet Black, the title in up to four lines, the logo at the lower left, the dot grid with one lit dot at the right. No photo.

## Mission Control

- One question per panel. Label above, number large, trend below. Every number opens its evidence.
- Severity is the level glyph, the word and the colour, in that order.
- A missing capability is grey, with the reason. It is not an error.
- An AI explanation always carries why, confidence, evidence, model and related events, and uses the AI role.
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

The rules are in [`DESIGN.md`](../DESIGN.md), section "Diagrams and hardware". A diagram that a brief can describe is made from
[`briefs/`](briefs/), so it follows the palette by itself.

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

One true thing, one link, one picture. No threat news used as bait.

## Email

600px wide, light theme, system fonts, one button, and a plain-text version.

## Right and wrong

### Product

<!-- BEGIN GENERATED:scenarios-product -->
| Situation | Right | Wrong | Reason |
|---|---|---|---|
| An update fails its signature check | Update not installed. The image signature does not match the pinned operator key. The device keeps running v0.0-26. Check where the image came from, then try again. | Oops! Something went wrong. | What happened, why, what still works, what to do. No charm during a failure. |
| A button that cuts a device off the network | Quarantine printer-2, then a confirmation that states the effect: it loses network access until you release it. | OK. Yes. Submit. | The button says what will happen and to what. |
| Showing a severity | The level glyph, the word Critical, and the critical fill, together. | A red dot, or a coloured emoji, alone. | Colour alone fails for about one man in twelve, and emoji look different on every system. |
| A view with nothing to show | No alerts in the last 24 hours. Senzorium is capturing on 2 interfaces. | Nothing to see here. | An empty security view must prove that the sensor is alive. |
| A feature this hardware cannot run | The control is greyed, with the reason: needs a Wi-Fi 7 radio, not present on this device. | Hide it without a word, or show an error after the click. | The interface is driven by the Platform Manifest: render, grey with a reason, or omit. |
| An AI explanation | Why, confidence as a percentage, the evidence items, the model that produced it, and related events. | AI thinks this is bad. | An explanation the operator cannot check is an opinion. |
| Numbers in a table | 1,284 flows, 3.2 GB, 14:02:11 UTC, in the data face, right-aligned. | Proportional digits; 3.2 gigs; a time with no zone. | Columns must align, and the unit and the zone are part of the value. |
| Showing how much history is kept | Local retention: 9 days of events on this device, measured. | Unlimited history. | Retention is bounded by storage, and the real window is shown. |
| Dashboard panel | One question per panel, and every number opens its evidence | Six gauges that lead nowhere | A number without evidence cannot be acted on |
<!-- END GENERATED:scenarios-product -->

### Marketing

<!-- BEGIN GENERATED:scenarios-marketing -->
| Situation | Right | Wrong | Reason |
|---|---|---|---|
| A hero section | Jet Black with the dot grid and one lit dot. A small line, a headline of up to 12 words, a lead of 30 words, one primary button and at most one quiet one. The real screenshot stands in the section below. | Three calls to action, a hooded figure, a spinning globe, a padlock. | One message and one action. Security clichés say generic vendor. |
| Proving a claim | A number with its source: a 33-row separation matrix blocks every release. | Trusted by thousands. Logos of customers we do not have. | Invented proof is a liability. Show the gate. |
| A product picture | A real build with lab data and the version visible. | A concept mock-up with features that do not exist. | An evaluator compares the picture with the product in the first minute. |
| A social card | 1200 by 630 px, one line of 8 words, the lockup bottom left, on Jet Black with one Sunlit Clay mark or on the light canvas. | A paragraph, four colours, a huge centred logo. | It must read at 400 px wide in a feed. |
| A case study | The situation, what was deployed, the measured result with its period, and a named quote approved in writing. | A large bank, unnamed, with superlatives. | Specifics or nothing. |
| Explaining the risk | A consumer router shows nothing about what crosses it. HookProbe OS shows which device asked for which name, from its DNS filter and the opening of TLS connections. | Hackers are already inside your network! | Inform; do not frighten. Fear attracts once and repels the practitioners we need. |
| Stating the price of the licence | The three rows: household free, research free, everyone else a commercial licence. | Free forever. Community edition. | It must match the licensing policy word for word. |
| A claim nobody has tested | Leave it out, or label it with its claim status | Write it now and check later | An untrue security claim is the most expensive kind |
<!-- END GENERATED:scenarios-marketing -->
