<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Audit and benchmark

What the brand looked like before this system existed, what two mature design systems do, and what HookProbe takes
from each. Every number here was measured on the repository at commit `a6e83f6` (2026-12-27) unless a row says
otherwise.

**Not covered.** The brand guideline documents held outside the repository were not available.

## 1. What already works

| Strength | Evidence | Keep it by |
|---|---|---|
| A disciplined voice | 19 common hype terms were searched in every Markdown file outside `legacy/`. Hits: 0. | Making the banned list a gate, so it stays 0. |
| One clear idea | The positioning sentence, the one-system principle and the component names are stated once and repeated consistently. | Treating the positioning sentence as fixed text. |
| A design language exists | `docs/architecture/MissionControl.md` already says: near-black canvas, neon as signal, one colour meaning per status. | Encoding it as tokens rather than prose. |
| The token habit exists | 792 `var(--hp-*)` references across 135 interface source files. | Renaming, not retraining. A bridge file maps old names to new. |
| Public honesty | The README publishes a readiness score and the list of open items. | Requiring every public claim to match that block. |
| A gate culture | Every rule that matters is a script in `tools/ci/gates.sh`. | Adding the brand checks to the same spine. |

## 2. Findings

Severity: **A** damages trust or legibility today, **B** is inconsistency that will spread, **C** is tidiness.

| # | Finding | Evidence | Sev. | Remedy |
|---|---|---|---|---|
| 1 | The logo file draws outside its own frame | `assets/hookprobe-logo.svg` declares `viewBox="0 0 1080 1080"`; the artwork spans x −916.7 to 1996.7. 63 % of it relies on overflow being visible. | A | **Done.** New files with tight frames in `brand/logo/`. |
| 2 | The logo is invisible on light backgrounds | The only lockup is white. The README shows it on GitHub's light theme. | A | **Done.** An ink variant and a `<picture>` element in the README. |
| 3 | No logo rules | No clear space, minimum size or misuse rules anywhere. The favicon tile uses `#0d1221`, a navy that exists nowhere else. | B | Rules in chapter 03 and an app tile on HookProbe Black: done. The favicon itself is unchanged. |
| 4 | Stale concept pictures | Three files in `docs/assets/` show a different logo, the line `Autonomous SOC Platform`, the spelling `QSecBit` and the version `v1.0.0-beta.1`. Nothing links to them. | B | Delete them. |
| 5 | Name casing drifts | `QSECBIT` 84, `QSecBit` 92, `Qsecbit` 16. heqk 3,252, `HEQK` 197. `HOOKPROBE` 13, `Hookprobe` 4, `Aegis` 6. | B | Terminology table, checked in public text. `QSecBit` is the standard: every Mission Control screen writes it so. |
| 6 | Licence wording drifts | `open source` appears 18 times beside 22 uses of source-available. Some refer to third parties; each needs a look. | A | The check stops the wrong claim in public text. The 18 uses still need a look. |
| 7 | No tagline hierarchy | Five different lines act as the headline in different documents. The README headline uses title case and an arrow. | B | Six lines with fixed roles in `brand/rules.json`. |
| 8 | Two colours cannot be told apart | Critical `#FF6B6B` and high `#FF6B00` are 7.7 apart (OKLab ×100); 15 is the floor for normal vision. | A | New ladder: every pair at least 15 apart. Ready in the tokens; Mission Control still shows the old pair. |
| 9 | A text colour fails contrast | `--hp-grey` `#5a5a6a` is 2.92:1 on the canvas and is used for text. | A | Disabled text only; content text starts at 4.5:1. |
| 10 | No light theme is possible | `#00B4FF` is 2.34:1 on white. | B | Light values chosen per token. |
| 11 | Duplicate and drifting tokens | `--hp-cyan` and `--hp-blue` hold the same value. `--hp-text-muted` is `#7a7a8a` in the requirements and `#8a8a9a` in the code. | C | One source file. |
| 12 | A second palette crept in | 141 `rgba()` literals, 113 distinct, among them a green, a blue and a red that match no token. 26 hex literals outside the token block. | B | **Done.** The count per file can only fall. |
| 13 | Scales are not scales | 241 `font-size` declarations with 20 distinct values, some with half pixels and some as small as 8.5 px. 125 `border-radius` declarations, 59 from tokens. 25 distinct gaps, 15 ad hoc `z-index` values, 19 shadows, 10 breakpoints. | B | Closed scales in `tokens.json`. The count per file can only fall (rules S1 to S7). |
| 14 | Accessibility gaps | 6 `:focus-visible` rules, 6 reduced-motion rules, no `forced-colors` rule. 30 text pictographs stand in for icons. | A | Focus ring recipe, motion tokens that zero themselves, the icon rule. |
| 15 | Fonts are specified but not shipped | The requirements call for bundled fonts; the product uses the system stack. | C | A decision; see section 5. |
| 16 | No brand governance | No design file, no token file, no prose check in CI. | B | **Done.** This system, in gate g0. |

### The website

Read on 2026-12-27.

| # | Finding | Sev. | Remedy |
|---|---|---|---|
| 17 | hookprobe.com sells v5.0.2 with five product tiers and the older protocols. The repository is HookProbe OS v0.0-26, one system. | A | The operator decides the product story, then the site is rewritten. |
| 18 | It tells visitors to run `./install.sh` after cloning. That file is no longer at the root of the repository. | A | Remove the instruction, or point to one that works. |
| 19 | It uses emoji as icons and writes `Qsecbit` and `QSECBIT` on one page. | C | Fix in the rewrite. |

## 3. Benchmark

Provenance of each row: **V** read from the primary source and confirmed by independent re-reading; **P** read from
the primary source once; **K** general practice, not checked against a source for this document.

### IBM Carbon

Source: the published packages `@carbon/colors`, `@carbon/themes`, `@carbon/type`, `@carbon/layout` and the design
system's own documentation repository.

| Aspect | What it does | Prov. |
|---|---|---|
| Ramps | Ten grades per hue. Contrast is read from the distance between grades. | P |
| Themes | Four, named after their backgrounds. Role names are identical in all of them. One action colour, Blue 60 `#0f62fe`. | P |
| Layers | In dark themes each layer is one grey grade lighter than the one beneath. | P |
| Tiers | Values, then core tokens, then component tokens. The colour package ships a W3C design-token file as its source. | P |
| Contrast | 4.5:1 for text under 24 px, 3:1 for large text and graphics, a 2 px focus ring at 3:1. | P |
| Charts | Categorical colours in a fixed order with a separate dark sequence. Sequential ramps of one hue that flip direction by theme. Two diverging palettes. | P |
| Type | Two sets: productive on a 14 px base and expressive on a 16 px base. Body 14/20, label 12/16, code 12/16 and 14/20. | P |
| Writing | Sentence case everywhere, present tense, second person, active voice, at most one exclamation mark. | P |
| Grid | An 8 px mini unit; breakpoints 320, 672, 1056, 1312, 1584; 4, 8 or 16 columns. | P |

### Atlassian

Source: the published package `@atlaskit/tokens` v20.17.0 and the design system's content guidelines.

| Aspect | What it does | Prov. |
|---|---|---|
| Type | Sizes 12, 14, 16, 20, 24, 28, 32 px. Line heights are multiples of 4. Body 14/20. Letter spacing 0. | P |
| Voice | Three fixed traits. Tone changes with the reader's situation, with more and less guidance for each trait. | P |
| Errors | Minimal and instructive: only what is needed now, then the next step. Delight is for success, never for errors. | P |
| Colour, spacing | Not obtained for this document. | none |

### Colour rules in eight published guides

Read on 2026-12-27 to check the five-colour palette against common practice. Sources: IBM Design Language and Carbon,
Deutsche Telekom Scale, Orange Boosted, the Mastercard brand centre, the Dropbox brand site, PatternFly chart
guidelines and Uber Base Web, each read on the brand's own site (**P**). Vodafone and the Red Hat brand standards were
reached only through secondary sources (**S**): Vodafone's own guide could not be opened.

| Rule most guides share | Found in | HookProbe |
|---|---|---|
| A small core, a set of neutrals, and everything else subordinate | 7 of 8 | Met: five colours and the greys. |
| The other colours never dominate, said in words. No guide gives a numeric ratio | 6 of 8 | Met since this reading: "Neutrals carry the page" in `DESIGN.md`. |
| No free tints: fixed steps or named variants only | 7 of 8 | Met: each colour is used exactly; rule T6 fails any other value. |
| Status colours are a separate set of roles | 5 of the 5 that cover interfaces | Met in roles. Different in colour: those guides add a hue for information; HookProbe gives information the text colour. |
| Colour never alone: an icon, a shape or a word goes with it | 3 of 5 | Met: principle 3 in `DESIGN.md`. |
| Contrast is recorded for each pair, not left to the designer | 3 of 5 | Met: the contract in `tokens.json`, measured by gate g0. |
| Yellow and orange get a darker value for text | 3 of 5 | Met another way: text on a light page is Jet Black, never Sunlit Clay. |
| Named colours with exact values and a rule against altering them | 8 of 8 | Met for screen values. Not met for print: no Pantone reference is defined, and none was invented. |
| Charts keep a fixed order and reserve the danger colour for failure | 2 of the 2 that cover charts | Met: three series in a fixed order; Raspberry is never a chart colour. |

Where a small palette cannot colour-code everything, these guides fall back on shape, symbol and label. Carbon reduces
severity to three levels of attention (**P**); HookProbe keeps five levels and three colours, with the glyph and the
word for the rest. For charts they use steps of one hue, a pattern on one part, and direct labels in place of a long
legend (**P**). None of them caps the number of series: the limit of three is HookProbe's own choice, taken because the
palette tells three apart and no more.

## 4. What HookProbe takes, changes and leaves

| From | Adopted | Changed for HookProbe | Left out |
|---|---|---|---|
| General practice | One hero colour used with restraint. Every semantic token exists in both themes. State colours as overlays. | Overlays are tokens (6 %, 10 %, 14 %), not computed in each stylesheet. The focus ring is 2 px with a 2 px offset. | Light weights for large headings: thin strokes blur on a black canvas. |
| IBM Carbon | Ramps named by grade. Identical role names across themes. Two type sets. A fixed categorical order. Sentence case. A token file as the source. | Grades are defined by luminance, so the distance rule holds for every pair: 5,151 pairs were checked, none fail. Carbon's own grade table has exceptions. | Four themes (two are enough). A 14-colour chart palette (three). Hundreds of component tokens (24 recipes). |
| Atlassian | Line heights on the 4 px grid. Fixed personality with tone by context. The error pattern. | Tone is a table of eight contexts, each with reader, goal, length and rules. | A separate brand portal: the repository is the portal. |

Three choices were measured rather than borrowed:

- **Severity ladder.** Every pair is at least 15 apart for normal vision in both themes, except critical and high, which
  share Raspberry by decision 16. The glyph and the word are mandatory, as they are everywhere. The measured values are
  in chapter 03.
- **Chart series.** The palette was searched for colours that are all told apart on a chart, at 15 for normal vision and 8
  with a colour-vision deficiency, and that reach 3:1 on the page. It holds three in each theme and no more, so there are
  three series (decision 16).
- **Contracts.** `tokens.json` lists the pairs that need a minimum contrast and the pairs that need a minimum distance. Gate g0
  measures all of them.

## 5. Fonts: the facts behind the decision

| Fact | Value | Prov. |
|---|---|---|
| Licence and coverage of Space Grotesk | SIL Open Font License 1.1; no reserved font name on its copyright line. Has a Latin Extended subset. Weights 300 to 700. | P |
| Licence of Inter and JetBrains Mono | SIL Open Font License 1.1. Neither declares a reserved font name in its packaged licence file. | P |
| Bundling in a device image | Allowed by the licence's own FAQ; the copyright notice and licence text must ship with the font. | P |
| Size, Latin plus Latin Extended, variable weight | Inter 130,852 bytes; JetBrains Mono 53,400 bytes. | P |
| Size, ASCII only | Inter 24,792 bytes; JetBrains Mono 12,112 bytes. | P |
| Romanian | ă, ș and ț are in the Latin Extended file only. | P |
| Features | The packaged Inter has tabular figures but no slashed zero. JetBrains Mono ligatures sit in `calt` and are switched off for data. | P |
| Budget | The device image has a size gate of 3,137,736 bytes. | P |
| Licence policy | OFL-1.1 is not on the allow-list in `tools/ci/deny.toml`. Adding it is an operator decision. | P |

Until that decision is made, the product uses the system interface stack and names JetBrains Mono first in the mono
stack, so a machine that has it shows it.

## 6. Decisions for the operator

| # | Decision | Default taken |
|---|---|---|
| 1 | Change the critical fill from `#FF6B6B` to Raspberry with white text; severity high takes the same fill (decisions 10 and 16 below). | New values in `tokens.json`. Mission Control shows them since it loads the tokens (2026-12-28). |
| 2 | Embed fonts in the device image, or stay on system stacks. | System stacks. |
| 3 | Offer the light theme inside Mission Control. | Not offered. Light is the default for documents, pages and print (decision 15 below); Mission Control stays dark and sets `data-theme="dark"` when it loads the tokens. |
| 4 | Move Mission Control to the generated tokens. | Done for its values (2026-12-28): the layout loads `brand/dist/tokens.css` and `brand/dist/legacy-bridge.css`, and Mission Control defines no value of its own. Left: the colour literals in its stylesheets and components (rule D1; `python3 tools/brand/lint.py --drift` counts them), and renaming the bridged names. |
| 5 | Keep the word AI-native in the descriptor line. | Kept, as the project guide states it. It sits close to the banned `AI-powered`. |
| 6 | Accept the brand checks in gate g0. | Wired in this branch; it changes protected paths, so it needs your review. |
| 7 | Delete the three stale concept pictures. | Not deleted. |
| 8 | Approve the mission, vision, taglines and descriptions. | Proposed in `brand/rules.json`. The existing README line stays the brand line. |
| 9 | Decide what the website sells. | Nothing changed. |
| 10 | The brand base is five fixed colours: Jet Black `#1B2B36`, Emerald Depths `#04624E`, Emerald `#7EBC89`, Sunlit Clay `#EEB868`, Raspberry `#D33F49`. Only greys may be added. Marketing headlines are set in Space Grotesk. Still open: the roles the base does not fill (information, AI, severity high, chart series), the signature gradient, the logo colours and the default theme. | Chosen by the operator on 2026-12-27. No font file is added; that is still decision 2. |
| 11 | A healthy or attention status is drawn as its fill plus its border, and the border carries the 3:1. Emerald and Sunlit Clay are recorded as a near miss for colour-blind readers (14.9 and 5.6 against 15 and 6); the pair may not get closer. | Chosen by the operator on 2026-12-27. |
| 12 | Raspberry and the orange of severity high are recorded as a near miss for normal vision (11.5 in dark, 11.1 in light, against 15); the pair may not get closer. The colour-blind floor of 6 still applies to it. | Chosen by the operator on 2026-12-27. The level glyph and the label carry the difference. |
| 13 | The open roles are filled. Information is a blue on Jet Black's hue (`#5C9BC5` dark, `#005781` light), AI a violet (`#C9AAEE`, `#472268`), severity high a rust (`#D37E00`, `#873D00`). Severity medium is Sunlit Clay, drawn with its border on a light page. Charts use the brand colours first, never Raspberry, with a teal and one ochre of their own. The severity ladder now passes at the full distance, so the near miss of decision 12 is withdrawn. | Chosen by the operator on 2026-12-27. Still open: the sequential and diverging ramps, the signature gradient, the logo colours and the default theme. |
| 14 | A link is the text colour with an underline, so green means healthy and nothing else; eyebrows use the muted text colour. The primary button on a dark page is a light fill with Jet Black text, the mirror of the light page, so it no longer matches the attention colour. | Chosen by the operator on 2026-12-27. Sunlit Clay stays the accent on brand blocks and the focus ring on dark. |
| 15 | Less is more. The light theme is the default. The gradient is retired: the QSecBit score takes its status colour. Sequential charts use the greys, diverging charts the existing blue and rust. The old cyan-era ramps are removed from the palette; one logo ink remains until the logo colours are decided. No colour was added. | Chosen by the operator on 2026-12-27. |
| 16 | The palette is strict: the five colours and the greys, and nothing else. The supporting blue, violet, rust, teal and ochre of decision 13 are withdrawn. Information and AI take the text colour and are told apart by icon and label. Severity high takes Raspberry, the same as critical; the level glyph and the label carry the difference. Charts have three series, all told apart: the text colour, a grey, and one accent (Sunlit Clay on dark, Emerald Depths on light). More series become direct labels, small multiples or "Other". Raspberry and Emerald are never chart colours. The diverging ramp is removed: diverging data uses series 1 and 3 around the grey of series 2. Shadows, the scrim and the glow use palette colours; pure black stays for shadows on a dark page, and the logo keeps its ink until the logo is decided. Rule T6 fails the gate on any colour outside the palette. | Chosen by the operator on 2026-12-27 (five colours and greys only). Which grey takes each role, the number of chart series and the two accents in charts are proposals in this change and are open to review. |
