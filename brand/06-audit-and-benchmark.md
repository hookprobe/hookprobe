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
| 14 | Accessibility gaps | 6 `:focus-visible` rules, 6 reduced-motion rules, no `forced-colors` rule. 30 text pictographs stand in for icons. | A | **Done.** Focus ring recipe, motion tokens that zero themselves, the icon rule, a high-contrast view and forced colours. |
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
guidelines and Uber Base Web, each read on the brand's own site (**P**). The Red Hat brand standards were reached only through secondary
sources (**S**). Vodafone's own guide was read two days later: see the next section.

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

### Nine more brands, and the market around us

Read on 2026-12-29, to see what the best do and where security brands look alike. We take methods, never a look.

| Brand | What was read | What is good in it | HookProbe |
|---|---|---|---|
| Vodafone | [Its guidelines of December 2017](https://www.scribd.com/document/801832967/Vodafone-2017), all 65 pages, in a copy that somebody else put online. Not the current ones | One measure, the diagonal, sets the logo, the edge and the type. A rule is a picture, with the wrong uses crossed out. A list says what changed, and old work may stay | Taken: [the layout shares](09-channels.md#lay-out-a-new-piece), the two pictures, [what changed](README.md#what-changed) |
| Palo Alto Networks | [Guidelines of July 2026](https://www.paloaltonetworks.com/content/dam/creative-assets/brand-assets/guidelines/Palo_Alto_Networks_Brand_Guidelines_July2026.pdf), 103 pages; read in part: strategy, voice, logo, colour, type, texture, photographs | One texture made from the symbol, in a fine version for large formats and a plain one for small ones | Have it: one dot grid, scaled with the piece. Left out: a colour for each product, gradients, a filter over photographs |
| Check Point | [Guidelines of February 2026](https://www.checkpoint.com/downloads/company/check-point-brand-guidelines-2024.pdf), all 42 pages | Second colours on 10 to 20 % of a layout. Products have no logos any more. No pictures from a model for now. A list of what needs no approval | Have it: one accent, parts without logos, who approves what. Ours is stricter |
| Cisco | [Guidelines for partners of its Meraki brand](https://www.cisco.com/c/dam/m/zh_cn/partner/files/2017/Partner_Brand_Guidelines_2017.pdf), 2017 and 2020, and [the rules for its logo](https://www.cisco.com/c/en/us/about/brand-center/logo-usage-guidelines.html) | A partner keeps their own look, so nobody thinks they buy from Cisco. No "best" and no "biggest". The logo is closed; partners get a mark of their own | Taken: [what others may do with our name](05-governance.md#what-others-may-do-with-our-name) |
| Microsoft | [Rules for its trademarks](https://www.microsoft.com/en-us/legal/intellectualproperty/trademarks) and [Fluent 2](https://fluent2.microsoft.design/design-principles) | Two lists: what anybody may say because it is true, and what always needs a licence. A status colour never decorates | The first is in the same table. The second we have |
| Orange | [Brand basics](https://brand.orange.com/en/brand-basics/orange-brand-basics) | One line for each topic. White for print, dark for digital | Have it: `DESIGN.md` is the short version |
| Telefónica | [Announcement of its mark, 2021](https://www.telefonica.com/es/wp-content/uploads/sites/4/2021/09/ndp-nuevaimagen-telefonica.pdf). The guidelines need a sign-in | The new mark keeps the idea of the old one: five circles that form a T | The same thought: our logo keeps its shape |
| Atos | Only the pages about its brand; the guidelines are sent on request. [The agency's account](https://royalties.fr/work/atos) | The energy, paper and ink of each part was measured | Left out: we have nothing to measure yet. Print is paused |
| Fortinet | Nothing. The copy that a partner kept is gone | - | - |

**The front pages of 18 security companies**, one picture each at 1280 by 900 pixels, looked at by one person on 2026-12-29. Eight more could not be opened. It is a
look at one day, not a study.

| What we saw | How many | What it means for us |
|---|---|---|
| A dark or black first screen | 10 of 18 | Dark is no difference. Our pages are light, and Jet Black is a block in them |
| Orange as the main colour or on the buttons | 6 of 18 | Sunlit Clay stays exactly itself. A warmer or stronger one would join them |
| AI in the main headline | 6 of the 17 that could be read | "AI-native" does not set us apart. Lead with the promise or the proof; the descriptor comes second |
| Dots as a sign | 2 of 18: the logo of Tailscale is nine dots, and Tenable shows a ball of dots | Our grid is a wide ground with one lit dot, never a small square. Rule K1 now holds its smallest size |

**What agencies advise.** Read: the accounts of Nomad for F-Secure, A LINE for Abnormal and for Rotate, Focus Lab for Doppel and for TrustedSec, Lovework for Smithy, and four
articles about security brands. Most agree on this: drop the hooded figure, the shield, the padlock and the fear; write plain words; build everything from one idea; show proof. None gives
a measured result with its method, so this is advice and not evidence. How we use it is in [Strategy](01-strategy.md#how-we-stand-apart).

### How others keep agents on brand

Read on 2026-12-28 from the companies' own pages and repositories (**P**), except where a row says otherwise. A number is theirs,
with the method they give. Nobody we found publishes a measured result for AI that enforces a brand.

| Who | What they do | HookProbe |
|---|---|---|
| [Adobe Spectrum](https://github.com/adobe/spectrum-design-data/blob/main/tools/design-data-mcp-eval/README.md) | Questions with required facts. One check needs no model: it proves that the guidance holds the answer | Taken: the questions in the [golden tests](golden-tests.md), checked by gate g0 |
| [IBM Carbon Monitor](https://github.com/carbon-design-system/Carbon-Monitor/blob/main/evals/caic/manifest.json) | Test changes with one planted fault each, and clean ones, to test the reviewer. Every rule names its source | Taken for the gate: each rule carries a wrong and a right example, and both are run |
| [NVIDIA](https://developer.nvidia.com/blog/evaluating-ai-agent-skill-performance-with-nvidia-skillevaluator/) | The same task with and without the guidance. Correctness 46 without and 87 with, on product skills; 85 % ran once per task | Taken: the drafts test in the golden tests |
| [NVIDIA](https://developer.nvidia.com/blog/building-a-generative-ai-openusd-app-for-brand-accurate-marketing-visuals/) | People approve the product image; a mask protects it and AI paints only around it. The blueprint is retired | Have it: the logo and the parts of a picture are placed by the build, never drawn by a model |
| [Sanity](https://sanity.io/engineering/design-system-evals) | Counts clean builds per design system, 30 runs each. More documentation stopped helping and became noise | Taken: a size limit on `DESIGN.md` |
| [Vercel](https://vercel.com/blog/teaching-agents-product-design-at-vercel) | Tests on screens the guide does not mention. A person turns collected evidence into a rule, an example or nothing | Taken: step 7 of [the loop](07-factory.md) |
| [Shopify](https://shopify.engineering/building-production-ready-agentic-systems) | Tuned a model that judges against people's labels: agreement (kappa) from 0.02 to 0.61, people among themselves 0.69. Not brand work | Not yet: it needs a record of reviews to compare with |
| [IBM marketing](https://www.ibm.com/case-studies/ibm-creative-assistant) | An assistant with the brand guidelines drafts client stories; writers and editors check them. 10 days became about 5, by IBM's estimate | Have it: a person reviews every change |
| [CircleCI](https://github.com/CircleCI-Public/evals-orb/wiki/FAQ) | A failed model evaluation does not stop the pipeline, because the results vary | Have it: only checks with one right answer stop a merge |
| [Circle](https://circle.com/en/pressroom), the payments company | A brand kit and a use policy for people. We found nothing about AI or automatic checks | Nothing to take |

What published studies say, each read at its source. All are preprints, and none tests a brand guide.

| Finding | Source | What we do about it |
|---|---|---|
| The best model agreed with people on 70 % of pairs of web designs; people agreed with each other on 85 % | [WebDevJudge](https://arxiv.org/html/2510.18560) | No model's score passes or fails work |
| Twenty professional designers, 12,000 comparisons: they agreed little beyond chance (alpha 0.248) | [DesignPref](https://arxiv.org/html/2511.20513v1) | One person decides matters of taste |
| About one in four design reasons that a tool stated did not fully appear in its result | [Design Theater](https://arxiv.org/html/2607.22928v2) | The reviewer judges the change, not the author's account of it |
| Context files written by a model raised cost by 20 to 23 % and did not raise success | [Evaluating AGENTS.md](https://arxiv.org/html/2602.11988v3) | `DESIGN.md` is written by people, kept short, and tested |

Left out on purpose: a server for the design system (a file does the job), a search index over the brand, a brand score, a
second model as a gate, and a check that fails when a count has fallen below its allowance. That last one would fail every run
that pays debt down, because no run can lower the allowance.

## 4. What HookProbe takes, changes and leaves

| From | Adopted | Changed for HookProbe | Left out |
|---|---|---|---|
| The brands read on 2026-12-29 | One measure for every layout. Rules as pictures. A list of what changed. | The shares come from our own approved pieces, not from theirs. Words stand beside a picture, never on it. | A colour or a logo for each product, gradients, photo filters, a broad second palette. |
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
| 1 | Change the critical fill from `#FF6B6B` to Raspberry with white text; severity high takes the same fill (decisions 10 and 16 below). | New values in `tokens.json`. Mission Control shows them since it loads the tokens (2026-12-28). **Approved by the operator 2026-12-28.** |
| 2 | Embed fonts in the device image, or stay on system stacks. | System stacks stay: two fonts would add 184 kB to the image for no new information. **Approved by the operator 2026-12-28.** |
| 3 | Offer the light theme inside Mission Control. | Not offered. Light is the default for documents, pages and print (decision 15 below); Mission Control stays dark and sets `data-theme="dark"` when it loads the tokens. Recommended (2026-12-28): offer it. Rule C3 now holds text in both themes; when the five hand-written colours of the sample banner and the filter chip are gone, every text that must be read passes in light too. Built (2026-12-28): the account menu offers system, light and dark, kept in that browser; dark stays the default. **Approved by the operator 2026-12-28.** |
| 4 | Move Mission Control to the generated tokens. | Done for its values (2026-12-28): the layout loads `brand/dist/tokens.css` and `brand/dist/legacy-bridge.css`, and Mission Control defines no value of its own. Left: the colour literals in its stylesheets and components (rule D1; `python3 tools/brand/lint.py --drift` counts them), and renaming the bridged names. |
| 5 | Keep the word AI-native in the descriptor line. | Kept, as the project guide states it. It sits close to the banned `AI-powered`. "The security operating system you own." was recommended on 2026-12-28; the operator approved the lines as they are, so it stays. |
| 6 | Accept the brand checks in gate g0. | In force on `main`. |
| 7 | Delete the three stale concept pictures. | Deleted on 2026-12-28. |
| 8 | Approve the mission, vision, taglines and descriptions. | **Approved by the operator 2026-12-28.** They are in `brand/rules.json`, sharpened on 2026-12-28: a shorter mission and vision, the promise says what the reader gets, and the system line is dropped because it is a goal and not a fact. The brand line stays, in one spelling. |
| 9 | Decide what the website sells. | Nothing changed. |
| 10 | The brand base is five fixed colours: Jet Black `#1B2B36`, Emerald Depths `#04624E`, Emerald `#7EBC89`, Sunlit Clay `#EEB868`, Raspberry `#D33F49`. Only greys may be added. Marketing headlines are set in Space Grotesk. Still open: the roles the base does not fill (information, AI, severity high, chart series), the signature gradient, the logo colours and the default theme. | Chosen by the operator on 2026-12-27. No font file is added; that is still decision 2. |
| 11 | A healthy or attention status is drawn as its fill plus its border, and the border carries the 3:1. Emerald and Sunlit Clay are recorded as a near miss for colour-blind readers (14.9 and 5.6 against 15 and 6); the pair may not get closer. | Chosen by the operator on 2026-12-27. |
| 12 | Raspberry and the orange of severity high are recorded as a near miss for normal vision (11.5 in dark, 11.1 in light, against 15); the pair may not get closer. The colour-blind floor of 6 still applies to it. | Chosen by the operator on 2026-12-27. The level glyph and the label carry the difference. |
| 13 | The open roles are filled. Information is a blue on Jet Black's hue (`#5C9BC5` dark, `#005781` light), AI a violet (`#C9AAEE`, `#472268`), severity high a rust (`#D37E00`, `#873D00`). Severity medium is Sunlit Clay, drawn with its border on a light page. Charts use the brand colours first, never Raspberry, with a teal and one ochre of their own. The severity ladder now passes at the full distance, so the near miss of decision 12 is withdrawn. | Chosen by the operator on 2026-12-27. Still open: the sequential and diverging ramps, the signature gradient, the logo colours and the default theme. |
| 14 | A link is the text colour with an underline, so green means healthy and nothing else; eyebrows use the muted text colour. The primary button on a dark page is a light fill with Jet Black text, the mirror of the light page, so it no longer matches the attention colour. | Chosen by the operator on 2026-12-27. Sunlit Clay stays the accent on brand blocks and the focus ring on dark. |
| 15 | Less is more. The light theme is the default. The gradient is retired: the QSecBit score takes its status colour. Sequential charts use the greys, diverging charts the existing blue and rust. The old cyan-era ramps are removed from the palette; one logo ink remains until the logo colours are decided. No colour was added. | Chosen by the operator on 2026-12-27. |
| 16 | The palette is strict: the five colours and the greys, and nothing else. The supporting blue, violet, rust, teal and ochre of decision 13 are withdrawn. Information and AI take the text colour and are told apart by icon and label. Severity high takes Raspberry, the same as critical; the level glyph and the label carry the difference. Charts have three series, all told apart: the text colour, a grey, and one accent (Sunlit Clay on dark, Emerald Depths on light). More series become direct labels, small multiples or "Other". Raspberry and Emerald are never chart colours. The diverging ramp is removed: diverging data uses series 1 and 3 around the grey of series 2. Shadows, the scrim and the glow use palette colours; pure black stays for shadows on a dark page, and the logo keeps its ink until the logo is decided. Rule T6 fails the gate on any colour outside the palette. | Chosen by the operator on 2026-12-27 (five colours and greys only). Which grey takes each role, the number of chart series and the two accents in charts followed. **Approved by the operator 2026-12-28.** |
| 17 | The signature: a Jet Black block, the white logo and one Sunlit Clay mark, on covers, cards, slides and print, never in Mission Control. A state table gives each state one word and one colour; "blocked" is grey, because the work is done. | **Approved by the operator 2026-12-28.** The dark social card uses it, and Mission Control draws a blocked verdict in grey. |
| 18 | Inks for print: black ink alone for text, lines and shades, and the five colours. They replace the CMYK columns, which came from a plain formula. | **Approved by the operator 2026-12-28.** Converted with a generic profile: no printer has proofed them, so a proof comes before any print run. |
| 19 | The home score: a ring of 128 px (96 px on a phone) beside the sentence, in place of 200 and 160 px, and what waits for the operator before the two cards. | Built. **Approved by the operator 2026-12-28.** |
| 20 | The logo ink and the browser icon take Jet Black `#1B2B36` in place of `#0A0A0F` and `#0D1221`. | Chosen by the operator on 2026-12-28: the shapes and the letters stay, the colour changes. |
| 21 | What others may do with our name and our logo: name us in a true sentence, and ask for everything else. | **Approved by the operator 2026-12-29.** The table is in [Governance](05-governance.md#what-others-may-do-with-our-name). |
| 22 | Six facts about products our pages compare HookProbe with. | **Approved by the operator 2026-12-29**, as claims with a link and a day. Each is read again every 30 days. |

**Still the operator's, because nothing in the repository can answer it:**

- What the website sells, and the prices (decision 9).
- Which other pages under our name are ours, and which to close ([channels](09-channels.md)).
- A sound for films, and the rules of weight: proposed in [Motion](10-motion.md), with a first film to judge them by. The nine movements are approved since 2026-12-30. A voice: none, until it is decided whose.
- A print reference such as Pantone for the five colours, when something is printed.
- A label set in capitals that holds a name such as heqk or QSecBit. Proposed: the name keeps its spelling, as in the pictures.
