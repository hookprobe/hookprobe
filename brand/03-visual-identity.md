<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Visual identity

Every table here is generated from `tokens.json`. To change a value, change it there.

## Logo

<!-- BEGIN GENERATED:logos -->
| File | Use | Minimum width |
|---|---|---|
| `brand/logo/hookprobe-logo-white.svg` | Dark backgrounds | 120px |
| `brand/logo/hookprobe-logo-ink.svg` | Light backgrounds and print | 120px |
| `brand/logo/hookprobe-emblem-white.svg` | Dark backgrounds, where the name is already present | 20px |
| `brand/logo/hookprobe-emblem-ink.svg` | Light backgrounds, where the name is already present | 20px |
| `brand/logo/hookprobe-app-tile.svg` | App icon, avatar, and any size below the emblem minimum | 16px |
<!-- END GENERATED:logos -->

- **Clear space:** the height of the "H" on every side. For the emblem alone, a quarter of its width.
- **Print minimum:** 30 mm for the logo, 6 mm for the emblem.
- **Place it** top left, or centred on a cover. Once per view.
- **Never** recolour it, stretch it, rotate it, outline it, add a glow or gradient, set it on a busy picture, retype the
  letters in a font, or use the emblem as a bullet or pattern.

The files are cut to the original artwork. The older `assets/hookprobe-logo.svg` is the source and should not be placed
directly: about two thirds of its artwork falls outside its frame, and it is white only.

## Colour

![The colour ramps](dist/palette.svg)

![Both themes](dist/themes.svg)

### Brand palette

These five are the brand base, fixed by the operator. Use each one exactly, never a lighter or darker version; greys are the only additions.

<!-- BEGIN GENERATED:brand-palette -->
| Name | HEX | RGB | CMYK (unproofed) | On Jet Black | On white | Use |
|---|---|---|---|---|---|---|
| **Jet Black** | `#1B2B36` | 27 43 54 | 50 20 0 79 | 1.00:1 | 14.52:1 | The brand block; text and the main action on light. |
| **Emerald Depths** | `#04624E` | 4 98 78 | 96 0 20 62 | 1.98:1 | 7.33:1 | The text and the edge of a healthy status on light. Never a status fill beside Raspberry. |
| **Emerald** | `#7EBC89` | 126 188 137 | 33 0 27 26 | 6.53:1 | 2.22:1 | Healthy, and nothing else. |
| **Sunlit Clay** | `#EEB868` | 238 184 104 | 0 23 56 7 | 8.08:1 | 1.79:1 | The accent on Jet Black and on dark; attention. Never text on light. |
| **Raspberry** | `#D33F49` | 211 63 73 | 0 70 65 17 | 3.16:1 | 4.58:1 | Critical, as a fill with white text. |
<!-- END GENERATED:brand-palette -->

### Roles

<!-- BEGIN GENERATED:semantic -->
| Token | Dark | Light | Use |
|---|---|---|---|
| `--hp-color-surface-sunken` | neutral 94 `#1A1A1A` | neutral 6 `#EBEBEB` | Wells, code blocks, the area behind the canvas. |
| `--hp-color-surface-canvas` | neutral 92 `#202020` | neutral 3 `#F3F3F3` | The page. |
| `--hp-color-surface-raised` | neutral 87 `#2C2C2C` | white `#FFFFFF` | Cards, panels, table bodies. |
| `--hp-color-surface-overlay` | neutral 87 `#2C2C2C` | white `#FFFFFF` | Menus, popovers, dialogs, toasts. |
| `--hp-color-surface-brand` | signal jet-black `#1B2B36` | signal jet-black `#1B2B36` | The brand block: covers, heroes, dividers, the product rail. Jet Black in both themes; on the dark page it is held by its border. Never a status background. |
| `--hp-color-surface-inverse` | neutral 3 `#F3F3F3` | signal jet-black `#1B2B36` | Tooltips and inverted chips. |
| `--hp-color-surface-scrim` | custom at 72% `rgb(13 13 13 / 0.72)` | signal jet-black at 48% `rgb(27 43 54 / 0.48)` | Backdrop behind a dialog. |
| `--hp-color-surface-glass` | neutral 92 at 70% `rgb(32 32 32 / 0.7)` | white at 80% `rgb(255 255 255 / 0.8)` | Translucent sticky bars. Pair with a 12px backdrop blur. |
| `--hp-color-state-hover` | white at 6% `rgb(255 255 255 / 0.06)` | signal jet-black at 5% `rgb(27 43 54 / 0.05)` | Pointer over an interactive surface. |
| `--hp-color-state-pressed` | white at 10% `rgb(255 255 255 / 0.1)` | signal jet-black at 9% `rgb(27 43 54 / 0.09)` | Interactive surface while pressed. |
| `--hp-color-state-selected` | grey 14 at 14% `rgb(202 210 216 / 0.14)` | signal jet-black at 10% `rgb(27 43 54 / 0.1)` | Selected row, active navigation item. |
| `--hp-color-text-strong` | white `#FFFFFF` | signal jet-black `#1B2B36` | Marketing headlines and KPI values. |
| `--hp-color-text-primary` | neutral 3 `#F3F3F3` | signal jet-black `#1B2B36` | Default body text and titles. |
| `--hp-color-text-secondary` | grey 14 `#CAD2D8` | grey 72 `#444A4F` | Supporting text, table metadata. |
| `--hp-color-text-muted` | grey 30 `#9EA6AB` | grey 60 `#5B6267` | Labels, captions, placeholders. Still passes 4.5:1. |
| `--hp-color-text-disabled` | grey 46 `#787F85` | grey 46 `#787F85` | Disabled text only. Exempt from contrast; never use it for content. |
| `--hp-color-text-inverse` | signal jet-black `#1B2B36` | white `#FFFFFF` | Text on the inverse surface. |
| `--hp-color-text-on-brand` | white `#FFFFFF` | white `#FFFFFF` | Text on a brand block. |
| `--hp-color-text-on-brand-secondary` | grey 14 `#CAD2D8` | grey 14 `#CAD2D8` | Supporting text on a brand block. |
| `--hp-color-text-link` | neutral 3 `#F3F3F3` | signal jet-black `#1B2B36` | Links. The text colour, always underlined: the underline is what marks a link, never a colour. |
| `--hp-color-text-link-hover` | white `#FFFFFF` | signal jet-black `#1B2B36` | Link under the pointer. The underline thickens. |
| `--hp-color-border-subtle` | white at 7% `rgb(255 255 255 / 0.07)` | grey 8 `#DDE5EB` | Hairline between rows and around quiet cards. |
| `--hp-color-border-default` | grey 72 `#444A4F` | grey 14 `#CAD2D8` | Card and panel outlines, dividers. |
| `--hp-color-border-control` | grey 46 `#787F85` | grey 46 `#787F85` | Boundary of inputs, checkboxes and other controls. Passes 3:1. |
| `--hp-color-border-strong` | grey 14 `#CAD2D8` | grey 60 `#5B6267` | Emphasised outline, table header rule. |
| `--hp-color-border-focus` | signal sunlit-clay `#EEB868` | signal jet-black `#1B2B36` | Focus ring: 2px, offset 2px, on every interactive element. |
| `--hp-color-border-accent` | signal sunlit-clay at 18% `rgb(238 184 104 / 0.18)` | signal jet-black at 30% `rgb(27 43 54 / 0.3)` | Tinted outline of a highlighted card. |
| `--hp-color-brand-primary` | neutral 3 `#F3F3F3` | signal jet-black `#1B2B36` | The one primary action per view; active indicators. A light fill, the mirror of Jet Black on the light page. |
| `--hp-color-brand-primary-hover` | white `#FFFFFF` | grey 72 `#444A4F` | Primary action under the pointer. |
| `--hp-color-brand-primary-pressed` | grey 14 `#CAD2D8` | grey 60 `#5B6267` | Primary action while pressed. |
| `--hp-color-brand-on-primary` | signal jet-black `#1B2B36` | white `#FFFFFF` | Text and icons on the primary fill. |
| `--hp-color-brand-accent` | signal sunlit-clay `#EEB868` | signal sunlit-clay `#EEB868` | The accent: the one thing to act on or notice on a brand block. |
| `--hp-color-brand-on-accent` | signal jet-black `#1B2B36` | signal jet-black `#1B2B36` | Text on the accent fill. |
| `--hp-color-status-ok` | signal emerald `#7EBC89` | signal emerald `#7EBC89` | Healthy, protected, passed. |
| `--hp-color-status-ok-fg` | signal emerald `#7EBC89` | signal emerald-depths `#04624E` | Text and icons for ok. Passes 4.5:1 on every surface and on ok-subtle. |
| `--hp-color-status-ok-subtle` | neutral 87 `#2C2C2C` | grey 8 `#DDE5EB` | Tinted background for a ok banner or chip. |
| `--hp-color-status-ok-border` | signal emerald `#7EBC89` | signal emerald-depths `#04624E` | Outline of a ok banner or chip. |
| `--hp-color-status-on-ok` | signal jet-black `#1B2B36` | signal jet-black `#1B2B36` | Text on the ok fill. |
| `--hp-color-status-info` | steel 36 `#5C9BC5` | steel 68 `#005781` | Neutral information. |
| `--hp-color-status-info-fg` | steel 36 `#5C9BC5` | steel 68 `#005781` | Text and icons for info. Passes 4.5:1 on every surface and on info-subtle. |
| `--hp-color-status-info-subtle` | neutral 87 `#2C2C2C` | grey 8 `#DDE5EB` | Tinted background for a info banner or chip. |
| `--hp-color-status-info-border` | steel 36 `#5C9BC5` | steel 68 `#005781` | Outline of a info banner or chip. |
| `--hp-color-status-on-info` | signal jet-black `#1B2B36` | white `#FFFFFF` | Text on the info fill. |
| `--hp-color-status-attention` | signal sunlit-clay `#EEB868` | signal sunlit-clay `#EEB868` | Needs attention; degraded; warning. |
| `--hp-color-status-attention-fg` | signal sunlit-clay `#EEB868` | signal jet-black `#1B2B36` | Text and icons for attention. Passes 4.5:1 on every surface and on attention-subtle. |
| `--hp-color-status-attention-subtle` | neutral 87 `#2C2C2C` | grey 8 `#DDE5EB` | Tinted background for a attention banner or chip. |
| `--hp-color-status-attention-border` | signal sunlit-clay `#EEB868` | grey 46 `#787F85` | Outline of a attention banner or chip. |
| `--hp-color-status-on-attention` | signal jet-black `#1B2B36` | signal jet-black `#1B2B36` | Text on the attention fill. |
| `--hp-color-status-critical` | signal raspberry `#D33F49` | signal raspberry `#D33F49` | Critical; failed; destructive. |
| `--hp-color-status-critical-fg` | neutral 3 `#F3F3F3` | signal jet-black `#1B2B36` | Text and icons for critical. Passes 4.5:1 on every surface and on critical-subtle. |
| `--hp-color-status-critical-subtle` | neutral 87 `#2C2C2C` | white `#FFFFFF` | Tinted background for a critical banner or chip. |
| `--hp-color-status-critical-border` | signal raspberry `#D33F49` | signal raspberry `#D33F49` | Outline of a critical banner or chip. |
| `--hp-color-status-on-critical` | white `#FFFFFF` | white `#FFFFFF` | Text on the critical fill. |
| `--hp-color-status-ai` | heather 23 `#C9AAEE` | heather 83 `#472268` | Produced or proposed by a model. |
| `--hp-color-status-ai-fg` | heather 23 `#C9AAEE` | heather 83 `#472268` | Text and icons for ai. Passes 4.5:1 on every surface and on ai-subtle. |
| `--hp-color-status-ai-subtle` | neutral 87 `#2C2C2C` | grey 8 `#DDE5EB` | Tinted background for a ai banner or chip. |
| `--hp-color-status-ai-border` | heather 23 `#C9AAEE` | heather 83 `#472268` | Outline of a ai banner or chip. |
| `--hp-color-status-on-ai` | signal jet-black `#1B2B36` | white `#FFFFFF` | Text on the ai fill. |
| `--hp-color-status-inactive` | grey 8 `#DDE5EB` | grey 50 `#6F767C` | Off, paused, unknown. |
| `--hp-color-status-inactive-fg` | grey 14 `#CAD2D8` | grey 60 `#5B6267` | Text and icons for inactive. Passes 4.5:1 on every surface and on inactive-subtle. |
| `--hp-color-status-inactive-subtle` | neutral 87 `#2C2C2C` | grey 8 `#DDE5EB` | Tinted background for a inactive banner or chip. |
| `--hp-color-status-inactive-border` | grey 72 `#444A4F` | grey 14 `#CAD2D8` | Outline of a inactive banner or chip. |
| `--hp-color-status-on-inactive` | signal jet-black `#1B2B36` | white `#FFFFFF` | Text on the inactive fill. |
| `--hp-color-severity-critical` | signal raspberry `#D33F49` | signal raspberry `#D33F49` | Critical severity fill. |
| `--hp-color-severity-high` | rust 37 `#D37E00` | rust 67 `#873D00` | High severity fill. |
| `--hp-color-severity-medium` | signal sunlit-clay `#EEB868` | signal sunlit-clay `#EEB868` | Medium severity fill. |
| `--hp-color-severity-medium-border` | signal sunlit-clay `#EEB868` | grey 46 `#787F85` | Outline of the medium fill. On a light page the fill is too pale to be seen as a shape, so the border carries it. |
| `--hp-color-severity-low` | grey 30 `#9EA6AB` | signal jet-black `#1B2B36` | Low severity fill. |
| `--hp-color-severity-info` | grey 50 `#6F767C` | grey 50 `#6F767C` | Info severity fill. |
| `--hp-color-severity-on-critical` | white `#FFFFFF` | white `#FFFFFF` | Text on the critical fill. |
| `--hp-color-severity-on-high` | signal jet-black `#1B2B36` | white `#FFFFFF` | Text on the high fill. |
| `--hp-color-severity-on-medium` | signal jet-black `#1B2B36` | signal jet-black `#1B2B36` | Text on the medium fill. |
| `--hp-color-severity-on-low` | signal jet-black `#1B2B36` | white `#FFFFFF` | Text on the low fill. |
| `--hp-color-severity-on-info` | white `#FFFFFF` | white `#FFFFFF` | Text on the info fill. |
| `--hp-color-data-series-1` | steel 36 `#5C9BC5` | steel 68 `#005781` | Categorical series 1 (blue). |
| `--hp-color-data-series-2` | signal sunlit-clay `#EEB868` | ochre 43 `#AC7C2E` | Categorical series 2 (Sunlit Clay). |
| `--hp-color-data-series-3` | rust 37 `#D37E00` | rust 67 `#873D00` | Categorical series 3 (rust). |
| `--hp-color-data-series-4` | heather 23 `#C9AAEE` | heather 83 `#472268` | Categorical series 4 (violet). |
| `--hp-color-data-series-5` | lagoon 44 `#2B9095` | lagoon 63 `#006569` | Categorical series 5 (teal). |
| `--hp-color-data-series-6` | grey 14 `#CAD2D8` | signal jet-black `#1B2B36` | Categorical series 6 (grey). |
| `--hp-color-data-series-7` | signal emerald `#7EBC89` | signal emerald-depths `#04624E` | Categorical series 7 (Emerald). |
| `--hp-color-data-series-8` | white `#FFFFFF` | grey 46 `#787F85` | Categorical series 8 (white). |
| `--hp-color-data-sequential-1` | grey 72 `#444A4F` | grey 14 `#CAD2D8` | Sequential step 1 of 5, low to high. The greys; more is lighter. |
| `--hp-color-data-sequential-2` | grey 60 `#5B6267` | grey 30 `#9EA6AB` | Sequential step 2 of 5, low to high. The greys; more is lighter. |
| `--hp-color-data-sequential-3` | grey 46 `#787F85` | grey 46 `#787F85` | Sequential step 3 of 5, low to high. The greys; more is lighter. |
| `--hp-color-data-sequential-4` | grey 30 `#9EA6AB` | grey 60 `#5B6267` | Sequential step 4 of 5, low to high. The greys; more is lighter. |
| `--hp-color-data-sequential-5` | grey 14 `#CAD2D8` | signal jet-black `#1B2B36` | Sequential step 5 of 5, low to high. The greys; more is lighter. |
| `--hp-color-data-diverging-1` | steel 36 `#5C9BC5` | steel 68 `#005781` | Diverging step 1 of 5: strongly below the baseline. |
| `--hp-color-data-diverging-2` | steel 68 `#005781` | steel 36 `#5C9BC5` | Diverging step 2 of 5: below the baseline. |
| `--hp-color-data-diverging-3` | grey 60 `#5B6267` | grey 14 `#CAD2D8` | Diverging step 3 of 5: neutral midpoint the baseline. |
| `--hp-color-data-diverging-4` | rust 67 `#873D00` | rust 37 `#D37E00` | Diverging step 4 of 5: above the baseline. |
| `--hp-color-data-diverging-5` | rust 37 `#D37E00` | rust 67 `#873D00` | Diverging step 5 of 5: strongly above the baseline. |
| `--hp-color-data-grid` | white at 8% `rgb(255 255 255 / 0.08)` | signal jet-black at 8% `rgb(27 43 54 / 0.08)` | Grid lines. Recessive by design. |
| `--hp-color-data-axis` | grey 46 `#787F85` | grey 60 `#5B6267` | Axis lines and ticks. |
<!-- END GENERATED:semantic -->

### Status

<!-- BEGIN GENERATED:status -->
| Status | Means | Dark: fill, text, subtle, border | Light: fill, text, subtle, border |
|---|---|---|---|
| **ok** | Healthy, protected, passed. | `#7EBC89` `#7EBC89` `#2C2C2C` `#7EBC89` | `#7EBC89` `#04624E` `#DDE5EB` `#04624E` |
| **info** | Neutral information. | `#5C9BC5` `#5C9BC5` `#2C2C2C` `#5C9BC5` | `#005781` `#005781` `#DDE5EB` `#005781` |
| **attention** | Needs attention; degraded; warning. | `#EEB868` `#EEB868` `#2C2C2C` `#EEB868` | `#EEB868` `#1B2B36` `#DDE5EB` `#787F85` |
| **critical** | Critical; failed; destructive. | `#D33F49` `#F3F3F3` `#2C2C2C` `#D33F49` | `#D33F49` `#1B2B36` `#FFFFFF` `#D33F49` |
| **ai** | Produced or proposed by a model. | `#C9AAEE` `#C9AAEE` `#2C2C2C` `#C9AAEE` | `#472268` `#472268` `#DDE5EB` `#472268` |
| **inactive** | Off, paused, unknown. | `#DDE5EB` `#CAD2D8` `#2C2C2C` `#444A4F` | `#6F767C` `#5B6267` `#DDE5EB` `#CAD2D8` |
<!-- END GENERATED:status -->

### Severity

<!-- BEGIN GENERATED:severity -->
| Severity | Level glyph | Dark fill | Light fill | Text on fill (dark / light) |
|---|---|---|---|---|
| Critical | 4 bars | `#D33F49` (signal raspberry) | `#D33F49` (signal raspberry) | `#FFFFFF` / `#FFFFFF` |
| High | 3 bars | `#D37E00` (rust 37) | `#873D00` (rust 67) | `#1B2B36` / `#FFFFFF` |
| Medium | 2 bars | `#EEB868` (signal sunlit-clay) | `#EEB868` (signal sunlit-clay) | `#1B2B36` / `#1B2B36` |
| Low | 1 bar | `#9EA6AB` (grey 30) | `#1B2B36` (signal jet-black) | `#1B2B36` / `#FFFFFF` |
| Info | 0 bars (outline) | `#6F767C` (grey 50) | `#6F767C` (grey 50) | `#FFFFFF` / `#FFFFFF` |

| Theme | Smallest distance, normal vision | Smallest distance, colour-vision deficiency |
|---|---|---|
| dark | 15.2 (high / medium) | 8.8 (critical / info) |
| light | 16.8 (critical / high) | 8.8 (critical / info) |
<!-- END GENERATED:severity -->

### Ramps

Grades follow one rule: two colours 50 grades apart always reach 4.5:1, and 40 apart reach 3:1.

CMYK values are calculated and have not been proofed. Neon colours lose brightness in print, so ask the printer for a proof.

<!-- BEGIN GENERATED:palette -->
| Family | Grade | HEX | RGB | HSL | CMYK (unproofed) | On white | On HookProbe Black |
|---|---|---|---|---|---|---|---|
| white | 0 | `#FFFFFF` | 255 255 255 | 0 0% 100% | 0 0 0 0 | 1.00:1 | 19.75:1 |
| ink | 98 | `#0A0A0F` | 10 10 15 | 240 20% 5% | 33 33 0 94 | 19.75:1 | 1.00:1 |
| grey | 8 | `#DDE5EB` | 221 229 235 | 206 26% 89% | 6 3 0 8 | 1.27:1 | 15.50:1 |
| grey | 14 | `#CAD2D8` | 202 210 216 | 206 15% 82% | 6 3 0 15 | 1.53:1 | 12.90:1 |
| grey | 30 | `#9EA6AB` | 158 166 171 | 203 7% 65% | 8 3 0 33 | 2.47:1 | 7.99:1 |
| grey | 46 | `#787F85` | 120 127 133 | 208 5% 50% | 10 5 0 48 | 4.05:1 | 4.86:1 |
| grey | 50 | `#6F767C` | 111 118 124 | 208 6% 46% | 10 5 0 51 | 4.60:1 | 4.28:1 |
| grey | 60 | `#5B6267` | 91 98 103 | 205 6% 38% | 12 5 0 60 | 6.19:1 | 3.18:1 |
| grey | 72 | `#444A4F` | 68 74 79 | 207 7% 29% | 14 6 0 69 | 8.98:1 | 2.19:1 |
| steel | 36 | `#5C9BC5` | 92 155 197 | 204 48% 57% | 53 21 0 23 | 3.02:1 | 6.53:1 |
| steel | 68 | `#005781` | 0 87 129 | 200 100% 25% | 100 33 0 49 | 7.83:1 | 2.52:1 |
| heather | 23 | `#C9AAEE` | 201 170 238 | 267 67% 80% | 16 29 0 7 | 2.00:1 | 9.84:1 |
| heather | 83 | `#472268` | 71 34 104 | 272 51% 27% | 32 67 0 59 | 12.37:1 | 1.59:1 |
| rust | 37 | `#D37E00` | 211 126 0 | 36 100% 41% | 0 40 100 17 | 3.10:1 | 6.35:1 |
| rust | 67 | `#873D00` | 135 61 0 | 27 100% 26% | 0 55 100 47 | 7.78:1 | 2.53:1 |
| lagoon | 44 | `#2B9095` | 43 144 149 | 183 55% 38% | 71 3 0 42 | 3.80:1 | 5.19:1 |
| lagoon | 63 | `#006569` | 0 101 105 | 182 100% 21% | 100 4 0 59 | 6.85:1 | 2.88:1 |
| ochre | 43 | `#AC7C2E` | 172 124 46 | 37 58% 43% | 0 28 73 33 | 3.69:1 | 5.33:1 |
| neutral | 3 | `#F3F3F3` | 243 243 243 | 0 0% 95% | 0 0 0 5 | 1.10:1 | 17.80:1 |
| neutral | 6 | `#EBEBEB` | 235 235 235 | 0 0% 92% | 0 0 0 8 | 1.19:1 | 16.56:1 |
| neutral | 87 | `#2C2C2C` | 44 44 44 | 0 0% 17% | 0 0 0 83 | 13.96:1 | 1.41:1 |
| neutral | 92 | `#202020` | 32 32 32 | 0 0% 13% | 0 0 0 87 | 16.29:1 | 1.21:1 |
| neutral | 94 | `#1A1A1A` | 26 26 26 | 0 0% 10% | 0 0 0 90 | 17.40:1 | 1.13:1 |
<!-- END GENERATED:palette -->

### Contrast: text on surfaces

Dark theme:

<!-- BEGIN GENERATED:contrast-dark -->
| Token | Value | On sunken `#1A1A1A` | On canvas `#202020` | On raised `#2C2C2C` | On overlay `#2C2C2C` |
|---|---|---|---|---|---|
| `text.strong` | `#FFFFFF` | 17.40:1 AAA | 16.29:1 AAA | 13.96:1 AAA | 13.96:1 AAA |
| `text.primary` | `#F3F3F3` | 15.68:1 AAA | 14.68:1 AAA | 12.58:1 AAA | 12.58:1 AAA |
| `text.secondary` | `#CAD2D8` | 11.37:1 AAA | 10.64:1 AAA | 9.12:1 AAA | 9.12:1 AAA |
| `text.muted` | `#9EA6AB` | 7.04:1 AAA | 6.59:1 AA | 5.65:1 AA | 5.65:1 AA |
| `text.link` | `#F3F3F3` | 15.68:1 AAA | 14.68:1 AAA | 12.58:1 AAA | 12.58:1 AAA |
| `status.ok-fg` | `#7EBC89` | 7.82:1 AAA | 7.32:1 AAA | 6.27:1 AA | 6.27:1 AA |
| `status.info-fg` | `#5C9BC5` | 5.75:1 AA | 5.39:1 AA | 4.62:1 AA | 4.62:1 AA |
| `status.attention-fg` | `#EEB868` | 9.68:1 AAA | 9.07:1 AAA | 7.77:1 AAA | 7.77:1 AAA |
| `status.critical-fg` | `#F3F3F3` | 15.68:1 AAA | 14.68:1 AAA | 12.58:1 AAA | 12.58:1 AAA |
| `status.ai-fg` | `#C9AAEE` | 8.67:1 AAA | 8.12:1 AAA | 6.96:1 AA | 6.96:1 AA |
| `status.inactive-fg` | `#CAD2D8` | 11.37:1 AAA | 10.64:1 AAA | 9.12:1 AAA | 9.12:1 AAA |
<!-- END GENERATED:contrast-dark -->

Light theme:

<!-- BEGIN GENERATED:contrast-light -->
| Token | Value | On sunken `#EBEBEB` | On canvas `#F3F3F3` | On raised `#FFFFFF` | On overlay `#FFFFFF` |
|---|---|---|---|---|---|
| `text.strong` | `#1B2B36` | 12.18:1 AAA | 13.09:1 AAA | 14.52:1 AAA | 14.52:1 AAA |
| `text.primary` | `#1B2B36` | 12.18:1 AAA | 13.09:1 AAA | 14.52:1 AAA | 14.52:1 AAA |
| `text.secondary` | `#444A4F` | 7.53:1 AAA | 8.09:1 AAA | 8.98:1 AAA | 8.98:1 AAA |
| `text.muted` | `#5B6267` | 5.19:1 AA | 5.58:1 AA | 6.19:1 AA | 6.19:1 AA |
| `text.link` | `#1B2B36` | 12.18:1 AAA | 13.09:1 AAA | 14.52:1 AAA | 14.52:1 AAA |
| `status.ok-fg` | `#04624E` | 6.15:1 AA | 6.61:1 AA | 7.33:1 AAA | 7.33:1 AAA |
| `status.info-fg` | `#005781` | 6.57:1 AA | 7.06:1 AAA | 7.83:1 AAA | 7.83:1 AAA |
| `status.attention-fg` | `#1B2B36` | 12.18:1 AAA | 13.09:1 AAA | 14.52:1 AAA | 14.52:1 AAA |
| `status.critical-fg` | `#1B2B36` | 12.18:1 AAA | 13.09:1 AAA | 14.52:1 AAA | 14.52:1 AAA |
| `status.ai-fg` | `#472268` | 10.38:1 AAA | 11.15:1 AAA | 12.37:1 AAA | 12.37:1 AAA |
| `status.inactive-fg` | `#5B6267` | 5.19:1 AA | 5.58:1 AA | 6.19:1 AA | 6.19:1 AA |
<!-- END GENERATED:contrast-light -->

### Contrast: fills on surfaces

Dark theme:

<!-- BEGIN GENERATED:fill-dark -->
| Token | Value | On sunken `#1A1A1A` | On canvas `#202020` | On raised `#2C2C2C` | On overlay `#2C2C2C` |
|---|---|---|---|---|---|
| `brand.primary` | `#F3F3F3` | 15.68:1 AAA | 14.68:1 AAA | 12.58:1 AAA | 12.58:1 AAA |
| `border.control` | `#787F85` | 4.28:1 AA large | 4.01:1 AA large | 3.44:1 AA large | 3.44:1 AA large |
| `border.focus` | `#EEB868` | 9.68:1 AAA | 9.07:1 AAA | 7.77:1 AAA | 7.77:1 AAA |
| `status.ok` | `#7EBC89` | 7.82:1 AAA | 7.32:1 AAA | 6.27:1 AA | 6.27:1 AA |
| `status.info` | `#5C9BC5` | 5.75:1 AA | 5.39:1 AA | 4.62:1 AA | 4.62:1 AA |
| `status.attention` | `#EEB868` | 9.68:1 AAA | 9.07:1 AAA | 7.77:1 AAA | 7.77:1 AAA |
| `status.critical` | `#D33F49` | 3.79:1 AA large | 3.55:1 AA large | 3.04:1 AA large | 3.04:1 AA large |
| `status.ai` | `#C9AAEE` | 8.67:1 AAA | 8.12:1 AAA | 6.96:1 AA | 6.96:1 AA |
| `status.inactive` | `#DDE5EB` | 13.65:1 AAA | 12.78:1 AAA | 10.96:1 AAA | 10.96:1 AAA |
| `severity.critical` | `#D33F49` | 3.79:1 AA large | 3.55:1 AA large | 3.04:1 AA large | 3.04:1 AA large |
| `severity.high` | `#D37E00` | 5.59:1 AA | 5.24:1 AA | 4.49:1 AA large | 4.49:1 AA large |
| `severity.medium` | `#EEB868` | 9.68:1 AAA | 9.07:1 AAA | 7.77:1 AAA | 7.77:1 AAA |
| `severity.low` | `#9EA6AB` | 7.04:1 AAA | 6.59:1 AA | 5.65:1 AA | 5.65:1 AA |
| `severity.info` | `#6F767C` | 3.77:1 AA large | 3.53:1 AA large | 3.03:1 AA large | 3.03:1 AA large |
<!-- END GENERATED:fill-dark -->

Light theme:

<!-- BEGIN GENERATED:fill-light -->
| Token | Value | On sunken `#EBEBEB` | On canvas `#F3F3F3` | On raised `#FFFFFF` | On overlay `#FFFFFF` |
|---|---|---|---|---|---|
| `brand.primary` | `#1B2B36` | 12.18:1 AAA | 13.09:1 AAA | 14.52:1 AAA | 14.52:1 AAA |
| `border.control` | `#787F85` | 3.40:1 AA large | 3.65:1 AA large | 4.05:1 AA large | 4.05:1 AA large |
| `border.focus` | `#1B2B36` | 12.18:1 AAA | 13.09:1 AAA | 14.52:1 AAA | 14.52:1 AAA |
| `status.ok` | `#7EBC89` | 1.86:1 fail | 2.00:1 fail | 2.22:1 fail | 2.22:1 fail |
| `status.info` | `#005781` | 6.57:1 AA | 7.06:1 AAA | 7.83:1 AAA | 7.83:1 AAA |
| `status.attention` | `#EEB868` | 1.50:1 fail | 1.61:1 fail | 1.79:1 fail | 1.79:1 fail |
| `status.critical` | `#D33F49` | 3.84:1 AA large | 4.13:1 AA large | 4.58:1 AA | 4.58:1 AA |
| `status.ai` | `#472268` | 10.38:1 AAA | 11.15:1 AAA | 12.37:1 AAA | 12.37:1 AAA |
| `status.inactive` | `#6F767C` | 3.86:1 AA large | 4.15:1 AA large | 4.60:1 AA | 4.60:1 AA |
| `severity.critical` | `#D33F49` | 3.84:1 AA large | 4.13:1 AA large | 4.58:1 AA | 4.58:1 AA |
| `severity.high` | `#873D00` | 6.52:1 AA | 7.01:1 AAA | 7.78:1 AAA | 7.78:1 AAA |
| `severity.medium` | `#EEB868` | 1.50:1 fail | 1.61:1 fail | 1.79:1 fail | 1.79:1 fail |
| `severity.low` | `#1B2B36` | 12.18:1 AAA | 13.09:1 AAA | 14.52:1 AAA | 14.52:1 AAA |
| `severity.info` | `#6F767C` | 3.86:1 AA large | 4.15:1 AA large | 4.60:1 AA | 4.60:1 AA |
<!-- END GENERATED:fill-light -->

### Text on fills

<!-- BEGIN GENERATED:on-fill -->
| Pair | Dark | Light |
|---|---|---|
| `brand.on-primary` on `brand.primary` | `#1B2B36` on `#F3F3F3` 13.09:1 | `#FFFFFF` on `#1B2B36` 14.52:1 |
| `brand.on-primary` on `brand.primary-hover` | `#1B2B36` on `#FFFFFF` 14.52:1 | `#FFFFFF` on `#444A4F` 8.98:1 |
| `brand.on-primary` on `brand.primary-pressed` | `#1B2B36` on `#CAD2D8` 9.49:1 | `#FFFFFF` on `#5B6267` 6.19:1 |
| `status.on-ok` on `status.ok` | `#1B2B36` on `#7EBC89` 6.53:1 | `#1B2B36` on `#7EBC89` 6.53:1 |
| `status.on-info` on `status.info` | `#1B2B36` on `#5C9BC5` 4.80:1 | `#FFFFFF` on `#005781` 7.83:1 |
| `status.on-attention` on `status.attention` | `#1B2B36` on `#EEB868` 8.08:1 | `#1B2B36` on `#EEB868` 8.08:1 |
| `status.on-critical` on `status.critical` | `#FFFFFF` on `#D33F49` 4.58:1 | `#FFFFFF` on `#D33F49` 4.58:1 |
| `status.on-ai` on `status.ai` | `#1B2B36` on `#C9AAEE` 7.24:1 | `#FFFFFF` on `#472268` 12.37:1 |
| `status.on-inactive` on `status.inactive` | `#1B2B36` on `#DDE5EB` 11.40:1 | `#FFFFFF` on `#6F767C` 4.60:1 |
| `severity.on-critical` on `severity.critical` | `#FFFFFF` on `#D33F49` 4.58:1 | `#FFFFFF` on `#D33F49` 4.58:1 |
| `severity.on-high` on `severity.high` | `#1B2B36` on `#D37E00` 4.67:1 | `#FFFFFF` on `#873D00` 7.78:1 |
| `severity.on-medium` on `severity.medium` | `#1B2B36` on `#EEB868` 8.08:1 | `#1B2B36` on `#EEB868` 8.08:1 |
| `severity.on-low` on `severity.low` | `#1B2B36` on `#9EA6AB` 5.87:1 | `#FFFFFF` on `#1B2B36` 14.52:1 |
| `severity.on-info` on `severity.info` | `#FFFFFF` on `#6F767C` 4.60:1 | `#FFFFFF` on `#6F767C` 4.60:1 |
<!-- END GENERATED:on-fill -->

## Typography

<!-- BEGIN GENERATED:fonts -->
| Token | Stack | Use |
|---|---|---|
| `--hp-font-family-sans` | `"Inter", "Inter Variable", system-ui, -apple-system, "Segoe UI", "Roboto", "Helvetica Neue", "Arial", sans-serif` | Text face for marketing, documents and decks. SIL OFL 1.1. Self-host; never load from a CDN. |
| `--hp-font-family-display` | `"Space Grotesk", "Inter", "Inter Variable", system-ui, -apple-system, "Segoe UI", "Roboto", "Helvetica Neue", "Arial", sans-serif` | Headline face for marketing pages, decks and social cards. Never in the product, never for running text. SIL OFL 1.1. Self-host; never load from a CDN. |
| `--hp-font-family-ui` | `-apple-system, BlinkMacSystemFont, "Segoe UI", "Inter", system-ui, "Roboto", sans-serif` | Product UI. System stack first: the console is served from the device, so it ships zero font bytes. |
| `--hp-font-family-mono` | `"JetBrains Mono", ui-monospace, "SF Mono", "Cascadia Mono", "Menlo", "Consolas", "Liberation Mono", monospace` | Brand and data face: labels, KPIs, evidence, code, terminal. SIL OFL 1.1. |
<!-- END GENERATED:fonts -->

Space Grotesk, Inter and JetBrains Mono are under the SIL Open Font License 1.1. Romanian needs the Latin Extended files (ș, ț with a comma
below). No font files are in this repository: adding them is a licensing decision for the operator.

### Product

<!-- BEGIN GENERATED:type-product -->
| Token | Face | Size | Line height | Weight | Tracking | Case | Use |
|---|---|---|---|---|---|---|---|
| `display` | ui | 24 px | 32 px | 600 | -0.01 em | Sentence | Onboarding and empty-state headline. Rare. |
| `h1` | ui | 20 px | 28 px | 600 | -0.01 em | Sentence | Page title. One per view. |
| `h2` | ui | 16 px | 24 px | 600 | 0 | Sentence | Section title. |
| `h3` | ui | 14 px | 20 px | 600 | 0 | Sentence | Card and panel title. |
| `h4` | ui | 13 px | 20 px | 600 | 0 | Sentence | Group title inside a card. |
| `h5` | ui | 12 px | 16 px | 600 | 0 | Sentence | Minor heading. |
| `h6` | ui | 11 px | 16 px | 600 | 0.08 em | UPPER | Overline heading, uppercase. |
| `body` | ui | 14 px | 20 px | 400 | 0 | Sentence | Default text on desktop. |
| `body-lg` | ui | 16 px | 24 px | 400 | 0 | Sentence | Default text on touch devices; emphasised paragraphs. |
| `body-sm` | ui | 13 px | 20 px | 400 | 0 | Sentence | Dense tables and lists. |
| `caption` | ui | 12 px | 16 px | 400 | 0 | Sentence | Helper text, timestamps, footnotes. |
| `label` | mono | 11 px | 16 px | 500 | 0.08 em | UPPER | Field and KPI label, uppercase. The signature small label. |
| `code` | mono | 13 px | 20 px | 400 | 0 | Sentence | Code, commands, file paths. |
| `data` | mono | 13 px | 20 px | 500 | 0 | Sentence | Evidence values and table numerics: addresses, hashes, ports, counts. |
| `kpi` | mono | 32 px | 40 px | 700 | -0.02 em | Sentence | The large number of a KPI tile. |
<!-- END GENERATED:type-product -->

### Expressive

<!-- BEGIN GENERATED:type-expressive -->
| Token | Face | Size | Line height | Weight | Tracking | Case | Use |
|---|---|---|---|---|---|---|---|
| `display` | display | 40 to 72 px | 1.05 | 600 | -0.03 em | Sentence | Hero headline. One per page. |
| `h1` | display | 36 to 56 px | 1.1 | 600 | -0.025 em | Sentence | Page headline. |
| `h2` | display | 30 to 40 px | 1.15 | 600 | -0.02 em | Sentence | Section headline. |
| `h3` | display | 24 to 30 px | 1.2 | 600 | -0.015 em | Sentence | Sub-section headline. |
| `h4` | display | 20 to 24 px | 1.3 | 600 | -0.01 em | Sentence | Card headline. |
| `h5` | sans | 18 to 20 px | 1.4 | 600 | 0 | Sentence | Minor headline. |
| `h6` | sans | 16 px | 1.5 | 600 | 0 | Sentence | Smallest headline. |
| `lead` | sans | 18 to 22 px | 1.5 | 400 | 0 | Sentence | Introductory paragraph under a headline. |
| `body` | sans | 16 to 18 px | 1.6 | 400 | 0 | Sentence | Long-form body text. |
| `body-sm` | sans | 14 px | 1.55 | 400 | 0 | Sentence | Secondary body text, footers. |
| `caption` | sans | 12 to 13 px | 1.4 | 400 | 0 | Sentence | Captions and legal lines. |
| `eyebrow` | mono | 12 to 13 px | 1.4 | 500 | 0.12 em | UPPER | Overline above a headline, uppercase. |
| `code` | mono | 14 to 15 px | 1.6 | 400 | 0 | Sentence | Code samples. |
| `stat` | mono | 40 to 64 px | 1 | 700 | -0.02 em | Sentence | Proof-point number. |
<!-- END GENERATED:type-expressive -->

## Space, size and shape

<!-- BEGIN GENERATED:space -->
| Token | Value | Note |
|---|---|---|
| `--hp-space-0` | `0` |  |
| `--hp-space-2` | `2px` |  |
| `--hp-space-4` | `4px` |  |
| `--hp-space-8` | `8px` |  |
| `--hp-space-12` | `12px` |  |
| `--hp-space-16` | `16px` |  |
| `--hp-space-20` | `20px` |  |
| `--hp-space-24` | `24px` |  |
| `--hp-space-32` | `32px` |  |
| `--hp-space-40` | `40px` |  |
| `--hp-space-48` | `48px` |  |
| `--hp-space-64` | `64px` |  |
| `--hp-space-80` | `80px` |  |
| `--hp-space-96` | `96px` |  |
| `--hp-space-128` | `128px` |  |
<!-- END GENERATED:space -->

<!-- BEGIN GENERATED:size -->
| Token | Value | Use |
|---|---|---|
| `--hp-size-icon-sm` | `16px` | Inline icon. |
| `--hp-size-icon-md` | `20px` | Navigation and button icon. |
| `--hp-size-icon-lg` | `24px` | Feature icon; the grid every icon is drawn on. |
| `--hp-size-control-sm` | `28px` | Compact control height (dense tables). |
| `--hp-size-control-md` | `36px` | Default control height. |
| `--hp-size-control-lg` | `44px` | Touch control height. |
| `--hp-size-target-min` | `44px` | Smallest touch target, both axes. |
<!-- END GENERATED:size -->

<!-- BEGIN GENERATED:radius -->
| Token | Value | Use |
|---|---|---|
| `--hp-radius-none` | `0` | Tables, full-bleed bands. |
| `--hp-radius-sm` | `4px` | Buttons, inputs, chips, badges. |
| `--hp-radius-md` | `8px` | Cards, panels, menus. |
| `--hp-radius-lg` | `12px` | Dialogs, large panels, media. |
| `--hp-radius-xl` | `16px` | Marketing feature cards only. |
| `--hp-radius-full` | `9999px` | Pills, avatars, status dots. |
<!-- END GENERATED:radius -->

## Grid

<!-- BEGIN GENERATED:grid -->
| Breakpoint | Width | Columns | Gutter | Margin |
|---|---|---|---|---|
| mobile | from 0 | 4 | 12px | 16px |
| tablet | from 768px | 4 | 16px | 20px |
| compact | from 1024px | 8 | 16px | 24px |
| desktop | from 1280px | 12 | 16px | 24px |
| wide | from 1920px | 12 | 16px | 32px |
<!-- END GENERATED:grid -->

## Elevation and layers

<!-- BEGIN GENERATED:elevation -->
| Token | Dark | Light | Use |
|---|---|---|---|
| `--hp-shadow-raised` | `0 1px 2px 0 rgb(0 0 0 / 0.4)` | `0 1px 2px 0 rgb(10 10 15 / 0.08)` | Cards. |
| `--hp-shadow-overlay` | `0 8px 24px 0 rgb(0 0 0 / 0.5)` | `0 4px 12px 0 rgb(10 10 15 / 0.12)` | Menus, popovers. |
| `--hp-shadow-modal` | `0 16px 48px 0 rgb(0 0 0 / 0.6)` | `0 12px 32px 0 rgb(10 10 15 / 0.16)` | Dialogs. |
| `--hp-shadow-glow` | `0 0 24px 0 rgb(0 180 255 / 0.25)` | `0 0 24px 0 rgb(0 125 179 / 0.2)` | Signal glow. One element per view at most. |
<!-- END GENERATED:elevation -->

<!-- BEGIN GENERATED:layer -->
| Token | Value | Note |
|---|---|---|
| `--hp-layer-base` | `0` |  |
| `--hp-layer-raised` | `10` |  |
| `--hp-layer-sticky` | `100` |  |
| `--hp-layer-drawer` | `200` |  |
| `--hp-layer-overlay` | `300` |  |
| `--hp-layer-modal` | `400` |  |
| `--hp-layer-toast` | `500` |  |
| `--hp-layer-tooltip` | `600` |  |
<!-- END GENERATED:layer -->

## Motion

<!-- BEGIN GENERATED:motion -->
| Token | Value | Use |
|---|---|---|
| `--hp-motion-duration-instant` | `0ms` | Reduced motion; state that must not animate. |
| `--hp-motion-duration-fast` | `120ms` | Hover, press, focus, toggles. |
| `--hp-motion-duration-base` | `200ms` | Menus, tooltips, panel content. |
| `--hp-motion-duration-slow` | `320ms` | Drawers, dialogs, page transitions. |
| `--hp-motion-duration-slower` | `480ms` | Chart entrance, marketing reveals. |
| `--hp-motion-duration-pulse` | `2400ms` | One cycle of a living indicator. The only loop in the system. |

| Token | Value | Use |
|---|---|---|
| `--hp-motion-easing-standard` | `cubic-bezier(0.2, 0, 0, 1)` | Elements that stay on screen. |
| `--hp-motion-easing-enter` | `cubic-bezier(0, 0, 0.2, 1)` | Elements arriving: decelerate. |
| `--hp-motion-easing-exit` | `cubic-bezier(0.4, 0, 1, 1)` | Elements leaving: accelerate. |
| `--hp-motion-easing-linear` | `linear` | Progress and the pulse only. |

| Token | Value | Use |
|---|---|---|
| `--hp-motion-transition-state-change` | `120ms cubic-bezier(0.2, 0, 0, 1)` | Hover, press, focus, selection. |
| `--hp-motion-transition-surface-enter` | `200ms cubic-bezier(0, 0, 0.2, 1)` | A menu, tooltip, toast or dialog appears. |
| `--hp-motion-transition-surface-exit` | `120ms cubic-bezier(0.4, 0, 1, 1)` | A surface leaves. Faster than it arrived. |
| `--hp-motion-transition-layout-shift` | `320ms cubic-bezier(0.2, 0, 0, 1)` | Drawers, page and panel transitions. |
| `--hp-motion-transition-data-update` | `480ms cubic-bezier(0.2, 0, 0, 1)` | A chart or KPI moves to a new value. |
<!-- END GENERATED:motion -->

## Charts

Use series colours in order, and stop at eight. Keep charts on canvas or raised surfaces: series 7 is too faint on overlay. Label lines directly where you can. Severity colours are for severity only,
never for a series. Bars start at zero. No pie chart with more than two slices.

<!-- BEGIN GENERATED:charts -->
| Slot | Hue | Dark | Light |
|---|---|---|---|
| 1 | steel | `#5C9BC5` (steel 36) | `#005781` (steel 68) |
| 2 | sunlit-clay | `#EEB868` (signal sunlit-clay) | `#AC7C2E` (ochre 43) |
| 3 | rust | `#D37E00` (rust 37) | `#873D00` (rust 67) |
| 4 | heather | `#C9AAEE` (heather 23) | `#472268` (heather 83) |
| 5 | lagoon | `#2B9095` (lagoon 44) | `#006569` (lagoon 63) |
| 6 | grey | `#CAD2D8` (grey 14) | `#1B2B36` (signal jet-black) |
| 7 | emerald | `#7EBC89` (signal emerald) | `#04624E` (signal emerald-depths) |
| 8 | white | `#FFFFFF` (white) | `#787F85` (grey 46) |

| Step | Dark | Light | Meaning |
|---|---|---|---|
| sequential 1 | `#444A4F` | `#CAD2D8` | Sequential step 1 of 5, low to high. The greys; more is lighter. |
| sequential 2 | `#5B6267` | `#9EA6AB` | Sequential step 2 of 5, low to high. The greys; more is lighter. |
| sequential 3 | `#787F85` | `#787F85` | Sequential step 3 of 5, low to high. The greys; more is lighter. |
| sequential 4 | `#9EA6AB` | `#5B6267` | Sequential step 4 of 5, low to high. The greys; more is lighter. |
| sequential 5 | `#CAD2D8` | `#1B2B36` | Sequential step 5 of 5, low to high. The greys; more is lighter. |
| diverging 1 | `#5C9BC5` | `#005781` | Diverging step 1 of 5: strongly below the baseline. |
| diverging 2 | `#005781` | `#5C9BC5` | Diverging step 2 of 5: below the baseline. |
| diverging 3 | `#5B6267` | `#CAD2D8` | Diverging step 3 of 5: neutral midpoint the baseline. |
| diverging 4 | `#873D00` | `#D37E00` | Diverging step 4 of 5: above the baseline. |
| diverging 5 | `#D37E00` | `#873D00` | Diverging step 5 of 5: strongly above the baseline. |
<!-- END GENERATED:charts -->

## Right and wrong

<!-- BEGIN GENERATED:scenarios-visual -->
| Situation | Right | Wrong | Reason |
|---|---|---|---|
| A healthy or attention status on a light page | The fill with its border: Emerald with an Emerald Depths edge, Sunlit Clay with a grey edge, plus the icon and the label. | A bare Emerald or Sunlit Clay shape on white or light grey. | Both fills are too pale on a light page to be seen as a shape. The border carries it. |
| A medium severity on a light page | The Sunlit Clay fill with its grey border, the level glyph and the word. | A bare Sunlit Clay badge on white or light grey. | Sunlit Clay is too pale on a light page to be seen as a shape. The border carries it. |
| A badge for something new | The info status tokens. | A new hex value, or Emerald because it looks fresh. | Green means healthy, and only healthy. |
| Making a key number stand out | Size and weight: the KPI type token in the strong text colour. | Coloured text, or a glow. | Colour is signal. A glow on a number says alert. |
| A chart with three series | Series 1 to 3 in order, with a legend or direct labels. | Raspberry, or red for the competitor. | Raspberry means critical and nothing else. A fixed order keeps one colour for one entity. |
| The logo on a background | White on dark, HookProbe Black on light, with clear space of one cap height. | A coloured or gradient logo, an outline, a shadow, or a busy photograph behind it. | One colour keeps the mark legible down to 20 px. |
| Raising a card in the dark theme | A tonal step, raised on canvas, plus a hairline border. | A drop shadow, or a glow. | Shadows vanish on near-black, and glow is reserved for live state. |
| Showing the QSecBit score | The status colour of the score: Emerald, Sunlit Clay or Raspberry, with the number. | A gradient, a glow, or a colour of its own. | The score is a status, so it wears the status colour. There is no gradient in the brand. |
| Keyboard focus | A 2 px focus ring with a 2 px offset on every interactive element. | `outline: none` with a colour change only. | Operators use keyboards, and a focus that cannot be seen fails WCAG 2.4.7. |
| Documents, print and bright rooms | The light theme: the same token names with their light values. | A CSS filter that inverts the dark interface, or dark slides sent to a printer. | Light values are chosen per token, not flipped. |
| An icon | A stroke icon on the 24 px grid that inherits the text colour. | An emoji or a dingbat such as a check mark character. | Text pictographs change shape and colour with the operating system. |
| Spacing that does not quite fit | The nearest value on the scale: 4, 8, 12, 16, 24, 32. | 5, 7, 10 or 15 px to make it fit. | An off-scale value is the first sign of a one-off. |
| A link | The text colour with an underline, and a thicker underline under the pointer. | A green or coloured link, or a link shown by colour alone. | Green means healthy. The underline marks the link for every reader, colour-blind readers included. |
| Architecture diagram | Boxes with 1px lines, labelled arrows, one cyan focus node | A different colour for every box | Colour that carries no meaning hides the one that does |
| Network topology | Shape for the device type, colour only for state | Colour for the device type | State must be the first thing seen |
<!-- END GENERATED:scenarios-visual -->

## Moving Mission Control to these tokens

Load `dist/legacy-bridge.css` after `dist/tokens.css`: today's names keep working with the new values. Then rename.

<!-- BEGIN GENERATED:bridge -->
| Today | Value today | Becomes | New value (dark) | Change |
|---|---|---|---|---|
| `--hp-void` | `#050508` | `--hp-color-surface-sunken` | `#1A1A1A` | changed: a neutral dark grey, one step under the page |
| `--hp-canvas` | `#0a0a0f` | `--hp-color-surface-canvas` | `#202020` | changed: near-black becomes the neutral dark grey page |
| `--hp-surface` | `#12121a` | `--hp-color-surface-raised` | `#2C2C2C` | changed: a neutral dark grey card |
| `--hp-surface-elevated` | `#16161f` | `--hp-color-surface-overlay` | `#2C2C2C` | changed: the same neutral dark grey as a card |
| `--hp-border` | `rgba(255,255,255,0.07)` | `--hp-color-border-subtle` | `rgb(255 255 255 / 0.07)` | same |
| `--hp-border-accent` | `rgba(0,180,255,0.18)` | `--hp-color-border-accent` | `rgb(238 184 104 / 0.18)` | changed: the cyan tint becomes a Sunlit Clay tint |
| `--hp-cyan` | `#00B4FF` | `--hp-color-brand-primary` | `#F3F3F3` | changed: cyan becomes Sunlit Clay |
| `--hp-blue` | `#00B4FF` | `--hp-color-brand-primary` | `#F3F3F3` | changed: cyan becomes Sunlit Clay; duplicate name, retire |
| `--hp-green` | `#00FF9D` | `--hp-color-status-ok` | `#7EBC89` | changed: neon green becomes Emerald |
| `--hp-purple` | `#A855F7` | `--hp-color-status-ai` | `#C9AAEE` | changed: a paler violet |
| `--hp-amber` | `#ffaa00` | `--hp-color-status-attention` | `#EEB868` | changed: amber becomes Sunlit Clay |
| `--hp-red` | `#FF6B6B` | `--hp-color-status-critical` | `#D33F49` | changed: fills become Raspberry; critical text is plain text, not red |
| `--hp-orange` | `#ff6b00` | `--hp-color-severity-high` | `#D37E00` | changed: orange becomes a rust that separates from Raspberry and Sunlit Clay |
| `--hp-grey` | `#5a5a6a` | `--hp-color-text-disabled` | `#787F85` | changed slightly; disabled text only (2.9:1 fails as content) |
| `--hp-text-primary` | `#e0e0e0` | `--hp-color-text-primary` | `#F3F3F3` | changed slightly: a lighter neutral |
| `--hp-text-secondary` | `#9a9aab` | `--hp-color-text-secondary` | `#CAD2D8` | changed: a lighter grey, tinted toward Jet Black |
| `--hp-text-muted` | `#8a8a9a` | `--hp-color-text-muted` | `#9EA6AB` | changed: a lighter grey, tinted toward Jet Black |
| `--hp-text-label` | `#858596` | `--hp-color-text-muted` | `#9EA6AB` | merged into muted |
| `--hp-font` | `system stack` | `--hp-font-family-ui` | `-apple-system, BlinkMacSystemFont, "Segoe UI", "Inter", system-ui, "Roboto", sans-serif` | same |
| `--hp-font-mono` | `JetBrains Mono stack` | `--hp-font-family-mono` | `"JetBrains Mono", ui-monospace, "SF Mono", "Cascadia Mono", "Menlo", "Consolas", "Liberation Mono", monospace` | same face; longer fallback list |
| `--hp-radius` | `8px` | `--hp-radius-md` | `8px` | same |
| `--hp-gap` | `16px` | `--hp-space-16` | `16px` | same |
| `--hp-gradient` | `linear-gradient(135deg,#00B4FF,#00FF9D)` | `--hp-color-status-ok` | `#7EBC89` | retired: there is no gradient; the score takes its status colour |
| `--hp-glass` | `rgba(10,10,15,0.7)` | `--hp-color-surface-glass` | `rgb(32 32 32 / 0.7)` | changed: follows the new dark page grey |
| `--hp-glow-cyan` | `cyan glow` | `--hp-shadow-glow` | `0 0 24px 0 rgb(0 180 255 / 0.25)` | one glow token replaces three |
<!-- END GENERATED:bridge -->

## Icons, pictures and screenshots

- **Icons:** 24px grid, 1.7px stroke, round caps and joins, no fill, the text colour, at 16, 20 or 24px, always with a label unless the meaning is universal.
- **Photography:** real devices and real places, natural light. No hooded figures, padlocks, code rain or glowing globes.
- **Illustration:** flat, 1px lines on the surface colours, one cyan accent.
- **Screenshots:** the real product. Write "simulated data" on the picture when it is. Remove names, addresses and keys.
