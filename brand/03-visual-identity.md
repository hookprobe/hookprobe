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

### Signals

<!-- BEGIN GENERATED:signal -->
| Signal | HEX | RGB | HSL | CMYK (unproofed) | On the dark canvas | On white | Text on it | Meaning and rule |
|---|---|---|---|---|---|---|---|---|
| **cyan** | `#00B4FF` | 0 180 255 | 198 100% 50% | 100 29 0 0 | 8.43:1 | 2.34:1 | ink (8.43:1) | HookProbe Cyan. The brand colour: primary actions, links, focus, information. Carries ink text, never white (white is 2.34:1). |
| **cyan-bright** | `#5CC3FF` | 92 195 255 | 202 100% 68% | 64 24 0 0 | 10.06:1 | 1.96:1 | ink (10.06:1) | Hover state of HookProbe Cyan on dark surfaces. |
| **green** | `#00FF9D` | 0 255 157 | 157 100% 50% | 100 0 38 0 | 14.85:1 | 1.32:1 | ink (14.85:1) | Healthy, protected. Second stop of the signature gradient. Dark surfaces only. |
| **violet** | `#A855F7` | 168 85 247 | 271 91% 65% | 32 66 0 3 | 4.99:1 | 3.95:1 | ink (4.99:1) | AI: anything a model produced or proposed. |
| **amber** | `#FFAA00` | 255 170 0 | 40 100% 50% | 0 33 100 0 | 10.34:1 | 1.90:1 | ink (10.34:1) | Needs attention; medium severity. |
| **orange** | `#EE6E3F` | 238 110 63 | 16 84% 59% | 0 54 74 7 | 6.52:1 | 3.02:1 | ink (6.52:1) | High severity. Re-stepped from #FF6B00 so it separates from critical and from amber. |
| **red** | `#D4003A` | 212 0 58 | 344 100% 42% | 0 100 73 17 | 3.63:1 | 5.43:1 | white (5.43:1) | Critical; destructive actions. Re-stepped from #FF6B6B, which was 7.7 dE from the old orange. Carries white text. |
<!-- END GENERATED:signal -->

### Roles

<!-- BEGIN GENERATED:semantic -->
| Token | Dark | Light | Use |
|---|---|---|---|
| `--hp-color-surface-sunken` | ink 99 `#050508` | ink 2 `#F7F8FA` | Wells, code blocks, the area behind the canvas. |
| `--hp-color-surface-canvas` | ink 98 `#0A0A0F` | white `#FFFFFF` | The page. |
| `--hp-color-surface-raised` | ink 96 `#12121A` | white `#FFFFFF` | Cards, panels, table bodies. |
| `--hp-color-surface-overlay` | ink 95 `#16161F` | white `#FFFFFF` | Menus, popovers, dialogs, toasts. |
| `--hp-color-surface-inverse` | ink 5 `#EBEEF1` | ink 98 `#0A0A0F` | Tooltips and inverted chips. |
| `--hp-color-surface-scrim` | ink 99 at 72% `rgb(5 5 8 / 0.72)` | ink 98 at 48% `rgb(10 10 15 / 0.48)` | Backdrop behind a dialog. |
| `--hp-color-surface-glass` | ink 98 at 70% `rgb(10 10 15 / 0.7)` | white at 80% `rgb(255 255 255 / 0.8)` | Translucent sticky bars. Pair with a 12px backdrop blur. |
| `--hp-color-state-hover` | white at 6% `rgb(255 255 255 / 0.06)` | ink 98 at 5% `rgb(10 10 15 / 0.05)` | Pointer over an interactive surface. |
| `--hp-color-state-pressed` | white at 10% `rgb(255 255 255 / 0.1)` | ink 98 at 9% `rgb(10 10 15 / 0.09)` | Interactive surface while pressed. |
| `--hp-color-state-selected` | signal cyan at 14% `rgb(0 180 255 / 0.14)` | cyan 50 at 10% `rgb(0 125 179 / 0.1)` | Selected row, active navigation item. |
| `--hp-color-text-strong` | white `#FFFFFF` | ink 98 `#0A0A0F` | Marketing headlines and KPI values. |
| `--hp-color-text-primary` | ink 10 `#DCDDE2` | ink 98 `#0A0A0F` | Default body text and titles. |
| `--hp-color-text-secondary` | ink 30 `#A3A3B0` | ink 70 `#4C4C5B` | Supporting text, table metadata. |
| `--hp-color-text-muted` | ink 40 `#888B9B` | ink 60 `#615F70` | Labels, captions, placeholders. Still passes 4.5:1. |
| `--hp-color-text-disabled` | ink 60 `#615F70` | ink 40 `#888B9B` | Disabled text only. Exempt from contrast; never use it for content. |
| `--hp-color-text-inverse` | ink 98 `#0A0A0F` | white `#FFFFFF` | Text on the inverse surface. |
| `--hp-color-text-link` | signal cyan `#00B4FF` | cyan 60 `#096794` | Links. Underlined in running text. |
| `--hp-color-text-link-hover` | signal cyan-bright `#5CC3FF` | cyan 70 `#115276` | Link under the pointer. |
| `--hp-color-border-subtle` | white at 7% `rgb(255 255 255 / 0.07)` | ink 98 at 8% `rgb(10 10 15 / 0.08)` | Hairline between rows and around quiet cards. |
| `--hp-color-border-default` | white at 12% `rgb(255 255 255 / 0.12)` | ink 98 at 14% `rgb(10 10 15 / 0.14)` | Card and panel outlines, dividers. |
| `--hp-color-border-control` | ink 50 `#757483` | ink 50 `#757483` | Boundary of inputs, checkboxes and other controls. Passes 3:1. |
| `--hp-color-border-strong` | ink 40 `#888B9B` | ink 60 `#615F70` | Emphasised outline, table header rule. |
| `--hp-color-border-focus` | signal cyan `#00B4FF` | cyan 50 `#007DB3` | Focus ring: 2px, offset 2px, on every interactive element. |
| `--hp-color-border-accent` | signal cyan at 18% `rgb(0 180 255 / 0.18)` | cyan 50 at 30% `rgb(0 125 179 / 0.3)` | Tinted outline of a highlighted card. |
| `--hp-color-brand-primary` | signal cyan `#00B4FF` | cyan 50 `#007DB3` | The one primary action per view; active indicators. |
| `--hp-color-brand-primary-hover` | signal cyan-bright `#5CC3FF` | cyan 60 `#096794` | Primary action under the pointer. |
| `--hp-color-brand-primary-pressed` | cyan 40 `#0095D1` | cyan 70 `#115276` | Primary action while pressed. |
| `--hp-color-brand-on-primary` | ink 98 `#0A0A0F` | white `#FFFFFF` | Text and icons on the primary fill. |
| `--hp-color-brand-accent` | signal green `#00FF9D` | green 50 `#018750` | Second stop of the signature gradient. Rare on its own. |
| `--hp-color-brand-on-accent` | ink 98 `#0A0A0F` | white `#FFFFFF` | Text on the accent fill. |
| `--hp-color-status-ok` | signal green `#00FF9D` | green 40 `#02A063` | Healthy, protected, passed. |
| `--hp-color-status-ok-fg` | signal green `#00FF9D` | green 60 `#096F45` | Text and icons for ok. Passes 4.5:1 on every surface and on ok-subtle. |
| `--hp-color-status-ok-subtle` | green 90 `#11291A` | green 5 `#E1F2E5` | Tinted background for a ok banner or chip. |
| `--hp-color-status-ok-border` | green 70 `#0E5934` | green 20 `#56D691` | Outline of a ok banner or chip. |
| `--hp-color-status-on-ok` | ink 98 `#0A0A0F` | ink 98 `#0A0A0F` | Text on the ok fill. |
| `--hp-color-status-info` | signal cyan `#00B4FF` | cyan 70 `#115276` | Neutral information. |
| `--hp-color-status-info-fg` | signal cyan `#00B4FF` | cyan 60 `#096794` | Text and icons for info. Passes 4.5:1 on every surface and on info-subtle. |
| `--hp-color-status-info-subtle` | cyan 90 `#132635` | cyan 5 `#EAEEF4` | Tinted background for a info banner or chip. |
| `--hp-color-status-info-border` | cyan 70 `#115276` | cyan 20 `#84C7F1` | Outline of a info banner or chip. |
| `--hp-color-status-on-info` | ink 98 `#0A0A0F` | white `#FFFFFF` | Text on the info fill. |
| `--hp-color-status-attention` | signal amber `#FFAA00` | amber 40 `#B98102` | Needs attention; degraded; warning. |
| `--hp-color-status-attention-fg` | signal amber `#FFAA00` | amber 60 `#825904` | Text and icons for attention. Passes 4.5:1 on every surface and on attention-subtle. |
| `--hp-color-status-attention-subtle` | amber 90 `#2C2311` | amber 5 `#F3EDE3` | Tinted background for a attention banner or chip. |
| `--hp-color-status-attention-border` | amber 70 `#68470C` | amber 20 `#F2B451` | Outline of a attention banner or chip. |
| `--hp-color-status-on-attention` | ink 98 `#0A0A0F` | ink 98 `#0A0A0F` | Text on the attention fill. |
| `--hp-color-status-critical` | signal red `#D4003A` | signal red `#D4003A` | Critical; failed; destructive. |
| `--hp-color-status-critical-fg` | red 30 `#FB7F7B` | red 60 `#C20D26` | Text and icons for critical. Passes 4.5:1 on every surface and on critical-subtle. |
| `--hp-color-status-critical-subtle` | red 90 `#3E1917` | red 5 `#F4ECEA` | Tinted background for a critical banner or chip. |
| `--hp-color-status-critical-border` | red 70 `#991622` | red 20 `#F3AEA7` | Outline of a critical banner or chip. |
| `--hp-color-status-on-critical` | white `#FFFFFF` | white `#FFFFFF` | Text on the critical fill. |
| `--hp-color-status-ai` | signal violet `#A855F7` | violet 60 `#892DD3` | Produced or proposed by a model. |
| `--hp-color-status-ai-fg` | violet 30 `#BE8EF9` | violet 60 `#892DD3` | Text and icons for ai. Passes 4.5:1 on every surface and on ai-subtle. |
| `--hp-color-status-ai-subtle` | violet 90 `#301947` | violet 5 `#EDEDF5` | Tinted background for a ai banner or chip. |
| `--hp-color-status-ai-border` | violet 70 `#711AB2` | violet 20 `#CEB4F1` | Outline of a ai banner or chip. |
| `--hp-color-status-on-ai` | ink 98 `#0A0A0F` | white `#FFFFFF` | Text on the ai fill. |
| `--hp-color-status-inactive` | ink 50 `#757483` | ink 50 `#757483` | Off, paused, unknown. |
| `--hp-color-status-inactive-fg` | ink 40 `#888B9B` | ink 60 `#615F70` | Text and icons for inactive. Passes 4.5:1 on every surface and on inactive-subtle. |
| `--hp-color-status-inactive-subtle` | ink 90 `#25232C` | ink 5 `#EBEEF1` | Tinted background for a inactive banner or chip. |
| `--hp-color-status-inactive-border` | ink 70 `#4C4C5B` | ink 20 `#C0BEC6` | Outline of a inactive banner or chip. |
| `--hp-color-status-on-inactive` | white `#FFFFFF` | white `#FFFFFF` | Text on the inactive fill. |
| `--hp-color-severity-critical` | signal red `#D4003A` | signal red `#D4003A` | Critical severity fill. |
| `--hp-color-severity-high` | signal orange `#EE6E3F` | orange 40 `#E26800` | High severity fill. |
| `--hp-color-severity-medium` | signal amber `#FFAA00` | amber 60 `#825904` | Medium severity fill. |
| `--hp-color-severity-low` | ink 30 `#A3A3B0` | ink 80 `#373947` | Low severity fill. |
| `--hp-color-severity-info` | ink 50 `#757483` | ink 40 `#888B9B` | Info severity fill. |
| `--hp-color-severity-on-critical` | white `#FFFFFF` | white `#FFFFFF` | Text on the critical fill. |
| `--hp-color-severity-on-high` | ink 98 `#0A0A0F` | ink 98 `#0A0A0F` | Text on the high fill. |
| `--hp-color-severity-on-medium` | ink 98 `#0A0A0F` | white `#FFFFFF` | Text on the medium fill. |
| `--hp-color-severity-on-low` | ink 98 `#0A0A0F` | white `#FFFFFF` | Text on the low fill. |
| `--hp-color-severity-on-info` | white `#FFFFFF` | ink 98 `#0A0A0F` | Text on the info fill. |
| `--hp-color-data-series-1` | cyan 40 `#0095D1` | cyan 50 `#007DB3` | Categorical series 1 (cyan). |
| `--hp-color-data-series-2` | amber 40 `#B98102` | amber 40 `#B98102` | Categorical series 2 (amber). |
| `--hp-color-data-series-3` | violet 50 `#9D48ED` | violet 50 `#9D48ED` | Categorical series 3 (violet). |
| `--hp-color-data-series-4` | green 40 `#02A063` | green 40 `#02A063` | Categorical series 4 (green). |
| `--hp-color-data-series-5` | magenta 40 `#ED4DA6` | magenta 40 `#ED4DA6` | Categorical series 5 (magenta). |
| `--hp-color-data-series-6` | blue 40 `#4888FD` | blue 70 `#0B44B3` | Categorical series 6 (blue). |
| `--hp-color-data-series-7` | orange 60 `#9E4804` | orange 70 `#7B3C0C` | Categorical series 7 (orange). |
| `--hp-color-data-series-8` | teal 40 `#029C96` | teal 40 `#029C96` | Categorical series 8 (teal). |
| `--hp-color-data-sequential-1` | cyan 60 `#096794` | cyan 30 `#2DAEF0` | Sequential step 1 of 5, low to high. One hue; more is brighter. |
| `--hp-color-data-sequential-2` | cyan 50 `#007DB3` | cyan 40 `#0095D1` | Sequential step 2 of 5, low to high. One hue; more is brighter. |
| `--hp-color-data-sequential-3` | cyan 40 `#0095D1` | cyan 50 `#007DB3` | Sequential step 3 of 5, low to high. One hue; more is brighter. |
| `--hp-color-data-sequential-4` | cyan 30 `#2DAEF0` | cyan 60 `#096794` | Sequential step 4 of 5, low to high. One hue; more is brighter. |
| `--hp-color-data-sequential-5` | cyan 20 `#84C7F1` | cyan 70 `#115276` | Sequential step 5 of 5, low to high. One hue; more is brighter. |
| `--hp-color-data-diverging-1` | cyan 30 `#2DAEF0` | cyan 70 `#115276` | Diverging step 1 of 5: strongly below the baseline. |
| `--hp-color-data-diverging-2` | cyan 60 `#096794` | cyan 40 `#0095D1` | Diverging step 2 of 5: below the baseline. |
| `--hp-color-data-diverging-3` | ink 70 `#4C4C5B` | ink 20 `#C0BEC6` | Diverging step 3 of 5: neutral midpoint the baseline. |
| `--hp-color-data-diverging-4` | orange 60 `#9E4804` | orange 40 `#E26800` | Diverging step 4 of 5: above the baseline. |
| `--hp-color-data-diverging-5` | orange 30 `#FA8439` | orange 70 `#7B3C0C` | Diverging step 5 of 5: strongly above the baseline. |
| `--hp-color-data-grid` | white at 8% `rgb(255 255 255 / 0.08)` | ink 98 at 8% `rgb(10 10 15 / 0.08)` | Grid lines. Recessive by design. |
| `--hp-color-data-axis` | ink 50 `#757483` | ink 50 `#757483` | Axis lines and ticks. |
<!-- END GENERATED:semantic -->

### Status

<!-- BEGIN GENERATED:status -->
| Status | Means | Dark: fill, text, subtle, border | Light: fill, text, subtle, border |
|---|---|---|---|
| **ok** | Healthy, protected, passed. | `#00FF9D` `#00FF9D` `#11291A` `#0E5934` | `#02A063` `#096F45` `#E1F2E5` `#56D691` |
| **info** | Neutral information. | `#00B4FF` `#00B4FF` `#132635` `#115276` | `#115276` `#096794` `#EAEEF4` `#84C7F1` |
| **attention** | Needs attention; degraded; warning. | `#FFAA00` `#FFAA00` `#2C2311` `#68470C` | `#B98102` `#825904` `#F3EDE3` `#F2B451` |
| **critical** | Critical; failed; destructive. | `#D4003A` `#FB7F7B` `#3E1917` `#991622` | `#D4003A` `#C20D26` `#F4ECEA` `#F3AEA7` |
| **ai** | Produced or proposed by a model. | `#A855F7` `#BE8EF9` `#301947` `#711AB2` | `#892DD3` `#892DD3` `#EDEDF5` `#CEB4F1` |
| **inactive** | Off, paused, unknown. | `#757483` `#888B9B` `#25232C` `#4C4C5B` | `#757483` `#615F70` `#EBEEF1` `#C0BEC6` |
<!-- END GENERATED:status -->

### Severity

<!-- BEGIN GENERATED:severity -->
| Severity | Level glyph | Dark fill | Light fill | Text on fill (dark / light) |
|---|---|---|---|---|
| Critical | 4 bars | `#D4003A` (signal red) | `#D4003A` (signal red) | `#FFFFFF` / `#FFFFFF` |
| High | 3 bars | `#EE6E3F` (signal orange) | `#E26800` (orange 40) | `#0A0A0F` / `#0A0A0F` |
| Medium | 2 bars | `#FFAA00` (signal amber) | `#825904` (amber 60) | `#0A0A0F` / `#FFFFFF` |
| Low | 1 bar | `#A3A3B0` (ink 30) | `#373947` (ink 80) | `#0A0A0F` / `#FFFFFF` |
| Info | 0 bars (outline) | `#757483` (ink 50) | `#888B9B` (ink 40) | `#FFFFFF` / `#0A0A0F` |

| Theme | Smallest distance, normal vision | Smallest distance, colour-vision deficiency |
|---|---|---|
| dark | 15.2 (high / medium) | 10.2 (critical / high) |
| light | 15.3 (critical / high) | 6.6 (critical / medium) |
<!-- END GENERATED:severity -->

### Ramps

Grades follow one rule: two colours 50 grades apart always reach 4.5:1, and 40 apart reach 3:1.

CMYK values are calculated and have not been proofed. Neon colours lose brightness in print, so ask the printer for a proof.

<!-- BEGIN GENERATED:palette -->
| Family | Grade | HEX | RGB | HSL | CMYK (unproofed) | On white | On the dark canvas |
|---|---|---|---|---|---|---|---|
| white | 0 | `#FFFFFF` | 255 255 255 | 0 0% 100% | 0 0 0 0 | 1.00:1 | 19.75:1 |
| ink | 2 | `#F7F8FA` | 247 248 250 | 220 23% 97% | 1 1 0 2 | 1.06:1 | 18.58:1 |
| ink | 5 | `#EBEEF1` | 235 238 241 | 210 18% 93% | 2 1 0 5 | 1.16:1 | 16.96:1 |
| ink | 10 | `#DCDDE2` | 220 221 226 | 230 9% 87% | 3 2 0 11 | 1.35:1 | 14.56:1 |
| ink | 20 | `#C0BEC6` | 192 190 198 | 255 7% 76% | 3 4 0 22 | 1.83:1 | 10.74:1 |
| ink | 30 | `#A3A3B0` | 163 163 176 | 240 8% 66% | 7 7 0 31 | 2.49:1 | 7.92:1 |
| ink | 40 | `#888B9B` | 136 139 155 | 231 9% 57% | 12 10 0 39 | 3.37:1 | 5.84:1 |
| ink | 50 | `#757483` | 117 116 131 | 244 6% 48% | 11 11 0 49 | 4.58:1 | 4.30:1 |
| ink | 60 | `#615F70` | 97 95 112 | 247 8% 41% | 13 15 0 56 | 6.21:1 | 3.17:1 |
| ink | 70 | `#4C4C5B` | 76 76 91 | 240 9% 33% | 16 16 0 64 | 8.42:1 | 2.34:1 |
| ink | 80 | `#373947` | 55 57 71 | 232 13% 25% | 23 20 0 72 | 11.42:1 | 1.72:1 |
| ink | 90 | `#25232C` | 37 35 44 | 253 11% 15% | 16 20 0 83 | 15.49:1 | 1.27:1 |
| ink | 93 | `#1A1C26` | 26 28 38 | 230 19% 13% | 32 26 0 85 | 16.96:1 | 1.16:1 |
| ink | 95 | `#16161F` | 22 22 31 | 240 17% 10% | 29 29 0 88 | 17.96:1 | 1.09:1 |
| ink | 96 | `#12121A` | 18 18 26 | 240 18% 9% | 31 31 0 90 | 18.63:1 | 1.06:1 |
| ink | 98 | `#0A0A0F` | 10 10 15 | 240 20% 5% | 33 33 0 94 | 19.75:1 | 1.00:1 |
| ink | 99 | `#050508` | 5 5 8 | 240 23% 3% | 37 37 0 97 | 20.35:1 | 1.03:1 |
| cyan | 5 | `#EAEEF4` | 234 238 244 | 216 31% 94% | 4 2 0 4 | 1.16:1 | 16.96:1 |
| cyan | 10 | `#CEE0EB` | 206 224 235 | 203 42% 86% | 12 5 0 8 | 1.35:1 | 14.56:1 |
| cyan | 20 | `#84C7F1` | 132 199 241 | 203 80% 73% | 45 17 0 5 | 1.83:1 | 10.74:1 |
| cyan | 30 | `#2DAEF0` | 45 174 240 | 200 87% 56% | 81 27 0 6 | 2.49:1 | 7.92:1 |
| cyan | 40 | `#0095D1` | 0 149 209 | 197 100% 41% | 100 29 0 18 | 3.37:1 | 5.84:1 |
| cyan | 50 | `#007DB3` | 0 125 179 | 198 100% 35% | 100 30 0 30 | 4.58:1 | 4.31:1 |
| cyan | 60 | `#096794` | 9 103 148 | 199 89% 31% | 94 30 0 42 | 6.21:1 | 3.17:1 |
| cyan | 70 | `#115276` | 17 82 118 | 201 75% 26% | 86 31 0 54 | 8.42:1 | 2.34:1 |
| cyan | 80 | `#183D55` | 24 61 85 | 204 56% 21% | 72 28 0 67 | 11.42:1 | 1.72:1 |
| cyan | 90 | `#132635` | 19 38 53 | 206 47% 14% | 64 28 0 79 | 15.48:1 | 1.27:1 |
| blue | 5 | `#EAEEF4` | 234 238 244 | 216 31% 94% | 4 2 0 4 | 1.16:1 | 16.96:1 |
| blue | 10 | `#D5DEEC` | 213 222 236 | 217 38% 88% | 10 6 0 7 | 1.35:1 | 14.56:1 |
| blue | 20 | `#A5C0F2` | 165 192 242 | 219 75% 80% | 32 21 0 5 | 1.83:1 | 10.74:1 |
| blue | 30 | `#77A4F6` | 119 164 246 | 219 88% 72% | 52 33 0 4 | 2.49:1 | 7.92:1 |
| blue | 40 | `#4888FD` | 72 136 253 | 219 98% 64% | 72 46 0 1 | 3.37:1 | 5.84:1 |
| blue | 50 | `#3470E4` | 52 112 228 | 220 77% 55% | 77 51 0 11 | 4.58:1 | 4.31:1 |
| blue | 60 | `#1F59CE` | 31 89 206 | 220 74% 46% | 85 57 0 19 | 6.21:1 | 3.17:1 |
| blue | 70 | `#0B44B3` | 11 68 179 | 220 88% 37% | 94 62 0 30 | 8.42:1 | 2.34:1 |
| blue | 80 | `#14367A` | 20 54 122 | 220 72% 28% | 84 56 0 52 | 11.42:1 | 1.72:1 |
| blue | 90 | `#102348` | 16 35 72 | 220 64% 17% | 78 51 0 72 | 15.48:1 | 1.27:1 |
| violet | 5 | `#EDEDF5` | 237 237 245 | 240 29% 95% | 3 3 0 4 | 1.16:1 | 16.96:1 |
| violet | 10 | `#E2DAED` | 226 218 237 | 265 35% 89% | 5 8 0 7 | 1.35:1 | 14.56:1 |
| violet | 20 | `#CEB4F1` | 206 180 241 | 266 69% 83% | 15 25 0 5 | 1.83:1 | 10.74:1 |
| violet | 30 | `#BE8EF9` | 190 142 249 | 267 90% 77% | 24 43 0 2 | 2.49:1 | 7.92:1 |
| violet | 40 | `#B166FF` | 177 102 255 | 269 100% 70% | 31 60 0 0 | 3.37:1 | 5.84:1 |
| violet | 50 | `#9D48ED` | 157 72 237 | 271 82% 61% | 34 70 0 7 | 4.58:1 | 4.31:1 |
| violet | 60 | `#892DD3` | 137 45 211 | 273 65% 50% | 35 79 0 17 | 6.21:1 | 3.17:1 |
| violet | 70 | `#711AB2` | 113 26 178 | 274 75% 40% | 37 85 0 30 | 8.42:1 | 2.34:1 |
| violet | 80 | `#512178` | 81 33 120 | 273 57% 30% | 32 72 0 53 | 11.42:1 | 1.72:1 |
| violet | 90 | `#301947` | 48 25 71 | 270 48% 19% | 32 65 0 72 | 15.48:1 | 1.27:1 |
| magenta | 5 | `#F5EBF1` | 245 235 241 | 324 33% 94% | 0 4 2 4 | 1.16:1 | 16.96:1 |
| magenta | 10 | `#ECD8E2` | 236 216 226 | 330 34% 89% | 0 8 4 7 | 1.35:1 | 14.56:1 |
| magenta | 20 | `#F3AACB` | 243 170 203 | 333 75% 81% | 0 30 16 5 | 1.83:1 | 10.74:1 |
| magenta | 30 | `#F779BD` | 247 121 189 | 328 89% 72% | 0 51 23 3 | 2.49:1 | 7.92:1 |
| magenta | 40 | `#ED4DA6` | 237 77 166 | 327 82% 62% | 0 68 30 7 | 3.37:1 | 5.84:1 |
| magenta | 50 | `#D23190` | 210 49 144 | 325 64% 51% | 0 77 31 18 | 4.58:1 | 4.30:1 |
| magenta | 60 | `#B7117B` | 183 17 123 | 322 83% 39% | 0 91 33 28 | 6.21:1 | 3.17:1 |
| magenta | 70 | `#91175F` | 145 23 95 | 325 73% 33% | 0 84 34 43 | 8.42:1 | 2.34:1 |
| magenta | 80 | `#671D45` | 103 29 69 | 328 56% 26% | 0 72 33 60 | 11.42:1 | 1.72:1 |
| magenta | 90 | `#3D172B` | 61 23 43 | 328 45% 16% | 0 62 30 76 | 15.48:1 | 1.27:1 |
| red | 5 | `#F4ECEA` | 244 236 234 | 12 31% 94% | 0 3 4 4 | 1.16:1 | 16.96:1 |
| red | 10 | `#EDD9D5` | 237 217 213 | 10 40% 88% | 0 8 10 7 | 1.35:1 | 14.56:1 |
| red | 20 | `#F3AEA7` | 243 174 167 | 6 76% 80% | 0 28 31 5 | 1.83:1 | 10.74:1 |
| red | 30 | `#FB7F7B` | 251 127 123 | 2 94% 73% | 0 49 51 2 | 2.49:1 | 7.92:1 |
| red | 40 | `#FD484E` | 253 72 78 | 358 98% 64% | 0 72 69 1 | 3.37:1 | 5.84:1 |
| red | 50 | `#E02C36` | 224 44 54 | 357 74% 53% | 0 80 76 12 | 4.58:1 | 4.31:1 |
| red | 60 | `#C20D26` | 194 13 38 | 352 87% 41% | 0 93 80 24 | 6.21:1 | 3.17:1 |
| red | 70 | `#991622` | 153 22 34 | 355 75% 34% | 0 86 78 40 | 8.42:1 | 2.34:1 |
| red | 80 | `#6D1C21` | 109 28 33 | 356 59% 27% | 0 74 70 57 | 11.42:1 | 1.72:1 |
| red | 90 | `#3E1917` | 62 25 23 | 3 46% 17% | 0 60 63 76 | 15.48:1 | 1.27:1 |
| orange | 5 | `#F5ECE7` | 245 236 231 | 21 41% 93% | 0 4 6 4 | 1.16:1 | 16.96:1 |
| orange | 10 | `#ECDACE` | 236 218 206 | 24 44% 87% | 0 8 13 7 | 1.35:1 | 14.56:1 |
| orange | 20 | `#F4B08A` | 244 176 138 | 22 83% 75% | 0 28 43 4 | 1.83:1 | 10.74:1 |
| orange | 30 | `#FA8439` | 250 132 57 | 23 95% 60% | 0 47 77 2 | 2.49:1 | 7.92:1 |
| orange | 40 | `#E26800` | 226 104 0 | 28 100% 44% | 0 54 100 11 | 3.37:1 | 5.84:1 |
| orange | 50 | `#BE5800` | 190 88 0 | 28 100% 37% | 0 54 100 25 | 4.57:1 | 4.31:1 |
| orange | 60 | `#9E4804` | 158 72 4 | 26 95% 32% | 0 54 97 38 | 6.20:1 | 3.18:1 |
| orange | 70 | `#7B3C0C` | 123 60 12 | 26 82% 26% | 0 51 90 52 | 8.42:1 | 2.34:1 |
| orange | 80 | `#5A2E18` | 90 46 24 | 20 58% 22% | 0 49 73 65 | 11.42:1 | 1.72:1 |
| orange | 90 | `#351F12` | 53 31 18 | 22 49% 14% | 0 42 66 79 | 15.48:1 | 1.27:1 |
| amber | 5 | `#F3EDE3` | 243 237 227 | 38 40% 92% | 0 2 7 5 | 1.16:1 | 16.96:1 |
| amber | 10 | `#ECDBC3` | 236 219 195 | 35 52% 85% | 0 7 17 7 | 1.35:1 | 14.56:1 |
| amber | 20 | `#F2B451` | 242 180 81 | 37 86% 63% | 0 26 67 5 | 1.83:1 | 10.74:1 |
| amber | 30 | `#D39A29` | 211 154 41 | 40 67% 49% | 0 27 81 17 | 2.49:1 | 7.92:1 |
| amber | 40 | `#B98102` | 185 129 2 | 42 98% 37% | 0 30 99 27 | 3.38:1 | 5.83:1 |
| amber | 50 | `#9B6D02` | 155 109 2 | 42 97% 31% | 0 30 99 39 | 4.58:1 | 4.30:1 |
| amber | 60 | `#825904` | 130 89 4 | 40 94% 26% | 0 32 97 49 | 6.21:1 | 3.17:1 |
| amber | 70 | `#68470C` | 104 71 12 | 38 79% 23% | 0 32 88 59 | 8.41:1 | 2.34:1 |
| amber | 80 | `#4B3616` | 75 54 22 | 36 55% 19% | 0 28 71 71 | 11.42:1 | 1.72:1 |
| amber | 90 | `#2C2311` | 44 35 17 | 40 44% 12% | 0 20 61 83 | 15.49:1 | 1.27:1 |
| green | 5 | `#E1F2E5` | 225 242 229 | 134 40% 92% | 7 0 5 5 | 1.16:1 | 16.96:1 |
| green | 10 | `#AAECC2` | 170 236 194 | 142 63% 80% | 28 0 18 7 | 1.35:1 | 14.56:1 |
| green | 20 | `#56D691` | 86 214 145 | 148 61% 59% | 60 0 32 16 | 1.83:1 | 10.74:1 |
| green | 30 | `#2FBA79` | 47 186 121 | 152 60% 46% | 75 0 35 27 | 2.49:1 | 7.91:1 |
| green | 40 | `#02A063` | 2 160 99 | 157 98% 32% | 99 0 38 37 | 3.38:1 | 5.84:1 |
| green | 50 | `#018750` | 1 135 80 | 155 99% 27% | 99 0 41 47 | 4.58:1 | 4.31:1 |
| green | 60 | `#096F45` | 9 111 69 | 155 85% 24% | 92 0 38 56 | 6.22:1 | 3.17:1 |
| green | 70 | `#0E5934` | 14 89 52 | 150 73% 20% | 84 0 42 65 | 8.40:1 | 2.34:1 |
| green | 80 | `#1A412D` | 26 65 45 | 149 43% 18% | 60 0 31 75 | 11.42:1 | 1.72:1 |
| green | 90 | `#11291A` | 17 41 26 | 142 41% 11% | 59 0 37 84 | 15.48:1 | 1.27:1 |
| teal | 5 | `#DDF2F0` | 221 242 240 | 174 45% 91% | 9 0 1 5 | 1.16:1 | 16.96:1 |
| teal | 10 | `#A6EAE2` | 166 234 226 | 173 62% 78% | 29 0 3 8 | 1.35:1 | 14.56:1 |
| teal | 20 | `#54D2C7` | 84 210 199 | 175 58% 58% | 60 0 5 18 | 1.83:1 | 10.74:1 |
| teal | 30 | `#2FB6AE` | 47 182 174 | 176 59% 45% | 74 0 4 29 | 2.49:1 | 7.92:1 |
| teal | 40 | `#029C96` | 2 156 150 | 178 97% 31% | 99 0 4 39 | 3.38:1 | 5.82:1 |
| teal | 50 | `#01847A` | 1 132 122 | 175 98% 26% | 99 0 8 48 | 4.58:1 | 4.31:1 |
| teal | 60 | `#066D64` | 6 109 100 | 175 90% 23% | 94 0 8 57 | 6.21:1 | 3.17:1 |
| teal | 70 | `#0E5750` | 14 87 80 | 174 72% 20% | 84 0 8 66 | 8.40:1 | 2.34:1 |
| teal | 80 | `#1A403A` | 26 64 58 | 171 42% 18% | 59 0 9 75 | 11.42:1 | 1.72:1 |
| teal | 90 | `#122825` | 18 40 37 | 172 38% 11% | 55 0 7 84 | 15.48:1 | 1.27:1 |
<!-- END GENERATED:palette -->

### Contrast: text on surfaces

Dark theme:

<!-- BEGIN GENERATED:contrast-dark -->
| Token | Value | On sunken `#050508` | On canvas `#0A0A0F` | On raised `#12121A` | On overlay `#16161F` |
|---|---|---|---|---|---|
| `text.strong` | `#FFFFFF` | 20.35:1 AAA | 19.75:1 AAA | 18.63:1 AAA | 17.96:1 AAA |
| `text.primary` | `#DCDDE2` | 15.00:1 AAA | 14.56:1 AAA | 13.73:1 AAA | 13.24:1 AAA |
| `text.secondary` | `#A3A3B0` | 8.16:1 AAA | 7.92:1 AAA | 7.47:1 AAA | 7.20:1 AAA |
| `text.muted` | `#888B9B` | 6.02:1 AA | 5.84:1 AA | 5.51:1 AA | 5.31:1 AA |
| `text.link` | `#00B4FF` | 8.69:1 AAA | 8.43:1 AAA | 7.96:1 AAA | 7.67:1 AAA |
| `status.ok-fg` | `#00FF9D` | 15.30:1 AAA | 14.85:1 AAA | 14.00:1 AAA | 13.51:1 AAA |
| `status.info-fg` | `#00B4FF` | 8.69:1 AAA | 8.43:1 AAA | 7.96:1 AAA | 7.67:1 AAA |
| `status.attention-fg` | `#FFAA00` | 10.66:1 AAA | 10.34:1 AAA | 9.76:1 AAA | 9.41:1 AAA |
| `status.critical-fg` | `#FB7F7B` | 8.16:1 AAA | 7.92:1 AAA | 7.47:1 AAA | 7.20:1 AAA |
| `status.ai-fg` | `#BE8EF9` | 8.16:1 AAA | 7.92:1 AAA | 7.47:1 AAA | 7.21:1 AAA |
| `status.inactive-fg` | `#888B9B` | 6.02:1 AA | 5.84:1 AA | 5.51:1 AA | 5.31:1 AA |
<!-- END GENERATED:contrast-dark -->

Light theme:

<!-- BEGIN GENERATED:contrast-light -->
| Token | Value | On sunken `#F7F8FA` | On canvas `#FFFFFF` | On raised `#FFFFFF` | On overlay `#FFFFFF` |
|---|---|---|---|---|---|
| `text.strong` | `#0A0A0F` | 18.58:1 AAA | 19.75:1 AAA | 19.75:1 AAA | 19.75:1 AAA |
| `text.primary` | `#0A0A0F` | 18.58:1 AAA | 19.75:1 AAA | 19.75:1 AAA | 19.75:1 AAA |
| `text.secondary` | `#4C4C5B` | 7.92:1 AAA | 8.42:1 AAA | 8.42:1 AAA | 8.42:1 AAA |
| `text.muted` | `#615F70` | 5.84:1 AA | 6.21:1 AA | 6.21:1 AA | 6.21:1 AA |
| `text.link` | `#096794` | 5.84:1 AA | 6.21:1 AA | 6.21:1 AA | 6.21:1 AA |
| `status.ok-fg` | `#096F45` | 5.86:1 AA | 6.22:1 AA | 6.22:1 AA | 6.22:1 AA |
| `status.info-fg` | `#096794` | 5.84:1 AA | 6.21:1 AA | 6.21:1 AA | 6.21:1 AA |
| `status.attention-fg` | `#825904` | 5.84:1 AA | 6.21:1 AA | 6.21:1 AA | 6.21:1 AA |
| `status.critical-fg` | `#C20D26` | 5.84:1 AA | 6.21:1 AA | 6.21:1 AA | 6.21:1 AA |
| `status.ai-fg` | `#892DD3` | 5.84:1 AA | 6.21:1 AA | 6.21:1 AA | 6.21:1 AA |
| `status.inactive-fg` | `#615F70` | 5.84:1 AA | 6.21:1 AA | 6.21:1 AA | 6.21:1 AA |
<!-- END GENERATED:contrast-light -->

### Contrast: fills on surfaces

Dark theme:

<!-- BEGIN GENERATED:fill-dark -->
| Token | Value | On sunken `#050508` | On canvas `#0A0A0F` | On raised `#12121A` | On overlay `#16161F` |
|---|---|---|---|---|---|
| `brand.primary` | `#00B4FF` | 8.69:1 AAA | 8.43:1 AAA | 7.96:1 AAA | 7.67:1 AAA |
| `border.control` | `#757483` | 4.44:1 AA large | 4.30:1 AA large | 4.06:1 AA large | 3.92:1 AA large |
| `border.focus` | `#00B4FF` | 8.69:1 AAA | 8.43:1 AAA | 7.96:1 AAA | 7.67:1 AAA |
| `status.ok` | `#00FF9D` | 15.30:1 AAA | 14.85:1 AAA | 14.00:1 AAA | 13.51:1 AAA |
| `status.info` | `#00B4FF` | 8.69:1 AAA | 8.43:1 AAA | 7.96:1 AAA | 7.67:1 AAA |
| `status.attention` | `#FFAA00` | 10.66:1 AAA | 10.34:1 AAA | 9.76:1 AAA | 9.41:1 AAA |
| `status.critical` | `#D4003A` | 3.74:1 AA large | 3.63:1 AA large | 3.42:1 AA large | 3.30:1 AA large |
| `status.ai` | `#A855F7` | 5.14:1 AA | 4.99:1 AA | 4.70:1 AA | 4.54:1 AA |
| `status.inactive` | `#757483` | 4.44:1 AA large | 4.30:1 AA large | 4.06:1 AA large | 3.92:1 AA large |
| `severity.critical` | `#D4003A` | 3.74:1 AA large | 3.63:1 AA large | 3.42:1 AA large | 3.30:1 AA large |
| `severity.high` | `#EE6E3F` | 6.72:1 AA | 6.52:1 AA | 6.15:1 AA | 5.93:1 AA |
| `severity.medium` | `#FFAA00` | 10.66:1 AAA | 10.34:1 AAA | 9.76:1 AAA | 9.41:1 AAA |
| `severity.low` | `#A3A3B0` | 8.16:1 AAA | 7.92:1 AAA | 7.47:1 AAA | 7.20:1 AAA |
| `severity.info` | `#757483` | 4.44:1 AA large | 4.30:1 AA large | 4.06:1 AA large | 3.92:1 AA large |
<!-- END GENERATED:fill-dark -->

Light theme:

<!-- BEGIN GENERATED:fill-light -->
| Token | Value | On sunken `#F7F8FA` | On canvas `#FFFFFF` | On raised `#FFFFFF` | On overlay `#FFFFFF` |
|---|---|---|---|---|---|
| `brand.primary` | `#007DB3` | 4.31:1 AA large | 4.58:1 AA | 4.58:1 AA | 4.58:1 AA |
| `border.control` | `#757483` | 4.31:1 AA large | 4.58:1 AA | 4.58:1 AA | 4.58:1 AA |
| `border.focus` | `#007DB3` | 4.31:1 AA large | 4.58:1 AA | 4.58:1 AA | 4.58:1 AA |
| `status.ok` | `#02A063` | 3.18:1 AA large | 3.38:1 AA large | 3.38:1 AA large | 3.38:1 AA large |
| `status.info` | `#115276` | 7.92:1 AAA | 8.42:1 AAA | 8.42:1 AAA | 8.42:1 AAA |
| `status.attention` | `#B98102` | 3.18:1 AA large | 3.38:1 AA large | 3.38:1 AA large | 3.38:1 AA large |
| `status.critical` | `#D4003A` | 5.11:1 AA | 5.43:1 AA | 5.43:1 AA | 5.43:1 AA |
| `status.ai` | `#892DD3` | 5.84:1 AA | 6.21:1 AA | 6.21:1 AA | 6.21:1 AA |
| `status.inactive` | `#757483` | 4.31:1 AA large | 4.58:1 AA | 4.58:1 AA | 4.58:1 AA |
| `severity.critical` | `#D4003A` | 5.11:1 AA | 5.43:1 AA | 5.43:1 AA | 5.43:1 AA |
| `severity.high` | `#E26800` | 3.18:1 AA large | 3.37:1 AA large | 3.37:1 AA large | 3.37:1 AA large |
| `severity.medium` | `#825904` | 5.84:1 AA | 6.21:1 AA | 6.21:1 AA | 6.21:1 AA |
| `severity.low` | `#373947` | 10.74:1 AAA | 11.42:1 AAA | 11.42:1 AAA | 11.42:1 AAA |
| `severity.info` | `#888B9B` | 3.18:1 AA large | 3.37:1 AA large | 3.37:1 AA large | 3.37:1 AA large |
<!-- END GENERATED:fill-light -->

### Text on fills

<!-- BEGIN GENERATED:on-fill -->
| Pair | Dark | Light |
|---|---|---|
| `brand.on-primary` on `brand.primary` | `#0A0A0F` on `#00B4FF` 8.43:1 | `#FFFFFF` on `#007DB3` 4.58:1 |
| `brand.on-primary` on `brand.primary-hover` | `#0A0A0F` on `#5CC3FF` 10.06:1 | `#FFFFFF` on `#096794` 6.21:1 |
| `brand.on-primary` on `brand.primary-pressed` | `#0A0A0F` on `#0095D1` 5.84:1 | `#FFFFFF` on `#115276` 8.42:1 |
| `status.on-ok` on `status.ok` | `#0A0A0F` on `#00FF9D` 14.85:1 | `#0A0A0F` on `#02A063` 5.84:1 |
| `status.on-info` on `status.info` | `#0A0A0F` on `#00B4FF` 8.43:1 | `#FFFFFF` on `#115276` 8.42:1 |
| `status.on-attention` on `status.attention` | `#0A0A0F` on `#FFAA00` 10.34:1 | `#0A0A0F` on `#B98102` 5.83:1 |
| `status.on-critical` on `status.critical` | `#FFFFFF` on `#D4003A` 5.43:1 | `#FFFFFF` on `#D4003A` 5.43:1 |
| `status.on-ai` on `status.ai` | `#0A0A0F` on `#A855F7` 4.99:1 | `#FFFFFF` on `#892DD3` 6.21:1 |
| `status.on-inactive` on `status.inactive` | `#FFFFFF` on `#757483` 4.58:1 | `#FFFFFF` on `#757483` 4.58:1 |
| `severity.on-critical` on `severity.critical` | `#FFFFFF` on `#D4003A` 5.43:1 | `#FFFFFF` on `#D4003A` 5.43:1 |
| `severity.on-high` on `severity.high` | `#0A0A0F` on `#EE6E3F` 6.52:1 | `#0A0A0F` on `#E26800` 5.84:1 |
| `severity.on-medium` on `severity.medium` | `#0A0A0F` on `#FFAA00` 10.34:1 | `#FFFFFF` on `#825904` 6.21:1 |
| `severity.on-low` on `severity.low` | `#0A0A0F` on `#A3A3B0` 7.92:1 | `#FFFFFF` on `#373947` 11.42:1 |
| `severity.on-info` on `severity.info` | `#FFFFFF` on `#757483` 4.58:1 | `#0A0A0F` on `#888B9B` 5.84:1 |
<!-- END GENERATED:on-fill -->

## Typography

<!-- BEGIN GENERATED:fonts -->
| Token | Stack | Use |
|---|---|---|
| `--hp-font-family-sans` | `"Inter", "Inter Variable", system-ui, -apple-system, "Segoe UI", "Roboto", "Helvetica Neue", "Arial", sans-serif` | Text face for marketing, documents and decks. SIL OFL 1.1. Self-host; never load from a CDN. |
| `--hp-font-family-ui` | `-apple-system, BlinkMacSystemFont, "Segoe UI", "Inter", system-ui, "Roboto", sans-serif` | Product UI. System stack first: the console is served from the device, so it ships zero font bytes. |
| `--hp-font-family-mono` | `"JetBrains Mono", ui-monospace, "SF Mono", "Cascadia Mono", "Menlo", "Consolas", "Liberation Mono", monospace` | Brand and data face: labels, KPIs, evidence, code, terminal. SIL OFL 1.1. |
<!-- END GENERATED:fonts -->

Inter and JetBrains Mono are under the SIL Open Font License 1.1. Romanian needs the Latin Extended files (ș, ț with a comma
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
| `display` | sans | 40 to 72 px | 1.05 | 700 | -0.03 em | Sentence | Hero headline. One per page. |
| `h1` | sans | 36 to 56 px | 1.1 | 700 | -0.025 em | Sentence | Page headline. |
| `h2` | sans | 30 to 40 px | 1.15 | 700 | -0.02 em | Sentence | Section headline. |
| `h3` | sans | 24 to 30 px | 1.2 | 600 | -0.015 em | Sentence | Sub-section headline. |
| `h4` | sans | 20 to 24 px | 1.3 | 600 | -0.01 em | Sentence | Card headline. |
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
| 1 | cyan | `#0095D1` (cyan 40) | `#007DB3` (cyan 50) |
| 2 | amber | `#B98102` (amber 40) | `#B98102` (amber 40) |
| 3 | violet | `#9D48ED` (violet 50) | `#9D48ED` (violet 50) |
| 4 | green | `#02A063` (green 40) | `#02A063` (green 40) |
| 5 | magenta | `#ED4DA6` (magenta 40) | `#ED4DA6` (magenta 40) |
| 6 | blue | `#4888FD` (blue 40) | `#0B44B3` (blue 70) |
| 7 | orange | `#9E4804` (orange 60) | `#7B3C0C` (orange 70) |
| 8 | teal | `#029C96` (teal 40) | `#029C96` (teal 40) |

| Step | Dark | Light | Meaning |
|---|---|---|---|
| sequential 1 | `#096794` | `#2DAEF0` | Sequential step 1 of 5, low to high. One hue; more is brighter. |
| sequential 2 | `#007DB3` | `#0095D1` | Sequential step 2 of 5, low to high. One hue; more is brighter. |
| sequential 3 | `#0095D1` | `#007DB3` | Sequential step 3 of 5, low to high. One hue; more is brighter. |
| sequential 4 | `#2DAEF0` | `#096794` | Sequential step 4 of 5, low to high. One hue; more is brighter. |
| sequential 5 | `#84C7F1` | `#115276` | Sequential step 5 of 5, low to high. One hue; more is brighter. |
| diverging 1 | `#2DAEF0` | `#115276` | Diverging step 1 of 5: strongly below the baseline. |
| diverging 2 | `#096794` | `#0095D1` | Diverging step 2 of 5: below the baseline. |
| diverging 3 | `#4C4C5B` | `#C0BEC6` | Diverging step 3 of 5: neutral midpoint the baseline. |
| diverging 4 | `#9E4804` | `#E26800` | Diverging step 4 of 5: above the baseline. |
| diverging 5 | `#FA8439` | `#7B3C0C` | Diverging step 5 of 5: strongly above the baseline. |
<!-- END GENERATED:charts -->

## Right and wrong

<!-- BEGIN GENERATED:scenarios-visual -->
| Situation | Right | Wrong | Reason |
|---|---|---|---|
| A badge for something new | The info status tokens. | A new hex value, or signal green because it looks fresh. | Green means healthy, and only healthy. |
| Making a key number stand out | Size and weight: the KPI type token in the strong text colour. | Neon cyan text, or a glow. | Neon is signal. A glow on a number says alert. |
| A chart with three series | Series 1 to 3 in order, with a legend or direct labels. | Status colours, the gradient, or red for the competitor. | Status colours are reserved. A fixed order keeps one colour for one entity. |
| The logo on a background | White on dark, HookProbe Black on light, with clear space of one cap height. | A cyan or gradient logo, an outline, a shadow, or a busy photograph behind it. | One colour keeps the mark legible down to 20 px. |
| Raising a card in the dark theme | A tonal step, raised on canvas, plus a hairline border. | A drop shadow, or a glow. | Shadows vanish on near-black, and glow is reserved for live state. |
| Using the cyan-to-green gradient | Once per view at most: a hero rule, the QSecBit orb, one accent line. | Gradient text, gradient buttons, gradient card backgrounds. | A signature used everywhere stops being one. |
| Keyboard focus | A 2 px focus ring with a 2 px offset on every interactive element. | `outline: none` with a colour change only. | Operators use keyboards, and a focus that cannot be seen fails WCAG 2.4.7. |
| Documents, print and bright rooms | The light theme: the same token names with their light values. | A CSS filter that inverts the dark interface, or dark slides sent to a printer. | Light values are chosen per token, not flipped. |
| An icon | A stroke icon on the 24 px grid that inherits the text colour. | An emoji or a dingbat such as a check mark character. | Text pictographs change shape and colour with the operating system. |
| Spacing that does not quite fit | The nearest value on the scale: 4, 8, 12, 16, 24, 32. | 5, 7, 10 or 15 px to make it fit. | An off-scale value is the first sign of a one-off. |
| Cyan text on white | The light-theme link colour from the tokens | HookProbe Cyan #00B4FF | The bright cyan is too light to read on white |
| Architecture diagram | Boxes with 1px lines, labelled arrows, one cyan focus node | A different colour for every box | Colour that carries no meaning hides the one that does |
| Network topology | Shape for the device type, colour only for state | Colour for the device type | State must be the first thing seen |
<!-- END GENERATED:scenarios-visual -->

## Moving Mission Control to these tokens

Load `dist/legacy-bridge.css` after `dist/tokens.css`: today's names keep working with the new values. Then rename.

<!-- BEGIN GENERATED:bridge -->
| Today | Value today | Becomes | New value (dark) | Change |
|---|---|---|---|---|
| `--hp-void` | `#050508` | `--hp-color-surface-sunken` | `#050508` | same |
| `--hp-canvas` | `#0a0a0f` | `--hp-color-surface-canvas` | `#0A0A0F` | same |
| `--hp-surface` | `#12121a` | `--hp-color-surface-raised` | `#12121A` | same |
| `--hp-surface-elevated` | `#16161f` | `--hp-color-surface-overlay` | `#16161F` | same |
| `--hp-border` | `rgba(255,255,255,0.07)` | `--hp-color-border-subtle` | `rgb(255 255 255 / 0.07)` | same |
| `--hp-border-accent` | `rgba(0,180,255,0.18)` | `--hp-color-border-accent` | `rgb(0 180 255 / 0.18)` | same |
| `--hp-cyan` | `#00B4FF` | `--hp-color-brand-primary` | `#00B4FF` | same |
| `--hp-blue` | `#00B4FF` | `--hp-color-brand-primary` | `#00B4FF` | same; duplicate name, retire |
| `--hp-green` | `#00FF9D` | `--hp-color-status-ok` | `#00FF9D` | same |
| `--hp-purple` | `#A855F7` | `--hp-color-status-ai` | `#A855F7` | same |
| `--hp-amber` | `#ffaa00` | `--hp-color-status-attention` | `#FFAA00` | same |
| `--hp-red` | `#FF6B6B` | `--hp-color-status-critical` | `#D4003A` | changed: fills become signal red; red text moves to status-critical-fg (#FB7F7B, close to today) |
| `--hp-orange` | `#ff6b00` | `--hp-color-severity-high` | `#EE6E3F` | changed: re-stepped so high separates from critical and medium |
| `--hp-grey` | `#5a5a6a` | `--hp-color-text-disabled` | `#615F70` | changed slightly; disabled text only (2.9:1 fails as content) |
| `--hp-text-primary` | `#e0e0e0` | `--hp-color-text-primary` | `#DCDDE2` | near-identical; neutral now tinted toward the brand hue |
| `--hp-text-secondary` | `#9a9aab` | `--hp-color-text-secondary` | `#A3A3B0` | near-identical |
| `--hp-text-muted` | `#8a8a9a` | `--hp-color-text-muted` | `#888B9B` | near-identical |
| `--hp-text-label` | `#858596` | `--hp-color-text-muted` | `#888B9B` | merged into muted |
| `--hp-font` | `system stack` | `--hp-font-family-ui` | `-apple-system, BlinkMacSystemFont, "Segoe UI", "Inter", system-ui, "Roboto", sans-serif` | same |
| `--hp-font-mono` | `JetBrains Mono stack` | `--hp-font-family-mono` | `"JetBrains Mono", ui-monospace, "SF Mono", "Cascadia Mono", "Menlo", "Consolas", "Liberation Mono", monospace` | same face; longer fallback list |
| `--hp-radius` | `8px` | `--hp-radius-md` | `8px` | same |
| `--hp-gap` | `16px` | `--hp-space-16` | `16px` | same |
| `--hp-gradient` | `linear-gradient(135deg,#00B4FF,#00FF9D)` | `--hp-gradient-signature` | `linear-gradient(135deg, #00b4ff 0%, #00ff9d 100%)` | same |
| `--hp-glass` | `rgba(10,10,15,0.7)` | `--hp-color-surface-glass` | `rgb(10 10 15 / 0.7)` | same |
| `--hp-glow-cyan` | `cyan glow` | `--hp-shadow-glow` | `0 0 24px 0 rgb(0 180 255 / 0.25)` | one glow token replaces three |
<!-- END GENERATED:bridge -->

## Icons, pictures and screenshots

- **Icons:** 24px grid, 1.7px stroke, round caps and joins, no fill, the text colour, at 16, 20 or 24px, always with a label unless the meaning is universal.
- **Photography:** real devices and real places, natural light. No hooded figures, padlocks, code rain or glowing globes.
- **Illustration:** flat, 1px lines on the surface colours, one cyan accent.
- **Screenshots:** the real product. Write "simulated data" on the picture when it is. Remove names, addresses and keys.
