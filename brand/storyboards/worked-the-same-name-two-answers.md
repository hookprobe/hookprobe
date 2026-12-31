<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: The same name, two answers

[Scenario 33](scenarios-3.md#33--the-same-name-two-answers) taken through [the five acts](template.md), shot by shot, for 45 seconds. It can be copied into
`brand/films/the-same-name-two-answers/film.json`.

**State: a storyboard, proposed on 2026-12-31.** There is no film project, no rough film and no approval. The operator sees the idea first.

This film has no attack and no event. Nothing is noticed, and no ring closes: a person has chosen, and the film shows what the choice does.

## The idea

| Entry | Answer |
|---|---|
| `subject` | Shield, the filter for names, and the level that each device can have |
| `meaning` | A filter that is the same for the whole house is too strict for one device and too loose for another. So most people turn it off |
| `conflict` | The television stops working when its maker's names are refused. The laptop should not be followed around by them |
| `takeaway` | The filter has three levels, and each device can have its own. Names known for malware and phishing are refused at every one |
| `feeling` | A setting that fits. The ease of a house where not everybody has to wear the same coat |
| `idea` | A small table of dots. A lit dot is an answer, a dark one is "no such name". Two rows of the table are dark in every column |
| `arc` | From two devices that ask the same thing and get two answers, to the table that explains it, to the real page where the owner made the choice |
| `carries` | The name that both asked for. It is one row of the table, lit in one column and dark in the next |

## What the pictures stand for

| We see | It means |
|---|---|
| Two white dots of the house, each with a name | A television and a laptop |
| A short row of dots that rises from each to the lit dot, at the same moment | Both ask for the same name |
| A short row that comes back lit | The name was answered |
| A short row that comes back dark | The answer was "no such name". The filter refused it |
| A table of dots: three columns, four rows | The three levels, and four kinds of names |
| A row of the table that is dark in every column | That kind of name is refused at every level |
| A device that takes its place above a column | The level that the owner chose for it |

## The shots

Forty-five seconds, thirty pictures a second. There is no `door`, no `floors`, no ring and no `record`. The real page stands in the place of the decision.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 4 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 4 to 12 | illustration | `dns-filter-levels` |
| 3 | `method` | 12 to 30 | architecture | `dns-filter-levels`, `os/kernel/kernel/src/shield.rs:Level`, `os/kernel/kernel/src/devpolicy.rs:ShieldProfile` |
| 4 | `screen` | 30 to 38 | footage | `dns-filter-levels`, `console-on-the-device`, `os/mission-control/src/components/ProtectApp.tsx` |
| 5 | `ending` | 38 to 45 | illustration | `no-account-no-cloud` |

### 1 · `night`, 0 to 4

- **shows:** The field at night, with the lit dot and its ring. Two dots near it are a little brighter than the rest.
- **position, camera:** Above the field, at an angle. A slow move towards the two dots, which goes on to second 12.
- **sound:** `bed`. `node` at 1.4.
- **moves, techniques:** `grid.reveal`, `node.activate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** The two dots get their names.

### 2 · `arrival`, 4 to 12

- **shows:** Two dots of the house, with a name under each: television and laptop. At the same moment a short row of dots rises from each of them to the lit dot. Both rows carry
  the same label: the name they ask for. Two rows come back. The one to the television is lit. The one to the laptop is dark.
- **light:** Unchanged. Everything is white. A dark row is the white of a dot that is not lit, and it has no other colour.
- **particles:** Both rows rise at 5.4 and reach the lit dot at 6.4. Both come back from 7.6 and arrive at 8.6.
- **sound:** `bed`. `step` at 6.4. `step` at 8.6, and `dull`, soft, with it.
- **moves, techniques:** `signal.propagate`, `typography.reveal`; [`signal-journey`](../records/techniques/signal-journey.json).
- **becomes:** The camera rises, and the two dots move apart to make room for a table.

### 3 · `method`, 12 to 30

- **shows:** A table of dots appears between the two devices. Three columns, with a word above each: "Relaxed", "Balanced", "Strict". Four rows, with a word beside each: malware,
  phishing, ads, trackers. The rows appear one after the other.
  **Malware and phishing.** Dark in all three columns.
  **Ads and trackers.** Lit in the first column, dark in the second and the third.
  Then the two devices move. The television takes its place above the first column, the laptop above the third. The label of the name they asked for appears beside the row
  "ads". Under the television that row is lit. Under the laptop it is dark.
- **place:** The field, seen as a plan. The table lies in it as a part of the grid.
- **position, camera:** Square above the table, at rest.
- **light:** Flat. This is a drawing, and it looks like one. The lit dot is Sunlit Clay, as always. Nothing else has a colour.
- **particles:** The columns and their words appear at 12.6. The rows appear at 14.0, 15.0, 17.6 and 18.6. The devices move from 22.0 to 23.4. The label of the name appears at 24.0.
  The two dots of the row "ads" under the devices get a little larger from 24.6 to 26.0, and go back.
- **sound:** `bed`. `step`, soft, for each row. `node` at 23.4.
- **moves, techniques:** `typography.reveal`, `node.activate`; [`particle`](../records/techniques/particle.json), with notes over the scene.
- **becomes:** The two names stay, and the table becomes the page.

### 4 · `screen`, 30 to 38

- **shows:** Mission Control, on the page that lists what the owner has set for single devices. The television and the laptop stand there, each with its level.
- **place:** The real page, photographed by `film.py` with sample data.
- **position, camera:** Square in front of it. A slow push towards the two rows, which rests at 34.0.
- **sound:** `bed`.
- **moves, techniques:** [`mission-control-reveal`](../records/techniques/mission-control-reveal.json).
- **becomes:** The page is the field, seen from above.

### 5 · `ending`, 38 to 45

- **shows:** The field from above, with the lit dot and its ring. The two dots are calm. The logo arrives at 42.0.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 41.5. Then it rests.
- **light:** From 42 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 38.6.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `two` | 4.6 | 8.0 | Two devices ask for the same name. | 3.3 s |
| `one` | 8.4 | 11.8 | One gets an answer. One does not. | 3.3 s |
| `levels` | 12.6 | 15.4 | The filter has three levels. | 2.7 s |
| `never` | 15.8 | 19.6 | Some names are refused at every level. | 3.3 s |
| `ads` | 19.8 | 22.6 | Ads and trackers: your choice. | 2.7 s |
| `each` | 24.2 | 27.6 | Each device can have its own level. | 3.3 s |
| `you` | 30.8 | 34.0 | You chose that, device by device. | 3.0 s |
| `local` | 38.6 | 41.6 | No account. No cloud. | 2.3 s |

From 42.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration" from 4 to 30. "Sample data" from 30 to 38.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| Under the two dots | television · laptop |
| Beside the rows that rise | ads.example |
| Above the columns | Relaxed · Balanced · Strict |
| Beside the rows of the table | malware · phishing · ads · trackers |

## Before the rough film

- **The table, as the code has it** (`shield.rs:Level`). Names known for malware and phishing: refused at every level. Ads and trackers: answered at "Relaxed", refused from
  "Balanced" on. The film shows these four kinds.
- **Two more kinds, which the film does not show.** A list of other unwanted names is refused from "Balanced" on. Names for adults are refused only at "Strict", and only if the
  owner has switched that on. No film shows a child or a family: the film is about devices.
- **"Known" means on a list.** The filter refuses the names that stand on its signed lists. No word says that all malware or all ads are refused.
- **A device with the filter switched off** still gets no answer for names known for malware and phishing. So the headline `never` is true of every device.
- **The level of the house, and the level of a device.** A device without a setting of its own has the level of the house, which is "Balanced" unless the owner chose another
  (`devpolicy.rs:ShieldProfile`). The film shows two devices that have their own.
- **The words of the levels** are those of the page: "Relaxed", "Balanced", "Strict". One sample text of the page says that "Relaxed" refuses ads. The code says that it does not.
  The film follows the code, and the software side is told.
- **Only names that are asked through the device.** A device that asks somebody else for names is the film of [scenario 18](scenarios-2.md#18--the-side-door), which follows this
  one well. No word says "cannot be bypassed".
- **The page** is photographed with made-up devices, and "Sample data" stands in the corner. As I read the code, a device's own level stands in the list of the owner's rules, as
  "Shield profile". Read the page for its route and its real rows before the rough film. If it shows no level for a device, the shot stays a drawing.
- **The name in the picture** is under a domain reserved for examples. A kind of name, never the name of a company.
- **What was proven on hardware.** The check of the levels passed, twelve of twelve.
- **What is new here:** a table of dots in the grid, with lit and dark places, and a row that comes back dark. The operator has seen neither in a picture.
- **Never:** "blocks all ads", "keeps children safe", "cannot be bypassed".
