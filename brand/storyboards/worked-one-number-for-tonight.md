<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: One number for tonight

[Scenario 3](scenarios.md#3--one-number-for-tonight) taken through [the five acts](template.md), shot by shot, for 45 seconds. It can be copied into `brand/films/one-number-for-tonight/film.json`.

**State: a storyboard, proposed on 2026-12-30.** There is no film project, no rough film and no approval. The operator sees the idea first.

**Status to show in the film:** "Works in QEMU. Not yet run on hardware." The claim is `health-score`.

## The idea

| Entry | Answer |
|---|---|
| `subject` | How QSecBit turns the alerts of an evening into one score, and how the score comes back when the evening gets quiet |
| `meaning` | Nobody reads a list of alerts at night. A person wants to know one thing: how is it going? |
| `conflict` | A security device is silent, or it screams. Both tell the owner nothing about tonight |
| `takeaway` | Each alert counts by its severity, and each loses half its weight in five quiet minutes. The score is arithmetic that anybody can follow |
| `feeling` | A little worry as the number falls, then ease as it climbs again without anybody doing anything |
| `idea` | A record is a weight on a scale. A new one presses the number down. Time takes the weight off again, half of it every five minutes |
| `arc` | From a field where three things are noticed, to a row where they lie as weights under one number, to the real page that shows the same number |
| `carries` | The number. It is not there in the field, it is large in the drawing, and it is small and exact on the page |

## What the pictures stand for

| We see | It means |
|---|---|
| An amber ring that closes in the field | The device noticed something, and stopped nothing |
| A record of 24 dots | One alert |
| Small dots under a record | Its points: 1, 3 or 5, by its severity |
| The large number | The score that the page shows, out of 100 |
| A record that gets fainter | Its weight after some time |

## The shots

Forty-five seconds, thirty pictures a second. There is no `device`, no `door` and no `floors`: the score is not on the path of a packet. It is worked out from what the floors reported.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 4 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 4 to 13 | illustration | `observe-by-default` |
| 3 | `method` | 13 to 31 | architecture | `health-score`, `os/kernel/kernel/src/mcstate.rs:sample_qsecbit`, `os/kernel/kernel/src/mcstate.rs:RISK_HALF_LIFE_MS`, `os/kernel/kernel/src/rules.rs:SEV_HIGH` |
| 4 | `screen` | 31 to 38 | footage | `health-score`, `console-on-the-device` |
| 5 | `ending` | 38 to 45 | illustration | `no-account-no-cloud` |

### 1 · `night`, 0 to 4

- **shows:** The field wakes, and one dot lights up in Sunlit Clay.
- **position, camera:** High above the field, and it stays wide to second 13.
- **sound:** `bed`. `node` at 1.6.
- **moves, techniques:** `grid.reveal`, `node.activate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** Something happens at a dot on the left.

### 2 · `arrival`, 4 to 13

- **shows:** Three small events, one after the other, at three different places of the field. Each ends the same way: an amber ring closes around a few dots, and the white stream beside it
  goes on. The film does not explain the three. It only shows that they were seen.
- **particles:** A few points at each place. None is in Raspberry: these events are only seen, and the audience learns no more about them than the device does.
- **sound:** `latch` at 5.6, 8.2 and 10.8, each a little lower than the one before.
- **moves, techniques:** `detection.confirm`, three times.
- **becomes:** The dots inside each ring draw together to a record, and the three records leave the field.

### 3 · `method`, 13 to 31

- **shows:** A row on plain ground, and the number 100 above it. The three records land in the row, one after the other. Under each stand its points as small dots: one, then three, then five.
  With each record the number falls: 95, then 83, then 69. Then nothing more arrives. A small clock beside the row runs fast. At five minutes the records are fainter, half of the small
  dots are gone, and the number is 82. At ten minutes it is 90.
- **place:** Plain ground, seen as a plan.
- **position, camera:** Square to the row, at rest.
- **light:** Flat. This is a drawing, and it looks like one.
- **particles:** The records land at 14.5, 16.5 and 18.5. The clock runs from 22.0. Five minutes at 25.0, ten minutes at 28.0.
- **sound:** A soft `step` for each record, lower each time. From 22.0 `bed` alone. A small `node` at 25.0 and at 28.0.
- **moves, techniques:** `typography.reveal`; [`particle`](../records/techniques/particle.json), [`remembered-state`](../records/techniques/remembered-state.json), which is tested.
- **becomes:** The number moves to the place where it stands on the real page.

### 4 · `screen`, 31 to 38

- **shows:** The home page of Mission Control. The score stands in its ring, with the word that the page gives it.
- **place:** The real page, photographed by `film.py` with sample data.
- **position, camera:** Square in front of it, at rest.
- **sound:** `bed`.
- **moves, techniques:** [`mission-control-reveal`](../records/techniques/mission-control-reveal.json).
- **becomes:** The ring of the score is the ring of the lit dot.

### 5 · `ending`, 38 to 45

- **shows:** The field from above, calm, with the lit dot and its ring. The three amber rings have opened. The logo arrives at 42.0.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 41.5. Then it rests.
- **light:** From 42 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 38.6.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `three` | 5.0 | 8.0 | Three things happened tonight. | 2.3 s |
| `seen` | 9.4 | 12.6 | All three were only seen. | 2.7 s |
| `weight` | 14.0 | 17.6 | Each one counts, by its weight. | 3.0 s |
| `points` | 19.0 | 21.8 | One, three and five points. | 2.7 s |
| `quiet` | 24.0 | 27.6 | Five quiet minutes halve the weight. | 3.0 s |
| `again` | 28.2 | 30.8 | And five more, again. | 2.3 s |
| `yours` | 32.0 | 36.4 | One number. Yours to read. | 2.7 s |
| `local` | 38.6 | 41.6 | No account. No cloud. | 2.3 s |

From 42.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration" from 4 to 31. "Works in QEMU. Not yet run on hardware." from 13 to 38. "Real screen, sample data" from 31 to 38.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| Above the row | score out of 100 |
| Under the records | low · medium · high |
| The clock | 5 minutes · 10 minutes |
| Beside the clock | time runs fast here |

## Before the rough film

- **Where the numbers come from.** They are worked out by hand from the code, not read from a run. An alert adds 1, 3 or 5 points by its severity (`rules.rs:SEV_LOW`, `rules.rs:SEV_MED`,
  `rules.rs:SEV_HIGH`). The risk is the points divided by the points plus 20 (`mcstate.rs:RISK_HALF_POINTS`), and the page shows 100 less the risk in percent. So 1 point gives 95,
  4 give 83 and 9 give 69. After one half-life 4.5 points are left, which gives 82. After two, 2.25 are left, which gives 90.
- **Read them from a real run first.** Send three alerts of these severities to the device in QEMU, and write down what the page shows. If the page rounds another way, the film takes the
  numbers of the page.
- **The three alerts arrive close together** in the drawing. In the code the weight begins to fall at once, so three alerts that are minutes apart give other numbers.
- **The word on the page.** At 69 the page says that the network needs attention, because the risk has just passed 0.3 (`mcstate.rs:band`,
  `os/mission-control/src/store/mock.ts:protectionStatus`). At 82 and at 90 it is back in the best band. For the shot `screen`, choose the moment and take the word from the page.
- **No band colours in the drawing.** The bands have colours on the real page, and there they stay. In the drawn row the number is white.
- **The score stops nothing.** No ring closes because of it, and the film does not show one.
- **What is new here:** small dots as points under a record. It is a note over the scene and uses no new colour or form.
- **Never:** "measures how secure you are", "predicts attacks".
