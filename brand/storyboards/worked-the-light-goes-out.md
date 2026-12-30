<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: The light goes out

[Scenario 11](scenarios.md#11--the-light-goes-out) taken through [the five acts](template.md), shot by shot, for 40 seconds. It can be copied into `brand/films/the-light-goes-out/film.json`.

**State: a storyboard, proposed on 2026-12-30.** There is no film project, no rough film and no approval. The operator sees the idea first.

This film has no attack and no decision about traffic. Three of its forty seconds are dark and silent.

## The idea

| Entry | Answer |
|---|---|
| `subject` | What HookProbe OS does when the power is cut: what it still knows afterwards, and what it checks before it does anything |
| `meaning` | A device that guards a house is only worth something if a pulled plug does not wipe its memory, or let something else start in its place |
| `conflict` | A small box forgets when the power goes. And nobody can see what really starts when it comes back |
| `takeaway` | Before it starts, the device checks two signatures on its own software. Then its sealed alert log is there again, except what it had not yet written down |
| `feeling` | A shock when the picture is gone, unease in the dark, and then quiet trust that is a little sober: almost everything is back, and the film says what is not |
| `idea` | The dark is in the film. What comes back first is not the picture. It is two questions |
| `arc` | From the records of an evening, into nothing, through two questions in the dark, to the same records in the same places |
| `carries` | The row of records. It is there, it is gone with everything else, and it is the last thing to come back, one place shorter |

## What the pictures stand for

| We see | It means |
|---|---|
| The lit dot with its ring | The node that HookProbe OS runs on |
| A row of white records | The alerts of this evening, as the device keeps them |
| A black picture without sound | The power is off |
| A question and its answer | A signature on the software, which is checked before the software runs |
| An empty place at the front of the row | An alert that was not yet written to storage when the power went |

## The shots

Forty seconds, thirty pictures a second. There is no `device`, no `door`, no `floors` and no `screen`: the film stays in one place and lets the dark do the work.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `arrival` | 0 to 9 | illustration | `alert-with-evidence` |
| 2 | `method` | 9 to 24 | architecture | `signed-start`, `os/kernel/boot-abi/src/verify.rs:TRUSTED_SLHDSA_PUBKEY` |
| 3 | `decision` | 24 to 32 | architecture | `alerts-survive-power-cut`, `os/kernel/kernel/src/evlog.rs:FLUSH_S`, `os/kernel/kernel/src/evlog.rs:PER_REC` |
| 4 | `ending` | 32 to 40 | illustration | `signed-start` |

### 1 · `arrival`, 0 to 9

- **shows:** The lit dot with its ring, and under it a row of nine white records: the alerts of an evening, the oldest at the back. At 6.5 a tenth record lands at the front. At 9.0
  everything is gone at once: the dot, the ring, the row and the light on the ground.
- **place:** Plain ground, close to the lit dot.
- **position, camera:** Square to the row, at rest. It does not move in the whole film before second 32.
- **light:** One soft light from the upper left, and the light of the dot on the ground.
- **sound:** `bed`. A soft `step` at 6.5 for the new record. At 9.0 all sound stops in the middle of a note.
- **moves, techniques:** `node.activate`, `typography.reveal`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** Black.

### 2 · `method`, 9 to 24

- **shows:** From 9 to 12: nothing. No picture and no sound. At 12.5 a question appears in the dark, small and in the code face: "Signed?" At 13.5 its answer stands beside it: "Yes."
  At 15.5 a second question appears under the first: "Signed a second way?" At 16.5: "Yes." Only then, at 22.5, the dot lights up, and its ring opens.
- **place:** The same place. Nothing of it is seen before 22.5.
- **position, camera:** At rest.
- **light:** None until 22.5. The words are the only light.
- **sound:** Silence from 9.0 to 12.5: the held silence of the film. One low step for each answer, at 13.5 and at 16.5. `node` at 22.5.
- **moves, techniques:** `typography.reveal`, `node.activate`; [`held-silence`](../records/techniques/held-silence.json), which is proposed and needs a person who listens.
- **becomes:** The light of the dot reaches the ground under it.

### 3 · `decision`, 24 to 32

- **shows:** The light comes back over the ground, and the row is there: nine records, each where it lay. The place at the front is empty. A thin grey outline shows where the tenth
  record was.
- **position, camera:** At rest.
- **particles:** The records appear from the back to the front, from 24.5 to 27.0. The outline appears at 28.0.
- **sound:** `bed` returns at 24.0. A tiny tick for each record. Nothing for the outline.
- **moves, techniques:** `grid.reveal`; [`remembered-state`](../records/techniques/remembered-state.json), which is tested.
- **becomes:** The camera pulls back from the row.

### 4 · `ending`, 32 to 40

- **shows:** The field from above, with the lit dot and its ring. The logo arrives at 36.6.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 36.0. Then it rests.
- **light:** From 36.6 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 32.6, and the chord of the brand line with it.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `saw` | 1.0 | 4.4 | What this device saw tonight. | 2.7 s |
| `plug` | 6.0 | 8.8 | Somebody pulls the plug. | 2.3 s |
| `twice` | 17.4 | 21.6 | First it checks itself. Twice. | 2.7 s |
| `remembers` | 24.6 | 27.4 | Then it remembers. | 2.0 s |
| `minute` | 28.2 | 31.6 | The last minute may be missing. | 3.0 s |
| `line` | 32.6 | 39.6 | Read every line. Verify every boot. | 3.0 s |

From 36.6: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

No headline stands in the picture from 8.8 to 17.4. The two questions are labels, and they are the only thing to read there.

Marks in the corner: "Illustration" from 0 to 9 and from 22.5 to 32. Nothing in the dark.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| The row | alerts, this evening |
| First question | Signed? · Yes. |
| Second question | Signed a second way? · Yes. |
| Under the answers, small | Ed25519 · SLH-DSA |
| The outline | not yet written |

## Before the rough film

- **The empty place is true, and it is the point.** Alerts are collected in memory and written to storage when 20 have come together, or once a minute at the latest
  (`evlog.rs:PER_REC`, `evlog.rs:FLUSH_S`). An alert of the last minute before a power cut can be gone. The record that lands at 6.5 is such an alert. The claim itself says never to
  write "no data is ever lost".
- **Do not make the empty place sad or loud.** It is a thin grey outline, with three words. It is honesty, not a failure.
- **Both signatures must fit.** If either does not, the software does not start. The film shows two answers of "Yes." It does not show a refusal: that would be another film.
- **How long the dark is in life.** In the film it is three seconds. The film does not say how long a start takes: no record has that number for a film.
- **The black picture.** The check for black pictures will report seconds 9 to 12. Say so in the project, with the reason.
- **The chord at the end** belongs to the brand line "Read every line. Verify every boot.", which this film uses.
- **The words of the row** on the real page are not used here, because the film has no real screen. A film of 60 seconds can add the shot `screen` after `decision`, with the real
  history of alerts.
- **What is new here:** the question "Signed?" is a new picture of the [lexicon](lexicon.md#the-questions-the-score-and-the-record) and needs a yes. The grey outline for something that
  is missing is new too.
- **Never:** "keeps everything forever", "unlimited history", "no data is ever lost", "hardware secure boot", "tamper-proof", "certified".
