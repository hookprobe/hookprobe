<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: One line changed

[Scenario 30](scenarios-3.md#30--one-line-changed) taken through [the five acts](template.md), shot by shot, for 40 seconds. It can be copied into
`brand/films/one-line-changed/film.json`.

**State: a storyboard, proposed on 2026-12-30.** There is no film project, no rough film and no approval. The operator sees the idea first.

This film has no attack on the network and no decision about traffic. **It waits for one yes:** the question "Signed?" is a new picture of the
[lexicon](lexicon.md#the-questions-the-score-and-the-record).

## The idea

| Entry | Answer |
|---|---|
| `subject` | What HookProbe OS does with a list of known bad addresses when somebody has changed it |
| `meaning` | A list of enemies is power. Whoever can write one line into it can make a friend look like an enemy, or take an enemy off it |
| `conflict` | The changed list looks exactly like the real one. It has the same length and the same form, and all lines but one are the same |
| `takeaway` | The list counts only with the signature of its owner. When one line is changed, the signature does not fit, and the device uses none of the list |
| `feeling` | Order, then a small doubt when the eye finds the one dot, then respect for a device that would sooner have no list than a changed one |
| `idea` | The same block of dots twice. In the second one a single dot has moved, and that is enough |
| `arc` | One place, one floor. A block arrives and is taken. The same block arrives again, a little different, and stays outside |
| `carries` | The block of dots. It lies on its floor, then it stands in front of it, and at the end the floor is empty |

## What the pictures stand for

| We see | It means |
|---|---|
| A block of short rows of dots | A list of known bad addresses and names. A row is a line |
| A floor of dots | The place where the device compares traffic with the list |
| The question "Signed?" and its answer | The signature of the owner, checked before the list is read |
| One dot that is not where it was | One changed line |
| An empty floor with a note | The device runs without that list |

## The shots

Forty seconds, thirty pictures a second. There is no `night`, no `device` and no `screen`: the film stays in one place.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `arrival` | 0 to 9 | architecture | `signed-threat-lists`, `os/kernel/kernel/src/ioc.rs:load` |
| 2 | `method` | 9 to 25 | architecture | `signed-threat-lists`, `os/kernel/kernel/src/ioc.rs:check_sig` |
| 3 | `decision` | 25 to 32 | architecture | `signed-threat-lists`, `observe-by-default` |
| 4 | `ending` | 32 to 40 | illustration | `signed-start` |

### 1 · `arrival`, 0 to 9

- **shows:** A floor of dots, and the lit dot above it. A block of twelve short rows of dots arrives from the left and stops in front of the floor. A question appears above it:
  "Signed?" Its answer follows: "Yes." The block lies down on the floor. A white point of the stream falls through the floor, and nothing happens to it.
- **place:** Inside the software, close to one floor.
- **position, camera:** From the side and a little above, at rest.
- **light:** One soft light from the upper left.
- **particles:** The block arrives at 1.5. The question at 3.0, the answer at 4.0. The block lies down from 5.0 to 6.5. The point falls at 7.5.
- **sound:** `bed`, and `stream`, thin. One low step at 4.0. `node` at 6.5.
- **moves, techniques:** `typography.reveal`; [`detection-layers`](../records/techniques/detection-layers.json).
- **becomes:** The picture gets dark for a moment, and light again: another day. The floor is empty, and the block arrives once more.

### 2 · `method`, 9 to 25

- **shows:** The block arrives again and stops in front of the floor. It looks the same. The camera moves closer to one row. For a moment a faint copy of the first block lies over
  this one: every dot fits, except one, which stands one place to the side. A small mark shows it. The copy fades. The question appears above the block, as before: "Signed?" This
  time the answer is "No." The whole block gets dim, all twelve rows, and stays where it is.
- **position, camera:** Pushes in on the seventh row from 11.0, and rests at 13.0. From 17.0 it pulls back until the whole block is seen, by 18.5.
- **particles:** The block arrives at 9.8. The copy lies over it from 13.5 to 16.5. The question at 19.0, the answer at 20.5. The block is dim by 23.0.
- **sound:** A soft tick at 14.0, when the eye finds the dot. One low step is expected at 20.5. `dull` comes in its place.
- **moves, techniques:** `typography.reveal`; [`rack-focus`](../records/techniques/rack-focus.json), which is tested.
- **becomes:** The camera turns to the floor, which is empty.

### 3 · `decision`, 25 to 32

- **shows:** The floor is empty. A note stands beside it. The dim block is still in front of the floor, outside. A white point of the stream falls through the empty floor and goes on:
  the traffic of the house is not stopped, and this floor has nothing to compare it with.
- **position, camera:** At rest.
- **particles:** The note at 25.6. The point falls at 29.0.
- **sound:** `bed`, and `stream`, thin, as at the beginning.
- **moves, techniques:** `typography.reveal`.
- **becomes:** The camera pulls back from the floor.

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
| `list` | 0.6 | 4.0 | A list of known bad addresses. | 3.0 s |
| `owner` | 4.8 | 8.2 | It is signed by its owner. | 3.0 s |
| `changes` | 10.0 | 13.0 | Somebody changes one line. | 2.3 s |
| `enough` | 14.4 | 17.4 | One dot is enough. | 2.3 s |
| `none` | 21.0 | 24.4 | None of it is used. | 2.7 s |
| `rather` | 26.0 | 30.6 | Better no list than a changed one. | 3.3 s |
| `line` | 32.6 | 39.6 | Read every line. Verify every boot. | 3.0 s |

From 36.6: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration" from 0 to 32.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| The floor | compared with the list |
| First question | Signed? · Yes. |
| Second question | Signed? · No. |
| The mark | changed |
| The note | list refused, none used |

## Before the rough film

- **After a refusal there is no list.** The list is loaded when the device starts. A list that is refused is not loaded, and the device does not fall back on an older one
  (`ioc.rs:load`). The film shows an empty floor for that reason, and it must not show the first block coming back.
- **Two starts.** The two arrivals are two different starts of the device. The short dark between shot 1 and shot 2 says so. If that is not clear enough, a label "another day"
  may stand there.
- **Whose signature.** The signature is checked against the key that was built into the device's software when it was made (`policysig.rs`, `anchor.rs`). A released device always has
  that key: the build of a release stops without it (the kernel side, 2026-12-31). Only a debug image has none, and no film shows one.
- **A match stops nothing.** The list is used to notice, and a match is an alert (`ioc.rs`). The point that falls through the floor in shot 1 is not on the list. The film shows no
  match at all.
- **The other floors still work.** Only the comparison with this list is missing. The film says "none of it is used", not "the device is blind".
- **Who changed the line** is not shown. No person, no hand, and no hooded figure.
- **Twelve rows** stand for a list that can hold many thousands of lines. A label must not give a number.
- **What is new here:** the question "Signed?", which needs a yes, and a faint copy laid over a picture to show what changed.
- **Never:** "knows every threat", "live threat feed", "inspects encrypted content".
