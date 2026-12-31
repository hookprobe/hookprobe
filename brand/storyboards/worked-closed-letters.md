<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: Closed letters

[Scenario 9](scenarios.md#9--closed-letters) taken through [the five acts](template.md), shot by shot, for 45 seconds. It can be copied into
`brand/films/closed-letters/film.json`.

**State: a storyboard, proposed on 2026-12-31.** There is no film project, no rough film and no approval. The operator sees the idea first.

**It waits for two yeses:** the point with a dark middle and the question "Signed?" are new pictures of the [lexicon](lexicon.md#traffic).

## The idea

| Entry | Answer |
|---|---|
| `subject` | How HookProbe OS notices something in encrypted traffic without opening it |
| `meaning` | Almost everything a house sends is sealed, and it should stay sealed. A device that watches a network must be able to respect that |
| `conflict` | The audience expects one of two things: a box that opens every connection, or a box that is blind to all of them |
| `takeaway` | It reads only how a connection opens, which travels in the open. It compares that with a signed list, and decrypts nothing |
| `feeling` | Respect, then a quiet surprise: there is something to read on the outside |
| `idea` | Every sealed point has a dark middle, to the end of the film. What can be read is on its rim |
| `arc` | From an evening full of sealed points, to one floor where each of them shows the way it opens, to one that is on a list, and back to the stream |
| `carries` | One sealed point. It looks like all the others, shows its rim on the floor, gets a ring, and goes on with its middle still dark |

## What the pictures stand for

| We see | It means |
|---|---|
| A white point with a dark middle | An encrypted connection. Nobody but its two ends can read what is in it |
| A short pattern of small dots on the rim of a point | The way the program opens the connection: which versions and methods it offers, in which order. It is sent in the open |
| A floor of dots | The place where the device compares each opening with the list |
| A block of short rows that lies on the floor | The list of known patterns and addresses |
| The question "Signed?" and its answer | The signature of the owner, checked before the list is read |
| An amber ring around the point | The device has noticed it. Nothing is stopped |

## The shots

Forty-five seconds, thirty pictures a second. There is no `device` and no `door`. One floor is shown, not four: the film is about one question.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 4 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 4 to 12 | illustration | `router-and-access-point` |
| 3 | `method` | 12 to 30 | architecture | `signed-threat-lists`, `os/kernel/kernel/src/ioc.rs:ja4_listed`, `os/kernel/kernel/src/ioc.rs:load` |
| 4 | `decision` | 30 to 38 | architecture | `signed-threat-lists`, `names-by-device`, `os/kernel/kernel/src/rules.rs:tls_ioc_verdict` |
| 5 | `ending` | 38 to 45 | illustration | `no-account-no-cloud` |

### 1 · `night`, 0 to 4

- **shows:** The field at night, with the lit dot and its ring. Points are already on their way through it.
- **position, camera:** Low and close above the field, near the lit dot. A slow drift, which goes on to second 12.
- **sound:** `bed`. `node` at 1.4. `stream` from 2.0.
- **moves, techniques:** `grid.reveal`, `node.activate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** The camera comes close enough to tell the points apart.

### 2 · `arrival`, 4 to 12

- **shows:** The stream of an evening, close. Almost every point has a dark middle. Here and there one is white all through. The points come from several dots of the house, pass
  the lit dot and leave the field. One of the sealed points is the point of this story. Nothing sets it apart: it is not brighter, and the camera does not follow it yet.
- **light:** Unchanged. No point has another colour.
- **particles:** About thirty points in eight seconds. Five of six have a dark middle. The point of this story leaves a dot of the house at 10.4.
- **sound:** `stream`.
- **moves, techniques:** `signal.propagate`; [`signal-journey`](../records/techniques/signal-journey.json).
- **becomes:** The camera follows the stream into the lit dot, and the picture becomes a plan.

### 3 · `method`, 12 to 30

- **shows:** One floor of dots, seen as a plan. Sealed points cross it from left to right, one after the other. As each of them comes onto the floor, a short pattern of small
  dots appears on its rim, and no two patterns are alike. The middle of every point stays dark. At 20.0 a block of short rows arrives from above and stops over the floor. A
  question appears beside it: "Signed?" Its answer follows: "Yes." The block lies down on the floor. Each row of it is a pattern like the ones on the rims. More points cross, and
  their patterns are not in the block. At 25.0 the point of this story comes onto the floor. Its pattern appears on its rim, and one row of the block brightens: the two are the
  same. The middle of the point is as dark as before.
- **place:** Inside the software, close to one floor.
- **position, camera:** Square above the floor, at rest. From 24.6 it moves a little closer to the point of this story.
- **light:** Flat. This is a drawing, and it looks like one.
- **particles:** Sealed points come onto the floor at 13.0, 14.4, 15.8, 17.2 and 18.6, and at 22.8 and 23.8. The block arrives at 20.0, is asked at 20.6, answers at 21.6 and
  lies on the floor from 22.4. The point of this story comes at 25.0, and the row of the block brightens at 25.6.
- **sound:** `stream`, soft. `step`, soft, for each point that comes onto the floor. `step`, low, at 21.6 and at 25.6.
- **moves, techniques:** `typography.reveal`; [`detection-layers`](../records/techniques/detection-layers.json), with one floor, and notes over the scene.
- **becomes:** A ring begins to close around the point.

### 4 · `decision`, 30 to 38

- **shows:** An amber ring closes around the point of this story. A note stands beside it, with two lines: the name the connection asked for, and "fingerprint on the list". The
  point does not stop. It leaves the floor with its ring, at the pace of the others, and its middle is dark. The other points cross the floor as before.
- **position, camera:** At rest until 35.0. Then it rises, and the floor becomes the lit dot in the field again.
- **particles:** The ring closes from 30.2 and is closed at 30.8. The note from 31.0. The point leaves the floor at 34.6.
- **sound:** `latch` at 30.8. `node` at 31.0. `stream` all the time.
- **moves, techniques:** `detection.confirm`; notes over the scene.
- **becomes:** The field, seen from above.

### 5 · `ending`, 38 to 45

- **shows:** The field from above, with the lit dot and its ring. Sealed points travel through it, and one of them has an amber ring. The logo arrives at 42.0.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 41.5. Then it rests.
- **light:** From 42 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 38.6. The `stream` ends at 41.5.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `sealed` | 4.6 | 7.6 | Most traffic is sealed. Good. | 2.7 s |
| `opens` | 12.6 | 15.2 | The device opens nothing. | 2.3 s |
| `knock` | 16.0 | 19.2 | It reads how each one knocks. | 3.0 s |
| `list` | 22.6 | 25.4 | A signed list of knocks. | 2.7 s |
| `match` | 26.0 | 29.4 | This knock is on the list. | 3.0 s |
| `seen` | 31.4 | 34.2 | Seen, without reading a word. | 2.7 s |
| `none` | 34.6 | 37.8 | Nothing was opened. Nothing was stopped. | 3.0 s |
| `local` | 38.6 | 41.6 | No account. No cloud. | 2.3 s |

From 42.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration, sample data" from 4 to 38.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| Beside a pattern on a rim | how it opens |
| Beside the block | Signed? · Yes. |
| The note, first line | asked for `files.example` |
| The note, second line | fingerprint on the list |

## Before the rough film

- **What is read.** The first message of a TLS connection, which the program sends before anything is encrypted. From it the device makes a fingerprint of 36 characters (JA4) and
  reads the name the connection asks for (`ja4.rs:observe`). It holds no key, and nothing after that message can be read by it.
- **A fingerprint names a kind of program.** It does not name a person, and it does not name one device. Two different programs can open a connection in the same way. So the note
  says "fingerprint on the list", and no word says "malware found" or calls the device infected.
- **A match stops nothing.** It is rule 125, and it is written down (`rules.rs:tls_ioc_verdict`). The point goes on with its ring. What happens next is the owner's decision: see
  [You decide](worked-you-decide.md).
- **The list is loaded, not streamed.** It is a file that the owner signs and loads (`ioc.rs:load`). It is not a feed from outside that runs all the time: `planned-outside-sources`
  is planned. An entry may carry a last day, after which it no longer counts.
- **Whose signature.** The signature is checked against the key that was built into the device's software when it was made (`anchor.rs`). A released device always has that key: the build of
  a release stops without it (the kernel side, 2026-12-31). Only a debug image has none, and no film shows one.
- **A list that is refused.** Then the floor is empty and the device runs without it. That is the film [One line changed](worked-one-line-changed.md). Here the answer is "Yes".
- **Addresses are on the list as well.** The claim names both. The film shows the fingerprint only, because the address is what every older product looks at.
- **The name can be missing.** A connection may hide its name or send none. The fingerprint is still made. Then the note has one line, and the film does not show that case.
- **The patterns on the rims are a picture.** Four to six small dots each, no two alike. A real fingerprint is a line of 36 characters. If the operator wants it in the code face
  beside the point, it must be a made-up one, marked "Sample data", and never the fingerprint of a real program.
- **The name in the note** is `files.example`, which nobody owns.
- **What is new here:** the point with a dark middle and the question "Signed?", which both need a yes, and a short pattern on the rim of a point. The operator has not seen the
  pattern yet.
- **Never:** "knows every threat", "live threat feed", "inspects encrypted content".
