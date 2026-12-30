<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: The busy guest

[Scenario 15](scenarios-2.md#15--the-busy-guest) taken through [the five acts](template.md), shot by shot, for 45 seconds. It can be copied into `brand/films/the-busy-guest/film.json`.

**State: a storyboard, proposed on 2026-12-30.** There is no film project, no rough film and no approval. The operator sees the idea first.

This is the counterpart of [Follow the Dot](../films/follow-the-dot/film.json). It uses the same square of doors on purpose, and it ends without a ring.

## The idea

| Entry | Answer |
|---|---|
| `subject` | Why HookProbe OS does not hold back a device of the house that opens many connections at once |
| `meaning` | The fear behind every security device at home: one day it will stop me, in the middle of my own work |
| `conflict` | A backup and a port scan look alike from far away. Both try many doors, fast. A device that only counts doors would stop both |
| `takeaway` | The device does not count how busy somebody is. It counts doors that were tried and connections that really followed, and it compares the two |
| `feeling` | Alarm at first, because it looks like an attack. Then relief, door by door. At the end a small smile: the latch that everybody waits for does not come |
| `idea` | A scan knocks and leaves. A guest knocks and comes in. So each door gets two lights: one for the knock, and one for the guest who came in |
| `arc` | From a field where something fast begins, onto the floor that counts doors, where every door opens, and back to a field where the same device is still at work |
| `carries` | The white point. It is fast and looks wrong, and it stays white to the end, because nothing about it was ever wrong |

## What the pictures stand for

| We see | It means |
|---|---|
| A fast white point with more behind it | A device of the house that begins a backup |
| A square of dots | The doors of another device: its ports |
| A dot that gets a thin outline | A door that was tried |
| A dot that fills white | A door where a real connection followed |
| Two numbers beside the square | What the device counts for this visitor |

## The shots

Forty-five seconds, thirty pictures a second. There is no `device` and no `door`: the film is short, and both ends of this visit are in the house. The shots `record` and `screen` are left
out, because nothing is recorded.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 3 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 3 to 10 | illustration | `wifi-to-wifi-traffic` |
| 3 | `floors` | 10 to 16 | architecture | `os/kernel/kernel/src/packet.rs:classify_tiers_n` |
| 4 | `method` | 16 to 31 | architecture | `observe-by-default`, `os/kernel/kernel/src/ratelimit.rs:SCAN_EST_RATIO`, `os/kernel/kernel/src/ratelimit.rs:SCAN_PORTS_RATELIMIT` |
| 5 | `decision` | 31 to 37 | architecture | `observe-by-default` |
| 6 | `ending` | 37 to 45 | illustration | `no-account-no-cloud` |

### 1 · `night`, 0 to 3

- **shows:** The field, already awake, with the lit dot and its ring.
- **position, camera:** Low above the field, at rest.
- **sound:** `bed`. `node` at 0.8.
- **moves, techniques:** `node.activate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** A white dot on the left gets bright.

### 2 · `arrival`, 3 to 10

- **shows:** A white point leaves that dot, fast, and runs along its row to another dot of the house. More follow, one close behind the other. It is the picture that begins an attack in
  other films, and this film lets the audience think so. Only the colour is different: the points are white.
- **position, camera:** Pushes in behind the first point, as for an attack.
- **light:** Unchanged. The ground does not get darker.
- **particles:** Sixty points in all, the last one at 9.5.
- **sound:** `step`, quick and light, a little faster each time. No `run`: that sound belongs to an attack.
- **moves, techniques:** `signal.propagate`; [`signal-journey`](../records/techniques/signal-journey.json).
- **becomes:** The camera overtakes the first point and falls with it.

### 3 · `floors`, 10 to 16

- **shows:** The first point falls through two floors. Each asks its question, and each answer is "No." It lands on the third floor, which asks about doors.
- **place:** Inside the software: three floors made of dots, one under the other.
- **position, camera:** Falls with the point.
- **sound:** One low step at 11.6 and at 13.4.
- **moves, techniques:** [`detection-layers`](../records/techniques/detection-layers.json), with notes over the scene.
- **becomes:** The third floor turns until it is seen as a plan: a square of dots.

### 4 · `method`, 16 to 31

- **shows:** The square of doors, ten in a row and six rows. Two numbers stand beside it, both at zero. The visitor goes from door to door. At each door two things happen, one just after
  the other: the dot gets a thin outline, and the first number counts. Then the dot fills white, and the second number counts. Both numbers run up together and stand at 60.
- **position, camera:** Square to the floor by 17.0, then at rest.
- **light:** Flat. This is a drawing, and it looks like one.
- **particles:** The first ten doors from 17.5 to 22.5, one every half second, so that the two lights of a door can be told apart. The other fifty from 22.5 to 28.5, faster and faster.
- **sound:** Two soft plucks for each door, the second a little higher: a knock and its answer. From 22.5 they run together into one rising line.
- **moves, techniques:** `typography.reveal`; notes over the scene.
- **becomes:** The square is full of white dots, and nothing happens.

### 5 · `decision`, 31 to 37

- **shows:** No ring closes. The square stays lit, and the visitor goes on with its work: the white points keep travelling through the floor.
- **position, camera:** At rest. This is the place where a ring closes in Follow the Dot, and the camera waits for it just as long.
- **sound:** `bed` alone, from 31.0 to 34.5. The latch that the audience waits for does not come. At 34.5 the quick `step` of the visitor is heard again.
- **moves, techniques:** None, and that is the shot.
- **becomes:** The white points are the points on a row of the field.

### 6 · `ending`, 37 to 45

- **shows:** The field from above. The device on the left still sends its points, and nobody minds. The logo arrives at 42.0.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 41.5. Then it rests.
- **light:** From 42 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 37.6.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `backup` | 3.6 | 7.4 | A backup starts. Sixty doors at once. | 3.3 s |
| `looks` | 10.6 | 13.6 | It looks like an attack. | 2.7 s |
| `answers` | 18.0 | 21.4 | Every one of them answers. | 2.7 s |
| `scan` | 23.0 | 26.0 | A scan knocks and leaves. | 2.7 s |
| `guest` | 27.0 | 30.6 | This guest comes in, sixty times. | 3.0 s |
| `nobody` | 31.6 | 35.6 | So nobody is held back. | 2.7 s |
| `counts` | 37.6 | 41.6 | It counts knocks, not how busy you are. | 3.7 s |

From 42.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration" from 3 to 37.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| Floor 1 | Is the message damaged? · No. |
| Floor 2 | Too many at once? · No. |
| Floor 3 | Too many doors? |
| First number | doors tried |
| Second number | connections that followed |

## Before the rough film

- **The rule, as the code has it.** A source is limited when it tried 50 different doors or more within 10 seconds, and real connections followed at fewer than one door in eight
  (`ratelimit.rs:SCAN_PORTS_RATELIMIT`, `ratelimit.rs:SCAN_EST_RATIO`). Here 60 doors were tried and 60 connections followed, so the count of doors does not matter.
- **Eight would have been enough.** The film shows sixty of sixty because that is what a backup does. It must not say that every door has to answer.
- **Sixty new connections at once** is far below the limit of 400 a second (`ratelimit.rs:DEFAULT_NEW_CONN_PPS`), so the second floor says "No." truthfully.
- **Sixty doors on one device** is rare for a backup, which mostly uses one door many times. That case is even simpler: one door tried, and the floor has nothing to count. The film
  shows the hard case so that it can be laid beside Follow the Dot. Say in the project that it is the hard case.
- **`library.py repeats` will report the square.** It is the square of Follow the Dot, used again so that the two films can be watched as a pair. Say so in the project.
- **The film does not say that the device is never wrong.** It says how the device counts.
- **What is new here:** two lights for one door, an outline and a filling. It uses white only. The operator has not seen it yet.
- **Never:** "never blocks legitimate traffic", "zero false positives", "autonomous protection".
