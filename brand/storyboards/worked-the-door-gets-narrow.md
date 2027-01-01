<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: The door gets narrow

[Scenario 1](scenarios.md#1--the-door-gets-narrow) taken through [the five acts](template.md), shot by shot, for 60 seconds. It can be copied into `brand/films/the-door-gets-narrow/film.json`.

**State: a storyboard, proposed on 2026-12-30.** There is no film project, no rough film and no approval. The operator sees the idea first.

**Status to show in the film:** "Works in QEMU. Not yet run on hardware." The claim is `new-connections-limited-in-a-flood`.

## The idea

| Entry | Answer |
|---|---|
| `subject` | How HookProbe OS limits one source that opens new connections faster than 400 a second, and stops limiting by itself |
| `meaning` | A house should not have to close its door to everybody because one visitor pushes |
| `conflict` | A flood is made of ordinary requests. No single one is wrong, and a door that shuts for all of them shuts for the family too |
| `takeaway` | The limit is for one source and for one second at a time. When the crowd is gone, the next second is free again, and nobody had to come |
| `feeling` | Pressure, then relief that is not a triumph: the door was never shut, it was only narrow |
| `idea` | A second is a band that fills. One source may put 400 points on it. What comes after that waits for the next band |
| `arc` | From a field where a crowd forms, through the port into the device, onto the floor that counts, and back to a field where the crowd is gone and the ring has opened |
| `carries` | The count. It is a crowd in the field, then a number on a band, then a ring that is only as narrow as the number says |

## What the pictures stand for

| We see | It means |
|---|---|
| Points in Raspberry from one place | New connection requests from one source. The audience is told from the start that they are a flood |
| White points | The traffic of everybody else |
| A band that fills from left to right | One second |
| The number on the band | The new connections of that one source in this second |
| The ring in front of the source | A limit. It is drawn as in Follow the Dot |

## The shots

Sixty seconds, thirty pictures a second. The shot `record` is joined with `screen`, and `visitors` with `night`.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 5 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 5 to 12 | illustration | `new-connections-limited-in-a-flood` |
| 3 | `device` | 12 to 17 | illustration | `runs-without-linux`, `appliance/waveshare-dual-eth/README.md` |
| 4 | `door` | 17 to 21 | illustration | `router-and-access-point` |
| 5 | `floors` | 21 to 26 | architecture | `os/kernel/kernel/src/packet.rs:classify_tiers_n` |
| 6 | `method` | 26 to 38 | architecture | `new-connections-limited-in-a-flood`, `os/kernel/kernel/src/rules.rs:verdict_flow`, `os/kernel/kernel/src/bpf.rs:SYN_LIMIT`, `os/kernel/kernel/src/ratelimit.rs:DEFAULT_NEW_CONN_PPS` |
| 7 | `decision` | 38 to 48 | architecture | `new-connections-limited-in-a-flood`, `os/kernel/kernel/src/ratelimit.rs:syn_rate_over` |
| 8 | `screen` | 48 to 53 | footage | `alert-with-evidence`, `console-on-the-device` |
| 9 | `ending` | 53 to 60 | illustration | `no-account-no-cloud` |

### 1 · `night`, 0 to 5

- **shows:** The field wakes, and one dot lights up in Sunlit Clay. White points travel along the rows, a few at a time: an ordinary evening.
- **position, camera:** Low above the field. One slow drift towards the lit dot, which goes on to second 12.
- **particles:** A thin white stream from several sides.
- **sound:** `bed`, and `stream` as single plucks. `node` at 2.0.
- **moves, techniques:** `grid.reveal`, `node.activate`, `signal.propagate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** At one edge of the field more points appear than a row can carry.

### 2 · `arrival`, 5 to 12

- **shows:** A crowd of points in Raspberry forms at one place on the edge and pushes along one row towards the lit dot. The white points on that row slow down behind it.
- **position, camera:** Pushes in from the side of the crowd, faster than the drift before.
- **light:** The ground under the crowd gets a little darker. Nothing else changes.
- **particles:** The crowd gets denser every second. All of it comes from the same place.
- **sound:** `run`, faster and faster. The plucks of the white stream get rare.
- **moves, techniques:** [`attack`](../records/techniques/attack.json).
- **becomes:** The camera passes the head of the crowd and sinks into the ring of the lit dot.

### 3 · `device`, 12 to 17

- **shows:** The ring is the gold ring in the corner of a circuit board. "Illustration" stands in the corner from here to second 48.
- **place:** A table. The small computer with two network ports.
- **position, camera:** Straight above the ring, then rising and tilting until the ports are seen from the front. It rests at 16.
- **sound:** `air`, then `knock` at 16.
- **moves, techniques:** `scene.transition`; [`macro-dive`](../records/techniques/macro-dive.json).
- **becomes:** The camera moves into the port on the left.

### 4 · `door`, 17 to 21

- **shows:** Inside the port. The crowd comes through it as light on the eight contacts, far more than before, and white points between it.
- **position, camera:** Moves along the contacts with the points, without a cut.
- **sound:** `run` goes on, duller, as from inside a box.
- **moves, techniques:** [`ethernet-passage`](../records/techniques/ethernet-passage.json).
- **becomes:** The contacts end, and the points fall.

### 5 · `floors`, 21 to 26

- **shows:** The points fall onto the first floor. It asks its question, and the answer is "No." for every one of them, white or Raspberry: no request is damaged.
- **place:** Inside the software: floors made of dots, one under the other.
- **position, camera:** Falls with the points.
- **sound:** One low step at 23.0.
- **moves, techniques:** [`detection-layers`](../records/techniques/detection-layers.json), with notes over the scene.
- **becomes:** The second floor comes up, and the camera turns until it is seen as a plan.

### 6 · `method`, 26 to 38

- **shows:** The second floor as a plan. A band lies across it, and a mark stands on the band at 400. The points of the one source land on the band from the left, and a large number counts them.
  In the first band the number stops at 80, and the band ends: an ordinary second. The band begins again. Now the points come in a crowd, and the number passes 400 before the band is half full.
- **position, camera:** Square to the floor by 27.5, then at rest.
- **light:** Flat. This is a drawing, and it looks like one.
- **particles:** First band from 27.5 to 31.5. Second band from 31.5 to 37.5. The number passes 400 at 34.0.
- **sound:** A tick for each ten points, a little higher each time. At 34.0 the ticks stop.
- **moves, techniques:** `typography.reveal`; notes over the scene.
- **becomes:** A ring begins to grow at the place where the band meets the mark.

### 7 · `decision`, 38 to 48

- **shows:** A ring grows in front of the one source. Its points beyond the mark stay at the ring. Beside them the white points of all others pass as before. The band begins again twice: each time
  the first 400 pass, and the rest stay. Then the crowd thins. In the next band the number stops at 60, and the ring opens.
- **position, camera:** At rest. At 45.5 it pulls back a little, so the open ring and the free rows are in one picture.
- **particles:** Bands from 38 to 41, 41 to 44 and 44 to 47. The ring opens at 47.0.
- **sound:** `knock`, low, at 38.4. The white stream is heard again from 39. At 47.0: `latch`, backwards and soft.
- **moves, techniques:** `detection.confirm`, played backwards when the ring opens.
- **becomes:** The ring is the ring of an entry on the real page.

### 8 · `screen`, 48 to 53

- **shows:** The alert in Mission Control, opened: the rule, the source and the traffic behind it.
- **place:** The real page, photographed by `film.py` with sample data that holds an alert of this kind. That data does not exist yet.
- **position, camera:** Square in front of it, at rest.
- **sound:** `bed`.
- **moves, techniques:** [`mission-control-reveal`](../records/techniques/mission-control-reveal.json).
- **becomes:** The lit dot of the beginning.

### 9 · `ending`, 53 to 60

- **shows:** The field from above. The white stream travels as at the beginning, and the place on the edge is empty. The logo arrives at 57.2.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 56.5. Then it rests.
- **light:** From 57 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 53.6.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `crowd` | 6.0 | 9.6 | Tonight, one visitor brings a crowd. | 3.0 s |
| `here` | 13.0 | 16.6 | It all arrives at this small computer. | 3.3 s |
| `asked` | 22.0 | 25.4 | Every request is asked. | 2.3 s |
| `second` | 28.0 | 31.0 | One source. One second. | 2.3 s |
| `over` | 34.2 | 37.8 | More than 400 new connections a second. | 3.3 s |
| `held` | 39.0 | 42.4 | Held back. Only this one. | 2.7 s |
| `open` | 44.6 | 47.8 | And let go again. | 2.3 s |
| `onrecord` | 49.0 | 52.6 | It is on record, with the reason. | 3.3 s |
| `nobody` | 53.6 | 56.8 | Nobody had to open it. | 2.7 s |

From 57.2: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration" from 12 to 48. "Works in QEMU. Not yet run on hardware." from 26 to 53. "Real screen, sample data" from 48 to 53.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| Floor 1 | Is the message damaged? · No. |
| Floor 2 | Too many at once? |
| The band | one second |
| The mark | 400 |
| Beside the number | new connections, one source |

## Before the rough film

- **Which floor.** Two places in the code hold the same limit of 400: the second floor (`rules.rs:verdict_flow`, with `bpf.rs:SYN_LIMIT`) and the fourth (`rules.rs:conn_rate_shed_verdict`).
  A crowd from one source meets the second one first, so the film shows that one. It shows one floor before it, and no others.
- **A queue or a refusal: the operator decides.** In the code a request beyond the 400th in a second is refused. It is not kept and let through later. The approved picture of a limit is
  a queue at a ring. This storyboard keeps the ring and lets the points beyond the mark stay there: none of them passes later. When the ring opens they fade. If that reads as "they waited",
  the picture is wrong and needs another one.
- **Time is slowed.** One second of the device is three or four seconds of film. A label on the band says "one second", so nobody thinks the limit is slow.
- **The numbers 80 and 60** are made up for ordinary seconds. Only 400 comes from the code.
- **What is already open stays open.** Only requests for a new connection are counted (`rules.rs:conn_rate_shed_verdict` reads the flags). A film of 75 seconds can show one open
  connection of the same source that goes on.
- **No flood larger than the line.** A device at the end of a line cannot answer that, so the crowd comes from one source and fits through the port.
- **The sample data** for the shot `screen` must be made, under an address reserved for examples.
- **What is new here:** the band for a second. It is a note over the scene and uses no new colour or form.
- **Never:** "DDoS protection", "stops every flood".
