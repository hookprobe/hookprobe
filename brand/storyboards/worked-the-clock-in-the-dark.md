<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: The clock in the dark

[Scenario 4](scenarios.md#4--the-clock-in-the-dark) taken through [the five acts](template.md), shot by shot, for 60 seconds. It shows how far a scenario must be worked out before a rough film is
drawn, and it can be copied into `brand/films/the-clock-in-the-dark/film.json`.

**State: a storyboard, proposed on 2026-12-30.** There is no film project, no rough film and no approval. The operator sees the idea first.

## The idea

The seven answers, with the names of `story` in `film.json`.

| Entry | Answer |
|---|---|
| `subject` | How HookProbe OS notices a device that calls the same place again and again at an even pace |
| `meaning` | The dangerous thing in a house is often not loud. It is a small device that does something tiny and exact, all night |
| `conflict` | Nothing is wrong with any single one of these calls. Each passes every check. Only all of them together say something |
| `takeaway` | HookProbe OS does not only look at each packet. It also remembers when things happen, and an even rhythm gives a program away |
| `feeling` | Stillness, then unease when the eye catches the pattern a moment before the words do, then calm: it is seen, and it has a name |
| `idea` | Time becomes a row of dots. People make uneven rows. A program makes a ruler |
| `arc` | From a house asleep, where one light blinks, into the device, where every call passes, to a line of time where the calls stand side by side, and back to the house, which now knows which device it is |
| `carries` | The rhythm. First it is a light that blinks in the field, then six dots on a line, then one record. It is white all the way: no Raspberry is used in this film, because the audience finds out together with the device |

## What the pictures stand for

| We see | It means |
|---|---|
| The lit dot with its ring | The node that HookProbe OS runs on |
| A white dot that gets bright for a moment | A device of the house that opens a connection |
| Three floors of dots | Three of the questions that the software asks of each packet, in the order of the code |
| A row of dots on a line | The connections of one device, laid out by the time at which they began |
| The amber ring | The device has noticed it, and it is on record |
| The record of 24 dots | One entry in the alert log |

## The shots

Sixty seconds, thirty pictures a second. The shot `door` is left out: the device of this story is on the Wi-Fi. The shot `visitors` is joined with `night`.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 6 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 6 to 14 | illustration | `beaconing-and-generated-names` |
| 3 | `device` | 14 to 19 | illustration | `runs-without-linux`, `appliance/waveshare-dual-eth/README.md` |
| 4 | `floors` | 19 to 26 | architecture | `os/kernel/kernel/src/packet.rs:classify_tiers_n` |
| 5 | `method` | 26 to 41 | architecture | `beaconing-and-generated-names`, `os/kernel/kernel/src/behavioral.rs:BEACON_MIN_CONNECTIONS`, `os/kernel/kernel/src/behavioral.rs:BEACON_MAX_MAD_PCT` |
| 6 | `decision` | 41 to 46 | architecture | `observe-by-default` |
| 7 | `record` | 46 to 49 | architecture | `os/kernel/kernel/src/events.rs:Event` |
| 8 | `screen` | 49 to 54 | footage | `alert-with-evidence`, `console-on-the-device` |
| 9 | `ending` | 54 to 60 | illustration | `no-account-no-cloud` |

### 1 · `night`, 0 to 6

- **shows:** The field wakes. One dot lights up in Sunlit Clay, and its ring opens. Then nothing moves.
- **place:** A wide field of dots at night: the devices of one house.
- **position, camera:** Low above the field, far from the lit dot. One slow drift towards it, which does not stop before second 14.
- **light:** One soft light from the upper left. The lit dot lights the ground around it.
- **particles:** None.
- **sound:** `bed`. Tiny ticks while the dots wake. `node` at 2.4, when the dot lights up.
- **moves, techniques:** `grid.reveal`, `node.activate`, `typography.reveal`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** A white dot to the right of the lit one gets bright for a moment.

### 2 · `arrival`, 6 to 14

- **shows:** One white dot of the house gets bright and calm again. Two and a half seconds later it does so again. And again. Nothing else in the field moves.
- **place:** The same field, closer.
- **position, camera:** The drift goes on. The blinking dot comes to stand a third from the right edge.
- **light:** Unchanged. No part of the picture gets darker: nothing looks wrong yet.
- **particles:** At each blink one white point leaves the dot along its row and is gone at the edge.
- **sound:** One soft `step` at 7.0, 9.5 and 12.0, always the same note. The evenness is heard before it is read.
- **moves, techniques:** `typography.reveal`. No attack and no shadow: this event does not look like one.
- **becomes:** The camera leaves the blinking dot and sinks towards the ring of the lit one, until the ring fills the picture.

### 3 · `device`, 14 to 19

- **shows:** The ring around the lit dot is the gold ring in the corner of a circuit board. "Illustration" stands in the corner from here to second 49.
- **place:** A table. The small computer with two network ports.
- **position, camera:** Straight above the ring, then rising and tilting until the board is seen from the side. It rests at 18.
- **light:** From the side, with something bright that the metal can show.
- **sound:** `air` while the camera moves, `knock` at 18 when it rests.
- **moves, techniques:** `scene.transition`; [`macro-dive`](../records/techniques/macro-dive.json).
- **becomes:** It gets dark at the edge of the processor. One white point is the last light, and keeps its place and size over the cut.

### 4 · `floors`, 19 to 26

- **shows:** The white point falls through three floors with the stream. Each floor asks its question, and each answer is "No."
- **place:** Inside the software: three floors made of dots, one under the other.
- **position, camera:** Falls with the point.
- **particles:** A thin white stream. Our point is one of them, a little brighter. Nothing slows down.
- **sound:** One low step for each floor, at 21.0, 22.6 and 24.2.
- **moves, techniques:** [`detection-layers`](../records/techniques/detection-layers.json), with notes over the scene.
- **becomes:** Below the last floor the point does not vanish. It lands on a line, as the first dot of a row.

### 5 · `method`, 26 to 41

- **shows:** Three lines of time, one under the other, each with the name of a device. On each line a dot appears for every connection that the device began, at the place of its time.
  The first two rows come out uneven: clusters and gaps. On the third the dots stand at equal distances, and a large number beside it counts them to six.
- **place:** Below the floors, seen as a plan.
- **position, camera:** Turns until it is square to the three lines, by 27.5. Then it rests to the end of the shot.
- **light:** Flat. This is a drawing, and it looks like one.
- **particles:** Row one fills from 27.5 to 30, row two from 30 to 32.5. Row three gets its dots at 32.5, 33.5, 34.5, 35.5, 36.5 and 37.5: one a second, and none early or late.
- **sound:** Each row is heard as it fills: two uneven patterns of plucks, then the even one. After the fifth dot the bed stops: the last second before the sixth is the held silence. The sixth dot is `node`, at 37.5, and the bed comes back with it.
- **moves, techniques:** `typography.reveal`; [`held-silence`](../records/techniques/held-silence.json), which is proposed and needs a person who listens.
- **becomes:** A ring begins to close around the third row.

### 6 · `decision`, 41 to 46

- **shows:** An amber ring closes around the even row. The other two rows stay as they are. On the row, a seventh dot appears after the ring has closed: the calls go on.
- **position, camera:** At rest.
- **sound:** `latch` from 41.2, its click at 41.9. Then half a second of nothing. A soft `step` at 44.5 for the seventh dot.
- **moves, techniques:** `detection.confirm`.
- **becomes:** The dots inside the ring draw together.

### 7 · `record`, 46 to 49

- **shows:** The dots of the row become one white record of 24 dots. Three small labels name what it holds.
- **position, camera:** Pushes in a little, and rests at 47.
- **sound:** `node` at 46.8.
- **moves, techniques:** [`particle`](../records/techniques/particle.json).
- **becomes:** The record lies down under its own words on the real page.

### 8 · `screen`, 49 to 54

- **shows:** The alert in Mission Control, opened: the rule, the device and the traffic behind it.
- **place:** The real page, photographed by `film.py` with the data of [`port-scan.json`](../films/data/port-scan.json), which holds a detection of this kind.
- **position, camera:** Square in front of it, at rest.
- **sound:** `bed`.
- **moves, techniques:** [`mission-control-reveal`](../records/techniques/mission-control-reveal.json).
- **becomes:** The lit dot of the beginning.

### 9 · `ending`, 54 to 60

- **shows:** The field from above, with the one lit dot and its ring. The dot that blinked is white and calm, and now has a small name beside it. The logo arrives at 57.2.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 56.5. Then it rests, square to the field.
- **light:** From 57 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 54.6. No chord: that belongs to the brand line, which this film does not use.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

Headlines. A line has nine words at most, and stays one second and a third of a second for each word.

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `asleep` | 1.0 | 4.6 | Night. The house is asleep. | 2.7 s |
| `awake` | 8.0 | 12.6 | One device is still awake. | 2.7 s |
| `passes` | 15.0 | 18.6 | All of it passes this small computer. | 3.3 s |
| `nothing` | 20.2 | 24.8 | No single call is wrong. | 2.7 s |
| `people` | 29.0 | 32.4 | People are never this punctual. | 2.7 s |
| `six` | 38.0 | 40.8 | Six calls, evenly spaced. | 2.3 s |
| `seen` | 42.4 | 45.6 | Seen. Nothing was stopped. | 2.3 s |
| `one` | 46.3 | 48.8 | Six calls. One record. | 2.3 s |
| `which` | 50.0 | 53.6 | Now you know which one. | 2.7 s |
| `yours` | 54.6 | 59.6 | No account. No cloud. | 2.3 s |

Under `yours`, from 57.2: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration" from 14 to 49, and "Real screen, sample data" from 49 to 54. "Works in QEMU. Not yet run on hardware." from 49 to 54.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| Floor 1 | Is the message damaged? · No. |
| Floor 2 | Too many at once? · No. |
| Floor 3 | Too many doors? · No. |
| The three lines | phone · television · smart plug |
| Beside the count | calls to one place |
| The record | when · who · how often |

## Before the rough film

- **The numbers.** Six connections, and gaps that differ by no more than 15 %, are the limits of the code. The third row keeps them: six dots, one a second. The silence before the sixth is
  held in the sound alone, and the dot is not late. A dot that waits for effect would show a row that the device does not report.
- **The uneven rows** must be uneven enough: their gaps differ by far more than 15 %, so nobody takes them for a second finding.
- **The names of the devices** are made up. Say so in the project.
- **The words on the lines of the real page.** Read them on the page, and use them in `record`.
- **The time service** asks at an even pace and is left out by the code. A film of 75 seconds can add it as a fourth line: "The clock may. Nothing else has a reason."
- **What is new here:** nothing. Every picture is in [Motion](../10-motion.md) or in an approved technique, except the held silence.
- **Never:** "finds all malware", "detects every infected device".
