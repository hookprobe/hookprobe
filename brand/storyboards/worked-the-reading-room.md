<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: The reading room

[Scenario 24](scenarios-2.md#24--the-reading-room) taken through [the five acts](template.md), shot by shot, for 45 seconds. It can be copied into
`brand/films/the-reading-room/film.json`.

**State: a storyboard, proposed on 2026-12-31.** There is no film project, no rough film and no approval. The operator sees the idea first.

This film has no decision about traffic. **It waits for one yes:** the side room is a new picture of the [lexicon](lexicon.md#the-device-and-its-layers).

## The idea

| Entry | Answer |
|---|---|
| `subject` | Where HookProbe OS reads the messages that strangers send to it |
| `meaning` | A device that guards a network has to read what anybody sends. The part that reads is the part that a crafted message is aimed at |
| `conflict` | The audience thinks the reader is the strongest part of a security device. In most devices it has every right the device has |
| `takeaway` | DNS, DHCP and Wi-Fi sign-in messages are read in a process of its own, without the rights of the kernel. If it falls, it is reset and counted, and the rest keeps running |
| `feeling` | A small shock, then calm: something fell, and nothing else moved |
| `idea` | Beside the floors there is a small room with one door. A crooked message knocks the room over. Only the room falls |
| `arc` | From an evening in which some messages take a door at the side, to the room at work, to the room dark and the stream unbroken, to the room at work again |
| `carries` | The room. It is lit, then dark, then lit and empty, with a number beside its door that has gone from 0 to 1 |

## What the pictures stand for

| We see | It means |
|---|---|
| White points that fall through three floors | Ordinary traffic, and the questions the software asks of each packet |
| A short row of dots that leaves the stream and goes to a door at the side | A message that has to be read and understood: a question for a name, a request for an address, a step of a Wi-Fi sign-in |
| A small room of dots beside the floors, with one door | The process that reads such messages. It is apart from the kernel and has none of its rights |
| A short note that comes out of the room and goes to the floors | What the reader found, in a fixed form. The decision is made at the floors, not in the room |
| A row whose dots do not stand in line | A message that is built to trip its reader |
| The room goes dark, and lights up again empty | The reader faulted. Its memory is reset |
| A small number beside the door | How often that has happened. The owner can read it |

## The shots

Forty-five seconds, thirty pictures a second. There is no `door` of the port, no ring and no `record`: nothing is detected, and no traffic is decided on.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 4 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 4 to 12 | illustration | `router-and-access-point` |
| 3 | `method` | 12 to 30 | architecture | `network-messages-isolated`, `os/kernel/kernel/src/lansvc.rs:dns_query`, `os/kernel/kernel/src/el0srv.rs:BACKOFF_MS` |
| 4 | `decision` | 30 to 38 | architecture | `network-messages-isolated`, `os/kernel/kernel/src/lansvc.rs:runtime_counts` |
| 5 | `ending` | 38 to 45 | illustration | `no-account-no-cloud` |

### 1 · `night`, 0 to 4

- **shows:** The field at night, with the lit dot and its ring. White points travel to it.
- **position, camera:** Low and close above the field, near the lit dot. A slow drift, which goes on to second 12.
- **sound:** `bed`. `node` at 1.4. `stream` from 2.0.
- **moves, techniques:** `grid.reveal`, `node.activate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** The camera comes close to the stream.

### 2 · `arrival`, 4 to 12

- **shows:** The stream of an evening, close. Most of it is single white points. Now and then a short row of three dots travels with them. At the lit dot the points go straight
  in. The short rows turn aside, just before it, and go in by another way. The camera follows one of them.
- **light:** Unchanged. Every point and every row is white.
- **particles:** About thirty points in eight seconds. Short rows at 5.4, 7.2, 9.0 and 10.6. The camera follows the one of 10.6.
- **sound:** `stream`.
- **moves, techniques:** `signal.propagate`; [`signal-journey`](../records/techniques/signal-journey.json).
- **becomes:** The camera goes in with the short row, and the picture becomes a drawing.

### 3 · `method`, 12 to 30

- **shows:** Three floors of dots, one under the other, and the white stream that falls through them. To the left of the floors stands a small room of dots, with one door, and a
  small "0" beside the door. A short row goes in at the door. A moment later a short note comes out and goes across to the floors. This happens three times. Then a row arrives
  whose dots do not stand in line. It goes in at the door. The room goes dark at once, all of it. Beside it the stream falls as before, and no floor flickers.
  The room lights up again. It is empty, and the number beside its door is "1". The next row waits at the door for a moment, goes in, and its note comes out.
- **place:** Inside the software: the floors, and a room beside them.
- **position, camera:** From the side, at rest. The room and the three floors are in one picture, all the time.
- **light:** Flat. This is a drawing, and it looks like one. The dark room is the dark ground of the field, not a colour.
- **particles:** Rows go in at 13.0, 15.0 and 17.0, and their notes come out 0.6 seconds later. The crooked row arrives at 19.4 and goes in at 20.0. The room is dark from 20.4
  to 23.0. The number changes at 23.2. The next row stands at the door from 24.0, goes in at 25.0, and its note comes out at 25.6. One more goes in at 27.4. A white point falls
  through the floors about every 0.5 seconds, from 12 to 30, without a break.
- **sound:** `stream`, all the time and unchanged. `step`, soft, for each note that comes out. `dull` at 20.4. `node` at 23.0.
- **moves, techniques:** `typography.reveal`; [`detection-layers`](../records/techniques/detection-layers.json), with notes over the scene.
- **becomes:** The camera stays, and the room goes on working.

### 4 · `decision`, 30 to 38

- **shows:** No decision about traffic. Two more rows go in at the door, and their notes come out and go to the floors. The number beside the door stays "1". The stream falls.
- **position, camera:** At rest until 35.0. Then it pulls back, and the floors and the room become the lit dot in the field.
- **particles:** Rows go in at 31.0 and 33.0, and their notes come out 0.6 seconds later.
- **sound:** `step`, soft, at 31.6 and 33.6. `stream` all the time.
- **moves, techniques:** [`detection-layers`](../records/techniques/detection-layers.json).
- **becomes:** The field, seen from above.

### 5 · `ending`, 38 to 45

- **shows:** The field from above, with the lit dot and its ring. White points travel to it from all sides. The logo arrives at 42.0.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 41.5. Then it rests.
- **light:** From 42 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 38.6. The `stream` ends at 41.5.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `strangers` | 4.6 | 8.0 | Somebody has to read what strangers send. | 3.3 s |
| `alone` | 12.6 | 15.2 | That reader sits alone. | 2.3 s |
| `rights` | 15.8 | 19.2 | It has none of the kernel's rights. | 3.3 s |
| `over` | 20.8 | 24.2 | A bad message can knock it over. | 3.3 s |
| `room` | 25.0 | 28.8 | Only the room falls. It stands up again. | 3.7 s |
| `rest` | 30.6 | 33.4 | Everything else kept running. | 2.3 s |
| `local` | 38.6 | 41.6 | No account. No cloud. | 2.3 s |

From 42.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration" from 4 to 38.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| Above the room | reads the messages |
| Beside a note | what it found |
| Beside the number | restarts |

## Before the rough film

- **Which messages.** Questions for names and their answers, requests for an address, and the steps of a Wi-Fi sign-in (`lansvc.rs`). Not every part of the device is apart in
  this way, and no film says "all drivers are isolated".
- **The room decides nothing.** The reader gives back a short record in a fixed form, and the kernel checks that record again before it uses it. Every decision stays with the
  kernel. So the note goes to the floors, and no ring ever closes at the room.
- **What a fault does.** The reader's memory is reset, the fault is counted, and after faults in a row the next call is held off for a time that doubles, up to a limit
  (`el0srv.rs:BACKOFF_MS`). The row that waits at the door in the film stands for that. A message that takes too long is treated as a fault as well.
- **The room is not empty of secrets.** The part that reads a Wi-Fi sign-in handles keys. The scenario said the room has "nothing to steal", and it is corrected: the film says
  that the reader has none of the kernel's rights, and it says nothing about what is in the room.
- **What happens to the crooked message.** The reader starts again, and the message counts as one that could not be read. What follows depends on what it was (the kernel
  side, 2026-12-31). A question for a name is passed on without having been looked at, so a fault never cuts the internet. A request for an address gets no answer, and the device
  at home asks again. A step of a Wi-Fi sign-in is refused, and the device at home begins its sign-in again. So "passes on unread" is true of names only. The film does not show
  where the crooked row goes, and a film that does must say which of the three it is.
- **It shows a fault. It does not show an attack that fails.** Nothing here says that a certain attack is stopped, and the crooked row is white, not Raspberry.
- **"Everything else kept running"** is what the design is for, and the device proves it at every start: its own test makes the reader fault once, on purpose, and goes on
  (`lansvc.rs:selftest`). A fault caused by a message from outside was not made on hardware for a film to quote.
- **The number is real.** The device counts faults and restarts, apart from the ones its own test causes, and its health report has them (`lansvc.rs:runtime_counts`). The
  film shows "1" as a picture. A healthy device shows 0.
- **Three floors** are a picture, as in [What a look costs](worked-what-a-look-costs.md).
- **What is new here:** the side room, which needs a yes, and a row whose dots do not stand in line. The operator has seen neither.
- **Never:** "all drivers are isolated", "cannot be exploited".
