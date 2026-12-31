<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: Fifty megabytes in a minute

[Scenario 34](scenarios-3.md#34--fifty-megabytes-in-a-minute) taken through [the five acts](template.md), shot by shot, for 45 seconds. It can be copied into
`brand/films/fifty-megabytes-in-a-minute/film.json`.

**State: a storyboard, proposed on 2026-12-31.** There is no film project, no rough film and no approval. The operator sees the idea first.

**Status to show in the film:** "Works in QEMU. Not yet run on hardware." The claim is `bulk-uploads-and-dns-tunnels`. The device observes here, and blocks nothing.

## The idea

| Entry | Answer |
|---|---|
| `subject` | How HookProbe OS notices that one device sends a great deal out of the house in a short time |
| `meaning` | What leaves a house is mostly little: questions and short messages. A lot that goes out fast is a backup, or photos being saved, or something being carried out |
| `conflict` | From outside the three look the same, and the device does not look inside. It cannot know which one it is |
| `takeaway` | It measures how much each device sends out. More than 50 MB within a minute is written down, with the name of the device. Whether that was your backup is for you to say |
| `feeling` | Ease, then the unease of a tap that somebody left running, then relief at a question that a person can answer in a second |
| `idea` | A measure beside a dot. Every point that leaves the house adds to it, and a thin line under it is the minute |
| `arc` | From the edge of the house, where little leaves, to one device with its measure and its minute, and back to the house, where that device has a ring and the stream still runs |
| `carries` | What leaves. It is a point that crosses the edge, then a small dot in a column, then a number |

## What the pictures stand for

| We see | It means |
|---|---|
| A point that goes from a white dot, past the lit dot, over the edge of the field | Something that one device of the house sends to the internet. It passes HookProbe OS on the way |
| A column of small dots beside a device | How much that device has sent out in this minute |
| A mark on the column | 50 MB |
| A thin line that gets shorter | The minute in which it is measured |
| The amber ring and a name | The device has noticed it and says which device sent so much. Nothing was stopped |

## The shots

Forty-five seconds, thirty pictures a second. There is no `device`, no `door` of the port and no `floors`: this is measured by an observer after the floors, and it never stops a frame.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 4 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 4 to 12 | illustration | `router-and-access-point` |
| 3 | `method` | 12 to 30 | architecture | `bulk-uploads-and-dns-tunnels`, `os/kernel/kernel/src/behavioral.rs:EXFIL_BYTES_THRESH`, `os/kernel/kernel/src/behavioral.rs:exfil_observe` |
| 4 | `decision` | 30 to 38 | architecture | `observe-by-default`, `device-names` |
| 5 | `ending` | 38 to 45 | illustration | `no-account-no-cloud` |

### 1 · `night`, 0 to 4

- **shows:** The field at night, with the lit dot and its ring, close to the right edge of the field. The white dots of the house are calm.
- **position, camera:** Low and close above the field, looking along a row towards the edge. A slow drift, which goes on to second 12.
- **sound:** `bed`. `node` at 1.4.
- **moves, techniques:** `grid.reveal`, `node.activate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** A single point leaves one of the white dots.

### 2 · `arrival`, 4 to 12

- **shows:** Now and then a point leaves a device of the house, goes past the lit dot and over the edge of the field. One here, one there, with long rests between them. Then
  one device begins to send, and does not stop: its points go out one close behind the other, in a line that reaches from its dot to the edge.
- **light:** Unchanged. The points of the busy device are as white as all the others.
- **particles:** Single points at 4.6, 6.0 and 7.6, from three devices. From 8.4 one device sends eight points a second.
- **sound:** `stream`, as single plucks. From 8.4 thin and dense on one side.
- **moves, techniques:** `signal.propagate`; [`signal-journey`](../records/techniques/signal-journey.json).
- **becomes:** The camera rises until the house is seen as a plan.

### 3 · `method`, 12 to 30

- **shows:** The house as a plan: the busy device on the left, the lit dot in the middle, the edge on the right. Beside the busy device a column begins, with a mark near its top
  and the label "50 MB". Under the column lies a thin line that gets shorter from the right. Every point of that device that passes the lit dot adds to the column, and the column
  climbs. Beside a second device stands a column of its own: two small dots high, and it stays there. The first column passes the mark while a fifth of the line is still there.
- **place:** The field, seen as a plan. No dot leaves its place.
- **position, camera:** Square above the field, at rest.
- **light:** Flat. This is a drawing, and it looks like one.
- **particles:** The column and the line begin at 13.5. The column gains one small dot for every four points, two small dots a second. The second column appears at 20.5. The
  first column passes the mark, at its twenty-fifth small dot, at 26.0. The line would end at 29.5.
- **sound:** `stream`, dense. A tick for every fifth small dot of the column, each a little higher than the one before.
- **moves, techniques:** `typography.reveal`; [`particle`](../records/techniques/particle.json), with notes over the scene.
- **becomes:** A ring begins to close around the column.

### 4 · `decision`, 30 to 38

- **shows:** An amber ring closes around the column and the dot it belongs to, and a small name stands beside it. The points of that device keep leaving, past the lit dot and
  over the edge, as dense as before.
- **position, camera:** At rest until 33.5. Then it sinks a little, and the field has depth again.
- **sound:** `latch` from 30.2, its click at 30.9. `node` at 32.4 for the name. The `stream` goes on under both.
- **moves, techniques:** `detection.confirm`.
- **becomes:** The field, seen from above.

### 5 · `ending`, 38 to 45

- **shows:** The field from above, with the lit dot and its ring. One white dot has an amber ring and a small name, and a thin line of points still runs from it to the edge. The
  logo arrives at 42.0.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 41.5. Then it rests.
- **light:** From 42 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 38.6. The `stream` ends at 41.5.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `little` | 4.6 | 7.8 | Most of the time, little leaves. | 3.0 s |
| `pours` | 8.8 | 11.6 | Tonight one device pours. | 2.3 s |
| `blind` | 12.6 | 16.0 | It does not look inside. | 2.7 s |
| `measure` | 16.8 | 20.0 | It measures how much leaves. | 2.7 s |
| `own` | 20.8 | 24.0 | Each device has its own measure. | 3.0 s |
| `fifty` | 26.2 | 29.6 | More than 50 MB in a minute. | 3.3 s |
| `seen` | 30.6 | 33.6 | Seen. Nothing was stopped. | 2.3 s |
| `backup` | 34.2 | 37.4 | Was that your backup? You decide. | 3.0 s |
| `local` | 38.6 | 41.6 | No account. No cloud. | 2.3 s |

From 42.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration" from 4 to 38. "Works in QEMU. Not yet run on hardware." from 12 to 38.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| At the mark | 50 MB |
| Under the line | one minute |
| Beside the second column | another device |
| Beside the ring | the device's name |

## Before the rough film

- **What is measured.** The bytes that one device of the house sends to the outside, to all places together, over IPv4 and IPv6 (`behavioral.rs:exfil_observe`). What comes in
  is not measured, and neither is what goes from one device of the house to another.
- **More than 50 MB within sixty seconds** (`behavioral.rs:EXFIL_BYTES_THRESH`). The film's line stands for that minute and runs about four times as fast. One small dot of the
  column stands for 2 MB, so the mark is at twenty-five.
- **A slow one is measured too:** more than 100 MB to one place within fifteen minutes (`behavioral.rs:EXFIL_SLOW_BYTES`). The film does not show it.
- **It is how much, not what.** The device reads nothing of what is sent. The event says which device, and that it was more than the mark.
- **It is very often honest.** A backup, a phone that saves its photos, or a long film sent to a friend passes the mark easily. That is why the film ends with a question, and
  why no point in it is Raspberry.
- **It only observes.** The ring is amber, and the stream runs to the end of the film.
- **One event, then quiet.** The same device is not reported again by this rule for five minutes (`rules.rs:BEHAVIORAL_COOLDOWN_SECS`).
- **Each device has its own measure.** What a whole family sends does not add up to one number. The second column is in the film for that.
- **The time is the thin line,** as in [One door, twenty keys](worked-one-door-twenty-keys.md). The scenario had a thin ring that fills; that is changed, so that one picture
  means "a time that runs out" in every film, and no second kind of ring stands beside the amber one.
- **The name** is a plain one, such as "laptop" (`device-names`), and the addresses are from a range reserved for examples.
- **It can lead into** [You decide](worked-you-decide.md), which begins with a device that has an amber ring. There the stream to the internet stops, for an hour.
- **What is new here:** a column of small dots with a mark, for an amount that is measured. It uses white only. The operator has not seen it yet.
- **Never:** "prevents data theft", "stops data leaks".
