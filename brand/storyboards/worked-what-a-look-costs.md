<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: What a look costs

[Scenario 2](scenarios.md#2--what-a-look-costs) taken through [the five acts](template.md), shot by shot, for 45 seconds. It can be copied into `brand/films/what-a-look-costs/film.json`.

**State: a storyboard, proposed on 2026-12-30.** There is no film project, no rough film and no approval. The operator sees the idea first.

This film has no attack. Nothing is hostile, nothing is stopped, and no Raspberry is used.

## The idea

| Entry | Answer |
|---|---|
| `subject` | What it costs in time when HookProbe OS asks its questions of one packet |
| `meaning` | People accept that safety makes things slow. Here somebody measured how slow |
| `conflict` | Whoever looks at everything must hold everything up. The audience expects the stream to stop at the floors |
| `takeaway` | Each packet is asked, and that took about 0.3 µs on one core of a Compute Module 5. It is a measured number, not a promise |
| `feeling` | Ease, then wonder at something too short to see, then trust in a number with its source |
| `idea` | The film shows the same fall twice: once at the pace of life, where nothing can be seen, and once with time held still, where one point is asked four questions |
| `arc` | From a busy evening in a house, into the device, through the floors at full pace, then the same floors with time held, and back to the stream |
| `carries` | One white point. It is one of thousands in the stream, then the only thing that moves, then one of thousands again |

## What the pictures stand for

| We see | It means |
|---|---|
| The white stream | The traffic of a house in the evening |
| Four floors of dots | Four of the questions that the software asks of each packet, in the order of the code |
| Everything stands, one point moves | Time is slowed until one look can be seen |
| The clock beside the point | The time that the look takes, as it was measured |

## The shots

Forty-five seconds, thirty pictures a second. The shots `door`, `record` and `screen` are left out: nothing happens that would be recorded.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 5 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 5 to 11 | illustration | `router-and-access-point` |
| 3 | `device` | 11 to 16 | illustration | `runs-without-linux`, `appliance/waveshare-dual-eth/README.md` |
| 4 | `floors` | 16 to 23 | architecture | `os/kernel/kernel/src/packet.rs:classify_tiers_n` |
| 5 | `method` | 23 to 35 | architecture | `inspection-cost`, `docs/design/metal-evidence/20261121-metal-timing-am30s.md` |
| 6 | `decision` | 35 to 39 | architecture | `observe-by-default` |
| 7 | `ending` | 39 to 45 | illustration | `runs-without-linux` |

### 1 · `night`, 0 to 5

- **shows:** The field wakes, and one dot lights up in Sunlit Clay. Many white dots of the house are bright: nobody is asleep yet.
- **position, camera:** Low above the field. One slow drift towards the lit dot, which goes on to second 11.
- **sound:** `bed`. `node` at 2.0.
- **moves, techniques:** `grid.reveal`, `node.activate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** Points begin to leave the bright dots.

### 2 · `arrival`, 5 to 11

- **shows:** White points travel along the rows from every bright dot towards the lit one, and others come back. The stream gets denser. No point is in another colour.
- **particles:** Thin at 5, full at 9.
- **sound:** `stream`, fuller and fuller. It is pleasant, not a threat.
- **moves, techniques:** `signal.propagate`; [`signal-journey`](../records/techniques/signal-journey.json).
- **becomes:** The camera sinks into the ring of the lit dot.

### 3 · `device`, 11 to 16

- **shows:** The ring is the gold ring in the corner of a circuit board. "Illustration" stands in the corner from here to second 39.
- **place:** A table. The small computer with two network ports.
- **position, camera:** Straight above the ring, then rising and tilting until the board is seen from the side. It rests at 15.
- **sound:** `air`, then `knock` at 15.
- **moves, techniques:** `scene.transition`; [`macro-dive`](../records/techniques/macro-dive.json).
- **becomes:** It gets dark at the edge of the processor. The stream is the last light.

### 4 · `floors`, 16 to 23

- **shows:** The stream falls through four floors at the pace of life. It is a white rain. No point slows down, no question can be read, and nothing can be told apart.
- **place:** Inside the software: four floors made of dots, one under the other.
- **position, camera:** From the side, at rest. All four floors are in the picture.
- **particles:** The full stream. One point is a little brighter than the others, and nobody will notice it yet.
- **sound:** `stream`, full. No steps: at this pace nothing can be heard as single.
- **moves, techniques:** [`detection-layers`](../records/techniques/detection-layers.json).
- **becomes:** The stream slows, and stands.

### 5 · `method`, 23 to 35

- **shows:** Every point stands still in the air, except the brighter one. It is above the first floor again. It falls, and each floor asks its question, which can now be read. Each
  answer is "No." A clock beside the point runs while it falls, and stands at "0.3 µs" when it leaves the fourth floor.
- **position, camera:** Moves in from the side until the point and one floor fill the picture, and falls with the point.
- **particles:** The point passes the floors at 25.0, 27.0, 29.0 and 31.0, and leaves the fourth at 32.0.
- **sound:** At 23.0 the stream stops in the middle of a note. One low step for each floor. Nothing else until 35.
- **moves, techniques:** `typography.reveal`; [`held-silence`](../records/techniques/held-silence.json), which is proposed and needs a person who listens.
- **becomes:** The standing points begin to move.

### 6 · `decision`, 35 to 39

- **shows:** The stream moves again, at full pace. The brighter point is lost in it. No ring closes, and nothing was held.
- **position, camera:** Pulls back to the side view of shot 4.
- **sound:** `node`, small, at 35.0. `stream` comes back.
- **moves, techniques:** None. Nothing is decided here but "go on".
- **becomes:** The stream is the stream of the field.

### 7 · `ending`, 39 to 45

- **shows:** The field from above, as busy as before, with the lit dot and its ring. The logo arrives at 42.0.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 41.5. Then it rests.
- **light:** From 42 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 39.6.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `evening` | 1.0 | 4.6 | An evening at home. Everything is on. | 3.3 s |
| `asked` | 6.5 | 9.9 | Every packet is asked. | 2.3 s |
| `pace` | 17.5 | 21.5 | Did anything slow down? | 2.3 s |
| `four` | 25.0 | 29.0 | Four questions. Four times no. | 2.7 s |
| `cost` | 30.4 | 34.6 | About 0.3 µs for each packet. | 3.0 s |
| `goes` | 35.6 | 38.6 | And on it goes. | 2.3 s |
| `kernel` | 39.6 | 44.6 | No Linux. Its own kernel. | 2.7 s |

Under `cost`, for the same time: "Measured on one core of a Compute Module 5."

From 42.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration" from 11 to 39.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| Floor 1 | Is the message damaged? · No. |
| Floor 2 | Too many at once? · No. |
| Floor 3 | Too many doors? · No. |
| Floor 4 | A crowd from one? · No. |
| Beside the clock | time for this packet |
| Under the clock, from 23 | time slowed |

## Before the rough film

- **The clock shows the claim.** The measurement is 276 ns for a mix of traffic, and the approved words are "about 0.3 µs". The clock ends at "0.3 µs" and shows no more digits than that.
- **No time for a single floor.** The measurement has numbers for single tiers. They do not add up to the whole, because the whole includes more than the tiers. The clock runs evenly, and
  no floor gets a number of its own.
- **How much time is slowed.** If the fall lasts seven seconds, time is slowed about 23 million times. A label may say "time slowed". A number for it must be worked out again from the
  final length, and it is not in any record: leave it out unless the operator wants it.
- **No comparison.** No blink of an eye, no other product, no packets a second. None of them is in a record, and the last one is another measurement that nobody made.
- **Four floors** is the most that a film shows. The code asks more than four questions. The film says "four questions" about what it shows, so the label of the clock is
  "time for this packet", not "time for four questions".
- **The dark picture.** From 23 to 35 most of the picture stands still. The check for frozen pictures may report it. Say so in the project, with the reason.
- **What is new here:** time that is held. It uses no new colour or form, and it is the proposed [`data-moves-it`](../records/techniques/data-moves-it.json) only if the clock moves the picture.
- **Never:** "no performance impact", "faster than other products", "wire speed".
