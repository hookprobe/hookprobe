<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# The five acts

One frame for a film of 60 to 90 seconds that explains one thing HookProbe OS does. Nine shots are the same in every film. Three are slots, and a [scenario](scenarios.md) fills them.

**State: proposed.** The frame is taken from [Follow the Dot](../films/follow-the-dot/README.md), whose rough film the operator approved on 2026-12-29. It is a start, not a mould: a film that needs another
order takes it, and says why.

## The acts

| Act | The brief called it | Here it is | The audience |
|---|---|---|---|
| 1 | The perimeter and the incoming stream | **A network, and one node awake** | learns what a dot is, and that most visitors are welcome |
| 2 | The zero-day anomaly | **Something comes in through the same door** | sees it a moment before the device does |
| 3 | Sub-millisecond edge inspection | **Inside: one plain question after the other** | goes into the device, and finds that it is not magic |
| 4 | XDP kernel-level neutralization | **The decision, and the record** | sees what was decided, and where to check it |
| 5 | The collective defence mesh | **Back to the light** | knows what is true today, or what the aim is |

## The shots, for 75 seconds

Thirty pictures a second. The entries have the names of `scenes` in `film.json`, so a shot can be copied. `words` gives the job of the words; the scenario gives the words themselves.

| # | `id` | Act | Seconds | `kind` | In one line |
|---|---|---|---|---|---|
| 1 | `night` | 1 | 0 to 5 | illustration | The field wakes, and one dot lights up |
| 2 | `visitors` | 1 | 5 to 10 | illustration | Ordinary traffic comes and goes |
| 3 | `arrival` | 2 | 10 to 16 | **slot A** | The event of this story enters |
| 4 | `device` | 2 | 16 to 20 | illustration | The dot is this device, on this table |
| 5 | `door` | 2 | 20 to 25 | illustration | In through the port, with everybody else |
| 6 | `floors` | 3 | 25 to 32 | architecture | The questions that find nothing |
| 7 | `method` | 3 | 32 to 43 | **slot B** | The question that does: the picture that is the method |
| 8 | `decision` | 4 | 43 to 49 | **slot C** | Seen, limited, blocked, or left to a person |
| 9 | `record` | 4 | 49 to 53 | architecture | Many become one record |
| 10 | `screen` | 4 | 53 to 61 | footage | The real page, where a person finds it |
| 11 | `ending` | 5 | 61 to 70 | illustration or planned | Today, or the aim |
| 12 | `logo` | 5 | 70 to 75 | illustration | This was HookProbe |

### 1 · `night`

- **shows:** A dot wakes up in Sunlit Clay, and its ring opens.
- **place:** A wide field of dots at night: the network.
- **position, camera:** Low above the field, far from the dot. Drifts slowly towards it.
- **light:** One soft light from the upper left. The dot lights the ground around it.
- **particles:** None. The dots of the network never leave their places.
- **words:** Say what the dot is, in one short sentence. One line of at most nine words.
- **sound:** `bed`, tiny ticks while the dots wake, and `node` when the dot lights up.
- **moves, techniques:** `grid.reveal`, `node.activate`, `typography.reveal`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** White points enter the same field.
- **proof:** `brand/09-channels.md`. **needs:** the dot grid, our letters. **tool:** Blender.

### 2 · `visitors`

- **shows:** White points come along the rows to the lit dot and leave again. Nothing is wrong.
- **place:** The same field, a little closer.
- **position, camera:** Still low. The drift goes on, without a stop.
- **light:** Unchanged.
- **particles:** Ordinary traffic: white, steady, each at its own pace. An encrypted one has a dark middle, if the story needs it.
- **words:** Say that most visitors are welcome. This is what the device must never spoil.
- **sound:** `stream`, from the side each point comes from.
- **moves, techniques:** `typography.reveal`.
- **becomes:** One point among them is the one this story is about.
- **proof:** `observe-by-default`. **tool:** Blender.

A film of 60 seconds joins this shot with `night`.

### 3 · `arrival`: slot A

- **The scenario says:** what comes, from where, and in which form of the [lexicon](lexicon.md#traffic).
- **Fixed:** it comes along a row, never across. The audience sees it before the device does: no ring closes here.
- **camera:** Sinks and pushes in on the lit dot.
- **light:** Everything else gets a little darker.
- **words:** Name the conflict in the language of a neighbour. No technical term yet.
- **sound:** `run` or `shadow`, growing.
- **moves, techniques:** [`attack`](../records/techniques/attack.json), once in a film, or `shadow.pass`.
- **becomes:** The ring around the dot, which fills the picture.

### 4 · `device`

- **shows:** The ring around the dot is the gold ring in the corner of a circuit board. The dot was this thing all along.
- **place:** A table. The small computer with two network ports.
- **position, camera:** Straight above the ring, then rising and tilting until the board is seen from the side.
- **light:** From the side, with something bright that the metal can show.
- **words:** Name the device once, plainly. "Illustration" stands in the corner from here to the real page.
- **sound:** `air` while the camera moves; `knock` when it rests.
- **moves, techniques:** `scene.transition`; [`macro-dive`](../records/techniques/macro-dive.json), once in a film.
- **becomes:** The network port of the board.
- **proof:** `runs-without-linux`, `appliance/waveshare-dual-eth/README.md`. **tool:** Blender.

### 5 · `door`

- **shows:** Eight wires run into the port. Points come along them, touch the contacts, and run over the copper to the processor.
- **position, camera:** Pushes in through the opening and stays with the point of this story.
- **particles:** A steady white stream, and the one point we follow.
- **words:** One short line: it came the same way as everybody else.
- **sound:** `stream`; `knock` at the opening and at the edge of the processor.
- **moves, techniques:** [`ethernet-passage`](../records/techniques/ethernet-passage.json).
- **becomes:** It gets dark at the edge of the processor. The point keeps its place and size over the cut.
- **proof:** `appliance/waveshare-dual-eth/README.md`. **tool:** Blender.

A story that begins on the Wi-Fi does not use the port. It goes from `device` into the dark at once, and gives the five seconds to `method`.

### 6 · `floors`

- **shows:** Points fall through floors of dots. Each floor asks one question, and the answer appears under it: "No."
- **place:** Inside the software.
- **position, camera:** Falls with the point.
- **particles:** White points fall past without slowing. Our point falls with them.
- **words:** One headline for all floors, such as "It asks simple questions". The questions are labels beside the floors, of four words at most.
- **sound:** One low step for each floor, at the moment the point passes.
- **moves, techniques:** [`detection-layers`](../records/techniques/detection-layers.json). The floors and their order are in the [lexicon](lexicon.md#the-floors-in-the-order-of-the-code).
- **becomes:** The floor that holds the point, seen as a plan.
- **proof:** `os/kernel/kernel/src/packet.rs:classify_tiers_n`. **tool:** Blender, with notes drawn over the scene.

Show only the floors that come before the one of this story, and three at most. If the story's question is an observer's, the point passes every floor and the camera follows it further.

### 7 · `method`: slot B

- **The scenario says:** the picture that is the method itself, and the number that the code holds.
- **Fixed:** the camera turns until it is square to the picture and then hardly moves, because somebody reads. A number that matters is drawn large and counts.
- **words:** Two beats. First what is normal, then what is not: "One door is a visit." "Fifty in ten seconds is not."
- **sound:** One tick for each thing that is counted. Before the last one, the [held silence](../records/techniques/held-silence.json), once in a film.
- **moves, techniques:** `typography.reveal`, and what the scenario names.
- **becomes:** The moment of the decision.
- **proof:** the claim of the scenario, and the constant in the code.

This shot is the film. If it needs the words to be understood, find another picture.

### 8 · `decision`: slot C

One of four, and the scenario says which. The pictures are in the [lexicon](lexicon.md#traffic).

| The device | We see | Words, for example |
|---|---|---|
| **observes** | An amber ring closes around what happened. The traffic goes on | "Seen. Nothing was stopped." |
| **limits** | The points of one source queue at a ring. The others pass | "Held back." Later: "And let go again." |
| **blocks** | The points stop at the closed ring and go dark | "Stopped at the door." |
| **leaves it to a person** | The ring closes when a person presses the button on the real page | "You decide." |

- **sound:** `latch`, then `node`.
- **moves:** `detection.confirm`. The next movement waits half a second.
- **becomes:** What was counted draws together.

### 9 · `record`

- **shows:** The points of the event draw together into one white record of 24 dots. Raspberry ends here.
- **words:** Count down to one: "A hundred tries. One record." Labels name what the record holds: when, who, what was done.
- **sound:** `node`.
- **moves, techniques:** [`particle`](../records/techniques/particle.json).
- **becomes:** The record lies down under its own words on the real page.
- **proof:** `os/kernel/kernel/src/events.rs:Event`. **tool:** Blender.

### 10 · `screen`

- **shows:** The alert in Mission Control, opened, with the rule, the device and the traffic behind it.
- **place:** The real page, photographed by `film.py`, unchanged.
- **position, camera:** Square in front of it, at rest, so that it can be read.
- **words:** "Real screen, sample data" in the corner for as long as it is seen. One headline: "You see what it saw."
- **moves, techniques:** [`mission-control-reveal`](../records/techniques/mission-control-reveal.json). A film of 90 seconds puts [`evidence-graph`](../records/techniques/evidence-graph.json) after it.
- **becomes:** The lit dot of the beginning.
- **proof:** `alert-with-evidence`, `console-on-the-device`. **tool:** Chromium, placed by Blender.

### 11 · `ending`

Two endings. A film takes one.

| | **A. Today** | **B. The aim** |
|---|---|---|
| `kind` | illustration | planned |
| shows | The field from above. The one lit dot, and its ring | The same, and thin grey rings open around a few other dots. Nothing runs between the dots |
| words | A sentence that is true today, from a claim. For example: "It runs on the device. No account, no cloud." | The brand line, exactly: "One node's detection. Everyone's protection." Under it: "That is our aim. HookProbe OS is in pre-release." |
| sound | `node` | `everyone`, and a small note for each ring |
| proof | The claim of the sentence | `planned-several-devices` |
| Take it when | The film is about one device. This is the usual case | The film is about why one device matters to others |

Follow the Dot ends with B. A second film that does so will look like it, and `library.py repeats` will say so. Take A unless the story is about the aim.

- **camera:** Pulls back until the approved layout stands in its frame, and rests square to the field.
- **light:** In the last seconds the exact colours of the palette, without light and shade.

### 12 · `logo`

- **shows:** The logo arrives whole, in its place, with its clear space. It is the last thing that moves.
- **words:** `hookprobe.com`. Under ending A one approved line may stand, for example "Your network's own security operations centre."
- **moves, techniques:** `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).

## Rules of the frame

- **One conflict, one turning point, one discovery.** A film that explains two detections is two films.
- **Once in a film:** the attack, the dive into the device, the held silence. The same technique with the same meaning twice is a repetition.
- **Each shot says what it becomes** in the next one, and each has a `kind` and a `proof`.
- **Words:** at most two short sentences at a time, nine words in each. They stay one second, and a third of a second for each word.
- **One thing at a time.** While words arrive, the picture is calm.
- **The audience first.** It sees the event a moment before the words name it, and the words name it a moment before the device decides.
- **No voice.** The film works with the sound off.
- **Status in the picture.** A claim that is "Tested in QEMU" or "Built, not proven" is shown with that status, in the foot of its shot. A planned thing says "Planned" in the same scene.

## Shorter and longer

| Length | Shots | For |
|---|---|---|
| 15 seconds | `method` alone, as a loop that starts still | A moving picture on a page. A small job: one scene, seven answers in one sentence each |
| 30 seconds | `arrival`, `method`, `decision`, `logo` | A reel, a story |
| 60 seconds | All, with `night` and `visitors` as one shot, and `screen` of six seconds | Most places |
| 75 seconds | As above | The full explainer |
| 90 seconds | With [`evidence-graph`](../records/techniques/evidence-graph.json) after `screen`, and a second beat in `method` | A talk, a page of its own |

Each format is composed anew: upright with the words above and the picture below, wide with the words left, square with smaller words. Nobody crops one from the other. The limits of each platform
are in [Motion](../10-motion.md#platforms).
