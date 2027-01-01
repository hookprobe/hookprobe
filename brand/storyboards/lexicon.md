<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# The visual lexicon

One picture for one meaning, in every storyboard. It is built from what [Motion](../10-motion.md#what-things-mean) already fixes: the grid of dots, the lit dot, the amber ring, white dots, the dark
patch, Raspberry for one hostile event, and a line only in a graph.

**State: proposed.** Three pictures are new and marked **new, needs a yes**. Everything else is an existing meaning, used for a network story.

## Three rules before any picture

1. **Colour says what the audience knows. A ring says what the device has decided.** A point may be Raspberry before the device has noticed anything: the film tells us, not the device. The device's
   knowledge is always a ring that closes. Keep the two apart, and no film claims that the device knew at once.
2. **The storyteller is not a packet.** One point may carry an event through the port, the floors and the record. It stands for the same event in different places, and the project says so
   ([ADR 0096](../../docs/adr/0096-story-first-creative-work-and-motion.md), D5).
3. **Our forms are a dot, a ring and a line.** A state of traffic changes the light, the size, the pace or the place of a dot. It never gets a new shape or a new colour.

## Traffic

| State | In the product | We see | How it moves | Sound | Movement or technique |
|---|---|---|---|---|---|
| **Ordinary** | A frame that passes | White points | A steady stream, one behind the other on its own way. No two at exactly the same pace | `stream` | [`ethernet-passage`](../records/techniques/ethernet-passage.json) |
| **Encrypted** | A TLS connection. The device reads how it opens and which name it asks for, and nothing inside | A white point with a dark middle. **New, needs a yes** | As ordinary. On a floor a note may name what was read: the name, the fingerprint. The middle stays dark to the end | `stream` | Notes over the scene |
| **Wrong, and not seen yet** | Traffic that no rule has counted far enough | A dark patch without a shape: the dots under it go dark and small | Slowly, over the field. It has no face and no colour | `shadow` | `shadow.pass` |
| **Hostile, shown to the audience** | The event the story is about | One Raspberry point | It comes along a row of the field, faster and faster. Once in a film | `run`, then `knock` | [`attack`](../records/techniques/attack.json) |
| **Many tries with one cause** | A scan, a flood, repeated logins | Many small points that are counted | They come from one place. A large number counts them | `run` | [`particle`](../records/techniques/particle.json), notes |
| **Seen** | An alert. Nothing is stopped | An amber ring closes around what happened. The point goes on | Everything else is calm. The next movement waits half a second | `latch`, `node` | `detection.confirm` |
| **Limited** | A limit for one source, for a time, that ends by itself | The points of that one source queue in front of a ring. White points of others pass beside them | The ring grows with each point it holds. When the cause ends, it opens again, and nobody had to come | `knock`, low | In [Follow the Dot](../films/follow-the-dot/README.md), scene `hundred` |
| **Blocked** | A frame that is not passed on | The point stops at the closed ring, gets small and dark, and is gone | It gives way a little, once. It does not break, burst, burn or fly apart | `knock`, outside | The same scene |
| **On record** | One event in the alert log | Raspberry ends. The points draw together into one white record | Many become one | `node` | [`particle`](../records/techniques/particle.json), [`evidence-graph`](../records/techniques/evidence-graph.json) |
| **Held by a person** | A device cut off the internet for a limited time | A ring closes around that device's dot, with the time left beside it | It closes when the person decides, and opens at once when they end it | `latch` | A ring for a person's decision is still proposed in [Motion](../10-motion.md#what-is-proposed) |
| **Planned** | Not in the product | A thin grey ring that does not light up, and the word "Planned" or "That is our aim" in the same scene | It opens and stays thin | A small note | As in Follow the Dot, scene `everyone` |

**Why a blocked point does not shatter.** An explosion says that there was a fight and that somebody won. What happens is smaller and more exact: a frame is not passed on, and the rest of the traffic
does not notice. A point that stops and goes dark says that. It also keeps [the rule](../10-motion.md#weight) that what is hit gives way once and does not swing.

**Why most stories end with "seen".** HookProbe OS observes by default. One separate decision limits or blocks only clear cases, such as a confirmed port scan (`observe-by-default`). A film that
blocks everything it sees shows another product.

## The device and its layers

| Layer | In HookProbe OS | We see | Technique | Stands on |
|---|---|---|---|---|
| **The network** | The devices of one home or office | The field of dots. One step is 16 units. Dots never leave their places | `grid.reveal` | [Motion](../10-motion.md#what-things-mean) |
| **The device** | A Raspberry Pi Compute Module 5 on a carrier board with two network ports | The small computer on a table. The ring around the lit dot is the gold ring in its corner | [`macro-dive`](../records/techniques/macro-dive.json), once in a film | `runs-without-linux`, [`appliance/waveshare-dual-eth`](../../appliance/waveshare-dual-eth/README.md) |
| **The way in** | A network port with eight wires | Points run along the wires, over the gold contacts and the copper, to the processor | [`ethernet-passage`](../records/techniques/ethernet-passage.json) | The same profile |
| **From the thing to the software** | The frame reaches the kernel | It gets dark at the edge of the processor. The last light before the dark has the same place and size after it | [`opening-dark`](../records/techniques/opening-dark.json), tested | — |
| **The path of every frame** | heqk asks its questions in a fixed order | Floors of dots, one under the other. A point falls through them, and each floor asks one question | [`detection-layers`](../records/techniques/detection-layers.json), four floors at most | `os/kernel/kernel/src/packet.rs:classify_tiers_n` |
| **Messages that are read apart** | DNS queries for Shield and DHCP requests are read in one process without kernel rights. The Wi-Fi password is checked in a second one | A small room beside the floors with one door. A point goes in, a note comes out, and the room has no way to the floors below. **New, needs a yes** | Notes over the scene | `message-readers-without-kernel-rights` |
| **A new rule** | A signed pack of rules is loaded without a restart | A floor that arrives closed, is asked "Signed?", and slides in while the points keep falling | [`detection-layers`](../records/techniques/detection-layers.json) | `signed-rule-packs` |

### The floors, in the order of the code

A film shows at most four, and never in another order. The order is that of `classify_tiers_n`, read on 2026-12-30. Read it again before a storyboard is final.

| Floor | The question, in plain words | What the code does | Can it stop a frame? |
|---|---|---|---|
| 1 | Is the frame damaged, or does somebody lie about an address? | Structure of the frame, and ARP (`rules.rs:run_l2`) | Yes, a damaged frame |
| 2 | Too many openings from one source at once? | A rate limit for each source (`rules.rs:run_flow`) | Yes, for a time |
| 3 | How many different doors, and did anybody answer? | 50 unanswered ports in 10 seconds are limited, 100 are a confirmed scan (`rules.rs:flow_scan_verdict`, `ratelimit.rs:SCAN_PORTS_RATELIMIT`, `SCAN_PORTS_CONFIRM`) | Yes |
| 4 | More than 400 new connections a second from one source? | A limit that ends by itself (`rules.rs:conn_rate_shed_verdict`, `ratelimit.rs:DEFAULT_NEW_CONN_PPS`) | Yes, for a time |
| After them | Is the rhythm steady? Does one device visit many others? Is a name too long? Is an upload very large? | The observers in `behavioral.rs`. They write an event | **No. They never stop anything** |

### Speed

The brief asks for a shield that acts before the processor. That is not what happens, and "wire speed" is a word we never use (`inspection-cost`).

- **We see:** the white stream falls through the floors and no point slows down.
- **We read:** "About 0.3 µs for each packet", and under it "Measured on one core of a Compute Module 5".
- **We do not** turn the number into packets a second, compare it with another product, or say that it costs nothing.

## The questions, the score and the record

| The brief asks for | In HookProbe OS | We see | Stands on |
|---|---|---|---|
| The AI engine that inspects a payload | There is none. The detection is the floors: counting, comparing with signed lists, and measuring a rhythm | The floors and their questions. A film that must name the planner shows a thin grey ring and the word "Planned" | `planned-ai-planner` |
| NAPSE | The name of the detection | The floors. A film does not need the name | — |
| AEGIS | The reconciler. It applies a change of the internet settings as a trial, and takes it back if the connection breaks | The row that leads out of the house: it goes dark, a clock runs, and it lights up again without a hand, as in [scenario 22](scenarios-2.md#22--the-setting-that-undid-itself). A film does not need the name | `signed-settings` |
| QSecBit | One score from recent alerts and their severity. It rises during an event and falls back afterwards | The number on the real page of Mission Control, with "Sample data". In the drawn field no dot takes the colour of a score | `health-score`, `os/kernel/kernel/src/mcstate.rs:band` |
| A signature | The image, the rule packs, the settings and the threat lists are signed, and checked before use | One more question on a floor: "Signed?" Then "Yes", or the thing stays outside. No padlock, no wax seal, no chain. **New, needs a yes** | `signed-start`, `signed-rule-packs`, `signed-threat-lists` |
| The record of an event | One entry in the sealed alert log | 24 white dots that lie down in a row with the earlier ones | `alerts-survive-power-cut`, `os/kernel/kernel/src/events.rs:Event` |
| The evidence | The rule, the device and the traffic behind an alert | A graph of three things with a word on each line, then the real page | [`evidence-graph`](../records/techniques/evidence-graph.json), [`mission-control-reveal`](../records/techniques/mission-control-reveal.json), `alert-with-evidence` |
| Other devices that learn of it | Planned | Thin grey rings around other dots. Nothing runs between the dots | `planned-several-devices` |

## Colour

| Colour | In a storyboard | How much |
|---|---|---|
| Jet Black | The ground | Everywhere |
| White | Everything ordinary: traffic, records, words | Most of what moves |
| Sunlit Clay | The one lit dot, and every ring that closes | One dot, and one ring at a time |
| Raspberry | The one hostile event, until it is on record | One event, never a whole scene |
| A grey of the palette | What is planned, and what is far away | Thin |
| Emerald, Emerald Depths | No meaning in a film yet. Do not give them one here | None |

The values are in [`tokens.json`](../../tokens.json). A storyboard names a colour and never writes its number.

## What we do not draw

| Not this | Because |
|---|---|
| A shield, a wall, a dome, a padlock | It is the picture of every security company, and it says "trust us" in place of "this is how" |
| A packet that explodes | See above: nothing is fought. A frame is not passed on |
| A hooded figure, a skull, a face for the attacker | The device knows an address and a behaviour, not a person |
| A world map with arcs between cities | It claims places, distances and times that no claim covers |
| Falling green letters, a made-up control panel | A screen in our films is a real screen, with "Sample data" |
| A brain, or a net of nerves that lights up | No model decides anything in the product |
| A rival's product, or a machine that overheats | We name our mechanism, not their weakness |
| Lines between the dots of the grid | A line means "these two belong together", in a graph only |
