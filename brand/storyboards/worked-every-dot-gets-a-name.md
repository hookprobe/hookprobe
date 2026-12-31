<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: Every dot gets a name

[Scenario 16](scenarios-2.md#16--every-dot-gets-a-name) taken through [the five acts](template.md), shot by shot, for 45 seconds. It can be copied into
`brand/films/every-dot-gets-a-name/film.json`.

**State: a storyboard, proposed on 2026-12-30.** There is no film project, no rough film and no approval. The operator sees the idea first.

The claim is `device-names`. Nothing is wrong in this film. There is no attack, no amber ring and no Raspberry.

## The idea

| Entry | Answer |
|---|---|
| `subject` | How HookProbe OS puts a name to the devices of a house without asking them anything |
| `meaning` | Nobody can look after a network that they cannot read. A list of addresses says nothing to the people who live there |
| `conflict` | A device carries no label. To find out what it is, many tools go round and knock at every device. That is the same thing an intruder does |
| `takeaway` | Most devices say who they are, all the time, to everybody on the network. The device listens. Where one says nothing, the maker of its network card is read from its address. Where there is neither, the list says so |
| `feeling` | Recognition, one device after the other, and a small warmth. Then one honest gap, without alarm |
| `idea` | Each dot gets brighter once, when it speaks, and its number gives way to a name. No point ever leaves the lit dot |
| `arc` | From a field of numbers, to a field of names with one number left in it, to the real list on the page |
| `carries` | The label beside a dot. It is a number, then a name, then a row of the real list |

## What the pictures stand for

| We see | It means |
|---|---|
| A number in the code face beside a dot | An address. It is all that a network knows of a device at first |
| A dot that gets brighter, and a point that travels from it to the lit dot | The device announces itself, and HookProbe OS hears it |
| No point that leaves the lit dot | HookProbe OS asks no device anything |
| A name where the number was | What the device said about itself |
| The first half of a card address gets brighter, and a maker's name appears | The maker of the network card, read from its address |
| A dot that keeps its number | It said nothing, and its card address tells nothing either |

## The shots

Forty-five seconds, thirty pictures a second. There is no `device`, no `door` and no `floors`: the names come from messages that the device hears anyway. There is no `decision`
either, because nothing is decided. The real page stands in its place.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 4 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 4 to 12 | illustration | `router-and-access-point` |
| 3 | `method` | 12 to 30 | architecture | `device-names`, `os/kernel/kernel/src/discovery.rs:observe`, `os/kernel/kernel/src/devid.rs:classify`, `os/kernel/kernel/src/oui.rs:vendor` |
| 4 | `screen` | 30 to 38 | footage | `device-names`, `console-on-the-device`, `os/mission-control/src/pages/network/devices.astro` |
| 5 | `ending` | 38 to 45 | illustration | `no-account-no-cloud` |

### 1 · `night`, 0 to 4

- **shows:** The field at night, with the lit dot and its ring. Seven white dots of the house are calm.
- **position, camera:** Above the field, a little to one side. A slow drift, which goes on to second 12.
- **sound:** `bed`. `node` at 1.4.
- **moves, techniques:** `grid.reveal`, `node.activate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** A number appears beside the first white dot.

### 2 · `arrival`, 4 to 12

- **shows:** Beside each of the seven white dots a number appears in the code face, one after the other: `192.0.2.11`, `192.0.2.12`, and on to `192.0.2.17`. Then they all stand there,
  alike. Nobody could say which is which.
- **position, camera:** The drift goes on over the seven numbers.
- **particles:** The numbers at 4.4, 5.0, 5.6, 6.2, 6.8, 7.4 and 8.0.
- **sound:** A tiny tick for each number, always the same note.
- **moves, techniques:** `typography.reveal`; [`words-in-space`](../records/techniques/words-in-space.json), which is tested.
- **becomes:** The camera comes to rest above the field, and the first dot gets brighter.

### 3 · `method`, 12 to 30

- **shows:** Four dots speak, one after the other. Each gets brighter for a moment, a point travels from it to the lit dot, and its number gives way to a name: "Living-room TV",
  "Printer", "Kitchen speaker", "Laptop". Then two dots that did not speak. Beside each stands its card address for a moment, and the first half of it gets brighter. The number
  gives way to the name of a maker. The seventh dot has done nothing. Its card address appears, and no part of it gets brighter. It keeps its number, and the sharp place of the
  picture moves to it.
- **place:** The field, seen from above.
- **position, camera:** From above, at rest. It moves a little towards each name while it is read. From 26.0 it rests on the seventh dot.
- **light:** Unchanged. The seventh dot is as white as the others: it is not wrong.
- **particles:** The four that speak at 13.0, 15.0, 17.0 and 19.0. The two makers at 22.0 and 24.0. The seventh at 26.5. No point leaves the lit dot at any time.
- **sound:** A `step` for each dot that speaks, each on its own note. A dull tap for each maker. Nothing for the seventh.
- **moves, techniques:** `signal.propagate`, `typography.reveal`; [`signal-journey`](../records/techniques/signal-journey.json),
  [`words-in-space`](../records/techniques/words-in-space.json) and [`rack-focus`](../records/techniques/rack-focus.json), which are tested.
- **becomes:** The seven labels are seven rows of a list.

### 4 · `screen`, 30 to 38

- **shows:** The list of devices in Mission Control, as it is: the same names, the two makers, and one row that has only its address. The pointer rests beside that row and does
  nothing.
- **place:** The real page, photographed by `film.py` with sample data.
- **position, camera:** Square in front of it. A slow push towards the row without a name, which rests at 35.0.
- **sound:** `bed`.
- **moves, techniques:** [`mission-control-reveal`](../records/techniques/mission-control-reveal.json).
- **becomes:** The page is the field, seen from above.

### 5 · `ending`, 38 to 45

- **shows:** The field from above, with the lit dot and its ring. Six dots have a name, and one has a number. The logo arrives at 42.0.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 41.5. Then it rests.
- **light:** From 42 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 38.6.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `numbers` | 4.6 | 7.6 | Your network, as numbers. | 2.3 s |
| `which` | 8.4 | 11.4 | Which one is the printer? | 2.7 s |
| `say` | 12.6 | 16.0 | Most devices say who they are. | 3.0 s |
| `listens` | 16.8 | 20.2 | It listens. It asks nothing. | 2.7 s |
| `maker` | 21.4 | 25.4 | Two say nothing. Their maker can be read. | 3.7 s |
| `one` | 26.6 | 29.6 | One says nothing at all. | 2.7 s |
| `know` | 30.6 | 33.4 | Now you know which. | 2.3 s |
| `list` | 34.2 | 37.6 | The real list, on your device. | 3.0 s |
| `local` | 38.6 | 41.6 | No account. No cloud. | 2.3 s |

From 42.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration, sample data" from 4 to 30. "Real screen, sample data" from 30 to 38.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| The seven numbers | 192.0.2.11 … 192.0.2.17 |
| The four that speak | Living-room TV · Printer · Kitchen speaker · Laptop |
| The two makers | by Example Electronics |
| A card address | 00:00:5E:00:53:2A |
| The seventh dot | 192.0.2.17 |
| Under the seventh | says nothing |

## Before the rough film

- **Two ways of speaking, one picture.** A device says its name when it asks the router for an address (`devid.rs:classify` reads that), and many announce themselves to the whole
  network again and again (`discovery.rs:observe`). The film shows both as one dot that gets brighter.
- **It asks nothing.** No point leaves the lit dot towards a device in this film, in any shot. If a later version needs the answer that gives a device its address, say so in words
  first.
- **A name is what the device says.** A device can call itself anything. The film says "say who they are", and never "it knows what they are".
- **The maker comes from the first half of the card address,** and the list of makers is a signed file on the device (`oui.rs:vendor`, `oui.rs:load`). Nothing is looked up outside.
- **Why the seventh has no maker.** Many phones and laptops show each network a card address that they made up. Such an address names no maker, and the code returns nothing for it.
  Most of them still say a name. The seventh is one that does not.
- **The seventh is not an alarm.** It gets no ring, no amber and no Raspberry, and no sound. A device without a name is a question for the owner, not an event.
- **Everything in the picture is made up.** The addresses lie in a range reserved for examples, and so do the card addresses. The names are invented, and "Sample data" stands in
  the corner. The maker is "Example Electronics": never the name of a real company.
- **The page is shown as it is.** Read its headings and columns from the real page before the film is made. The sample data of the page must hold the same seven devices as the
  drawing, or shot 4 does not answer shot 3.
- **The software is "HookProbe OS".** The headline says "It listens", so that the short form of the name is not needed.
- **What is new here:** a number beside a dot that gives way to a name, and a card address of which one half gets brighter. They use white only. The operator has not seen them yet.
- **Never:** "identifies every device".
