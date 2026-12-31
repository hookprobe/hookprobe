<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: Two routers in one house

[Scenario 19](scenarios-2.md#19--two-routers-in-one-house) taken through [the five acts](template.md), shot by shot, for 45 seconds. It can be copied into
`brand/films/two-routers-in-one-house/film.json`.

**State: a storyboard, proposed on 2026-12-31.** There is no film project, no rough film and no approval. The operator sees the idea first.

**Status to show in the film:** "Works in QEMU. Not yet run on hardware." The claim is `fake-network-services-detection`. The device observes here, and blocks nothing.

It is the sister of [An answer nobody asked for](worked-an-answer-nobody-asked-for.md). There nobody asked, and one device spoke. Here somebody asked, and a second one answered.

## The idea

| Entry | Answer |
|---|---|
| `subject` | How HookProbe OS notices a device of the house that hands out addresses as if it were the router |
| `meaning` | A device that joins a network asks everybody who gives it an address. Whoever answers also tells it which way leads out. A second one that answers can become that way |
| `conflict` | The second answer is an ordinary message, of the same kind as the right one. And the device that sends it is often no attacker: a second router that was plugged in the wrong way round does it too |
| `takeaway` | In this house one device hands out addresses: HookProbe OS itself. An answer of that kind from any other device is written down at the first one, with the device that sent it |
| `feeling` | The small welcome of something new in the house, a start at the second voice, then calm: it has a name, and now it can be found and unplugged |
| `idea` | One question to the whole room, and two answers. The picture says how many answered, and who the second one was |
| `arc` | From a new dot that wakes at the edge of the house, to its question that reaches every dot, to the two answers seen as a plan, and back to the house, where the second one has a ring and a name |
| `carries` | The answer. It is a point on its way to the new dot, then a number on a note, then one record |

## What the pictures stand for

| We see | It means |
|---|---|
| A dot at the edge that wakes | A device has just joined the network. It has no address yet |
| A thin white line from it to every dot | Its question to the whole network: who gives me an address? |
| A point that leaves the lit dot for the new one | The answer of HookProbe OS, which hands out the addresses here |
| A point that leaves another white dot | A second answer of the same kind, from a device of the house |
| A note with a number | How many answered. A picture of the film: see below for what the code looks at |
| The amber ring and a name | The device has noticed it and says which device sent the second answer. Nothing was stopped |

## The shots

Forty-five seconds, thirty pictures a second. There is no `device`, no `door` of the port and no `floors`: everything happens inside the house.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 4 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 4 to 13 | illustration | `router-and-access-point` |
| 3 | `method` | 13 to 30 | architecture | `fake-network-services-detection`, `os/kernel/kernel/src/dhcpwatch.rs:RULE_ROGUE_DHCP`, `os/kernel/kernel/src/dhcpwatch.rs:kind` |
| 4 | `decision` | 30 to 37 | architecture | `observe-by-default`, `device-names` |
| 5 | `ending` | 37 to 45 | illustration | `no-account-no-cloud` |

### 1 · `night`, 0 to 4

- **shows:** The field at night, with the lit dot and its ring. The white dots of the house are calm. One place at the left edge is empty.
- **position, camera:** Low and close above the field, inside the house. A slow drift to the left, which goes on to second 13.
- **sound:** `bed`. `node` at 1.4.
- **moves, techniques:** `grid.reveal`, `node.activate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** A dot wakes in the empty place.

### 2 · `arrival`, 4 to 13

- **shows:** A new dot wakes at the left edge. A thin white line runs from it along the rows to every other dot at once, the lit dot among them. A point leaves the lit dot for
  the new one. Half a step later a second point leaves a white dot on the right, which has never answered such a question.
- **light:** Unchanged. Nothing looks wrong: both answers are ordinary messages.
- **particles:** The dot wakes at 5.0. The line leaves at 6.5 and has reached every dot by 8.5. The first point leaves the lit dot at 9.6 and arrives at 10.8. The second leaves
  the right dot at 11.4. It is on its way when the shot ends.
- **sound:** `node`, small, at 5.0. A `step` at 6.5 for the question. A `step` at 9.6 for the answer, and the same `step` at 11.4, a little off.
- **moves, techniques:** `node.activate`, `signal.propagate`, `network.connect`; [`signal-journey`](../records/techniques/signal-journey.json).
- **becomes:** The camera rises until the house is seen as a plan. The second point stops where it is.

### 3 · `method`, 13 to 30

- **shows:** The house as a plan: the new dot on the left, the lit dot in the middle, the other dot on the right. Beside the lit dot stands a label. The first answer goes once
  more, from the lit dot to the new one, and a note beside the new dot reads "Answers: 1". Then the second answer goes, from the right dot, and the note reads "Answers: 2". Under
  the note a line appears, with its label and nothing after it: "Second from:". After a moment the number of a network card stands there, and the same number appears beside
  the right dot.
- **place:** The field, seen as a plan. No dot leaves its place.
- **position, camera:** Square above the field, at rest.
- **light:** Flat. This is a drawing, and it looks like one.
- **particles:** The label beside the lit dot at 14.0. The first answer from 17.0, and "Answers: 1" at 18.2. The second answer from 20.0, and "Answers: 2" at 21.2. The empty
  line at 25.0, and the card number at 27.0.
- **sound:** A soft tick for each line of the note. `dull` at 21.2.
- **moves, techniques:** `typography.reveal`; [`words-in-space`](../records/techniques/words-in-space.json), which is tested.
- **becomes:** A ring begins to close around the right dot.

### 4 · `decision`, 30 to 37

- **shows:** An amber ring closes around the dot that sent the second answer. Its name appears beside it, as the device knows it. The dot itself is as white as before, and the
  new dot at the left edge is awake.
- **position, camera:** At rest until 34.5. Then it begins to rise.
- **sound:** `latch` from 30.2, its click at 30.9. `node` at 32.6 for the name.
- **moves, techniques:** `detection.confirm`.
- **becomes:** The field, seen from above.

### 5 · `ending`, 37 to 45

- **shows:** The field from above, with the lit dot and its ring. One white dot has an amber ring and a small name. The logo arrives at 42.0.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 41.5. Then it rests.
- **light:** From 42 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 37.6.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `new` | 4.6 | 7.6 | A new device joins your network. | 3.0 s |
| `asks` | 8.0 | 11.0 | It asks everyone for an address. | 3.0 s |
| `one` | 14.2 | 17.2 | Only one may answer here. | 2.7 s |
| `two` | 21.4 | 24.0 | Tonight two do. | 2.0 s |
| `alike` | 25.2 | 29.2 | The second looks just like the first. | 3.3 s |
| `seen` | 30.8 | 34.0 | Seen, at the first wrong answer. | 3.0 s |
| `named` | 34.4 | 36.8 | Named. Nothing was stopped. | 2.3 s |
| `local` | 37.6 | 41.6 | No account. No cloud. | 2.3 s |

From 42.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration" from 4 to 37. "Works in QEMU. Not yet run on hardware." from 13 to 37.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| Beside the new dot | no address yet |
| Beside the lit dot | gives addresses here |
| The note | Answers: 2 |
| Under the note | Second from: a card |
| Beside the ring | the device's name |

## Before the rough film

- **One answer is enough.** The code does not count answers. It knows that HookProbe OS is the only one that hands out addresses in this house, and one reply of that kind from
  any other device is an event (`dhcpwatch.rs:RULE_ROGUE_DHCP`). "Answers: 2" is a picture of the film, and the project says so.
- **What it looks at.** A message that goes from the door of a server of addresses to the door of a client and is a reply, sent by a device of the house. The same over IPv6
  (`dhcpwatch.rs:kind`). It reads nothing else in it.
- **No question is needed.** The reply is an event whether or not anybody asked. The film shows a newcomer, because that is the moment in which a second answer matters.
- **It is often honest.** A second router with its cables the wrong way round, a range extender set up as a router, or a computer that shares its connection does this. The film
  never calls the device an attacker: the headline says "wrong answer", and the ending leaves it white.
- **It only observes.** Nothing is dropped, and no address that was handed out is changed. The ring is amber.
- **The film does not show which answer the new device takes.** The claim is that the second answer is noticed, and the film stops there. The second point never reaches the new
  dot in the picture.
- **Only what passes HookProbe OS.** On its Wi-Fi that is every message of every device. Two devices on a switch behind the cable port can hear each other without it. Say in the
  project that this house is on the Wi-Fi.
- **A relative of this rule** notices a device that tells the others to send their traffic through it (`ndwatch.rs:RULE_LAN_REDIRECT`). This film does not show it.
- **One event, then quiet.** The same device is not reported again by this rule for five minutes (`rules.rs:BEHAVIORAL_COOLDOWN_SECS`).
- **The card number and the name** are made up: a card number that no maker owns, and a plain name such as "travel router" (`device-names`).
- **It is a pair with** [An answer nobody asked for](worked-an-answer-nobody-asked-for.md): the same house, the same ring, and the empty line that gets filled. Make the two so
  that the difference is the first thing one sees: there no question, here a question and one answer too many.
- **What is new here:** nothing. The notes are words in space, the waking dot is `node.activate`, and the ring is the ring of a detection.
- **Never:** "blocks every on-path attack".
