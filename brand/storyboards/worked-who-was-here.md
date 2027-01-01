<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: Who was here

[Scenario 43](scenarios-3.md#43--who-was-here) taken through [the five acts](template.md), shot by shot, for 45 seconds. It can be copied into
`brand/films/who-was-here/film.json`.

**State: a storyboard, proposed on 2027-01-01.** There is no film project, no rough film and no approval. The operator sees the idea first.

**Status to show in the film:** "Works in QEMU. Not yet run on hardware." The claim is `who-signed-in`.

This film has no attack. Somebody signs in and does one thing, as the owner of a device does. It is about being able to ask afterwards who that was.

## The idea

| Entry | Answer |
|---|---|
| `subject` | What Mission Control shows about its own users: who signed in, from where, and what they did |
| `meaning` | A box that guards a house is itself a door. Whoever holds its password can change what it does, and most boxes keep no trace of that |
| `conflict` | Something is different, and nobody in the house remembers having changed it |
| `takeaway` | For seven days the device holds each sign-in with the place it was used from and the actions taken with it. Mission Control shows them, and it only reads |
| `feeling` | The plain comfort of a visitors' book that fills itself in |
| `idea` | A sign-in is a record in a graph. Lines lead from it to the one who signed in, to the device it came from, and to what was done |
| `arc` | From a point that goes from a laptop to the lit dot, to the record of that sign-in with its three lines, to the real page with the same three facts, to a fourth line that nobody expected |
| `carries` | The record of the one sign-in. Every line begins there |

## What the pictures stand for

| We see | It means |
|---|---|
| A white point that goes from the laptop to the lit dot and stays there | Somebody opens Mission Control on the laptop and signs in. The page is served by the device itself |
| Four records on flat ground: the sign-in with its time, "Owner", "laptop", and an address | What the device holds about this sign-in. This is a graph, not the network |
| A line with the words "signed in" | Who it was |
| A line with the words "used from" | The device of the house that the sign-in was used from |
| A line with the word "blocked" | What was done with it, and to what |
| The real page, with one sign-in and its lines of text | The same, as Mission Control lists it |
| A second line "used from", to a fifth record | The same sign-in was used from another place as well. The device stops nothing. A person looks at it |

## The shots

Forty-five seconds, thirty pictures a second. There is no `door`, no `floors`, no ring and no `record`.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 4 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 4 to 11 | illustration | `console-on-the-device` |
| 3 | `method` | 11 to 24 | architecture | `who-signed-in`, `os/kernel/kernel/src/graphaccess.rs:saw` |
| 4 | `screen` | 24 to 32 | footage | `who-signed-in`, `console-on-the-device`, `os/mission-control/src/components/SignIns.tsx` |
| 5 | `decision` | 32 to 38 | architecture | `who-signed-in`, `os/kernel/kernel/src/graphaccess.rs:render` |
| 6 | `ending` | 38 to 45 | illustration | `no-account-no-cloud` |

### 1 · `night`, 0 to 4

- **shows:** The field at night, with the lit dot and its ring. White points travel through it.
- **position, camera:** High above the field, at an angle. A slow drift, which goes on to second 11.
- **sound:** `bed`. `node` at 1.4. `stream`, soft, from 2.0.
- **moves, techniques:** `grid.reveal`, `node.activate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** One dot of the house gets a name.

### 2 · `arrival`, 4 to 11

- **shows:** A dot of the house with "laptop" under it. A point leaves it and goes to the lit dot. It does not go on to the edge: it stays at the lit dot. A second point follows the same way a few seconds later. The rest of the field goes on as before.
- **light:** Unchanged. Every point is white.
- **particles:** The first point leaves at 5.0 and is at the lit dot at 5.8. The second leaves at 8.4 and is there at 9.2.
- **sound:** `stream`, soft. `step` at 5.8 and at 9.2.
- **moves, techniques:** `typography.reveal`, `signal.propagate`; [`signal-journey`](../records/techniques/signal-journey.json).
- **becomes:** The field gets flat and dim. The laptop and the lit dot stay white.

### 3 · `method`, 11 to 24

- **shows:** The graph. On flat ground lie many grey records. One becomes white and large in the middle: "sign-in, 21:04". Then three more, one after the other: "Owner",
  "laptop", and the address `203.0.113.7`. A line grows from the sign-in to each of them. The first carries "signed in". The second carries "used from". The third carries
  "blocked".
- **place:** Flat ground without a field. The dots of the house are not in this picture.
- **position, camera:** From the side at first. It rises, and it is square above the graph from 21.0.
- **light:** None. The ground is flat, so the lines are clear.
- **particles:** The sign-in is white at 11.6. "Owner" at 12.4, its line from 12.8 to 13.8. "laptop" at 15.4, its line from 15.8 to 16.8. The address at 19.4, its line from
  19.8 to 20.8. The words on a line come when the line has arrived.
- **sound:** `bed`. `step`, soft, for each record that becomes white, and a lower `step` for each line.
- **moves, techniques:** `network.connect`, `typography.reveal`; [`evidence-graph`](../records/techniques/evidence-graph.json).
- **becomes:** The three lines become three lines of text on the page.

### 4 · `screen`, 24 to 32

- **shows:** Mission Control, in Administration, under "Identity and access". The card "Who signed in" lists one sign-in in the page's own words: "Owner", the time, "From" with
  the laptop, and "Blocked" with the address. Under the list stands the page's own sentence: "Up to 7 days. It is a view, not a lasting record, and it reads only."
- **place:** The real page, photographed by `film.py` against a simulated device with made-up data.
- **position, camera:** Square in front of it. A slow push towards the sign-in, which rests at 27.6. From 28.0 it moves down to the last sentence.
- **sound:** `bed`.
- **moves, techniques:** [`mission-control-reveal`](../records/techniques/mission-control-reveal.json).
- **becomes:** The sign-in of the page becomes the record in the middle of the graph.

### 5 · `decision`, 32 to 38

- **shows:** A person decides. The graph again, square. A fifth record becomes white: "phone". A second line "used from" grows from the sign-in to it. Nothing closes, nothing
  gets a colour, and no line goes out: the device has stopped nothing. The two lines "used from" stand side by side.
- **position, camera:** Square above the graph, at rest.
- **particles:** "phone" is white at 32.6. Its line grows from 33.0 to 34.0.
- **sound:** `bed`. `step`, soft, at 32.6, and a lower `step` at 34.0.
- **moves, techniques:** `network.connect`, `typography.reveal`; [`evidence-graph`](../records/techniques/evidence-graph.json).
- **becomes:** The field, seen from above.

### 6 · `ending`, 38 to 45

- **shows:** The field from above, with the lit dot and its ring. The laptop's dot is calm. The logo arrives at 42.0.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 41.5. Then it rests.
- **light:** From 42 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 38.6. The `stream` ends at 41.5.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `in` | 4.6 | 7.6 | Somebody signs in to Mission Control. | 3.0 s |
| `who` | 8.0 | 11.0 | Later you ask: who was that? | 3.0 s |
| `rec` | 11.8 | 14.6 | Each sign-in is a record. | 2.7 s |
| `from` | 15.2 | 18.6 | It knows where it was used from. | 3.3 s |
| `did` | 19.6 | 22.6 | And what was done with it. | 3.0 s |
| `page` | 24.6 | 27.6 | Who, from where, and what. | 2.7 s |
| `week` | 28.0 | 31.8 | Seven days back. A view, not an archive. | 3.7 s |
| `two` | 32.6 | 35.6 | One sign-in, two places. You decide. | 3.0 s |
| `local` | 38.6 | 41.6 | No account. No cloud. | 2.3 s |

From 42.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration" from 4 to 24 and from 32 to 38. "Sample data" from 24 to 32. "Works in QEMU. Not yet run on hardware." from 11 to 38.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| Under the dot | laptop |
| The five white records | sign-in, 21:04 · Owner · laptop · 203.0.113.7 · phone |
| On the lines | signed in · used from · blocked |

## Before the rough film

- **What is held.** For each sign-in: who it was, the devices or addresses it was used from, and the actions taken with it, each with the thing it acted on
  (`graphaccess.rs:saw`). The relations are named in the code as the lines are named here: signed in, used from, did. The film writes the action itself on the third line,
  as the page does: "Blocked".
- **Which actions.** Acknowledging, blocking, isolating, allowing, pausing the filter, ending an action, and changes of a rule, a setting, a user, a role or a key; an update,
  the end of a session, a restart and a factory reset. Anything else stands on the page as "Another action". The film shows one of them.
- **A refused action stands there too,** with "Refused:" in front of it. So do refused sign-ins, counted for each place they came from. The claim does not speak of them, and
  the film does not show them.
- **It is not a complete audit log.** The tables have a fixed size, and the page says when sign-ins or actions may be missing. No word says "complete", "every" or "audit".
- **Seven days, and only in memory.** The page says "It is a view, not a lasting record". A restart empties it. No word says that the record survives a restart. What lasts is
  something else: the reason that a person gives when a permanent rule is made is kept in the device's journal, as [The plan comes first](worked-the-plan-comes-first.md) says.
- **It reads only.** Nothing is allowed, refused or slowed down because of this list. With the part behind it switched off, sign-in works as before.
- **Who "Owner" is.** The page writes "Owner", or "User" with a number. It does not know a person: whoever has the device password is the owner for the device. The film
  writes "Owner" and shows no face and no name.
- **Two places can be one person.** The page says so itself: a device that changed its address looks like a second place. Its advice, for a place that nobody knows, is to
  change the device password, which ends every session. The film ends on the two lines and gives no verdict. A film that quotes the advice takes it from the page.
- **The graph is not the network.** Lines stand in the graph only, on flat ground. Both ends of a line are there before it grows, and the lines tell no order in time. The time
  in the record, "21:04", is a label and no clock.
- **Where the card is.** In Administration, under "Identity and access", and from an incident through a link to the sign-ins of its device. It is drawn only where the device
  says that it has this part.
- **The page** is not drawn in Mission Control's own sample mode. So `film.py` photographs it against a simulated device that answers with one made-up sign-in, and "Sample
  data" stands in the corner all the same. The address lies in a range reserved for examples. The words are those of `SignIns.tsx` on 2027-01-01.
- **What is new here:** nothing. The graph with its lines and words is an approved technique, and the point that goes to the lit dot is in the lexicon.
- **Never:** "a complete audit log", "the record survives a restart".
