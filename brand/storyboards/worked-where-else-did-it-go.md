<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: Where else did it go

[Scenario 42](scenarios-3.md#42--where-else-did-it-go) taken through [the five acts](template.md), shot by shot, for 45 seconds. It can be copied into
`brand/films/where-else-did-it-go/film.json`.

**State: a storyboard, proposed on 2027-01-01.** There is no film project, no rough film and no approval. The operator sees the idea first.

**Status to show in the film:** "Works in QEMU. Not yet run on hardware." The claim is `device-history`.

**It waits for one yes:** a line of the graph that goes out is a new picture.

This film begins where another one ends: with an alert. It does not show why the alert was raised. It is about the question that a person asks next.

## The idea

| Entry | Answer |
|---|---|
| `subject` | What Mission Control shows about a device behind an alert: where else it tried to go, and which names it asked for |
| `meaning` | An alert says one thing about one moment. Whether it is a mistake or the tip of something, nobody can tell from one line |
| `conflict` | To judge one connection, one needs the others. In most homes nobody has kept them |
| `takeaway` | The device keeps, for seven days, which names each device asked for and where it started a connection. For the device behind an alert, Mission Control shows them on request |
| `feeling` | The relief of a second look: it makes sense, and one could check it |
| `idea` | The one connection of the alert is a line in a graph. Three more lines grow beside it: the rest of what this device did |
| `arc` | From one amber ring, to the device behind it, to the lines that were there all the time, to the real page with three lists, to a line that goes out because its week is over |
| `carries` | The record of the camera. Every line begins there |

## What the pictures stand for

| We see | It means |
|---|---|
| An amber ring that closes around a point of the camera, while the point goes on | An alert. Something was seen, and nothing was stopped |
| Five records on flat ground: the camera, the address of the alert, and three names | What the device holds about the camera. This is a graph, not the network |
| A line with the word "connected" | The camera started a connection to an address that belongs to this name |
| A line with the word "asked" | The camera asked for a name in this domain |
| The real page, with three short lists | The same, sorted by Mission Control: asked for and tried, tried without asking, only asked for |
| A line that gets thin and goes out | Nothing was seen on it for seven days. The device no longer holds it |

## The shots

Forty-five seconds, thirty pictures a second. There is no `door`, no `floors` and no `record`.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 4 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 4 to 11 | illustration | `alert-with-evidence` |
| 3 | `method` | 11 to 24 | architecture | `device-history`, `os/kernel/kernel/src/graphfeed.rs:tap` |
| 4 | `screen` | 24 to 32 | footage | `device-history`, `console-on-the-device`, `os/mission-control/src/components/DeviceReach.tsx` |
| 5 | `decision` | 32 to 38 | architecture | `device-history`, `os/kernel/kernel/src/graphfeed.rs:tap` |
| 6 | `ending` | 38 to 45 | illustration | `no-account-no-cloud` |

### 1 · `night`, 0 to 4

- **shows:** The field at night, with the lit dot and its ring. White points travel through it.
- **position, camera:** High above the field, at an angle. A slow drift, which goes on to second 11.
- **sound:** `bed`. `node` at 1.4. `stream`, soft, from 2.0.
- **moves, techniques:** `grid.reveal`, `node.activate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** One dot of the house gets a name.

### 2 · `arrival`, 4 to 11

- **shows:** A dot of the house with "camera" under it. A point leaves it, passes the lit dot and goes on towards the edge of the field. As it passes, an amber ring closes around
  it, and the point goes on. Other points of the camera follow, and no ring closes around them.
- **light:** Unchanged. The ring is Sunlit Clay. Nothing is Raspberry: the film does not say what the alert was about.
- **particles:** The point of the alert leaves at 5.0 and passes the lit dot at 5.8. The ring is closed at 6.2. Further points of the camera at 7.6 and 9.4.
- **sound:** `stream`, soft. `latch` at 6.2, `node` at 6.4.
- **moves, techniques:** `signal.propagate`, `detection.confirm`; [`signal-journey`](../records/techniques/signal-journey.json).
- **becomes:** The field gets flat and dim. The camera and the place of the ring stay white.

### 3 · `method`, 11 to 24

- **shows:** The graph. On flat ground lie many grey records. Two are white and large from the start: "camera", and an address with the amber ring around it. Between them
  stands a line with the word "connected": that is what the alert showed. Then three more records become white, one after the other, each a name: `video.example`,
  `updates.example` and `ads.example`. A line grows from the camera to each of them. The first carries two words, "asked" and "connected". The second carries "connected". The
  third carries "asked".
- **place:** Flat ground without a field. The dots of the house are not in this picture.
- **position, camera:** From the side at first. It rises, and it is square above the graph from 20.4.
- **light:** None. The ground is flat, so the lines are clear.
- **particles:** The first line stands from 11.6. `video.example` is white at 13.0, and its line grows from 13.4 to 14.4. `updates.example` at 15.6, its line from 16.0 to 17.0.
  `ads.example` at 18.2, its line from 18.6 to 19.6. The words on a line come when the line has arrived.
- **sound:** `bed`. `step`, soft, for each record that becomes white, and a lower `step` for each line.
- **moves, techniques:** `network.connect`, `typography.reveal`; [`evidence-graph`](../records/techniques/evidence-graph.json).
- **becomes:** The three names become the three lists of the page.

### 4 · `screen`, 24 to 32

- **shows:** Mission Control, on the page of the incident, under "Network history". The answer to "Where else did this device try to go?" stands open: one sentence that
  counts the addresses, and three short lists with the page's own headings: "Asked for and tried", "Tried without asking", "Only asked for". Each list has one name, and they
  are the three of the graph.
- **place:** The real page, photographed by `film.py` with sample data.
- **position, camera:** Square in front of it. A slow push towards the three lists, which rests at 27.6.
- **sound:** `bed`.
- **moves, techniques:** [`mission-control-reveal`](../records/techniques/mission-control-reveal.json).
- **becomes:** The three lists become the three lines.

### 5 · `decision`, 32 to 38

- **shows:** No decision. The graph again, square. A small label beside the line to `ads.example` says "7 days". The line gets thin and goes out, and the record of
  `ads.example` gets grey like the ones around it. The other lines stand. The ring around the address of the alert is still closed.
- **position, camera:** Square above the graph, at rest.
- **particles:** The label is there from 32.4. The line goes out from 33.4 to 34.6. The record is grey at 35.0.
- **sound:** `bed`. `step`, low and soft, at 34.6.
- **moves, techniques:** `typography.reveal`; [`evidence-graph`](../records/techniques/evidence-graph.json). A line that goes out is none of the nine movements: see below.
- **becomes:** The field, seen from above.

### 6 · `ending`, 38 to 45

- **shows:** The field from above, with the lit dot and its ring. The camera's dot is calm, and its points travel as before. The logo arrives at 42.0.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 41.5. Then it rests.
- **light:** From 42 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 38.6. The `stream` ends at 41.5.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `seen` | 4.6 | 7.6 | An alert names one device. | 2.7 s |
| `else` | 8.0 | 10.8 | What else did it do? | 2.7 s |
| `first` | 11.8 | 14.6 | The alert showed one connection. | 2.7 s |
| `more` | 15.2 | 18.2 | The device holds the others too. | 3.0 s |
| `kinds` | 19.8 | 23.2 | Names it asked for. Places it tried. | 3.3 s |
| `page` | 24.6 | 27.6 | Three lists, in plain words. | 2.7 s |
| `not` | 28.2 | 31.6 | Where it went. Not what it sent. | 3.3 s |
| `week` | 32.4 | 36.2 | Seven days unseen, and the line is gone. | 3.7 s |
| `local` | 38.6 | 41.6 | No account. No cloud. | 2.3 s |

From 42.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration" from 4 to 24 and from 32 to 38. "Sample data" from 24 to 32. "Works in QEMU. Not yet run on hardware." from 11 to 38.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| Under the dot | camera |
| The five white records | camera · 203.0.113.7 · video.example · updates.example · ads.example |
| On the lines | connected · asked |
| Beside the line that goes out | 7 days |

## Before the rough film

- **What is kept.** Two things about a device: a question for a name that it sends, and a connection that it starts. A connection counts when its first packet is sent, before
  any decision, so the history does not say whether it was answered or blocked (`graphfeed.rs:tap`). The page says the same under its lists.
- **Where it went, not what it sent.** Nothing of the content is kept. No word and no picture shows a message, a page or a file.
- **A name here is a domain.** The device keeps the registered domain, such as `video.example`, and not the full name that was asked for. The labels of the film are domains.
- **How a name is known.** Either the connection named its server itself, or the name comes from an answer that the same device got before. The page marks the second kind
  with "(probably)". The film shows no such mark, and a film that does must use the page's word.
- **"Tried without asking"** means that no question of this device for the name is held. The domain can come from another device's question. The film's second name is of this
  kind, and its line carries "connected" only.
- **Seven days, counted from the last time.** The device drops what it has not seen for seven days, and it looks once an hour. A line that is used again stays. So the headline
  says "seven days unseen", and the label says "7 days" and no date.
- **Only since the last start.** The history is kept in memory, and a restart empties it. The page says "only since it last started". No word says that the history survives a
  restart.
- **Not everything.** The tables have a fixed size, and what does not fit is dropped and counted. The page says when names can be missing. The film never says "every
  connection".
- **Which devices.** As I read `graphfeed.rs`, the history is fed by the frames of the devices on the device's own Wi-Fi. A device on a cable is not in it. The camera of the
  film is on Wi-Fi. This is my reading and is asked of the kernel side.
- **On request.** The page asks the device only when a person presses "Where else did this device try to go?". Nothing is decided from the answer: it reads only.
- **It can be erased.** Since 2026-12-31 a person can erase a device's network history in Mission Control. The film does not show it, and no word says that the history cannot
  be removed.
- **The graph is not the network.** Lines stand in the graph only, on flat ground, and never between the dots of the field. Both ends of a line are there before it grows. The
  device links these things and knows no order between them, so the three lines do not tell a story in time.
- **Everything in the picture is made up.** The three names lie under a domain reserved for examples, and `203.0.113.7` lies in a range reserved for them.
- **The page** is photographed with made-up devices, and "Sample data" stands in the corner. The words of the page are those of `DeviceReach.tsx` on 2027-01-01. Whether the
  page shows this part with sample data has to be seen first; if it does not, `film.py` needs a simulated device that answers with the three names.
- **What is new here:** a line of the graph that gets thin and goes out. The approved technique lets lines grow and never takes one away, so this picture needs a yes before it
  is built. Without it the film ends the shot on the standing graph, with the label "7 days" beside it.
- **Never:** "shows every connection a device ever made", "shows what was sent", "the history survives a restart".
