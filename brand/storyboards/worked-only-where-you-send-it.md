<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: Only where you send it

[Scenario 26](scenarios-2.md#26--only-where-you-send-it) taken through [the five acts](template.md), shot by shot, for 45 seconds. It can be copied into
`brand/films/only-where-you-send-it/film.json`.

**State: a storyboard, proposed on 2026-12-31.** There is no film project, no rough film and no approval. The operator sees the idea first.

This film has no attack in the picture. The alerts of an evening are already on record when it begins. It is about where a copy of an alert may go, and who says so.

## The idea

| Entry | Answer |
|---|---|
| `subject` | Sending alerts to a place that the owner names |
| `meaning` | A security product that reports to its maker knows the house better than its owner does. Most people were never asked |
| `conflict` | An alert that nobody reads is worth little, so it has to leave the device. The question is where to, and who decides that |
| `takeaway` | By default no alert is sent anywhere. The owner names one place, each alert that goes there carries the owner's signature, and the record stays on the device |
| `feeling` | Being the one who is told. The quiet of a letter box that is one's own |
| `idea` | The records of an evening lie in a row, and no line leads away from them. The owner lights one line, to one dot. Only copies travel on it |
| `arc` | From a row of records with no way out, to the real page where one place is named, to one lit line with a copy on it, to the row that is as long as before |
| `carries` | One line, from the lit dot to the dot that the owner named |

## What the pictures stand for

| We see | It means |
|---|---|
| 24 white dots that lie in a row beside the lit dot, and more rows behind it | The alerts of this evening, on record on the device |
| No line from that row to any dot, and none across the edge of the field | No alert is sent anywhere until the owner says where |
| One line that lights up from the lit dot to one dot of the house | The place that the owner named: a server of their own |
| A white point that leaves a new record and travels on that line, with the word "signed" beside it | A copy of the alert, signed with a key made from the owner's secret |
| A new record whose point does not leave, and a small number at the start of the line | The same rule and the same device within the hour: no second alert is sent. It is counted |
| The number that travels with the next point | The next alert says how many were held back |

## The shots

Forty-five seconds, thirty pictures a second. There is no `door`, no `floors` and no ring: nothing is detected in this film.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 4 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 4 to 11 | illustration | `alerts-survive-power-cut`, `alert-export` |
| 3 | `screen` | 11 to 19 | footage | `alert-export`, `console-on-the-device`, `os/mission-control/src/components/AutomateApp.tsx` |
| 4 | `method` | 19 to 33 | architecture | `alert-export`, `os/kernel/kernel/src/alerthook.rs:request`, `os/kernel/kernel/src/alerthook.rs:Gate` |
| 5 | `decision` | 33 to 38 | architecture | `alert-export`, `alerts-survive-power-cut` |
| 6 | `ending` | 38 to 45 | illustration | `no-account-no-cloud` |

### 1 · `night`, 0 to 4

- **shows:** The field at night, with the lit dot and its ring. Beside the lit dot lie a few short rows of white dots.
- **position, camera:** Low and close above the field, near the lit dot. At rest.
- **sound:** `bed`. `node` at 1.4.
- **moves, techniques:** `grid.reveal`, `node.activate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** The rows are seen from close by.

### 2 · `arrival`, 4 to 11

- **shows:** The records of an evening: five rows of 24 white dots, one behind the other, beside the lit dot. The camera pulls back, slowly, until the whole field is in the
  picture. No line leads from the rows to any dot of the house. No line crosses the edge of the field.
- **light:** Unchanged. The rows are white. Nothing is Raspberry: what they record is over.
- **position, camera:** Starts close to the rows and pulls back and up, until the edge of the field is seen on all four sides at 10.0.
- **sound:** `bed`. `air`, soft, from 6.0 to 10.0.
- **moves, techniques:** `typography.reveal`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** The field becomes the page.

### 3 · `screen`, 11 to 19

- **shows:** Mission Control, on the page where the owner sets what the device does by itself. The card for alerts says "No alert destination." Then the same card with one
  place named: a kind of server, an address of the house, and the severity from which an alert is sent.
- **place:** The real page, photographed by `film.py` with sample data. Two photographs: one without a destination, one with.
- **position, camera:** Square in front of it. A slow push towards the card, which rests at 14.0. The second photograph takes the place of the first at 15.0.
- **sound:** `bed`. `step` at 15.0.
- **moves, techniques:** [`mission-control-reveal`](../records/techniques/mission-control-reveal.json).
- **becomes:** The address on the card becomes one dot of the house.

### 4 · `method`, 19 to 33

- **shows:** The field, seen as a plan, with the rows of records beside the lit dot. One line lights up, from the lit dot to one dot of the house, which gets the label "your
  server". Then three new records arrive, one after the other.
  **The first.** 24 dots lie down as a new row. One white point leaves it, with the word "signed" beside it, travels along the line and arrives at the server.
  **The second,** about the same thing from the same device. Its row lies down as the first did. No point leaves it. A small "1" appears at the start of the line.
  **The third,** about another device. Its row lies down. Its point leaves, the "1" goes with it, and both arrive at the server.
- **place:** The field, seen as a plan. No dot leaves its place.
- **position, camera:** Square above the field, at rest. The rows, the line and the server are in the picture, and so is the nearest edge of the field.
- **light:** Flat. This is a drawing, and it looks like one. The lit dot is Sunlit Clay, as always. The line and the points are white.
- **particles:** The line grows from 19.4 to 20.4. First record: lies down from 21.0 to 21.6, its point leaves at 21.8 and arrives at 23.4. Second record: lies down from 25.0 to
  25.6; the "1" appears at 26.2. Third record: lies down from 29.0 to 29.6, its point leaves at 29.8 with the "1" and arrives at 31.4.
- **sound:** `bed`. `step` at 23.4 and at 31.4.
- **moves, techniques:** `network.connect`, `signal.propagate`, `typography.reveal`; [`signal-journey`](../records/techniques/signal-journey.json), with notes over the scene.
- **becomes:** The camera rises again, to the whole field.

### 5 · `decision`, 33 to 38

- **shows:** A person decided where. The device decides nothing here, and no ring closes. The whole field: one line is lit, and it ends at a dot of the house. The edge of the
  field is as dark as before. The rows beside the lit dot are all there: eight now, and none is shorter.
- **position, camera:** Above the field, at an angle. Rises slowly until the edge is seen on all four sides, at 36.0.
- **sound:** `bed`. `node` at 33.6.
- **moves, techniques:** [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** The field, seen from above.

### 6 · `ending`, 38 to 45

- **shows:** The field from above, with the lit dot and its ring. The one line stays lit. The logo arrives at 42.0.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 41.5. Then it rests.
- **light:** From 42 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 38.6.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `home` | 4.4 | 7.6 | Tonight's alerts lie on the device. | 3.0 s |
| `none` | 7.9 | 11.0 | By default, none is sent anywhere. | 3.0 s |
| `name` | 11.6 | 14.6 | You name one place. | 2.3 s |
| `owner` | 15.4 | 18.6 | Only the owner can set it. | 3.0 s |
| `signed` | 20.6 | 23.6 | Each alert carries your signature. | 2.7 s |
| `hour` | 25.2 | 29.0 | The same alert again? Not within the hour. | 3.7 s |
| `count` | 29.6 | 32.8 | What is held back is counted. | 3.0 s |
| `stays` | 33.6 | 36.8 | The record stays on the device. | 3.0 s |
| `local` | 38.6 | 41.6 | No account. No cloud. | 2.3 s |

From 42.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration" from 4 to 11 and from 19 to 38. "Sample data" from 11 to 19.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| Beside the rows | tonight's alerts |
| Under the dot at the end of the line | your server |
| Beside a point on the line | signed |
| At the start of the line | 1 held back |

## Before the rough film

- **Nothing is sent until the owner sets a place.** The device has two ways to send an alert, and both are off until then. This film shows the second.
  1. **A syslog server.** The owner names it in the signed settings file. Each new detection goes there once, as one message. A message that is lost is counted and not sent
     again (`os/kernel/kernel/src/siem.rs`). These messages carry no signature.
  2. **A signed webhook.** The owner sets it on the page, and the change needs the owner's key. Each request carries a signature made with a key from the owner's secret. The
     device keeps that key and never the secret (`alerthook.rs:request`).
- **The place in this film is in the house.** The webhook reaches a server on the network of the house or on the management network, by plain HTTP. So the dot stands inside the
  field, and no line crosses the edge. The scenario drew the place beyond the edge, and it is corrected. A syslog server may stand outside the house, if the owner says so. A film
  about that draws the line across the edge and says in words that the owner put it there.
- **Signed is not encrypted.** A webhook goes by plain HTTP, and a syslog message is plain as well. No word of a film says "encrypted", "private" or "secure delivery" about them.
- **The device signs. The owner's server checks.** Whether a server checks the signature is the work of whoever runs it. So the film shows the word "signed" beside the point, and
  no question at the server. The scenario let the server ask "Signed?" and answer "Yes", and that is taken out.
- **Not every alert goes.** The owner chooses a severity, and only alerts at or above it are sent. One rule sends at most one alert an hour for one device, and at most twelve
  alerts leave in an hour (`alerthook.rs:Gate`). What is held back is counted, and the next alert says so. The scenario's words "Each alert goes there once" are true of the
  syslog server only, and they are changed.
- **"Nothing leaves" is not said.** The device asks for the time and passes on questions for names, as every router does. The film says that no alert is sent, and no more.
- **The record does not travel.** What is sent is made from the record. The record stays in the device's own log, whether the copy arrives or not.
- **One more notice uses the same way:** when a new device joins and the owner has restricted new devices, the owner is told once. The film does not show it.
- **The page** is photographed with made-up values, and "Sample data" stands in the corner. Use an address from the ranges reserved for examples. Read the page for its route and
  its real words before the rough film: the card says "No alert destination." today.
- **What was proven on hardware.** Signed alerts arrived at a server of the kind that sends them on to a phone, and a syslog server received the device's messages. Alerts as JSON
  in the OCSF schema are tested in QEMU only (`alerts-as-ocsf`). This film does not name a format. A film that does shows "Works in QEMU. Not yet run on hardware."
- **Do not draw a cloud, and do not draw our logo** at the end of the line. The place is the owner's.
- **What is new here:** a record that sends one point as its copy, and a small number that waits at the start of a line and travels with the next point. The operator has seen
  neither in a picture. The question "Signed?" is not used.
- **Never:** "integrates with every SIEM".
