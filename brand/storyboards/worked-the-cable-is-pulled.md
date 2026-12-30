<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: The cable is pulled

[Scenario 12](scenarios.md#12--the-cable-is-pulled) taken through [the five acts](template.md), shot by shot, for 45 seconds. It can be copied into
`brand/films/the-cable-is-pulled/film.json`.

**State: a storyboard, proposed on 2026-12-30.** There is no film project, no rough film and no approval. The operator sees the idea first.

The claims are `works-without-internet` and `no-account-no-cloud`. Nothing attacks from outside in this film: the outside is gone.

## The idea

| Entry | Answer |
|---|---|
| `subject` | What HookProbe OS still does when the internet connection of the house fails |
| `meaning` | Most security for a home is a service somewhere else, and the box in the house is its long arm. When the line is down, that kind sees nothing, and nobody can sign in |
| `conflict` | An outage is the moment when a household is least sure of itself. Inside the house, things go on happening all the same |
| `takeaway` | The watching happens in the device. Without the internet the Wi-Fi stays up, the devices of the house still reach each other, Mission Control opens from inside the house, and an event is still written down. When the line returns, the device takes it up by itself |
| `feeling` | A small worry while the world goes dark, then steadiness: the house is still lit |
| `idea` | The field has an edge. Beyond it everything goes dark. Inside the edge nothing changes |
| `arc` | From a house in a lit world, to a house alone in the dark where life goes on and one thing is noticed, to the world coming back |
| `carries` | The edge of the field. It is a border that nobody notices, then the border of everything, then unnoticed again |

## What the pictures stand for

| We see | It means |
|---|---|
| Faint grey dots beyond the edge of the field | The rest of the world. It is far away, so it is grey |
| White points on the row from the lit dot to the edge | The internet connection of the house |
| The grey dots go dark, and the row to the edge goes dark | The connection has failed |
| A point from one dot of the house to another, by way of the lit dot | Two devices of the house still reach each other |
| A point from a dot of the house to the lit dot, and back | Somebody opens Mission Control from inside the house |
| The amber ring | The device noticed something inside the house, as on any other evening |

## The shots

Forty-five seconds, thirty pictures a second. There is no `device`, no `door` and no `floors`: the film stays in the house.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 4 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 4 to 11 | illustration | `works-without-internet` |
| 3 | `method` | 11 to 22 | architecture | `works-without-internet`, `router-and-access-point`, `os/kernel/kernel/src/lanrelay.rs:relay_target` |
| 4 | `screen` | 22 to 29 | footage | `console-on-the-device`, `works-without-internet`, `os/kernel/kernel/src/mcserve.rs` |
| 5 | `decision` | 29 to 36 | architecture | `arp-spoofing-detection`, `no-account-no-cloud` |
| 6 | `ending` | 36 to 45 | illustration | `works-without-internet` |

### 1 · `night`, 0 to 4

- **shows:** The field at night, with the lit dot and its ring. Beyond the edge of the field lie faint grey dots, as far as the picture goes. White points travel on one row between
  the lit dot and the edge, out and in.
- **position, camera:** High above the field, so that the edge and what lies beyond it are in the picture. At rest.
- **particles:** A steady stream on the one row, in both directions.
- **sound:** `bed`, and `stream`, soft. `node` at 1.4.
- **moves, techniques:** `grid.reveal`, `node.activate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** The farthest grey dots go dark.

### 2 · `arrival`, 4 to 11

- **shows:** The grey dots beyond the edge go dark, from the far side towards the house, row after row. The dark reaches the edge and stops there. The stream on the row gets thin
  and ends. The row from the lit dot to the edge goes dark too. Inside the edge, every dot is as it was.
- **position, camera:** As in shot 1. From 8.0 it begins to sink towards the house.
- **particles:** The last point reaches the lit dot at 8.4.
- **sound:** `stream` thins out and ends at 8.4. `air`, low, while the dark comes nearer. Then `bed` alone.
- **moves, techniques:** [`remembered-state`](../records/techniques/remembered-state.json), which is tested. No approved movement makes a row go dark: see the last section.
- **becomes:** The camera is close above the house.

### 3 · `method`, 11 to 22

- **shows:** The house, close. A point leaves one white dot, runs along its row to the lit dot and on to another white dot, which gets brighter for a moment. An answer comes back by
  the same way. Then another dot sends a point to the lit dot, and it comes back: somebody opens the page.
- **place:** The field, seen from above and a little from the side.
- **position, camera:** Close above the house, in a slow drift. The edge and the dark are still in the top of the picture.
- **light:** Unchanged inside the edge. The lit dot is as bright as before.
- **particles:** From one device to the other at 12.0, and back at 14.0. To the lit dot at 17.5, and back at 19.0.
- **sound:** `bed`. A `step` for each point, the way back a little softer.
- **moves, techniques:** `signal.propagate`; [`signal-journey`](../records/techniques/signal-journey.json).
- **becomes:** The lit dot is the page that it serves.

### 4 · `screen`, 22 to 29

- **shows:** Mission Control, as it is while the internet connection is down: the devices of the house, the state of the connection, and the alerts of the evening.
- **place:** The real page, photographed by `film.py` with sample data, on a device whose internet connection is unplugged.
- **position, camera:** Square in front of it. A slow push towards the place where the page names the state of the connection, which rests at 26.0.
- **sound:** `bed`.
- **moves, techniques:** [`mission-control-reveal`](../records/techniques/mission-control-reveal.json).
- **becomes:** The page is the house, seen from above.

### 5 · `decision`, 29 to 36

- **shows:** The house again. One white dot does something that is noticed: it sends a short row of dots to its neighbours that none of them asked for. An amber ring closes around
  it, and a small name stands beside it. The other dots go on as before.
- **position, camera:** Close on that dot, at rest.
- **particles:** The row of dots at 30.0. Nothing is stopped.
- **sound:** `latch` from 30.6, its click at 31.3. `node` at 33.0.
- **moves, techniques:** `detection.confirm`.
- **becomes:** The camera rises, and the edge comes back into the picture.

### 6 · `ending`, 36 to 45

- **shows:** The field from high above. The row from the lit dot to the edge lights up again, from the lit dot outwards, and the first white point travels along it. Then the grey
  dots beyond the edge come back, row after row. The logo arrives at 42.0.
- **position, camera:** Rises until the approved layout stands in its frame, by 41.5. Then it rests.
- **light:** From 42 on, the exact colours of the palette, without light and shade.
- **particles:** The first point on the row at 37.4.
- **sound:** `stream` comes back from 37.4. `node` at 38.6.
- **moves, techniques:** `signal.propagate`, `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `gone` | 4.6 | 7.8 | The internet is gone tonight. | 2.7 s |
| `not` | 8.4 | 10.8 | Your network is not. | 2.3 s |
| `find` | 11.6 | 15.0 | Your devices still find each other. | 3.0 s |
| `opens` | 16.0 | 19.4 | The page still opens. From inside. | 3.0 s |
| `served` | 22.6 | 26.2 | The device serves it by itself. | 3.0 s |
| `watches` | 29.6 | 32.4 | And it still watches. | 2.3 s |
| `local` | 33.2 | 35.8 | No account. No cloud. | 2.3 s |
| `back` | 36.6 | 40.4 | The line returns. It takes it up. | 3.3 s |

From 42.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration" from 4 to 22 and from 29 to 42. "Real screen, sample data" from 22 to 29.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| Beyond the edge | the internet |
| The row to the edge | your connection |
| Beside the amber ring | the device's name |

## Before the rough film

- **What was proven on hardware.** The device was started while its internet connection was blocked. The Wi-Fi came up all the same. For a minute a Wi-Fi device asked the DNS
  filter one question a second, and the test passes only if at most one of the sixty goes unanswered. Mission Control answered. When the block ended, the device took the connection up again without a restart.
- **Not everything works.** A name of the internet cannot be found while the connection is down, and a device of the house that needs its own cloud does not work. The film shows
  only what stays inside the house, and says "your network", never "everything".
- **Which two devices.** Choose two that need nothing from outside to reach each other, such as a laptop and a printer. Both are on the Wi-Fi of the device and may reach the house
  ([Between two of your own](worked-between-two-of-your-own.md) is the film about that way).
- **The page is opened from inside the house.** No phone on the road, no map, no second place.
- **What the page says about the connection** is read from the real page, on a device that is really unplugged. The storyboard does not make up those words.
- **The event in shot 5** is an answer that nobody asked for ([worked out](worked-an-answer-nobody-asked-for.md)), because it happens between devices of the house and is proven on
  hardware. It is observed, and nothing is stopped. Any other proven event that needs nothing from outside can take its place.
- **It takes the line up by itself.** The ending shows that, and it was proven. The film gives no time for it.
- **The outage is not our doing and not an attack.** No Raspberry, no sound of danger. The dark beyond the edge is far away and quiet.
- **What is new here:** grey dots beyond the edge of the field for the rest of the world, and a row that goes dark for a lost connection. The second is also in
  [The setting that undid itself](worked-the-setting-that-undid-itself.md). The operator has not seen them yet.
- **Never:** "never connects to the internet", "backup internet", "never goes down", "manage it from anywhere", "mobile app".
