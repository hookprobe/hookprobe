<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: Between two of your own

[Scenario 28](scenarios-2.md#28--between-two-of-your-own) taken through [the five acts](template.md), shot by shot, for 45 seconds. It can be copied into
`brand/films/between-two-of-your-own/film.json`.

**State: a storyboard, proposed on 2026-12-30.** There is no film project, no rough film and no approval. The operator sees the idea first.

The claim is `wifi-to-wifi-traffic`. It is the second half of [The only way in and out](worked-the-only-way-in-and-out.md): that film is about the way to the outside, this one
about the way from one device of the house to the next.

## The idea

| Entry | Answer |
|---|---|
| `subject` | What happens to a message that one Wi-Fi device of the house sends to another |
| `meaning` | Trouble in a home network seldom stays with the first device. It goes on to the next one, inside the house, where nobody looks |
| `conflict` | Two neighbours take the short way. On an ordinary Wi-Fi, what two devices say to each other never comes near the place where anything is checked |
| `takeaway` | On this Wi-Fi there is no short way. HookProbe OS passes every message between two devices on by itself, so each one is asked the same questions as a message from outside |
| `feeling` | Surprise that the point does not simply cross over, then a quiet confidence |
| `idea` | Two neighbours in the field. The point between them does not take the short way |
| `arc` | From two dots side by side, down the row to the lit dot, through the floors, back up to the neighbour, and once more with a point that is noticed |
| `carries` | The point between the two. It is a wish to cross, then a traveller on the long way, then something that was looked at |

## What the pictures stand for

| We see | It means |
|---|---|
| Two white dots side by side, each with a small name | Two devices on the Wi-Fi of the house |
| The step between them stays empty | The Wi-Fi itself passes nothing from one device to the other |
| A point that runs down the row to the lit dot | The message goes to HookProbe OS first |
| The floors, with one "No" on each | The same questions that are asked of everything else |
| The point comes up the row to the neighbour | HookProbe OS passed it on |
| The amber ring around a later point | One message between the two was noticed. It went on |

## The shots

Forty-five seconds, thirty pictures a second. There is no `device` and no `door`: the message comes by radio, and a film about the port would be untrue here.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 4 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 4 to 11 | illustration | `router-and-access-point` |
| 3 | `floors` | 11 to 23 | architecture | `wifi-to-wifi-traffic`, `os/kernel/kernel/src/lanrelay.rs:relay_target`, `os/kernel/kernel/src/packet.rs:classify_tiers_n` |
| 4 | `method` | 23 to 30 | architecture | `wifi-to-wifi-traffic` |
| 5 | `decision` | 30 to 38 | architecture | `wifi-to-wifi-traffic`, `observe-by-default` |
| 6 | `ending` | 38 to 45 | illustration | `no-account-no-cloud` |

### 1 · `night`, 0 to 4

- **shows:** The field at night, with the lit dot and its ring. Two white dots of the house lie side by side, one step apart, some way from the lit dot.
- **position, camera:** Low above the field. The two neighbours are in front, the lit dot behind them.
- **sound:** `bed`. `node` at 1.4.
- **moves, techniques:** `grid.reveal`, `node.activate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** One of the two gets brighter.

### 2 · `arrival`, 4 to 11

- **shows:** A small name stands beside each of the two: "Phone" and "TV". The phone gets brighter: it has something for the TV. A point leaves it. It does not cross the one step to
  its neighbour. It turns, and runs along the row towards the lit dot. The step between the two stays empty.
- **position, camera:** Close on the two. From 8.0 it follows the point.
- **particles:** The point leaves the phone at 6.0 and reaches the lit dot at 10.6.
- **sound:** A `step` at 6.0. Then `stream`, as single plucks, while the point travels.
- **moves, techniques:** `signal.propagate`; [`signal-journey`](../records/techniques/signal-journey.json) and [`words-in-space`](../records/techniques/words-in-space.json), which
  is tested.
- **becomes:** The lit dot opens, and under it lie the floors.

### 3 · `floors`, 11 to 23

- **shows:** The point falls through four floors of dots. On each floor it rests for a moment, a short question stands beside it, and a small "No" answers. It leaves the fourth floor
  as white as it came.
- **place:** Inside the software: four floors made of dots, one under the other.
- **position, camera:** From the side, at rest. All four floors are in the picture.
- **light:** Flat. This is a drawing, and it looks like one.
- **particles:** The point is on the floors at 12.5, 15.0, 17.5 and 20.0, and leaves the fourth at 22.0.
- **sound:** One low `step` for each floor, each a little lower.
- **moves, techniques:** `typography.reveal`; [`detection-layers`](../records/techniques/detection-layers.json).
- **becomes:** The floors close, and the lit dot lies in the field again.

### 4 · `method`, 23 to 30

- **shows:** The point comes out of the lit dot and runs up the row to the TV, which gets brighter for a moment. An answer leaves the TV. It takes the same way: down the row, through
  the lit dot, and up to the phone. This time the film does not go inside.
- **position, camera:** Above the field, so that the two neighbours and the lit dot are in one picture. At rest.
- **particles:** The point reaches the TV at 24.6. The answer leaves at 25.6, passes the lit dot at 27.2 and reaches the phone at 28.8.
- **sound:** `stream`, as single plucks. A `step` at the TV and one at the phone.
- **moves, techniques:** `signal.propagate`; [`signal-journey`](../records/techniques/signal-journey.json).
- **becomes:** The TV gets brighter by itself.

### 5 · `decision`, 30 to 38

- **shows:** Later. The TV sends a point of its own towards the phone. It takes the long way too. At the lit dot an amber ring closes around it, and a small name stands beside the
  ring: the TV's. The point goes on to the phone.
- **position, camera:** As in shot 4. From 32.0 a slow push towards the lit dot.
- **particles:** The point leaves the TV at 30.8, reaches the lit dot at 32.4 and the phone at 35.0.
- **sound:** `stream`, as single plucks. `latch` from 32.4, its click at 33.1. `node` at 34.6.
- **moves, techniques:** `detection.confirm`.
- **becomes:** The field, seen from above.

### 6 · `ending`, 38 to 45

- **shows:** The field from above, with the lit dot and its ring. The logo arrives at 42.0.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 41.5. Then it rests.
- **light:** From 42 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 38.6.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `talks` | 4.6 | 8.0 | Your phone talks to your TV. | 3.0 s |
| `short` | 8.4 | 10.8 | Not the short way. | 2.3 s |
| `through` | 11.6 | 15.0 | Through here. Like everything else. | 2.7 s |
| `same` | 16.0 | 19.6 | It is asked the same questions. | 3.0 s |
| `passes` | 20.2 | 22.6 | Nothing wrong. It passes. | 2.3 s |
| `answer` | 23.6 | 27.2 | The TV answers by the same way. | 3.3 s |
| `turns` | 30.4 | 34.2 | If one turns on the other, it shows. | 3.7 s |
| `seen` | 34.8 | 37.6 | Seen, inside your own house. | 2.7 s |
| `local` | 38.6 | 41.6 | No account. No cloud. | 2.3 s |

From 42.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration" from 4 to 38.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| The two neighbours | Phone · TV |
| On each floor | the question, then "No" |
| Beside the amber ring | TV |

## Before the rough film

- **Only on the Wi-Fi of the device.** Two devices on a cable behind another switch, or on another access point, reach each other without passing it. The film shows two Wi-Fi
  devices and must not say "every device in your house".
- **The radio is told not to pass anything on by itself,** and a test on hardware confirmed that it obeys. Only then is it true that there is no short way. HookProbe OS passes the
  message on after its checks (`lanrelay.rs:relay_target`).
- **Both devices must be allowed to reach the house.** A device that the owner has limited to the internet is not passed on to its neighbours at all. That is
  [scenario 23](scenarios-2.md#23--four-kinds-of-welcome). The film shows two devices with full access.
- **The questions on the floors** are the four of the [lexicon](lexicon.md), in the order of the code, in the same words as in [What a look costs](worked-what-a-look-costs.md).
- **What is noticed in shot 5** is not named. On hardware it was a connection from one Wi-Fi device to a port of another that a rule knows. The film names no port and no rule.
  It is observed, and the point goes on to the phone: do not let it stop.
- **It is not faster, and the film does not say so.** The long way costs a little time. What a look costs is measured in another film.
- **Announcements are passed on too,** so that a phone still finds a TV or a printer. They have a limit of their own. The film does not show them.
- **The names beside the dots are kinds of devices,** never names of people or of makers.
- **What is new here:** nothing. The point that turns away from its neighbour uses the approved journey of a signal. The floors are seen from the side, which is still proposed in
  [Motion](../10-motion.md#what-is-proposed).
- **Never:** "sees traffic that does not cross the device", "replaces every router", "faster Wi-Fi".
