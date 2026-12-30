<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: The only way in and out

[Scenario 37](scenarios-3.md#37--the-only-way-in-and-out) taken through [the five acts](template.md), shot by shot, for 45 seconds. It can be copied into
`brand/films/the-only-way-in-and-out/film.json`.

**State: a storyboard, proposed on 2026-12-30.** There is no film project, no rough film and no approval. The operator sees the idea first.

This is a first film for a series. It has no attack. It explains why the other films can show what they show.

## The idea

| Entry | Answer |
|---|---|
| `subject` | Where HookProbe OS stands in a house: it is the router and the Wi-Fi access point |
| `meaning` | A guard is worth as much as the place where it stands. One that stands beside the door sees what it is shown |
| `conflict` | People think of security as a second box beside the router. Such a box sees only what somebody sends to it |
| `takeaway` | This device is the router. Everything that leaves the house or comes into it goes through it, so nothing has to be sent to it |
| `feeling` | The pleasure of seeing a busy picture become a simple one |
| `idea` | The field has an edge, and the edge has one opening. The lit dot stands in it |
| `arc` | From a house full of points that seem to go everywhere, up to a height where all of them are seen to pass one place, down into that place, and out again |
| `carries` | One white point. It leaves a device of the house, passes the lit dot, and is seen there for a moment before it goes on |

## What the pictures stand for

| We see | It means |
|---|---|
| White dots | The devices of a house |
| White points that leave them | Their traffic |
| The edge of the field | Where the house ends and the internet begins |
| One opening in the edge | The line into the house |
| The lit dot in the opening | The node that HookProbe OS runs on, as the router |

## The shots

Forty-five seconds, thirty pictures a second. The shots `door`, `decision`, `record` and `screen` are left out: nothing is decided and nothing is recorded.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 5 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 5 to 13 | illustration | `router-and-access-point` |
| 3 | `method` | 13 to 26 | architecture | `router-and-access-point`, `docs/design/metal-evidence/20261124-presoak-e2e-cand-e478bca62.md` |
| 4 | `device` | 26 to 32 | illustration | `runs-without-linux`, `appliance/waveshare-dual-eth/README.md` |
| 5 | `floors` | 32 to 38 | architecture | `os/kernel/kernel/src/packet.rs:classify_tiers_n`, `observe-by-default` |
| 6 | `ending` | 38 to 45 | illustration | `no-account-no-cloud` |

### 1 · `night`, 0 to 5

- **shows:** The field wakes. Many white dots are bright: an evening in a house. The lit dot is not in the picture yet.
- **position, camera:** Low above the middle of the field, among the dots. A slow drift, which goes on to second 13.
- **sound:** `bed`. Tiny ticks while the dots wake.
- **moves, techniques:** `grid.reveal`.
- **becomes:** Points begin to leave the bright dots.

### 2 · `arrival`, 5 to 13

- **shows:** White points leave the dots and travel along the rows, each in its own direction, and others come the other way. From here, low among them, it looks as if they went
  everywhere. One point is a little brighter than the others.
- **particles:** Thin at 5, full at 9. The brighter point leaves its dot at 7.0.
- **sound:** `stream`, from all sides.
- **moves, techniques:** `signal.propagate`; [`signal-journey`](../records/techniques/signal-journey.json).
- **becomes:** The camera begins to rise.

### 3 · `method`, 13 to 26

- **shows:** The camera rises until the whole field is seen, and its edge. From up here the picture is another one. Every point that leaves the house, wherever it began, turns towards
  one place on the edge and goes out there. Every point that comes in, comes in there. In that place stands one dot. At 20.0 it lights up in Sunlit Clay, and its ring opens.
- **place:** The same field, from high above.
- **position, camera:** Rises from 13 to 19, straight up, and tilts until it looks down. Then it rests.
- **light:** One soft light from the upper left. From 20.0 the lit dot lights the ground around the opening.
- **particles:** The same stream as before. Nothing about it changes: only the place from which it is seen.
- **sound:** As the camera rises, the stream draws together from all sides to one side. `node` at 20.0.
- **moves, techniques:** `node.activate`, `typography.reveal`; [`camera-with-weight`](../records/techniques/camera-with-weight.json), which is tested.
- **becomes:** The camera falls towards the ring of the lit dot.

### 4 · `device`, 26 to 32

- **shows:** The ring is the gold ring in the corner of a circuit board. The board has two network ports, side by side. "Illustration" stands in the corner from here to second 38.
- **place:** A table. The small computer.
- **position, camera:** Straight above the ring, then rising and tilting until both ports are seen from the front. It rests at 30.
- **sound:** `air`, then `knock` at 30.
- **moves, techniques:** `scene.transition`; [`macro-dive`](../records/techniques/macro-dive.json), [`hardware-reveal`](../records/techniques/hardware-reveal.json), which is tested.
- **becomes:** It gets dark between the two ports. One white point is the last light.

### 5 · `floors`, 32 to 38

- **shows:** The brighter point of shot 2 falls through three floors on its way out. Each asks its question, and each answer is "No." Below the last floor it goes on, out of the
  picture. The stream around it never slows.
- **place:** Inside the software: three floors made of dots, one under the other.
- **position, camera:** Falls with the point.
- **sound:** One low step for each floor, at 33.4, 34.8 and 36.2.
- **moves, techniques:** [`detection-layers`](../records/techniques/detection-layers.json), with notes over the scene.
- **becomes:** The point is a point on a row of the field, beyond the opening.

### 6 · `ending`, 38 to 45

- **shows:** The field from above, with the lit dot in the opening and its ring. The stream passes it. The logo arrives at 42.0.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 41.5. Then it rests.
- **light:** From 42 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 38.6.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `house` | 1.0 | 4.4 | A house, and everything in it. | 3.0 s |
| `everywhere` | 6.0 | 9.6 | It all seems to go everywhere. | 3.0 s |
| `one` | 15.0 | 18.6 | From above: one way out. | 2.7 s |
| `router` | 20.4 | 24.4 | This device is the router. | 2.7 s |
| `ports` | 27.0 | 31.0 | Two ports, and the Wi-Fi. | 2.7 s |
| `sees` | 33.0 | 37.0 | So it sees without being shown. | 3.0 s |
| `local` | 38.6 | 41.6 | No account. No cloud. | 2.3 s |

From 42.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration" from 26 to 38.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| The edge, from 19 | your house |
| Beyond the edge | the internet |
| The two ports | to the internet · to the house |
| Floor 1 | Is the message damaged? · No. |
| Floor 2 | Too many at once? · No. |
| Floor 3 | Too many doors? · No. |

## Before the rough film

- **The lit dot comes late, on purpose.** In every other film it is there from the first second. Here the audience finds the place first and the device second. `node.activate`
  is used as approved: only its time in the film is unusual.
- **One opening is a simplification, and a true one.** A house has one line to the internet, and this device stands on it. Traffic between two devices of the house does not go out
  through the opening, and the film does not show any: that is [scenario 28](scenarios-2.md#28--between-two-of-your-own).
- **Not beside a router.** Watching a copy of the traffic next to another router is planned (`planned-traffic-copy`). No second box is in the picture.
- **The ports.** The board has two wired ports and Wi-Fi: one port to the internet, one to the house (`appliance/waveshare-dual-eth/README.md`). The labels
  on the ports say which is which.
- **The mobile phone network** is not in the picture. A phone that leaves the Wi-Fi leaves the field, and the film says nothing about it.
- **"Sees" means the floors.** The shot `floors` shows what seeing is: three questions, and the point goes on. It reads no content, and the film does not say that it does.
- **What is new here:** an edge of the field with one opening. It is the field of [Motion](../10-motion.md) seen from higher up, and uses no new colour or form. The operator has not
  seen it yet.
- **Never:** "replaces every router", "faster Wi-Fi".
