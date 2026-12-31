<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: The camera learns a new word

[Scenario 8](scenarios.md#8--the-camera-learns-a-new-word) taken through [the five acts](template.md), shot by shot, for 45 seconds. It can be copied into
`brand/films/the-camera-learns-a-new-word/film.json`.

**State: a storyboard, proposed on 2026-12-31.** There is no film project, no rough film and no approval. The operator sees the idea first.

**Status to show in the film:** "Works in QEMU. Not yet run on hardware." The claim is `behaviour-change-detection`. The device observes here, and blocks nothing.

## The idea

| Entry | Answer |
|---|---|
| `subject` | How HookProbe OS notices that a device with one purpose begins to use a kind of service it never used before |
| `meaning` | A camera is a small computer. It does the same few things all its life, and the day it does another one, something about it has changed |
| `conflict` | Nobody can list what a camera should do. Every make does it a little differently, and a rule written for one is wrong for the next |
| `takeaway` | Nobody has to list it. For one day the device notes which kinds of service this camera uses. After that day, a kind it never used is written down, with the name of the camera |
| `feeling` | The ease of a thing that does what it always does, a small start when it does not, then calm: it is noted, and a person decides what it means |
| `idea` | A habit is a worn track. A day of traffic wears three tracks into the picture, and then one point leaves them |
| `arc` | From a house where a camera sends its pictures, to a day that passes in a few seconds beside that camera, and back to the house, where the camera has a ring and a name |
| `carries` | The habit. It is a stream of points, then three faint tracks that stay, then the one point that leaves them |

## What the pictures stand for

| We see | It means |
|---|---|
| Points that leave one white dot, past the lit dot, over the edge of the field | Connections that the camera opens to the internet. They pass HookProbe OS on the way |
| A faint track that stays where points have gone | One kind of service that this device has used. The device has noted it |
| A thin line that gets shorter | The day in which its habits are noted |
| A point that leaves the tracks | A connection of a kind that this device never opened before |
| The amber ring and a name | The device has noticed it and says which device changed. Nothing was stopped |

## The shots

Forty-five seconds, thirty pictures a second. There is no `device`, no `door` of the port and no `floors`: this is noted by an observer after the floors, and it never stops a frame.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 4 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 4 to 11 | illustration | `router-and-access-point`, `device-names` |
| 3 | `method` | 11 to 30 | architecture | `behaviour-change-detection`, `os/kernel/kernel/src/devbase.rs:LEARN_SECS`, `os/kernel/kernel/src/devbase.rs:observe` |
| 4 | `decision` | 30 to 38 | architecture | `observe-by-default`, `device-names` |
| 5 | `ending` | 38 to 45 | illustration | `no-account-no-cloud` |

### 1 · `night`, 0 to 4

- **shows:** The field at night, with the lit dot and its ring. The white dots of the house are calm.
- **position, camera:** Low and close above the field, inside the house. A slow drift, which goes on to second 11.
- **sound:** `bed`. `node` at 1.4.
- **moves, techniques:** `grid.reveal`, `node.activate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** One white dot on the left gets a small name.

### 2 · `arrival`, 4 to 11

- **shows:** One white dot with a small name beside it: a camera. Points leave it at an even pace, go past the lit dot and over the edge of the field. Nothing else in the house
  is as regular.
- **light:** Unchanged.
- **particles:** One point every 0.8 seconds, from 4.8.
- **sound:** `stream`, thin and regular.
- **moves, techniques:** `signal.propagate`; [`signal-journey`](../records/techniques/signal-journey.json).
- **becomes:** The camera rises until the house is seen as a plan.

### 3 · `method`, 11 to 30

- **shows:** The house as a plan: the camera's dot on the left, the lit dot in the middle, the edge on the right. Under the camera's dot lies a thin line that gets shorter from
  the right. While it runs, the points of the camera go three ways from the lit dot to the edge, and each way keeps a faint track after the points have passed. No fourth track
  appears, however many points go. The line is gone. The points go on along the three tracks. Then one point leaves the lit dot between two tracks, where nothing has ever gone,
  and crosses the edge.
- **place:** The field, seen as a plan. No dot leaves its place.
- **position, camera:** Square above the field, at rest.
- **light:** Flat. This is a drawing, and it looks like one.
- **particles:** The line runs from 12.0 and is gone at 20.0. Four points a second, on the three ways in turn. The three tracks are there by 14.0, 15.0 and 16.5. The point that
  leaves them starts from the lit dot at 25.6 and crosses the edge at 26.6.
- **sound:** `stream`, regular, as three notes that return in the same order. At 25.6 one `step` that belongs to none of them.
- **moves, techniques:** `typography.reveal`; [`remembered-state`](../records/techniques/remembered-state.json), which is tested, with notes over the scene.
- **becomes:** A ring begins to close where the point left the tracks.

### 4 · `decision`, 30 to 38

- **shows:** An amber ring closes around the way of the one point, and a fourth track lies in it, as faint as the three. The ring then goes to the camera's dot, and the name
  stands beside it. The points go on along the three tracks.
- **position, camera:** At rest until 33.5. Then it sinks a little, and the field has depth again.
- **sound:** `latch` from 30.2, its click at 30.9. `node` at 33.0. The `stream` goes on under both.
- **moves, techniques:** `detection.confirm`.
- **becomes:** The field, seen from above.

### 5 · `ending`, 38 to 45

- **shows:** The field from above, with the lit dot and its ring. One white dot has an amber ring and a small name. The logo arrives at 42.0.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 41.5. Then it rests.
- **light:** From 42 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 38.6. The `stream` ends at 41.5.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `one` | 4.6 | 7.6 | This camera does one thing. | 2.7 s |
| `day` | 11.6 | 15.0 | For one day its habits are noted. | 3.3 s |
| `three` | 16.0 | 19.4 | Three kinds of service. Always the same. | 3.3 s |
| `after` | 20.6 | 24.0 | After that day, anything new stands out. | 3.3 s |
| `fourth` | 26.4 | 29.6 | Now it does a fourth thing. | 3.0 s |
| `seen` | 30.6 | 33.6 | Seen. Nothing was stopped. | 2.3 s |
| `yours` | 34.0 | 37.4 | It may be an update. You decide. | 3.3 s |
| `local` | 38.6 | 41.6 | No account. No cloud. | 2.3 s |

From 42.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration" from 4 to 38. "Works in QEMU. Not yet run on hardware." from 11 to 38.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| Beside the dot | camera |
| Under the line | one day |
| At the three tracks | what it always does |
| At the fourth way | never before |

## Before the rough film

- **Only devices with one purpose.** A camera, a printer, a TV, a speaker, a plug, a thermostat, a doorbell (`devbase.rs:is_single_purpose`). A phone or a laptop is never
  learned: what it does is open by nature. A device that uses more than sixteen kinds of service in its first day is treated like a phone.
- **A kind of service, not a place.** The device notes which kinds of service a camera opens towards the internet (`devbase.rs:observe`). It does not note where they go. A
  camera that sends its pictures to another place in the same way raises nothing here. So the tracks are ways of talking, and the film never says "a new place".
- **One day.** Twenty-four hours from the first time the device is seen (`devbase.rs:LEARN_SECS`). The film's line stands for them.
- **Whatever it does in that day is learned.** A camera that was already taken over when it joined is learned as it is. That is why the claim never says that every such camera
  is found.
- **One event, then the new kind is known.** The fourth track stays, and the same camera is reported at most once an hour.
- **It only observes.** The ring is amber, and the point crosses the edge.
- **It is often honest.** A camera that gets new software may begin to use a new kind of service on that day. The last headline says so.
- **After a restart the day begins again.** What the device has noted is kept in memory only, and nothing saves it (the kernel side, 2026-12-31). The day is 24 hours from the
  first time the device is seen after the start. The film shows no restart, and no word says that habits are remembered for good.
- **The name** is what the device knows (`device-names`): a plain one, such as "camera". The addresses are from a range reserved for examples.
- **The tracks are a memory of light,** and not lines between dots of the grid. They lie between the lit dot and the edge, where no dot is, and they are fainter than any dot.
- **What is new here:** a faint track for something the device has noted. It comes from [`remembered-state`](../records/techniques/remembered-state.json), which is tested and
  not yet approved. The thin line for a time that runs out is from [One door, twenty keys](worked-one-door-twenty-keys.md). The operator has seen neither.
- **Never:** "detects every compromised camera".
