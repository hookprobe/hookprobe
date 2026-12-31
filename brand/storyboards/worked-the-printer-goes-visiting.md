<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: The printer goes visiting

[Scenario 7](scenarios.md#7--the-printer-goes-visiting) taken through [the five acts](template.md), shot by shot, for 45 seconds. It can be copied into
`brand/films/the-printer-goes-visiting/film.json`.

**State: a storyboard, proposed on 2026-12-31.** There is no film project, no rough film and no approval. The operator sees the idea first.

**Status to show in the film:** "Works in QEMU. Not yet run on hardware." The claim is `lateral-movement-detection`. The device observes here, and blocks nothing.

It is the counterpart of [One door, twenty keys](worked-one-door-twenty-keys.md). There: one door, and the tries are counted. Here: the tries do not count at all, only how many
different devices one device goes to.

## The idea

| Entry | Answer |
|---|---|
| `subject` | How HookProbe OS notices one device of the house that begins to call on many of the others |
| `meaning` | Danger does not only come from outside. A device that somebody has taken over looks for the next one, from the inside, where every device trusts its neighbours |
| `conflict` | Each single visit is ordinary. The devices of a house talk to each other all day, and a computer may go to one printer or one store of files a thousand times |
| `takeaway` | It does not count visits. It counts how many different devices one device tries, on the doors for remote access and shared files. The sixth within five minutes is written down, with the name of the device that went visiting |
| `feeling` | The ease of a house where everything does its one thing, then unease at a familiar thing that behaves like a stranger, then calm: it is named, and the decision stays with a person |
| `idea` | A short row of small dots beside one device, one for each other device it has tried. Going to the same one again adds nothing to the row |
| `arc` | From a house where a printer talks to one computer, to the same printer going from neighbour to neighbour, and back to the house, where the printer has a ring and a name |
| `carries` | The visit. It is a point that goes to another dot and comes back, then a small dot in a row, then a number |

## What the pictures stand for

| We see | It means |
|---|---|
| A point that goes from one white dot, past the lit dot, to another white dot and comes back | One device of the house opens a connection to another one. It passes HookProbe OS on the way |
| A dark patch without a shape over one dot | Something is wrong with this device, and the device has not noticed it yet. We know it, HookProbe OS does not |
| A small dot in a row beside the device | One other device that it has tried. Each other device is counted once |
| A thin line that gets shorter | The five minutes in which they are counted |
| The amber ring and a name | The device has noticed it and says which device went visiting. Nothing was stopped |

## The shots

Forty-five seconds, thirty pictures a second. There is no `device`, no `door` of the port and no `floors`: this is counted by an observer after the floors, and it never stops a frame.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 4 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 4 to 13 | illustration | `router-and-access-point`, `wifi-to-wifi-traffic` |
| 3 | `method` | 13 to 31 | architecture | `lateral-movement-detection`, `os/kernel/kernel/src/behavioral.rs:LATERAL_THRESHOLD`, `os/kernel/kernel/src/behavioral.rs:lateral_observe` |
| 4 | `decision` | 31 to 38 | architecture | `observe-by-default`, `device-names` |
| 5 | `ending` | 38 to 45 | illustration | `no-account-no-cloud` |

### 1 · `night`, 0 to 4

- **shows:** The field at night, with the lit dot and its ring. The white dots of the house are calm.
- **position, camera:** Low and close above the field, inside the house. A slow drift, which goes on to second 13.
- **sound:** `bed`. `node` at 1.4.
- **moves, techniques:** `grid.reveal`, `node.activate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** One white dot on the left gets bright.

### 2 · `arrival`, 4 to 13

- **shows:** One device of the house sends a point along its row, past the lit dot, to one other white dot. The point touches that dot and comes back. It goes again, to the same
  dot, at the same easy pace. Then a dark patch without a shape comes slowly over the field and stays on the device that sent the points: its dot gets dark and small. The next
  point leaves from under the patch, and it does not go to the same dot as before.
- **light:** Unchanged outside the patch. Nothing else in the house looks different.
- **particles:** The point leaves at 5.0 and 7.4, for the same dot. The patch arrives from 8.6 and lies still by 10.6. The third point leaves at 11.8, for another dot.
- **sound:** A dry `step` out and a softer one back, for each point. `shadow`, very low, from 8.6.
- **moves, techniques:** `signal.propagate`, `shadow.pass`; [`signal-journey`](../records/techniques/signal-journey.json).
- **becomes:** The camera rises until the house is seen as a plan.

### 3 · `method`, 13 to 31

- **shows:** The house as a plan: the dot under the patch on the left, the lit dot in the middle, and the other devices at their places. The count starts here, at nothing.
  Beside the dot under the patch a row begins, and under the row lies a thin line that gets shorter from the right. A point goes to a first device and comes back: one small dot in the row. It goes to the same device
  twice more, and the row stays at one. Then it goes to a second device, a third, a fourth and a fifth, and each adds one small dot. Nothing else happens at five. The point goes
  to a sixth device, and the row is six long while a sixth of the line is still there.
- **place:** The field, seen as a plan. No dot leaves its place.
- **position, camera:** Square above the field, at rest.
- **light:** Flat. This is a drawing, and it looks like one.
- **particles:** To the first device at 14.0, 15.5 and 17.0. To the second at 19.0, the third at 21.0, the fourth at 23.0, the fifth at 25.0 and the sixth at 27.5. Each lands 0.6
  seconds later, so the sixth lands at 28.1. The line began at 14.0 and would end at 31.0.
- **sound:** A tick for each small dot that joins the row, always the same note. The two visits that add nothing have a `step` and no tick.
- **moves, techniques:** `typography.reveal`; [`particle`](../records/techniques/particle.json), with notes over the scene.
- **becomes:** A ring begins to close around the row of six.

### 4 · `decision`, 31 to 38

- **shows:** An amber ring closes around the row of six and the dot it belongs to. The dark patch lifts: the dot is white again, inside the ring, and a small name stands beside
  it. At 36.0 one more point leaves that dot for a seventh device, and arrives.
- **position, camera:** At rest until 33.5. Then it sinks a little, and the field has depth again.
- **sound:** `latch` from 31.2, its click at 31.9. `node` at 33.4 for the name. A `step` at 36.0. The `shadow` has ended with the click.
- **moves, techniques:** `detection.confirm`.
- **becomes:** The field, seen from above.

### 5 · `ending`, 38 to 45

- **shows:** The field from above, with the lit dot and its ring. One white dot has an amber ring and a small name. The logo arrives at 42.0.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 41.5. Then it rests.
- **light:** From 42 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 38.6.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `one` | 4.6 | 7.8 | A printer talks to one computer. | 3.0 s |
| `looks` | 9.4 | 12.4 | Tonight it looks for others. | 2.7 s |
| `same` | 14.4 | 18.2 | The same one, again: still one. | 3.0 s |
| `next` | 19.2 | 21.6 | Then the next. | 2.0 s |
| `more` | 22.4 | 25.0 | And the next. | 2.0 s |
| `six` | 28.2 | 30.9 | Six others in five minutes. | 2.7 s |
| `seen` | 31.6 | 34.6 | Seen, from the inside. | 2.3 s |
| `yours` | 35.0 | 37.8 | It stopped nothing. You decide. | 2.7 s |
| `local` | 38.6 | 41.6 | No account. No cloud. | 2.3 s |

From 42.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration" from 4 to 38. "Works in QEMU. Not yet run on hardware." from 13 to 38.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| Above the row | others tried |
| At the second visit | the same one |
| Under the line | five minutes |
| Beside the ring | the device's name |

## Before the rough film

- **It counts devices, not visits.** Each other device is counted once, however often it is tried (`behavioral.rs:lateral_observe`). A computer that goes to one printer or one
  store of files all day stays at one, and can never raise this. The three visits to the first device are in the film for that reason.
- **The sixth, not the fifth.** The event is raised when one device has tried more than five others within five minutes (`behavioral.rs:LATERAL_THRESHOLD`). The scenario said
  "at five" and is corrected. The film shows that nothing happens at five.
- **Five minutes.** The film's line stands for them and runs about eighteen times as fast.
- **Only on some doors:** remote access and shared files (`behavioral.rs:LATERAL_PORTS`). A film names none of them. A device that goes to many others on the door of a web page
  is not counted here.
- **Only inside the house.** From one device of the house to other devices of the house. What a device does towards the internet is counted by other observers.
- **A try is counted whether or not the other device answers.** The film lets every point come back, and says nothing about what it found.
- **Only what passes HookProbe OS.** That is what one device on its Wi-Fi sends to another, and what goes between the Wi-Fi and the cable (`wifi-to-wifi-traffic`). Two devices on
  a switch behind the cable port talk without it. Say in the project that this house is on the Wi-Fi.
- **It only observes.** The ring is amber, and the point at 36.0 arrives.
- **One event, then quiet.** The same device is not reported again by this rule for five minutes (`rules.rs:BEHAVIORAL_COOLDOWN_SECS`). The seventh visit leaves no second ring.
- **The dark patch is what we know.** It lies on the dot from 8.6 and lifts when the ring closes. It is `shadow.pass`, "wrong and not seen yet", used for one device. No other dot
  goes dark: the scenario let each neighbour go dark when it was reached, which would have been a new meaning. That is removed.
- **It can be honest.** A person who looks after several computers from one, or a program that saves files from all of them, does the same. The last headline leaves the decision
  to a person for that reason.
- **"A printer"** is a word in a headline. The name beside the ring is a plain one of the same kind, and the addresses are from a range reserved for examples.
- **It resembles** [One door, twenty keys](worked-one-door-twenty-keys.md). Make it only as its counterpart, and run `library.py repeats` before the rough film.
- **It can lead into** [You decide](worked-you-decide.md), which begins with a device that has an amber ring. A hold cuts that device off from the internet. It does not cut it
  off from the other devices of the house.
- **What is new here:** nothing that the counterpart does not have. The thin line that gets shorter for a time that runs out is from there, and the operator has not seen it yet.
- **Never:** "stops attackers from moving through your network".
