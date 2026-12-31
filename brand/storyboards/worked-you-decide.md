<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: You decide

[Scenario 13](scenarios.md#13--you-decide) taken through [the five acts](template.md), shot by shot, for 45 seconds. It can be copied into `brand/films/you-decide/film.json`.

**State: a storyboard, proposed on 2026-12-30.** There is no film project, no rough film and no approval. The operator sees the idea first.

**This film waits for one yes.** A ring for a person's decision is still proposed in [Motion](../10-motion.md#what-is-proposed). Without that yes, shots 3 and 4 have no picture.

It is made to follow [The clock in the dark](worked-the-clock-in-the-dark.md): it begins where that film ends.

## The idea

| Entry | Answer |
|---|---|
| `subject` | How the owner cuts one device off the internet for a limited time, and ends that at once |
| `meaning` | People fear two things about a security device: that it decides over their heads, and that they must be experts to use it |
| `conflict` | The device has seen something and stopped nothing. So the thing goes on. Somebody has to decide, and it should be the person who lives there |
| `takeaway` | The device shows what it saw. One press holds that device for an hour. The hold ends by itself, or at once when the owner says so |
| `feeling` | The quiet of being asked, the small weight of a decision, and the lightness of being able to take it back |
| `idea` | The same ring as before, closed by a person this time. It has a clock beside it, and it opens by itself |
| `arc` | From a house where one device has been noticed, to the real page with one button, back to the house where a second ring closes, counts down and opens |
| `carries` | The ring. First the amber one of the device, which only marks. Then the one of the person, which holds |

## What the pictures stand for

| We see | It means |
|---|---|
| A white dot with an amber ring | A device that HookProbe OS has noticed. Nothing is stopped |
| The pointer on a button | The owner decides |
| A second ring around the same dot | The hold that the owner set. The points of that device to the outside stop at it |
| A time beside the ring | How long the hold still lasts |
| The second ring opens | The hold has ended. The amber ring stays: the alert is still there |

## The shots

Forty-five seconds, thirty pictures a second. There is no `night`, no `device` and no `floors`: the film begins in the middle of a story that another film told.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `arrival` | 0 to 8 | illustration | `observe-by-default` |
| 2 | `screen` | 8 to 20 | footage | `hold-a-device`, `console-on-the-device`, `os/mission-control/src/store/actions.ts:promptAndRun` |
| 3 | `method` | 20 to 31 | architecture | `hold-a-device`, `os/kernel/kernel/src/actions.rs:MAX_TTL_S` |
| 4 | `decision` | 31 to 38 | architecture | `hold-a-device` |
| 5 | `ending` | 38 to 45 | illustration | `no-account-no-cloud` |

### 1 · `arrival`, 0 to 8

- **shows:** The field at night, with the lit dot and its ring. One white dot of the house has an amber ring and a small name. Every few seconds a white point leaves it along its row and
  is gone at the edge. The ring does not stop it.
- **position, camera:** Close on the dot with the amber ring. A slow drift around it.
- **particles:** One point at 2.0, at 4.5 and at 7.0.
- **sound:** `bed`. A soft `step` for each point, always the same note.
- **moves, techniques:** `signal.propagate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** The amber ring is the mark of an alert on the real page.

### 2 · `screen`, 8 to 20

- **shows:** The alert in Mission Control, opened: the rule, the device and the traffic behind it. Under it stands the button that holds the source for an hour. The pointer comes to
  the button, rests on it for a moment, and presses it at 16.0. The page says that the hold is in force.
- **place:** The real page, photographed by `film.py` with sample data.
- **position, camera:** Square in front of it. From 12.0 a slow push towards the button, which rests at 15.0.
- **sound:** `bed`. A small tick at 16.0 for the press.
- **moves, techniques:** [`mission-control-reveal`](../records/techniques/mission-control-reveal.json).
- **becomes:** The button is the dot of the device in the field.

### 3 · `method`, 20 to 31

- **shows:** Back in the field. A second ring closes around the same dot, outside the amber one. Beside it stands a time, in the code face: one hour, and it counts down. At 24.0 a white
  point leaves the dot as before, reaches the second ring and stops there. At 28.0 another one does the same.
- **position, camera:** Close on the dot, at rest.
- **light:** Unchanged. The dot does not get darker: it is held, not punished.
- **particles:** The points at 24.0 and at 28.0. The time runs fast, and a label says so.
- **sound:** `latch` from 20.4, its click at 21.1. Where the `step` of a leaving point used to be, there is a soft `knock` now.
- **moves, techniques:** `detection.confirm`, for the ring of a person, which is proposed.
- **becomes:** The pointer of the page appears beside the time.

### 4 · `decision`, 31 to 38

- **shows:** The time stands at 41 minutes. The owner ends the hold: the second ring opens at once, and the time is gone. The amber ring stays. At 36.0 a white point leaves the dot and
  travels to the edge, as at the beginning.
- **position, camera:** At rest. At 36.5 it begins to rise.
- **sound:** `latch`, backwards, at 32.6. `step` at 36.0.
- **moves, techniques:** `detection.confirm`, played backwards.
- **becomes:** The field, seen from above.

### 5 · `ending`, 38 to 45

- **shows:** The field from above, with the lit dot and its ring. One white dot has an amber ring. The logo arrives at 42.0.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 41.5. Then it rests.
- **light:** From 42 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 38.6.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `saw` | 0.6 | 4.4 | It saw. It did not decide for you. | 3.7 s |
| `on` | 5.2 | 7.6 | The calls go on. | 2.3 s |
| `turn` | 9.0 | 12.0 | Now it is your turn. | 2.7 s |
| `hour` | 12.8 | 15.6 | Hold it for an hour? | 2.7 s |
| `press` | 16.4 | 19.0 | One press. | 1.7 s |
| `cut` | 21.4 | 24.8 | Cut off the internet. For now. | 3.0 s |
| `ends` | 25.6 | 29.6 | It ends by itself in an hour. | 3.3 s |
| `letgo` | 32.0 | 35.4 | Or you let go. At once. | 3.0 s |
| `local` | 38.6 | 41.6 | No account. No cloud. | 2.3 s |

From 42.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration" from 0 to 8 and from 20 to 38. "Real screen, sample data" from 8 to 20.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| Beside the amber ring | the device's name |
| Beside the second ring | held by you |
| The time | 59:59 |
| Under the time | time runs fast here |

## Before the rough film

- **The words of the button** are read from the real page before the film is made. On 2026-12-30 the button on the page for investigating says "Hold source 1 h". The film shows
  the page, so it shows whatever stands there.
- **The limits.** A hold lasts between one minute and 24 hours (`actions.rs:MIN_TTL_S`, `actions.rs:MAX_TTL_S`). The page offers one hour.
- **A restart ends every hold.** Holds are kept in memory only, so the device can never lock somebody out for good. The film does not show a restart, and must not say that a
  hold survives one.
- **The owner cannot lock themselves out.** The address from which Mission Control is used is never held (`actions.rs:on_mgmt_path`). The film holds another device.
- **Inside the house, nothing is held.** A hold stops what goes between that address and the outside. What goes between two devices of the house goes on. The kernel side read
  this in the code on 2026-12-30 and did not try it on a device. So the storyboard is right to show only points that go to the outside, and a film never says that a held device
  is cut off from the others.
- **A connection that was open before the hold.** What the held device sends is stopped at once. What comes to it from outside on that connection still arrives, until the
  connection ends. The kernel side found this on 2026-12-31 and has written the repair, which is not on `main` yet. Until it is, the film shows only points that leave the held
  device, and no word says "in both directions".
- **The amber ring stays** after the hold has ended. A hold does not clear an alert, and the film must not look as if the problem were solved.
- **No reason is given for letting go.** The owner may have found out what the device does. The film leaves it open on purpose.
- **What is new here:** a ring for a person's decision, drawn outside the amber one. It is proposed, and this film waits for it.
- **Never:** "isolates infected devices automatically", "blocks forever".
