<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: One door, twenty keys

[Scenario 6](scenarios.md#6--one-door-twenty-keys) taken through [the five acts](template.md), shot by shot, for 45 seconds. It can be copied into
`brand/films/one-door-twenty-keys/film.json`.

**State: a storyboard, proposed on 2026-12-30.** There is no film project, no rough film and no approval. The operator sees the idea first.

The claim is `brute-force-detection`. The device observes here, and blocks nothing.

It is the counterpart of [Follow the Dot](../films/follow-the-dot/README.md). There: a hundred doors, one try each. Here: one door, and the tries are counted in front of it.

## The idea

| Entry | Answer |
|---|---|
| `subject` | How HookProbe OS notices that one device tries the same sign-in door again and again |
| `meaning` | A password is guessed by trying. Whoever guesses does it fast, at one door, and each single try looks like an honest visit |
| `conflict` | The device cannot read a password, and cannot tell a wrong one from a right one. A connection to a sign-in door is closed to it |
| `takeaway` | It does not need the password. It counts the tries at one door. Twenty within a minute, at a door that answered, are written down with the name of the device that tried |
| `feeling` | Unease at something that repeats, then the plain comfort of a number, then calm: it is noted, and the decision stays with a person |
| `idea` | One door, seen from the front. Each try leaves a small dot before it, and the row grows faster than the minute runs out |
| `arc` | From a house where one device goes to the same place over and over, to the door seen from the front, and back to the house, where that device has a ring and a name |
| `carries` | The try. It is a point that goes out and comes back, then a small dot in a row, then a number |

## What the pictures stand for

| We see | It means |
|---|---|
| A point that goes to one dot at the edge and comes back | One new connection to a service where people sign in |
| A small light in the door | The service answered. It exists |
| A small dot in a row before the door | One try that was counted |
| A thin line that gets shorter | The minute in which the tries are counted |
| The amber ring and a name | The device has noticed it and says which device tried. Nothing was stopped |

## The shots

Forty-five seconds, thirty pictures a second. There is no `device`, no `door` of the port and no `floors`: this is counted by an observer after the floors, and it never stops a frame.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 4 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 4 to 12 | illustration | `router-and-access-point` |
| 3 | `method` | 12 to 30 | architecture | `brute-force-detection`, `os/kernel/kernel/src/behavioral.rs:BRUTE_THRESHOLD`, `os/kernel/kernel/src/behavioral.rs:brute_attempt_at` |
| 4 | `decision` | 30 to 38 | architecture | `observe-by-default`, `device-names` |
| 5 | `ending` | 38 to 45 | illustration | `no-account-no-cloud` |

### 1 · `night`, 0 to 4

- **shows:** The field at night, with the lit dot and its ring. The white dots of the house are calm.
- **position, camera:** Low and close above the field. A slow drift, which goes on to second 12.
- **sound:** `bed`. `node` at 1.4.
- **moves, techniques:** `grid.reveal`, `node.activate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** One white dot on the left gets bright.

### 2 · `arrival`, 4 to 12

- **shows:** One device of the house sends a point along its row, past the lit dot, to one dot at the edge of the field. The point touches that dot and comes back. It goes again,
  to the same dot, and comes back. And again, each time a little sooner than before.
- **position, camera:** The drift goes on, and turns towards the dot at the edge.
- **particles:** The point leaves at 5.0, 7.2, 9.0, 10.4 and 11.4.
- **sound:** A dry `step` out and a softer one back, for each point. The pace gets faster.
- **moves, techniques:** `signal.propagate`; [`signal-journey`](../records/techniques/signal-journey.json).
- **becomes:** The dot at the edge grows and becomes a door, seen from the front.

### 3 · `method`, 12 to 30

- **shows:** One door, seen from the front, as a plan. Points come to it from the left, one after the other. Each one leaves a small dot in a row before the door, and a number above
  the row counts them. At 14.0 a small light goes on in the door, once: it answered. Under the row lies a thin line that gets shorter from the right. The row reaches twenty when a
  sixth of the line is still there.
- **place:** Plain ground, seen as a plan.
- **position, camera:** Square to the door, at rest.
- **light:** Flat. This is a drawing, and it looks like one.
- **particles:** The first point at 13.0, then one every 0.7 seconds. The twentieth lands at 26.3. The line began at 13.0 and would end at 29.0.
- **sound:** A tick for each try, always the same note. One soft higher note at 14.0, for the answer.
- **moves, techniques:** `typography.reveal`; [`particle`](../records/techniques/particle.json), with notes over the scene.
- **becomes:** A ring begins to close around the row of twenty.

### 4 · `decision`, 30 to 38

- **shows:** An amber ring closes around the row of twenty. Then the door gets small again and is the dot at the edge of the field. The ring has gone with the row to where it came
  from: it lies around the device of the house that tried, and a small name stands beside it. At 36.0 one more point leaves that device for the edge, and comes back.
- **position, camera:** At rest until 32.5. Then it rises, and the field comes back.
- **sound:** `latch` from 30.2, its click at 30.9. `node` at 33.0. A `step` at 36.0.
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
| `tries` | 4.6 | 8.0 | One of your devices tries a door. | 3.3 s |
| `again` | 9.0 | 11.6 | And again. | 1.7 s |
| `blind` | 12.6 | 16.2 | It cannot see the password. | 2.7 s |
| `count` | 17.0 | 20.2 | It can count the tries. | 2.7 s |
| `real` | 21.0 | 24.6 | The door answered. So it is real. | 3.3 s |
| `twenty` | 26.4 | 29.6 | Twenty in under a minute. | 2.7 s |
| `seen` | 30.6 | 34.2 | Seen, and written down with a name. | 3.3 s |
| `yours` | 34.8 | 37.6 | It stopped nothing. You decide. | 2.7 s |
| `local` | 38.6 | 41.6 | No account. No cloud. | 2.3 s |

From 42.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration" from 4 to 38.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| Above the row | the count |
| In the door | it answered |
| Under the line | one minute |
| Beside the ring | the device's name |

## Before the rough film

- **It counts connections, not passwords.** A try is a new connection to a service where people sign in (`behavioral.rs:brute_attempt_at`). The device does not know whether a
  password was wrong, and the film must not show a wrong password, a lock or a list of words.
- **Twenty within sixty seconds,** from one device, to one service on one other device (`behavioral.rs:BRUTE_THRESHOLD`). The film's line stands for that minute and runs about four
  times as fast.
- **Only at a door that answered.** If the service never answers, nothing is written down: knocking at a wall is not a sign-in. The small light at 14.0 is that answer.
- **Only at doors where people sign in.** The list of ports is in `behavioral.rs:BRUTE_PORTS`: remote access, mail, shared files and databases. A film names none of them.
- **One burst is one alert.** After it, the same device at the same door is not reported again for ten minutes. The point at 36.0 leaves no second ring.
- **A slow guesser is counted too:** thirty tries within thirty minutes (`behavioral.rs:BRUTE_SLOW_THRESHOLD`). The film does not show it.
- **Who tries.** On hardware it was proven with a device of the house that tried a door outside it. The film shows that. A door in the house that is tried from the internet is not
  in the proof, so it is not in the film.
- **The address from which the owner uses Mission Control is not counted.** The film shows another device.
- **It can be honest.** A program that fetches mail very often may open twenty connections in a minute. The last headline leaves the decision to a person for that reason.
- **It resembles Follow the Dot.** Make it only as its counterpart, and run `library.py repeats` before the rough film.
- **It can lead into** [You decide](worked-you-decide.md), which begins with a device that has an amber ring.
- **What is new here:** a thin line that gets shorter for a time that runs out, and a small light in a door for an answer. They use white only. The operator has not seen them yet.
- **Never:** "stops every brute-force attack", "protects weak passwords".
