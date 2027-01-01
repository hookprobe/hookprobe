<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: The patient one

[Scenario 39](scenarios-3.md#39--the-patient-one) taken through [the five acts](template.md), shot by shot, for 45 seconds. It can be copied into
`brand/films/the-patient-one/film.json`.

**State: a storyboard, proposed on 2026-12-31.** There is no film project, no rough film and no approval. The operator sees the idea first.

The claim is `slow-scan-detection`, and it is tested in QEMU. So "Works in QEMU. Not yet run on hardware." stands in the corner for as long as the count is in the picture.

It belongs beside [The busy guest](worked-the-busy-guest.md). There a device is fast, every door answers, and the number stays at zero. Here a device is slow, nobody answers, and
the number climbs all the same.

## The idea

| Entry | Answer |
|---|---|
| `subject` | How HookProbe OS notices a device of the house that tries one internet address after another, slowly, and never gets an answer |
| `meaning` | A device that was taken over does not have to be loud. It can look for others one at a time, all evening, and nobody in the house would notice |
| `conflict` | The audience thinks an alarm hears only what is fast. One knock every twelve seconds is slower than anything a person would call an attack |
| `takeaway` | The device counts for ten minutes, and it counts only what was not answered. Thirty-two such addresses are written down. Nothing is stopped |
| `feeling` | Calm, then a slow unease as the number climbs, then relief that somebody was counting |
| `idea` | A number beside one dot of the house. It goes up by one with every point that leaves, and down by one with every answer |
| `arc` | From a calm house where one point leaves now and then, to a clock and a number beside one dot, to a ring around that dot |
| `carries` | The number. It is not there in the calm house, it stands at 1 when the count begins, and it stands at 32 when the ring closes |

## What the pictures stand for

| We see | It means |
|---|---|
| A white dot of the house | A device at home. The film does not say which one |
| A grey dot far away, at the edge of the field | An address on the internet |
| A white point that leaves the house dot for a far dot | The device begins a connection to that address |
| A far dot that stays grey | Nobody answered there |
| A far dot that turns white, and a point that comes back | That address answered |
| A number, "no answer" | The addresses this device tried on one port and that did not answer, counted by HookProbe OS |
| A clock that runs to 10:00 | The ten minutes in which the count is kept |
| An amber ring around the dot of the house | The device has noticed it, and written down which device it was |

## The shots

Forty-five seconds, thirty pictures a second. There is no `device`, no `door` and no `floors`: the film stays above the field, and then close to one dot.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 4 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 4 to 12 | illustration | `router-and-access-point` |
| 3 | `method` | 12 to 31 | architecture | `slow-scan-detection`, `os/kernel/kernel/src/ratelimit.rs:slow_syn_at`, `os/kernel/kernel/src/ratelimit.rs:sweep_answer` |
| 4 | `decision` | 31 to 38 | architecture | `slow-scan-detection`, `os/kernel/kernel/src/rules.rs:slow_sweep_observe` |
| 5 | `ending` | 38 to 45 | illustration | `no-account-no-cloud` |

### 1 · `night`, 0 to 4

- **shows:** The field at night, with the lit dot and its ring. Five white dots of the house are calm. At the edge of the field lie grey dots, far apart.
- **position, camera:** High above the field. A slow drift towards the house, which goes on to second 12.
- **sound:** `bed`. `node` at 1.4.
- **moves, techniques:** `grid.reveal`, `node.activate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** One white dot of the house sends a single point.

### 2 · `arrival`, 4 to 12

- **shows:** One white dot of the house sends a single point. It passes the lit dot and travels out to a grey dot at the edge. It arrives, and nothing comes back. The house stays
  calm. Later the same dot sends one more point, to another grey dot. Again nothing comes back. Nothing in the picture says that something is wrong.
- **light:** Unchanged. Every point is white, and no dot changes its colour.
- **particles:** The first point leaves at 5.0 and arrives at 7.0. The second leaves at 8.6 and arrives at 10.6.
- **sound:** `bed`. `step`, soft, at 5.0 and at 8.6. Nothing when a point arrives.
- **moves, techniques:** `signal.propagate`; [`signal-journey`](../records/techniques/signal-journey.json).
- **becomes:** The camera has come close to the dot that sends.

### 3 · `method`, 12 to 31

- **shows:** Close on the dot that sends. Beside it stand a clock, at 0:00, and under it a number with the label "no answer", at 0. A point leaves, and the number goes to 1. With
  each point the clock moves on twelve seconds and the number goes up by one. Each point goes to a different far dot, and those dots stay grey. The fifth far dot turns white, and a
  point comes back from it: the number goes from 5 back to 4. Then the film takes the points faster, at an even pace. The far dots stay grey, one after the other, and the number
  climbs to 31. The clock stands at 6:12.
- **place:** The field, close to one dot. The far dots are small and at the edge of the picture.
- **position, camera:** Square above the dot by 12.6, then at rest.
- **light:** Flat. This is a drawing, and it looks like one.
- **particles:** Points leave at 13.0, 14.0, 15.0, 16.0 and 17.0. The fifth far dot turns white at 17.8, and its point is back at 18.6. Twenty-seven more points leave from 19.4 to
  29.8, one every 0.4 seconds.
- **sound:** `step`, soft, for each point that leaves. One `step`, a little higher, at 18.6 for the answer. No `run`: that sound gets faster and faster, and this device does not.
- **moves, techniques:** `signal.propagate`, `typography.reveal`; [`particle`](../records/techniques/particle.json), notes over the scene.
- **becomes:** The thirty-third point leaves.

### 4 · `decision`, 31 to 38

- **shows:** The thirty-third point leaves. The number goes to 32 and the clock to 6:24, well inside the ten minutes. An amber ring closes around the dot of the house. A note
  stands beside the ring: "seen", and under it the place for the name of the device. Then the next point leaves as the others did, and travels out. Nothing is stopped.
- **position, camera:** At rest until 34.6. Then it begins to pull back.
- **particles:** The thirty-third point leaves at 31.0. The ring closes from 31.0 and is closed at 31.6. The note from 31.8. One more point leaves at 35.2.
- **sound:** `latch` at 31.6. `node` at 31.8. `step`, soft, at 35.2.
- **moves, techniques:** `detection.confirm`; notes over the scene.
- **becomes:** The field, seen from above, with one ring in the house.

### 5 · `ending`, 38 to 45

- **shows:** The field from above, with the lit dot and its ring, and the amber ring around one dot of the house. The logo arrives at 42.0.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 41.5. Then it rests.
- **light:** From 42 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 38.6.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `quiet` | 4.6 | 8.0 | A quiet evening. One device knocks somewhere. | 3.3 s |
| `again` | 8.6 | 11.4 | Twelve seconds later, somewhere else. | 2.7 s |
| `count` | 12.8 | 15.6 | The device counts each knock. | 2.7 s |
| `back` | 18.8 | 21.8 | An answer takes one off again. | 3.0 s |
| `slow` | 22.4 | 26.4 | Five a minute. Far too slow to stand out. | 4.0 s |
| `window` | 27.0 | 30.0 | The count runs for ten minutes. | 3.0 s |
| `seen` | 31.8 | 34.5 | Thirty-two without an answer. Seen. | 2.7 s |
| `goes` | 34.6 | 38.0 | Nothing is stopped. It is written down. | 3.3 s |
| `local` | 38.6 | 41.6 | No account. No cloud. | 2.3 s |

From 42.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration" from 4 to 38. "Works in QEMU. Not yet run on hardware." from 12 to 38. "Time runs faster here" from 12 to 38.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| Under the number | no answer |
| Beside the clock | of 10:00 |
| The note | seen |

## Before the rough film

- **The numbers.** Thirty-two different addresses on one port, within 600 seconds, none of which answered (`ratelimit.rs:SLOW_DISTINCT`, `ratelimit.rs:SLOW_WINDOW_SECS`). Read
  them again before the film is made: if the code has other numbers, the code is right.
- **One every twelve seconds** is the pace of the test that proves the rule (`[P-slowsweep]` in `os/kernel/validate.sh`). It is an example. A device that is faster or slower is
  counted in the same way, as long as it gets to thirty-two inside the ten minutes.
- **Why 6:24.** One address answers, so the thirty-third point is the thirty-second without an answer. Thirty-two steps of twelve seconds are 384 seconds.
- **Counted when it leaves, taken off when it is answered.** That is what the code does, and so the number goes up as a point leaves and not when the silence is sure. The film
  shows one answer, so that the audience sees the number go down.
- **Time runs faster.** Six and a half minutes pass in nineteen seconds. The mark in the corner says so, and the clock in the picture shows the real time.
- **Too slow for the quick count.** A second count needs sixty-four such addresses within one minute (`ratelimit.rs:SWEEP_DISTINCT`). Five a minute never get there. The film says
  it in one headline and draws no second number.
- **An event, and nothing else.** No limit and no hold can follow from this rule, however often it is raised (`rules.rs:slow_sweep_observe`). So the ring closes around the dot and
  no point stops. After the event the same device is not reported again for at least five minutes.
- **A device of the house, and addresses on the internet.** A point that goes to another device at home is not counted here, and neither is somebody outside who tries the house.
  The count is of connections that a device tries to open (TCP) to addresses of the old kind (IPv4) only, and there is no count for IPv6 (the kernel side, 2026-12-31): draw no
  long address, and say "internet addresses", as the claim does.
- **Why a device does this** is not in the code. The film names no purpose and no kind of device, and the dot has no label.
- **It can miss one, and it can be late.** The count has 256 places for all devices and ports together, and a place that is in use can make a newcomer wait. Two addresses can
  also fall on the same mark, so the event may come a few addresses after the thirty-second: the test allows up to four. The film never says that nothing goes unseen.
- **No Raspberry.** Nothing in the picture is shown as hostile. The points are white to the end.
- **The page.** The event's own words are "Contacted many addresses on one port without an answer (slow)" (`rulecat.rs`). I did not look at a page that shows it, so the film has
  no `screen`.
- **What is new here:** nothing. A number beside a dot, a clock in the code face and a far dot that turns white are in earlier storyboards.
- **Never:** "no scan goes unseen", "stops slow scans".
