<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: Every ring has a clock

[Scenario 36](scenarios-3.md#36--every-ring-has-a-clock) taken through [the five acts](template.md), shot by shot, for 45 seconds. It can be copied into
`brand/films/every-ring-has-a-clock/film.json`.

**State: a storyboard, proposed on 2026-12-31.** There is no film project, no rough film and no approval. The operator sees the idea first.

**Status to show in the film:** "Works in QEMU. Not yet run on hardware." for the list with its times (`holds-with-time-left`). That a device can be held and let go again is proven
on hardware (`hold-a-device`).

This film has no attack. Three devices are held when it begins, and a person decided each of the three. It is about what happens to a hold afterwards.

## The idea

| Entry | Answer |
|---|---|
| `subject` | The list of everything that is held against a device, and the time each hold has left |
| `meaning` | What a security box blocks stays blocked. Months later something does not work, and nobody remembers why |
| `conflict` | Holding a device back is the right thing in the moment. Taking the hold away again is a job that nobody does |
| `takeaway` | A hold from Mission Control has an end from the first second. All of them stand on one list, each with the time that is left, and each ends by itself |
| `feeling` | Lightness. Like a parking ticket that runs out by itself |
| `idea` | Three closed rings in the field, and beside each the time it has left. All three run down together. When a time is over, its ring opens |
| `arc` | From three rings that nobody explains, to the times beside them, to the real list with the same three, to the first ring that opens with nobody there |
| `carries` | The shortest of the three times. It is the one that reaches its end |

## What the pictures stand for

| We see | It means |
|---|---|
| A closed ring around a white dot of the house | A device that a person has held for a time |
| A time beside the ring, in the code face, that runs down | How long the hold still lasts. The device counts, not the page |
| A point that leaves the held dot, reaches the lit dot, gets small and dark, and is gone | The held device does not reach the internet |
| A ring that opens when its time is over, and the point that goes on to the edge | The hold has ended by itself. Nobody had to come |
| The real page, with three rows | The same three holds, on the list of Mission Control |

## The shots

Forty-five seconds, thirty pictures a second. There is no `door`, no `floors` and no `record`.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 4 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 4 to 11 | illustration | `hold-a-device` |
| 3 | `method` | 11 to 24 | architecture | `holds-with-time-left`, `os/kernel/kernel/src/actions.rs:Kind`, `os/kernel/kernel/src/actions.rs:MAX_TTL_S` |
| 4 | `screen` | 24 to 31 | footage | `holds-with-time-left`, `console-on-the-device`, `os/mission-control/src/components/App.tsx` |
| 5 | `decision` | 31 to 38 | architecture | `hold-a-device`, `os/kernel/kernel/src/actions.rs:MIN_TTL_S` |
| 6 | `ending` | 38 to 45 | illustration | `no-account-no-cloud` |

### 1 · `night`, 0 to 4

- **shows:** The field at night, with the lit dot and its ring. White points travel through it.
- **position, camera:** High above the field, at an angle. A slow drift, which goes on to second 11.
- **sound:** `bed`. `node` at 1.4. `stream`, soft, from 2.0.
- **moves, techniques:** `grid.reveal`, `node.activate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** Three small rings are seen in the field.

### 2 · `arrival`, 4 to 11

- **shows:** The field from above. Around three dots of the house a ring is closed. The three are apart from each other, and nothing connects them. Points of other devices
  travel past them. Now and then a point leaves one of the three, reaches the lit dot, gets small and dark, and is gone.
- **light:** Unchanged. The three rings are Sunlit Clay, thinner than the ring of the lit dot. Nothing is Raspberry: the film does not say why the three are held.
- **particles:** A point leaves the first held dot at 5.6, the second at 7.4 and the third at 9.2. Each is gone 0.8 seconds later.
- **sound:** `stream`, soft. `knock`, soft, for each point that is not passed on.
- **moves, techniques:** `signal.propagate`; [`particle`](../records/techniques/particle.json).
- **becomes:** The camera comes down until the three rings fill the picture.

### 3 · `method`, 11 to 24

- **shows:** Beside each ring a time appears, in the code face: "3 min left", "45 min left", "360 min left". The three times run down together, much faster than a clock: a
  note in the corner says so. The first one is at "1 min left" when the shot ends.
- **place:** The field, seen as a plan.
- **position, camera:** Square above the three rings, at rest.
- **light:** Flat. This is a drawing, and it looks like one.
- **particles:** The three times appear at 11.6, 12.2 and 12.8. They begin to run at 14.0. In the ten seconds to 24.0 each of the three loses two minutes: the
  first at 17.0 and 21.0, and the other two with it.
- **sound:** `stream`, soft. `step`, soft, each time the first time loses a minute.
- **moves, techniques:** `typography.reveal`; [`particle`](../records/techniques/particle.json), with notes over the scene.
- **becomes:** The three times become three rows of the page.

### 4 · `screen`, 24 to 31

- **shows:** Mission Control, on its first page, at the place that lists what is in force. Three rows stand there: what is held, which device, and the time that is left.
- **place:** The real page, photographed by `film.py` with sample data.
- **position, camera:** Square in front of it. A slow push towards the three rows, which rests at 27.6.
- **sound:** `bed`.
- **moves, techniques:** [`mission-control-reveal`](../records/techniques/mission-control-reveal.json).
- **becomes:** The first row becomes the first ring.

### 5 · `decision`, 31 to 38

- **shows:** A person decided, and the clock ends it. The first ring, close by, with its time: "1 min left". The time is over. The ring opens, and it is gone. A point leaves the
  dot, passes the lit dot, and goes on to the edge of the field. The other two rings are closed, and their times run on.
- **position, camera:** Close to the first ring, at rest. From 36.0 it rises, and the other two rings come into the picture.
- **particles:** The time is over at 32.4. The ring opens from 32.6 to 33.4. The point leaves at 34.0, passes the lit dot at 34.8 and reaches the edge at 35.8.
- **sound:** `latch` at 32.6. `node` at 33.4. `step` at 35.8.
- **moves, techniques:** `signal.propagate`; [`living-dot`](../records/techniques/living-dot.json). The ring that opens is none of the nine movements: see below.
- **becomes:** The field, seen from above.

### 6 · `ending`, 38 to 45

- **shows:** The field from above, with the lit dot and its ring. Two small rings are still closed. The logo arrives at 42.0.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 41.5. Then it rests.
- **light:** From 42 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 38.6. The `stream` ends at 41.5.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `three` | 4.6 | 7.6 | Three devices are held tonight. | 2.7 s |
| `who` | 8.0 | 10.8 | A person decided each one. | 2.7 s |
| `clock` | 11.8 | 14.4 | Each has a clock. | 2.3 s |
| `day` | 16.0 | 19.6 | No hold lasts longer than a day. | 3.3 s |
| `list` | 24.6 | 28.0 | All of them are on one list. | 3.3 s |
| `out` | 31.6 | 34.4 | One runs out, and opens. | 2.7 s |
| `self` | 34.8 | 37.6 | Nobody had to remember it. | 2.7 s |
| `local` | 38.6 | 41.6 | No account. No cloud. | 2.3 s |

From 42.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration" from 4 to 24 and from 31 to 38. "Sample data" from 24 to 31. "Works in QEMU. Not yet run on hardware." from 11 to 31. "Time runs faster
here" from 14 to 24.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| Beside the three rings | 3 min left · 45 min left · 360 min left |
| Beside a point that is gone | not passed on |

## Before the rough film

- **What stands on the list.** What a person started in Mission Control, for a time: an address that is held, a device that is isolated, a name that the filter lets through,
  and the filter paused for one device (`actions.rs:Kind`). The film shows three holds. The other two kinds open something for a time. They are on the same list, and they are
  not rings.
- **From one minute to one day.** The device itself refuses a shorter or a longer time, whatever the page asks for (`actions.rs:MIN_TTL_S`, `actions.rs:MAX_TTL_S`). The filter
  is paused for an hour at most.
- **The device counts, not the page.** The times are kept in the device and run out there, also when nobody has Mission Control open.
- **A restart ends them all.** They are kept in memory. No word says that a hold outlasts a restart.
- **Not everything has a clock.** A rule that the owner made to last, such as the kind of access of a device in [Four kinds of welcome](worked-four-kinds-of-welcome.md), has no
  end and is not on this list. So the film says "No hold lasts longer than a day" about these holds, and it never says that nothing is refused for good. The scenario's last
  words, "Nothing is held and forgotten", are changed for that reason.
- **The limits that the device sets by itself** end by themselves as well. That is the film of [The door gets narrow](worked-the-door-gets-narrow.md). This one is about what a
  person decided.
- **Time runs faster in the film.** The page counts in minutes. The note "Time runs faster here" stands in the corner while the times run, so that nobody thinks a hold lasts
  seconds.
- **The words of the page.** On 2026-12-31 the page writes the kind, the device and the minutes that are left, under "Protective actions in force". It counts in minutes only, so
  six hours stand there as "360 min left", and the film writes it the same way. If the page changes, the labels change with it.
- **Held is not cut off from everything.** A held device does not reach the internet. What the kernel side said about a connection that was open before the hold stands in
  [You decide](worked-you-decide.md). This film shows no such connection.
- **A ring for a person's decision is still proposed** in [Motion](../10-motion.md#what-is-proposed). The three rings are thinner than the ring of the lit dot, so that the two
  are not taken for one another.
- **The page** is photographed with made-up devices and addresses from the ranges reserved for examples, and "Sample data" stands in the corner.
- **What is new here:** a time beside a ring that runs down, and a ring that opens. None of the nine movements opens a ring, so that picture needs a yes before it is built. The
  operator has seen a ring close, and never one that opens.
- **Never:** "blocks forever", "isolates infected devices automatically".
