<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: Short of breath

[Scenario 35](scenarios-3.md#35--short-of-breath) taken through [the five acts](template.md), shot by shot, for 45 seconds. It can be copied into
`brand/films/short-of-breath/film.json`.

**State: a storyboard, proposed on 2026-12-31.** There is no film project, no rough film and no approval. The operator sees the idea first.

**On hold since 2027-01-01:** no claim covers a device under load. `new-connections-limited-in-a-flood` speaks of a flood only. No film is made of this before a claim covers it.

It is the sister of [The door gets narrow](worked-the-door-gets-narrow.md). There the limit follows what one source does. Here it follows how the device itself is.

## The idea

| Entry | Answer |
|---|---|
| `subject` | What HookProbe OS does when the device itself runs short of processor time |
| `meaning` | A small box has limits. What it does at its limit says more about it than what it does on an easy evening |
| `conflict` | A box that is overloaded usually fails for everybody at once, or drops whatever comes next. The one who causes the load is then served as well, or as badly, as all the others |
| `takeaway` | It slows only the one source that sends most at that moment, and only while its own tasks have to wait. When the load falls, it lets go by itself |
| `feeling` | Pressure, then the relief of something fair, then breath |
| `idea` | The sources stand as columns of dots. One towers over the rest, and the door gets narrow for that one only |
| `arc` | From a full evening in the house, to the sources side by side with what each of them sends, to a ring before the highest one that opens again by itself |
| `carries` | The load. It is a short measure beside the lit dot, which climbs past its mark and falls back under it |

## What the pictures stand for

| We see | It means |
|---|---|
| Many white points that go to the lit dot | The traffic of a full evening, from many sources |
| A short measure beside the lit dot, with a mark | How much work waits for the processor inside the device |
| A column of small dots beside a source | How much that source has sent in the last ten seconds |
| A mark across the columns | Below this, nobody is slowed, however busy the device is |
| A ring that grows in front of one source, and its points stay at it | That source is limited, for now |
| The ring opens by itself | The load has fallen. Nobody had to come |

## The shots

Forty-five seconds, thirty pictures a second. There is no `device`, no `door` of the port and no `floors`. Nothing is detected here: a limit is set, and it ends.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 4 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 4 to 12 | illustration | `router-and-access-point` |
| 3 | `method` | 12 to 26 | architecture | `os/kernel/kernel/src/ratelimit.rs:PSI_SHED_PCT`, `os/kernel/kernel/src/ratelimit.rs:SHED_TOPTALKER_MIN_FLOWS` |
| 4 | `decision` | 26 to 38 | architecture | `os/kernel/kernel/src/rules.rs:resource_shed_verdict` |
| 5 | `ending` | 38 to 45 | illustration | `no-account-no-cloud` |

### 1 · `night`, 0 to 4

- **shows:** The field at night, with the lit dot and its ring. Points are already on their way to it from several sides.
- **position, camera:** Low and close above the field, near the lit dot. A slow drift, which goes on to second 12.
- **sound:** `bed`. `node` at 1.4. `stream` from 2.0.
- **moves, techniques:** `grid.reveal`, `node.activate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** The stream gets fuller.

### 2 · `arrival`, 4 to 12

- **shows:** A full evening. White points come to the lit dot from many dots and leave it again, each on its own way. Beside the lit dot stands a short measure, a few small
  dots high, with a mark above them. It gains a dot, and another. From one side the points come closer together than from all the others.
- **light:** Unchanged. No point has another colour.
- **particles:** Points from six sources. From 8.0 one of them sends five times as many as each of the others.
- **sound:** `stream`, full, and fuller from 8.0.
- **moves, techniques:** `signal.propagate`; [`signal-journey`](../records/techniques/signal-journey.json).
- **becomes:** The camera rises until the house is seen as a plan.

### 3 · `method`, 12 to 26

- **shows:** The house as a plan, with the lit dot in the middle and its measure beside it. Beside each of the six sources a column stands. Five are short and end under a thin
  mark that lies across all of them. One is several times as high as the mark. The measure beside the lit dot goes on climbing, and at 22.0 it passes its own mark.
- **place:** The field, seen as a plan. No dot leaves its place.
- **position, camera:** Square above the field, at rest.
- **light:** Flat. This is a drawing, and it looks like one.
- **particles:** The columns appear from 13.0, one after the other, the high one last, at 16.5. The measure gains a small dot at 14.0, 17.0, 19.5 and 22.0.
- **sound:** `stream`, full. A low `step` at 22.0.
- **moves, techniques:** `typography.reveal`; [`particle`](../records/techniques/particle.json), with notes over the scene.
- **becomes:** A ring begins to grow in front of the source with the high column.

### 4 · `decision`, 26 to 38

- **shows:** A ring grows in front of the source with the high column, and its points stay at the ring. The points of the five others pass beside it as before, at the same
  pace. The high column gets lower. The measure beside the lit dot loses a dot, and another, and falls under its mark. The ring opens by itself, and the points of that source go
  through again.
- **position, camera:** At rest until 35.5. Then it sinks a little, and the field has depth again.
- **particles:** The ring from 26.4. The measure loses a small dot at 30.0, 32.0 and 34.0, and is under its mark from 34.0. The ring opens from 34.2 and is gone at 35.4.
- **sound:** `knock`, low, at 26.6 and 28.0. `latch`, backwards and soft, at 34.2.
- **moves, techniques:** [`particle`](../records/techniques/particle.json), as in [Follow the Dot](../films/follow-the-dot/README.md), scene `hundred`.
- **becomes:** The field, seen from above.

### 5 · `ending`, 38 to 45

- **shows:** The field from above, with the lit dot and its ring. No other ring is left. Points travel from all sides. The logo arrives at 42.0.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 41.5. Then it rests.
- **light:** From 42 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 38.6. The `stream` ends at 41.5.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `busy` | 4.6 | 7.8 | Tonight the device itself is busy. | 3.0 s |
| `all` | 12.6 | 16.4 | It does not shut the door for all. | 3.7 s |
| `who` | 17.4 | 20.6 | It looks who sends the most. | 3.0 s |
| `far` | 22.2 | 25.6 | One sends far more than the rest. | 3.3 s |
| `slow` | 26.8 | 29.8 | Only that one is slowed. | 2.7 s |
| `rest` | 30.4 | 33.4 | Everyone else passes as before. | 2.7 s |
| `breath` | 34.4 | 37.8 | It can breathe again, and lets go. | 3.3 s |
| `local` | 38.6 | 41.6 | No account. No cloud. | 2.3 s |

From 42.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration" from 4 to 38. The status mark follows from the claim, when there is one.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| Beside the lit dot | work that waits |
| Above the columns | sent in ten seconds |
| Beside the ring | slowed, for now |

## Before the rough film

- **The reason is the load of the device.** It is taken from how much work waits for the processor, and the mark is `ratelimit.rs:PSI_SHED_PCT`. It is not a share of the
  processor in use, so a film never writes "40 % CPU". The measure in the picture has a mark and no number.
- **Who is slowed.** The source that has sent most in the last ten seconds, and only if that is a hundred frames or more (`ratelimit.rs:SHED_TOPTALKER_MIN_FLOWS`). When many
  small sources fill the evening together, nobody is slowed. The scenario said that connections are counted; the code counts what is sent, and the scenario is corrected.
- **The busiest, not the guilty.** The code does not ask who that source is. It can be a device of the house that plays a film. So no point is Raspberry, and no word calls that source an attacker.
- **Never the owner.** The address from which Mission Control is used is not slowed (`rules.rs:shed_verdict`).
- **It ends by itself.** The question is asked again for every frame, and the answer changes the moment the load falls (`rules.rs:resource_shed_verdict`). The ring in the film
  opens without a hand.
- **What is held back is not kept.** A frame that is not passed on is gone, and its sender sends again. The points that stay at the ring are the lexicon's picture for a limit,
  and the project says so.
- **The rule has a second reason,** a table of connections that is nearly full (the kernel side, 2026-12-31). The film shows the load only, and does not show the table as the reason.
- **Read rightly.** The kernel side confirmed on 2026-12-31 that every frame of a source counts for ten seconds, that only the one source with the most frames can be slowed, and
  that the load is the number of tasks that wait.
- **What was proven.** In QEMU, with a load that the test sets itself. How the measure behaves under real load on hardware is not measured yet. The mark in the corner says so,
  and the film never says "on your network".
- **It is a pair with** [The door gets narrow](worked-the-door-gets-narrow.md). Run `library.py repeats` before the rough film.
- **What is new here:** nothing that [Fifty megabytes in a minute](worked-fifty-megabytes-in-a-minute.md) does not have: a column of small dots with a mark, for an amount that
  is measured. The operator has not seen it yet.
- **Never:** "DDoS protection", "stops every flood".
