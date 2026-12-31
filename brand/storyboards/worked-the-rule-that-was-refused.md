<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: The rule that was refused

[Scenario 29](scenarios-3.md#29--the-rule-that-was-refused) taken through [the five acts](template.md), shot by shot, for 45 seconds. It can be copied into
`brand/films/the-rule-that-was-refused/film.json`.

**State: a storyboard, proposed on 2026-12-31.** There is no film project, no rough film and no approval. The operator sees the idea first.

It is the sister of [A new question arrives](worked-a-new-question-arrives.md), and it uses the same pictures: a flat pack, rows, and a floor that slides in. There all five rules
pass. Here one does not. Make one of the two, or a pair.

## The idea

| Entry | Answer |
|---|---|
| `subject` | The check that every new rule must pass before the device runs it |
| `meaning` | A rule runs inside the device, on every packet. A rule with a mistake in it could read what it should not, or never come to an end |
| `conflict` | A signature says who wrote a rule. It does not say that the rule is safe. Most people take the one for the other |
| `takeaway` | The device asks two questions. Who signed the pack, and then, for each rule by itself, whether it is safe to run. A rule that fails stays out, and the others go in |
| `feeling` | Care. The calm of somebody who reads a paper before signing it |
| `idea` | A rule is a row of dots with a beginning and an end. A small point follows every way through it. In one row a way leads out over the end |
| `arc` | From a pack with a good signature, to five rows that are followed one by one, to one row that gets dark, to four rows that become a floor under the others |
| `carries` | The small point that follows the ways. It walks five rows, and it cannot finish the fourth |

## What the pictures stand for

| We see | It means |
|---|---|
| A flat pack that travels to the lit dot, with "Signed?" and "Yes." beside it | A pack of rules, signed by the owner and checked before it is read |
| The pack opens into five rows of dots | Five rules. Each is checked by itself |
| A row with a fork in it | A rule that can go one way or another, depending on the packet |
| A small white point that follows every way of a row to its end | The device follows every way that the rule can take, before the rule ever runs |
| A row that gets brighter | That rule can only read the packet, and it always comes to an end |
| A way that leads out over the end of its row, and the point that stops there | A step of the rule leads outside the rule. The device cannot show that it is safe |
| The row that gets dark and stays beside the floors | That rule is left out, and counted |
| Four rows that become a floor under the others | The four that passed are asked of every packet from now on |

## The shots

Forty-five seconds, thirty pictures a second. There is no `door`, no ring and no `record`: nothing is detected in this film.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 4 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 4 to 11 | illustration | `signed-rule-packs`, `os/kernel/kernel/src/rulepack.rs:load` |
| 3 | `method` | 11 to 31 | architecture | `rules-in-standard-bpf`, `signed-rule-packs`, `os/kernel/kernel/src/bpf.rs:verify_prevail`, `os/kernel/kernel/src/rulepack.rs:load_body` |
| 4 | `decision` | 31 to 38 | architecture | `signed-rule-packs`, `os/kernel/kernel/src/rulepack.rs:verdict` |
| 5 | `ending` | 38 to 45 | illustration | `signed-start` |

### 1 · `night`, 0 to 4

- **shows:** The field at night, with the lit dot and its ring. A few white points travel through it.
- **position, camera:** Low and close above the field, near the lit dot. A slow drift, which goes on to second 11.
- **sound:** `bed`. `node` at 1.4. `stream`, soft, from 2.0.
- **moves, techniques:** `grid.reveal`, `node.activate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** One dot of the house brightens a little.

### 2 · `arrival`, 4 to 11

- **shows:** A flat pack, closed, as wide as three dots, travels along a row from a dot of the house to the lit dot. It stops in front of it. A question appears beside it:
  "Signed?" Its answer follows: "Yes."
- **light:** Unchanged. The pack is white, as the points are. Nothing here is Raspberry, and nothing is amber.
- **particles:** The pack leaves its dot at 4.6 and stands in front of the lit dot at 7.6. "Signed?" at 8.0, "Yes." at 9.4. White points pass the pack on both sides all the time.
- **sound:** `stream`, soft. `knock`, soft, at 7.6. `step`, low, at 9.4.
- **moves, techniques:** `signal.propagate`, `typography.reveal`; [`signal-journey`](../records/techniques/signal-journey.json).
- **becomes:** The camera goes past the pack into the lit dot.

### 3 · `method`, 11 to 31

- **shows:** Inside: three floors of dots, one under the other, and the white stream that falls through them at an even pace. The pack stands to the left of the floors. It opens
  into five rows, one under the other. Each row has a beginning on the left and an end on the right, and some have a fork in the middle. A second question appears: "Safe to
  run?" Then one row after the other is followed.
  **Rows one, two and three.** A small white point starts at the beginning, follows each way of the row, and comes to the end. The row gets brighter.
  **Row four.** The point follows the first way to the end. Then it follows the second way. That way does not come back to the row: it leads out over the end, into the dark.
  The point stops at the last dot of the row and goes no further. The row gets dark, and so does its point.
  **Row five.** The point follows it to the end. The row gets brighter.
  The answer follows, in two parts: "Yes" beside the four bright rows, "No" beside the dark one. A small number stands by the dark row: "left out: 1". The four bright rows
  spread out into a floor, which slides in from the left under the third floor. The dark row stays where it was. All this time the stream falls through the floors.
- **place:** Inside the software: floors made of dots, one under the other.
- **position, camera:** From the side, at rest. The three floors and the five rows are in the picture, with room under the third floor. From 20.4 to 23.0 it is a little closer to
  row four, and then it goes back.
- **light:** Flat. This is a drawing, and it looks like one. The small point is white, half as bright as a point of traffic.
- **particles:** The pack opens from 11.6 to 13.0. "Safe to run?" at 13.6. The point follows row one from 14.6 to 16.0, row two from 16.4 to 17.8 and row three from 18.2 to 19.6.
  It starts on row four at 20.0, finishes the first way at 21.0, takes the second way at 21.2 and stops at the last dot at 22.0. The row is dark by 23.0. Row five from 23.4 to
  24.8. "Yes" and "No" at 25.4. "left out: 1" at 26.0. The rows spread from 26.6 to 28.0. The floor slides in from 28.2 and is in its place at 30.4. A white point falls through
  the floors about every 0.8 seconds, from 11 to 31, without a break.
- **sound:** `stream`, all the time and unchanged. `step`, low, at 16.0, 17.8, 19.6 and 24.8. `dull` at 22.0. `knock`, soft, at 30.4.
- **moves, techniques:** `typography.reveal`, `signal.propagate`; [`detection-layers`](../records/techniques/detection-layers.json).
- **becomes:** The camera moves closer to the next point that falls.

### 4 · `decision`, 31 to 38

- **shows:** No decision about traffic. One white point falls through the four floors, a little slower than the stream, so that it can be followed. The fourth floor asks as the
  others do. Beside the floors the dark row still lies where the pack stood. Nothing falls through it, and nothing asks it anything.
- **position, camera:** Close, from the side, and falls with the point. From 36.4 it pulls back, and the floors become the lit dot in the field.
- **particles:** The point passes the floors at 32.0, 32.8, 33.6 and 34.4.
- **sound:** `step` for each floor: three as before, and a fourth in the same rhythm. `stream` all the time.
- **moves, techniques:** [`detection-layers`](../records/techniques/detection-layers.json).
- **becomes:** The field, seen from above.

### 5 · `ending`, 38 to 45

- **shows:** The field from above, with the lit dot and its ring. White points travel from all sides, as at the beginning. The logo arrives at 42.0.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 41.5. Then it rests.
- **light:** From 42 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 38.6. The `stream` ends at 41.5.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `five` | 4.6 | 7.6 | Five new rules, all signed. | 2.7 s |
| `who` | 7.9 | 10.9 | A signature says who wrote them. | 3.0 s |
| `safe` | 11.4 | 14.8 | Safe to run is a second question. | 3.3 s |
| `each` | 15.2 | 18.6 | Each rule is checked before it runs. | 3.3 s |
| `out` | 21.4 | 24.8 | One has a step that leads outside. | 3.3 s |
| `four` | 26.2 | 29.4 | Four go in. One stays out. | 3.0 s |
| `on` | 31.4 | 34.6 | No restart. The device stays on. | 3.0 s |
| `line` | 38.6 | 41.6 | Read every line. Verify every boot. | 3.0 s |

From 42.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration" from 4 to 38.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| Beside the pack, on its way | from the owner |
| First question | Signed? · Yes. |
| Second question | Safe to run? · Yes · No |
| Beside the way that leads out | leaves the rule |
| Beside the dark row | left out: 1 |
| Beside the new floor | new rules |

## Before the rough film

- **The rule is not run to check it.** The device reads the rule and follows every way it can take, on paper as it were (`bpf.rs:verify_prevail`). Only a rule that passes is ever
  run on a packet. So the small point in the film is not a packet, and it is drawn fainter than one.
- **What a rule must show.** It reads only the packet. It uses no value that it has not set. It never goes backwards, so it always comes to an end. Every step leads to a place
  inside the rule, and no part of it is out of reach. A rule that cannot show all of that is refused.
- **The mistake in the film** is a step that leads beyond the end of the rule. It is the one the device's own test uses: a pack of that test has one such rule, and it is left out
  while the others are loaded. The scenario said "One would read past the end of a packet", and that is corrected: a rule is given only packets that are long enough for it, so
  that is not a reason to refuse one.
- **One is left out, the others go in** (`rulepack.rs:load_body`). The device counts what it left out and gives the number with the state of its rule pack. No page of Mission Control
  shows that number today, so the film shows it as a label in the drawing and not on a screen.
- **Two more reasons to leave a rule out,** which the film does not show: its description is wrong, for example a number that another rule of the pack already has, or the device
  has too little memory left for it.
- **A rule is a row here, not a floor.** The scenario drew five floors, one for each rule. This storyboard keeps the picture of its sister film: a rule is a row, and the pack
  becomes one floor. So no film shows more than four floors, and the scenario's note about a fifth is no longer needed.
- **The owner sends it.** A pack is made and signed away from the device (`os/kernel/tools/rulepack.py`) and loaded by the owner. It starts at a dot of the house, never at the
  edge of the field.
- **The signature comes first** (`rulepack.rs:load`), and it is checked against the key that the device trusts for packs. Whose key that is on a device as sold is asked of the kernel side. What a device without such a key does is told in
  [One line changed](worked-one-line-changed.md), and this film does not show such a device.
- **Under the others.** The rules of a pack are asked after the device's own rules of the same kind. A pack takes the place of the pack before it.
- **"No restart", and never "no packet waited".** On hardware twenty-one packs were loaded one after the other, twice, and the device answered all the time. How long traffic waits
  while a pack is checked was not measured. A pack with a refused rule was run in the device's own test in QEMU. The packs of the hardware run had none.
- **No word of the film says "eBPF".** The rules are written in the standard BPF instruction set, and the device has a verifier and a compiler of its own.
- **The small point is white.** The scenario made it grey. In the [lexicon](lexicon.md#colour) grey stands for what is planned or far away, and this check is neither.
- **What is new here:** a row with a fork, a small point that follows its ways, and a way that leads out over the end of a row. With them come the three pictures of the sister
  film: "Signed?", "Safe to run?" and the flat pack that opens into rows. The operator has seen none of them in a picture.
- **Never:** "uses Linux eBPF", "runs any eBPF program", "updates its rules automatically".
