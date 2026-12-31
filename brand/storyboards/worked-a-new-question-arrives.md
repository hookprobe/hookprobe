<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: A new question arrives

[Scenario 14](scenarios.md#14--a-new-question-arrives) taken through [the five acts](template.md), shot by shot, for 45 seconds. It can be copied into
`brand/films/a-new-question-arrives/film.json`.

**State: a storyboard, proposed on 2026-12-31.** There is no film project, no rough film and no approval. The operator sees the idea first.

This film has no attack and no decision about traffic. **It waits for one yes:** the question "Signed?" is a new picture of the
[lexicon](lexicon.md#the-questions-the-score-and-the-record). It is the sister of [One line changed](worked-one-line-changed.md): there the answer is "No", and here it is "Yes", twice.

## The idea

| Entry | Answer |
|---|---|
| `subject` | How HookProbe OS takes in new detection rules while it runs |
| `meaning` | What a security device looks for has to change over the years. How it lets the new thing in says whether it can be trusted |
| `conflict` | The audience knows two ways: a box that must be stopped and started to learn anything, or a box that takes in whatever is sent to it |
| `takeaway` | A new set of rules comes from the owner with a signature. Each rule in it is checked before it may run, and the device is not restarted |
| `feeling` | Care without fuss: two questions, two answers, and the evening goes on |
| `idea` | A rule is a floor. A new floor arrives closed, answers two questions about itself, and slides in under the others while the stream keeps falling |
| `arc` | From a quiet evening in a house, to a closed pack on its way to the device, to the two questions inside, to a stream that falls through one floor more |
| `carries` | The pack. It is flat and closed, then a short stack of rows, then a floor of dots among the floors |

## What the pictures stand for

| We see | It means |
|---|---|
| A flat, closed pack that leaves a dot of the house | A set of rules that the owner has signed and sends to the device |
| Three floors of dots, and white points that fall through them | Three of the questions that the software asks of each packet |
| The question "Signed?" and its answer | The signature of the owner, checked before one byte of the pack is read |
| The pack opens into a short stack of rows | The rules in it, one row each |
| The question "Safe to run?", and each row brightens in turn | Each rule is checked by itself, before it may run: it can read only the packet it is given |
| The rows become a floor that slides in under the three | The new rules are in use. They are asked after the device's own |

## The shots

Forty-five seconds, thirty pictures a second. There is no `door`, no ring and no `record`: nothing is detected in this film.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 4 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 4 to 12 | illustration | `signed-rule-packs` |
| 3 | `method` | 12 to 32 | architecture | `signed-rule-packs`, `rules-in-standard-bpf`, `os/kernel/kernel/src/rulepack.rs:load_body`, `os/kernel/kernel/src/bpf.rs:verify_prevail` |
| 4 | `decision` | 32 to 38 | architecture | `signed-rule-packs`, `os/kernel/kernel/src/rulepack.rs:verdict` |
| 5 | `ending` | 38 to 45 | illustration | `signed-start` |

### 1 · `night`, 0 to 4

- **shows:** The field at night, with the lit dot and its ring. A few white points travel through it.
- **position, camera:** Low and close above the field, near the lit dot. A slow drift, which goes on to second 12.
- **sound:** `bed`. `node` at 1.4. `stream`, soft, from 2.0.
- **moves, techniques:** `grid.reveal`, `node.activate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** One dot of the house brightens a little.

### 2 · `arrival`, 4 to 12

- **shows:** A quiet evening. At one dot of the house, something larger than a point appears: a flat pack, closed, as wide as three dots. It travels along the row to the lit dot,
  at the pace of the points beside it and no faster. It stops in front of the lit dot. It does not go in yet.
- **light:** Unchanged. The pack is white, as the points are. Nothing here is Raspberry, and nothing is amber.
- **particles:** The pack appears at 5.0, leaves its dot at 6.0 and stands in front of the lit dot at 10.6. White points pass it on both sides all the time.
- **sound:** `stream`, soft. `knock`, soft, at 10.6.
- **moves, techniques:** `signal.propagate`; [`signal-journey`](../records/techniques/signal-journey.json).
- **becomes:** The camera goes past the pack into the lit dot.

### 3 · `method`, 12 to 32

- **shows:** Inside: three floors of dots, one under the other, and the white stream that falls through them at an even pace. The pack stands to the left of the floors, closed.
  A question appears beside it: "Signed?" Its answer follows: "Yes." The pack opens into a short stack of five rows. A second question appears: "Safe to run?" The rows brighten
  one after the other, from the top. The answer follows: "Yes." The rows spread out into a floor of dots, as wide as the others. It slides in from the left, under the third
  floor. All this time the stream falls through the three floors. When the new floor is in its place, the stream falls through four.
- **place:** Inside the software: floors made of dots, one under the other.
- **position, camera:** From the side, at rest. The three floors and the pack are in the picture, with room under the third.
- **light:** Flat. This is a drawing, and it looks like one.
- **particles:** "Signed?" at 13.0, "Yes." at 14.6. The pack opens from 16.6 to 18.0. "Safe to run?" at 18.6. The five rows brighten at 19.4, 20.0, 20.6, 21.2 and 21.8. "Yes."
  at 22.6. The rows spread from 24.0 to 25.6. The floor slides in from 25.8 and is in its place at 28.0. A white point falls through the floors about every 0.8 seconds, from 12 to
  32, without a break.
- **sound:** `stream`, all the time and unchanged. `step`, low, at 14.6 and at 22.6. `knock`, soft, at 28.0.
- **moves, techniques:** `typography.reveal`; [`detection-layers`](../records/techniques/detection-layers.json).
- **becomes:** The camera moves closer to the next point that falls.

### 4 · `decision`, 32 to 38

- **shows:** No decision about traffic. One white point falls through the four floors, a little slower than the stream, so that it can be followed. Each floor asks its question,
  and each answer is "No." The fourth floor asks as the others do. The point leaves it and goes on. The stream beside it never slowed.
- **position, camera:** Close, from the side, and falls with the point. From 36.4 it pulls back, and the floors become the lit dot in the field.
- **particles:** The point passes the floors at 33.0, 33.8, 34.6 and 35.4.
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
| `new` | 4.6 | 7.8 | Tonight the device learns something new. | 3.0 s |
| `who` | 15.0 | 17.6 | Nothing unsigned gets in. | 2.3 s |
| `safe` | 19.0 | 22.4 | Each rule must show it is safe. | 3.3 s |
| `place` | 24.2 | 27.6 | It takes its place under the others. | 3.3 s |
| `on` | 28.4 | 31.6 | No restart. The device stays on. | 3.0 s |
| `more` | 32.4 | 35.8 | The next packet gets one more question. | 3.3 s |
| `line` | 38.6 | 41.6 | Read every line. Verify every boot. | 3.0 s |

From 42.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration" from 4 to 38.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| Beside the pack, on its way | from the owner |
| First question | Signed? · Yes. |
| Second question | Safe to run? · Yes. |
| Beside the new floor | new rules |

## Before the rough film

- **The owner sends it.** A pack is made and signed away from the device (`os/kernel/tools/rulepack.py`) and loaded by the owner. So the pack in the film starts at a dot of the
  house and carries the label "from the owner". It must not come from the edge of the field, and no film says "updates its rules automatically".
- **The signature comes first.** It is checked before one byte of the pack is read (`rulepack.rs:load`). It covers what each rule is allowed to do, so nobody can turn a rule
  that only notices into one that stops traffic.
- **Then each rule by itself.** Every rule goes through the verifier (`bpf.rs:verify_prevail`). A rule that fails is left out and counted, and the others are used
  (`rulepack.rs:load_body`). In this film all five pass. A rule that fails is the film of [scenario 29](scenarios-3.md#29--the-rule-that-was-refused).
- **Whose signature.** The signature is checked against the key that was built into the device's software when it was made (`anchor.rs`). A released device always has that key: the build of
  a release stops without it (the kernel side, 2026-12-31). Only a debug image has none, and no film shows one.
- **Under the others, not between them.** The rules of a pack are asked after the device's own rules of the same kind (`rules.rs:verdict_tcp`). The scenario let the floor slide in
  between the second and the third, and it is corrected. One floor under three is still a simplification: the code keeps the new rules in four groups.
- **A pack takes the place of the pack before it.** The film shows the first one. A film that shows a second pack must let the old floor leave as the new one comes.
- **What was proven on hardware.** Twenty-one packs were loaded one after the other, twice. The device answered all the time and used no more memory afterwards. How long traffic
  waits while a pack is checked was not measured. So the film says "No restart", and it never says that no packet waited.
- **"One more question", not "four questions".** The code asks more than three questions before the pack arrives. The three floors are a picture, as in
  [What a look costs](worked-what-a-look-costs.md).
- **What a rule may be.** The rules are written in the standard BPF instruction set, and the device has a verifier and a compiler of its own. No word of the film says "eBPF".
- **What is new here:** the question "Signed?", which needs a yes; a second question of the same kind, "Safe to run?"; and a flat pack that opens into rows. The operator has seen
  none of the three in a picture.
- **Never:** "updates its rules automatically", "uses Linux eBPF", "runs any eBPF program".
