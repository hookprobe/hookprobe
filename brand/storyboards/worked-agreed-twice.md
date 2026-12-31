<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: Agreed twice

[Scenario 25](scenarios-2.md#25--agreed-twice) taken through [the five acts](template.md), shot by shot, for 30 seconds. It can be copied into
`brand/films/agreed-twice/film.json`.

**State: a storyboard, proposed on 2026-12-31.** There is no film project, no rough film and no approval. The operator sees the idea first.

This is a short film with no attack and no decision about traffic. **It waits for one yes:** a line made of dots is a new use of `network.connect`.

## The idea

| Entry | Answer |
|---|---|
| `subject` | How a browser and the device agree on the secret that seals Mission Control |
| `meaning` | Somebody can record a sealed connection today and try to open it in ten years, with machines that do not exist yet |
| `conflict` | The audience thinks sealed is sealed. A seal is as good as the one hard problem it rests on |
| `takeaway` | When the browser offers it, the secret is agreed in two different ways at once, an established one and a newer one. Both must fail before anybody can read along |
| `feeling` | Trust that comes from a second rope, not from a big word |
| `idea` | Our grid is a lattice, and the newer of the two methods is built on one. So the second line between browser and device is a narrow band of grid dots |
| `arc` | From two things that stand apart, to a first line between them, to a second line of another kind, to one point where both meet, and the page opens |
| `carries` | The two lines. They grow one after the other, lie side by side, and become one point |

## What the pictures stand for

| We see | It means |
|---|---|
| A dot on the left with the label "browser" | The owner's browser, somewhere in the house |
| The lit dot on the right | The device, which serves Mission Control itself |
| A plain line that grows from one to the other | The key exchange that almost every sealed connection uses today (X25519) |
| A second line, made of a narrow band of grid dots | A second key exchange of another kind, built on a lattice (ML-KEM-768) |
| The two lines meet in one point between the two | One secret is made from both. Whoever wants it must break both |
| The real page | Only then does anything travel |

## The shots

Thirty seconds, thirty pictures a second. The `night` is short. There is no `door`, no `floors`, no ring and no `record`.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 3 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 3 to 8 | illustration | `console-on-the-device` |
| 3 | `method` | 8 to 20 | architecture | `post-quantum-https`, `os/kernel/tlsprov/src/lib.rs:provider` |
| 4 | `screen` | 20 to 24 | footage | `console-on-the-device` |
| 5 | `ending` | 24 to 30 | illustration | `no-account-no-cloud` |

### 1 · `night`, 0 to 3

- **shows:** The field at night, with the lit dot and its ring.
- **position, camera:** Above the field, at an angle. A slow move towards the lit dot, which goes on to second 8.
- **sound:** `bed`. `node` at 1.2.
- **moves, techniques:** `grid.reveal`, `node.activate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** One dot of the house, to the left of the lit dot, gets brighter.

### 2 · `arrival`, 3 to 8

- **shows:** Two things, and the dark field between them: a white dot on the left with the label "browser", and the lit dot on the right. Nothing travels between them yet. The
  dot on the left gives one short pulse: somebody has typed the address of Mission Control.
- **light:** Unchanged.
- **particles:** The pulse at 4.0. No point leaves the dot.
- **sound:** `step`, soft, at 4.0.
- **moves, techniques:** `node.activate`, `typography.reveal`.
- **becomes:** The camera turns until the two are seen square, as a graph.

### 3 · `method`, 8 to 20

- **shows:** A graph of two things. A first line grows from the browser to the device. It is plain and thin, and the word "agreed" stands on it. Under it a second line grows
  the same way. It is not a line: it is a narrow band of grid dots, three rows deep, and the words "agreed again" stand on it. For a moment both lie side by side. Then the two
  draw together and meet in one point, halfway between the browser and the device. The point is small and bright.
- **place:** The field, seen as a graph. Its other dots are dim.
- **position, camera:** Square, at rest.
- **light:** Flat. This is a drawing, and it looks like one. Both lines are white. The point where they meet is white.
- **particles:** The first line grows from 8.6 to 10.2. The band grows from 12.6 to 14.6. The two draw together from 16.6 and meet at 18.0.
- **sound:** `step` at 10.2. `step`, lower, at 14.6. `node` at 18.0.
- **moves, techniques:** `network.connect`, `typography.reveal`; [`evidence-graph`](../records/techniques/evidence-graph.json) for the two lines.
- **becomes:** The point opens into the page.

### 4 · `screen`, 20 to 24

- **shows:** Mission Control, on its first page, as the browser shows it.
- **place:** The real page, photographed by `film.py` with sample data.
- **position, camera:** Square in front of it, at rest.
- **sound:** `bed`.
- **moves, techniques:** [`mission-control-reveal`](../records/techniques/mission-control-reveal.json).
- **becomes:** The page is the field, seen from above.

### 5 · `ending`, 24 to 30

- **shows:** The field from above, with the lit dot and its ring. The logo arrives at 27.0.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 26.5. Then it rests.
- **light:** From 27 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 24.4.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `agree` | 3.4 | 7.6 | Your browser and your device agree on a secret. | 4.0 s |
| `once` | 8.6 | 11.8 | Once, in the way everyone uses. | 3.0 s |
| `again` | 12.6 | 15.8 | Once more, in a newer way. | 3.0 s |
| `both` | 16.4 | 19.8 | Both must fail before anyone reads along. | 3.3 s |
| `local` | 24.4 | 26.8 | No account. No cloud. | 2.3 s |

From 27.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration" from 3 to 20. "Sample data" from 20 to 24.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| Under the dot on the left | browser |
| On the first line | agreed |
| On the band | agreed again |
| Under the band | if the browser can |

## Before the rough film

- **Only when the browser offers it.** The device prefers the exchange in two parts and takes it from every browser that offers it. A browser that does not gets the established
  way alone (`os/kernel/tlsprov/src/lib.rs:provider`). So the label "if the browser can" stands under the band, and no film says that every connection to Mission Control is agreed twice.
- **What "both must fail" means.** The secret is made from both parts, so somebody who records the connection must break both to read it later. That is the whole claim of this
  film.
- **Who the device is, is another question.** The device proves its name with a signature of the established kind. This film says nothing about that, and it must not: it is
  about the secret only.
- **The big words are not ours.** No film says "quantum-proof" or "quantum-safe". The headline says "a newer way" and names no machine and no year.
- **No padlock and no key.** Two lines and one point. The band of dots is a drawing of the idea of a lattice, and not of how the method works. Nobody should read more into it.
- **Mission Control, not everything.** The claim is about the page that the device serves. It says nothing about the traffic of the house, which the device does not seal and
  does not open.
- **What was proven.** On hardware: a connection that offered only the exchange in two parts was accepted, and so was one that offered only the established way.
- **Sounds.** The scenario asked for two notes a fifth apart. That is not one of the approved sounds. Until the operator decides, each line gets a `step`, the second lower.
- **The page** is photographed with made-up data, and "Sample data" stands in the corner.
- **What is new here:** a line made of a band of grid dots, as a new use of `network.connect`. It needs a yes before it is drawn.
- **Never:** "quantum-proof", "quantum-safe".
