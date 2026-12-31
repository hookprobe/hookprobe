<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: Only your hand

[Scenario 38](scenarios-3.md#38--only-your-hand) taken through [the five acts](template.md), shot by shot, for 45 seconds. It can be copied into
`brand/films/only-your-hand/film.json`.

**State: a storyboard, proposed on 2026-12-31.** There is no film project, no rough film and no approval. The operator sees the idea first.

This film has no attack in the picture and no event. It is the first half of [The setting that undid itself](worked-the-setting-that-undid-itself.md): there a signed change is
wrong and goes back. Here a change without a signature is not taken at all.

## The idea

| Entry | Answer |
|---|---|
| `subject` | The owner's key, and the signature that the internet settings must carry once it is enrolled |
| `meaning` | The settings of a router decide where every connection of the house goes. On most routers, whoever gets to the settings page can change them |
| `conflict` | A password for the settings page can be guessed, or left at what it was in the factory. Then the house has a second master |
| `takeaway` | The owner enrols a key once. From then on a change of the internet settings is taken only if it carries the signature of that key |
| `feeling` | Being the only one who holds the pen |
| `idea` | The settings are a tidy row of dots. A change is one dot that wants a place in the row. It is asked one question first |
| `arc` | From a row with one small dot at its head, to a change that has no answer and stays outside, to a change that has one and takes its place |
| `carries` | The row of settings. It changes once in the film, and only for the owner |

## What the pictures stand for

| We see | It means |
|---|---|
| A tidy row of white dots beside the lit dot | The internet settings in force |
| A point that travels once from one dot of the house to the lit dot, and stays at the head of the row as a small dot | The owner enrols a key. The device keeps the public half of it |
| A single white dot that comes along and stops before the row | A change that wants to be taken |
| The question "Signed?" beside it, and no answer | The change carries no signature of the owner's key |
| That dot gets small and dark, and is gone. The row is as it was | The change is not taken, and nothing of it is read |
| A second dot, the same question, and the answer "Yes." | A change that the owner signed |
| One dot of the row gives way to the new one | The change is in force |

## The shots

Forty-five seconds, thirty pictures a second. There is no `door`, no `floors`, no ring and no `record`.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 4 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 4 to 11 | illustration | `signed-settings`, `os/kernel/kernel/src/anchor.rs:check_enroll` |
| 3 | `method` | 11 to 31 | architecture | `signed-settings`, `os/kernel/kernel/src/policysig.rs:verify`, `os/kernel/kernel/src/anchor.rs:check_enroll` |
| 4 | `decision` | 31 to 38 | architecture | `signed-settings` |
| 5 | `ending` | 38 to 45 | illustration | `no-account-no-cloud` |

### 1 · `night`, 0 to 4

- **shows:** The field at night, with the lit dot and its ring. Beside the lit dot lies a short row of white dots.
- **position, camera:** Low and close above the field, near the lit dot. A slow drift, which goes on to second 11.
- **sound:** `bed`. `node` at 1.4.
- **moves, techniques:** `grid.reveal`, `node.activate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** One dot of the house brightens a little.

### 2 · `arrival`, 4 to 11

- **shows:** The row of settings beside the lit dot: ten white dots, tidy and at rest. One dot of the house, with the label "you", sends a single point to the lit dot. The point
  does not go into the row. It stays at its head, as a small dot of its own.
- **light:** Unchanged. Everything is white.
- **particles:** The point leaves the dot of the house at 5.0 and arrives at 7.0. It is in its place at the head of the row at 7.6.
- **sound:** `bed`. `step` at 7.0. `node`, soft, at 7.6.
- **moves, techniques:** `signal.propagate`, `typography.reveal`; [`signal-journey`](../records/techniques/signal-journey.json).
- **becomes:** The camera comes closer to the row.

### 3 · `method`, 11 to 31

- **shows:** Two changes, one after the other.
  **The first** comes from another dot of the house, which has no label. It is a single white dot, and it travels along the grid to the row. It stops before the row. A
  question appears beside it: "Signed?" Nothing answers. The dot gets small and dark, and is gone. The row is as it was: ten dots, each in its place.
  **The second** comes from the dot with the label "you". It stops before the row, and the same question appears. The answer follows: "Yes." The fourth dot of the row gives way,
  and the new dot takes its place. The row is ten dots again, and one of them is new.
- **place:** The field, close to the lit dot.
- **position, camera:** Square above the row, at rest. The row, the small dot at its head and the place before the row are in the picture.
- **light:** Flat. This is a drawing, and it looks like one. The lit dot is Sunlit Clay, as always. Nothing is Raspberry: the film does not say who sent the first change.
- **particles:** The first change leaves its dot at 11.6 and stops before the row at 14.0. "Signed?" at 14.6. It waits until 17.0, gets small and dark, and is gone at 17.8. The
  second change leaves at 20.0 and stops at 22.4. "Signed?" at 23.0, "Yes." at 24.2. The fourth dot of the row gives way from 25.0 to 25.8, and the new dot is in its place at
  26.4. It is a little brighter than the others until 29.0.
- **sound:** `bed`. `step` at 14.0 and at 22.4. `dull` at 17.0. `step`, low, at 24.2. `node` at 26.4.
- **moves, techniques:** `signal.propagate`, `typography.reveal`, `node.activate`; [`particle`](../records/techniques/particle.json), with notes over the scene.
- **becomes:** The camera stays on the row.

### 4 · `decision`, 31 to 38

- **shows:** The device decides, as it was told. The row lies at rest: ten dots, one of them new, and the small dot at its head. Nothing is left of the first change. From the lit
  dot a row of dots grows to the edge of the field: the connection, with the new setting.
- **position, camera:** Above the row, at rest. From 35.6 it rises, and the row becomes a part of the field.
- **particles:** The row to the edge grows from 32.0 to 33.6. White points travel on it from 34.0.
- **sound:** `bed`. `stream`, soft, from 34.0.
- **moves, techniques:** `network.connect`, `signal.propagate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** The field, seen from above.

### 5 · `ending`, 38 to 45

- **shows:** The field from above, with the lit dot and its ring. White points travel through it. The logo arrives at 42.0.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 41.5. Then it rests.
- **light:** From 42 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 38.6. The `stream` ends at 41.5.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `once` | 4.6 | 7.4 | You enrol your key, once. | 2.7 s |
| `half` | 7.8 | 10.8 | Only its public half goes in. | 3.0 s |
| `after` | 11.4 | 14.8 | After that, internet settings need your signature. | 3.3 s |
| `without` | 15.2 | 17.8 | Without it: not taken. | 2.3 s |
| `with` | 24.4 | 26.8 | With it: done. | 2.0 s |
| `read` | 27.2 | 30.6 | It is checked before anything is read. | 3.3 s |
| `yours` | 31.6 | 34.4 | The key stays with you. | 2.7 s |
| `local` | 38.6 | 41.6 | No account. No cloud. | 2.3 s |

From 42.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration" from 4 to 38.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| Under the dot of the house that sends the key | you |
| Beside the small dot at the head of the row | your key, public half |
| Beside the row | internet settings |
| The question, twice | Signed? · Yes. |
| Beside the first change, as it goes | not taken |

## Before the rough film

- **Before a key is enrolled, the film does not apply.** The film begins with the enrolment. Before it, as I read `anchor.rs`, settings are checked against the key that was built
  into the device's software when it was made, and a released device always has that key (the kernel side, 2026-12-31). Only a debug image has no key at all and takes settings
  without a signature. No word of the film is about the time before the enrolment.
- **Enrolling is done once** (`anchor.rs:check_enroll`). The owner must be signed in, and must show that they hold the key by signing with it. After that the key is replaced only
  by a new one that the old one has signed.
- **Only the public half goes to the device.** The half that signs never reaches it. So the headline says "The key stays with you", and the small dot at the head of the row is
  labelled "public half".
- **Do not show how the key is made, or where it is kept.** That part is built and not yet tested end to end (`signing-key-in-your-browser`). The label "you" stands under a dot
  of the house, and no browser, no file and no stick is in the picture.
- **Which settings.** The claim names the internet settings, and the film shows those. As I read the code, the settings of the Wi-Fi and the rules of the owner are checked in the
  same way. A film that says so needs a claim first.
- **Checked before anything is read** (`policysig.rs:verify`). A change that fails is not opened. So the first change keeps its shape until it is gone: it never spreads out into
  the row.
- **Who sent the first change is not said.** It may be a guest, a program, or somebody who guessed a password. The dot has no label and no colour. The film does not say
  "attacker".
- **An older change with a good signature cannot come back.** Each signed change carries a number that only rises. The film does not show that.
- **Nothing here is for ever.** Setting the device back to its factory settings keeps the key. Writing the whole device anew removes it,
  and that needs the device in one's hands. So no word says "nobody can ever change your settings", and none says "the key cannot be lost".
- **Lists and rule packs are another matter.** They are checked against a second key, the one that was built into the device's software when it was made, and not against the
  key of this film (`anchor.rs`). A released device always has that key (the kernel side, 2026-12-31). This film says nothing about them.
- **A signed change can still be a wrong one.** Then it goes back by itself, and that is [The setting that undid itself](worked-the-setting-that-undid-itself.md). The two films
  make a pair.
- **What was proven on hardware.** A key was enrolled, and after that only signed settings were taken. Setting the device back to its factory settings kept the key.
- **No page in this film.** The scenario ended on the real page, which would show that the setting was signed. I have not read a page that shows it. The decision stays a
  drawing until somebody has.
- **What is new here:** a small dot at the head of a row for an enrolled key, a single dot as a change, and a dot of a row that gives way to another. With them comes the question
  "Signed?", which still needs a yes. The operator has seen none of them in a picture.
- **Never:** "nobody can ever change your settings", "the key cannot be lost".
