<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: The card in another computer

[Scenario 31](scenarios-3.md#31--the-card-in-another-computer) taken through [the five acts](template.md), shot by shot, for 45 seconds. It can be copied into
`brand/films/the-card-in-another-computer/film.json`.

**State: a storyboard, proposed on 2026-12-31.** There is no film project, no rough film and no approval. The operator sees the idea first.

This film has no attack on the network and no event. It is about what somebody holds who has a copy of what the device stores.

## The idea

| Entry | Answer |
|---|---|
| `subject` | The settings that the device stores, and what a copy of them is worth |
| `meaning` | A router keeps the Wi-Fi password and the sign-in of the internet provider. On most of them, whoever reads the storage reads both |
| `conflict` | The settings must be stored, or the device forgets them when the power goes. What is stored can be copied |
| `takeaway` | The settings are stored sealed. The key is not stored beside them, so a copy is noise, and in the device itself they read as before |
| `feeling` | Ease. Like a diary in a language that only its writer reads |
| `idea` | The same dots twice: in a tidy row beside the processor, and scattered without order away from it. Nothing is missing from the copy, and nothing can be read |
| `arc` | From a tidy row on the board, to its copy that falls apart away from the board, to a second device where it still does not come together, and back to the row that never changed |
| `carries` | The row of dots. It is seen four times, and it is in order only at home |

## What the pictures stand for

| We see | It means |
|---|---|
| The small computer on a table, and beside its processor a short tidy row of white dots | The settings, read by their own device |
| A second row that rises from the board and leaves it | A copy of what is stored, read by another computer |
| The dots of the copy, all there, scattered without order and never quite still | The copy is sealed. Without the key it is noise |
| A second small computer of the same kind, and the copy beside its processor, still scattered | The key belongs to one device. Another device of the same kind does not have it |
| The lit dot goes dark for a moment and lights again, and the row is in order | After a restart the device reads its settings again |

## The shots

Forty-five seconds, thirty pictures a second. There is no `door`, no `floors`, no ring and no `record`.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 4 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 4 to 12 | illustration | `settings-encrypted`, `runs-without-linux` |
| 3 | `method` | 12 to 31 | architecture | `settings-encrypted`, `os/kernel/kernel/src/seal.rs:seal_in_place`, `os/kernel/kernel/src/seal.rs:unseal_in_place`, `os/kernel/SEALED_STORAGE.md` |
| 4 | `decision` | 31 to 38 | architecture | `settings-encrypted`, `os/kernel/kernel/src/seal.rs:cfg_policy` |
| 5 | `ending` | 38 to 45 | illustration | `no-account-no-cloud` |

### 1 · `night`, 0 to 4

- **shows:** The field at night, with the lit dot and its ring.
- **position, camera:** Above the field, at an angle. It begins to fall towards the lit dot.
- **sound:** `bed`. `node` at 1.4.
- **moves, techniques:** `grid.reveal`, `node.activate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** The lit dot becomes the small computer on its table.

### 2 · `arrival`, 4 to 12

- **shows:** The small computer on a table, seen from close by. The ring around the lit dot is the gold ring in its corner. Beside the processor lies a short row of twelve white
  dots, tidy and at rest.
- **light:** From above and behind, as approved for the device. The row is white and has no light of its own on the board.
- **position, camera:** Falls from the field to the board and rests above it at 7.0, square, with the row in the middle of the picture.
- **sound:** `bed`. `air` from 4.0 to 7.0.
- **moves, techniques:** `scene.transition`, `typography.reveal`; [`macro-dive`](../records/techniques/macro-dive.json), once.
- **becomes:** A second row rises out of the first.

### 3 · `method`, 12 to 31

- **shows:** Three places, one after the other. The camera moves, and nothing else carries the copy: there is no hand and no thief in the picture.
  **Away from the board.** A second row of twelve dots rises from the board and travels to plain ground beside the table. As it leaves the board its dots drift apart. On the
  plain ground they lie scattered, without any order, and they do not hold still. All twelve are there.
  **In another device.** The scattered dots travel on to a second small computer of the same kind and settle beside its processor. They stay scattered.
  **At home.** The camera returns to the first board. Its row lies as it lay: tidy, and at rest.
- **place:** The table, plain ground beside it, and a second table.
- **position, camera:** Square above each place. It travels with the copy from 13.0 to 15.0 and from 19.6 to 21.4, and returns to the first board from 25.4 to 27.0.
- **light:** Flat on the plain ground: that part is a drawing, and it looks like one. The scattered dots are white, as the row is. Their light is a little uneven and drifts.
- **particles:** The copy rises at 12.6, leaves the board at 13.0 and lies scattered at 15.0. It travels on at 19.6 and settles beside the second processor at 21.4. It is left
  there at 25.4. The row on the first board does not move at any time.
- **sound:** `bed`. `air`, soft, with each move of the camera. `dull` at 21.8.
- **moves, techniques:** `signal.propagate`, `typography.reveal`; [`quiet-noise`](../records/techniques/quiet-noise.json) (tested, not yet approved) for the scattered dots.
- **becomes:** The camera rises a little, and the lit dot is in the picture again.

### 4 · `decision`, 31 to 38

- **shows:** No decision about traffic. The lit dot goes dark for a moment, and so does the row. The lit dot lights again. The row appears again, dot by dot, in the same order as
  before.
- **position, camera:** Above the first board, at rest. From 36.4 it rises, and the board becomes the lit dot in the field.
- **particles:** Dark from 32.0 to 33.0. The twelve dots appear from 33.4 to 34.6, from the left.
- **sound:** `bed`. `node` at 33.0. `step`, soft, at 34.6.
- **moves, techniques:** `node.activate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** The field, seen from above.

### 5 · `ending`, 38 to 45

- **shows:** The field from above, with the lit dot and its ring. The logo arrives at 42.0.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 41.5. Then it rests.
- **light:** From 42 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 38.6.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `live` | 4.6 | 7.8 | Your settings live inside the device. | 3.0 s |
| `pass` | 8.2 | 11.6 | Your Wi-Fi password is one of them. | 3.3 s |
| `copy` | 12.6 | 15.6 | Somebody copies what is stored. | 2.7 s |
| `noise` | 16.2 | 18.8 | The copy is noise. | 2.3 s |
| `other` | 21.6 | 24.6 | In another device, still noise. | 2.7 s |
| `key` | 27.0 | 30.6 | The key is not stored beside them. | 3.3 s |
| `reads` | 33.2 | 36.6 | In its own device, they read again. | 3.3 s |
| `local` | 38.6 | 41.6 | No account. No cloud. | 2.3 s |

From 42.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration" from 4 to 38.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| Beside the row on the board | your settings |
| Beside the row that leaves | a copy |
| Beside the second computer | another device |

## Before the rough film

- **There is no card that slides out.** On the Compute Module 5 the storage is a chip on the module, beside the processor. The scenario let a small flat card slide out of the
  board, and that is corrected: what leaves the board in this film is a copy, read by another computer. The name of the scenario stays, as a figure of speech. Ask the kernel side
  whether a board with a card that can be taken out is meant to be sold, before a film shows one.
- **What is sealed.** The settings that the owner made: the internet settings, the Wi-Fi with its password, and the rules. The log of alerts is sealed in the same way. The
  settings that come from the factory are signed and plain, and by rule they hold no secret. The system itself is signed and not secret. So no word says "all data is encrypted".
- **Where the key comes from.** It is made at each start from a secret that lies in the processor, and it is bound to this one device (`seal.rs:cfg_policy`). It is not stored
  with the settings. That is all the film says about it: "The key is not stored beside them."
- **What the film must not say.** The key is not bound to which software was started: the notes of the kernel side say so in plain words (`os/kernel/SEALED_STORAGE.md`). So no
  word says that only our software can read the settings, and none says "cannot be read by anyone". The film shows a copy of the storage. It does not show a whole device in a
  stranger's hands.
- **A changed copy is refused.** The device checks that the stored settings are untouched before it opens them (`seal.rs:unseal_in_place`). The film does not show that.
- **What was proven on hardware.** The settings were in force after a restart, and so was a new Wi-Fi password, while the old one was refused. The device reported its stored
  settings as sealed. That a copy cannot be opened with the key of another device is shown by the device's own test, not by a second board on a bench.
- **The second computer** is drawn as the first, without a ring that lights up: it is not the subject.
- **Twelve dots, and all twelve in the copy.** Count them in the rough film. A copy with fewer dots would say that something was lost, and nothing is.
- **`quiet-noise` is tested and not approved.** Its record says not to use it where people must read. So no headline lies over the scattered dots: `noise` and `other` stand
  under them.
- **What is new here:** a row whose dots drift apart and stay restless, and a second device in the picture. The operator has seen neither.
- **Never:** "all data is encrypted", "cannot be read by anyone".
