<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: The update that went back

[Scenario 21](scenarios-2.md#21--the-update-that-went-back) taken through [the five acts](template.md), shot by shot, for 40 seconds. It can be copied into
`brand/films/the-update-that-went-back/film.json`.

**State: a storyboard, proposed on 2026-12-30.** There is no film project, no rough film and no approval. The operator sees the idea first.

This film has no attack and no decision about traffic. It is a film about a failure that does no harm.

## The idea

| Entry | Answer |
|---|---|
| `subject` | What happens when a new version of HookProbe OS does not start well |
| `meaning` | People do not update small devices, because they have seen one die of it. A device that guards a house must be allowed to fail at an update |
| `conflict` | The new version is signed, and both signatures fit. It is the real thing. And still it does not run well on this device |
| `takeaway` | A new version gets one trial start. If it does not report in time that it runs well, the next start is the old version, and nobody had to come |
| `feeling` | A little tension as the light leaves its place, worry when no answer comes, and then the plain relief of a light that is back where it was |
| `idea` | The lit dot has a dark twin. The light goes over for one try, on a thin ring, and comes home |
| `arc` | One place, two dots. A pack arrives, the light moves, waits and returns |
| `carries` | The light of the dot. It is the only thing that moves in the film |

## What the pictures stand for

| We see | It means |
|---|---|
| The lit dot with its ring | The version of the software that runs, and is known to be good |
| A dark dot beside it | The second place for software on the device, which does not run |
| A flat pack | A new version |
| A question and its answer | A signature that is checked |
| The light on a thin ring | A trial start |
| A short line that gets shorter | The time that the new version has to report that it runs well |

## The shots

Forty seconds, thirty pictures a second. There is no `night`, no `device`, no `floors` and no `screen`: the film stays in one place.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `arrival` | 0 to 8 | illustration | `update-goes-back` |
| 2 | `method` | 8 to 26 | architecture | `signed-start`, `update-goes-back`, `os/kernel/boot-abi/src/verify.rs:verify_payload`, `os/kernel/kernel/src/ota.rs:confirm` |
| 3 | `decision` | 26 to 32 | architecture | `update-goes-back`, `os/kernel/kernel/src/abboot.rs:Slot` |
| 4 | `ending` | 32 to 40 | illustration | `signed-start` |

### 1 · `arrival`, 0 to 8

- **shows:** The lit dot with its ring, and close beside it a second dot of the same size that is dark. A small flat pack comes along the row from the edge of the picture and goes into
  the dark dot. The dark dot stays dark, with a thin white outline.
- **place:** Plain ground, close to the two dots.
- **position, camera:** Square to the two dots, at rest. It does not move before second 32.
- **light:** One soft light from the upper left, and the light of the dot on the ground.
- **particles:** The pack appears at 4.6 and lands at 7.0.
- **sound:** `bed`. `node` at 0.8. `knock`, soft, at 7.0.
- **moves, techniques:** `node.activate`, `signal.propagate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** A question appears above the dark dot.

### 2 · `method`, 8 to 26

- **shows:** Two questions about the pack, each with its answer: "Signed?" "Yes." Then "Signed a second way?" "Yes." At 14.0 the light leaves the first dot and goes over to the twin. The
  first dot is dark now, and keeps its full ring. The twin is lit, on a thin ring: this is a try. A third question appears beside it: "Runs well?" A short line under the question gets
  shorter. No answer comes. At 24.0 the line is gone.
- **position, camera:** At rest.
- **light:** The ground light moves with the light of the dot, from the left dot to the right one.
- **particles:** The questions at 8.6 and 10.8, their answers at 9.6 and 11.8. The third question at 15.0. The line runs from 15.5 to 24.0.
- **sound:** One low step for each "Yes.", at 9.6 and at 11.8. `air` at 14.0 while the light moves. From 19.0 the bed gets thinner, and from 22.0 to 24.0 there is nothing: the held
  silence of the film.
- **moves, techniques:** `typography.reveal`, `node.activate`; [`held-silence`](../records/techniques/held-silence.json), which is proposed and needs a person who listens.
- **becomes:** The light on the twin goes out.

### 3 · `decision`, 26 to 32

- **shows:** For a moment both dots are dark. Then the first dot lights up again, inside the ring that it kept. The twin is dark, as at the beginning, and the question beside it fades.
  A small note stays beside the twin.
- **position, camera:** At rest.
- **particles:** Both dark from 26.0 to 27.0. The first dot lights at 27.0.
- **sound:** `dull` at 26.0. `node` at 27.0, and the bed comes back with it.
- **moves, techniques:** `node.activate`; [`remembered-state`](../records/techniques/remembered-state.json), which is tested.
- **becomes:** The camera pulls back from the two dots.

### 4 · `ending`, 32 to 40

- **shows:** The field from above, with the lit dot and its ring. The logo arrives at 36.6.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 36.0. Then it rests.
- **light:** From 36.6 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 32.6, and the chord of the brand line with it.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `start` | 1.0 | 4.0 | You start an update. | 2.3 s |
| `arrives` | 4.8 | 7.6 | A new version arrives. | 2.3 s |
| `try` | 14.4 | 17.4 | It gets one try. | 2.3 s |
| `must` | 18.2 | 21.6 | It must say: I run well. | 3.0 s |
| `silent` | 24.2 | 25.9 | Nothing. | 1.3 s |
| `back` | 27.2 | 31.4 | The old one is back. Nobody came. | 3.3 s |
| `line` | 32.6 | 39.6 | Read every line. Verify every boot. | 3.0 s |

From 36.6: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

No headline stands in the picture from 7.6 to 14.4. The two questions are labels, and they are the only thing to read there.

Marks in the corner: "Illustration" from 0 to 32.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| First question | Signed? · Yes. |
| Second question | Signed a second way? · Yes. |
| Third question | Runs well? |
| Left dot, from 14 | the version before |
| Right dot, from 14 | one try |
| Note at the end | went back by itself |

## Before the rough film

- **Who confirms.** The new version confirms itself: when it has started and runs well, it reports that, and only then is it the version for the next start (`ota.rs:confirm`). No
  person has to press anything. The scenario said "if nobody confirms it", which read as if a person had to: it is corrected.
- **How long it has.** The start program sets a timer of 15 seconds before it checks the signatures (`os/kernel/hboot/src/main.rs:TRIAL_WDOG_SECS`). When the timer runs out, the
  device starts again, and the next start is the old version. Ask the kernel side whether 15 seconds is the whole time before a film names the number. This storyboard shows a line
  without a number.
- **A wrong signature goes back too.** The timer is set before the signatures are checked, so a new version that fails that check also ends in the old one. The film shows the other
  case: the signatures fit, and the version still does not run well.
- **The owner starts an update.** The film says so in its first words. It must not show a version that arrives by itself.
- **The first dot keeps its ring** while it is dark. That is the promise of the film: the place of the good version is never given away during a try.
- **No reason for the failure** is shown. The film does not need one, and an invented one would be an invented product behaviour.
- **What is new here:** the question "Signed?" is a new picture of the [lexicon](lexicon.md#the-questions-the-score-and-the-record) and needs a yes. A dark twin beside the lit dot,
  and a thin ring for a try, are new too.
- **Never:** "updates never fail", "updates itself", "hardware secure boot", "tamper-proof", "certified".
