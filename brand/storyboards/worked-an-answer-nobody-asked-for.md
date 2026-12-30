<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: An answer nobody asked for

[Scenario 5](scenarios.md#5--an-answer-nobody-asked-for) taken through [the five acts](template.md), shot by shot, for 45 seconds. It can be copied into
`brand/films/an-answer-nobody-asked-for/film.json`.

**State: a storyboard, proposed on 2026-12-30.** There is no film project, no rough film and no approval. The operator sees the idea first.

The claim is `arp-spoofing-detection`. In words for people, write "on-path attacker".

## The idea

| Entry | Answer |
|---|---|
| `subject` | How HookProbe OS notices a device in the house that announces itself as the router, and names it |
| `meaning` | Inside a home network every device believes what the others say. One sentence is enough to stand between a family and the internet |
| `conflict` | The announcement is an ordinary message, well formed and allowed. Honest devices send the same kind. Only two things are odd: nobody asked, and somebody else held that address a moment ago |
| `takeaway` | The device keeps a note of which network card held which address. A claim that nobody asked for, against a fresh note, is written down with the name of the device |
| `feeling` | Quiet, then a small chill at how little it takes, then the calm of being told exactly which device it is |
| `idea` | Two notes about one address lie side by side, and a third line that should hold the name of the one who asked is empty |
| `arc` | From a house at night where one device speaks unasked, onto the first floor where the notes are kept, and back to the house, where that device now has a ring and a name |
| `carries` | The announcement. It is a white line that runs to every dot in the field, then a line of text on a note, then one record |

## What the pictures stand for

| We see | It means |
|---|---|
| A white dot that gets bright, and a line from it to all others | A device announces to the whole network which card holds an address |
| A note beside a dot | What the device remembers: this address, this card, and when |
| An empty line on a note | Nobody had asked for that address |
| The amber ring and a name | The device has noticed it and says which device it is. Nothing is stopped |

## The shots

Forty-five seconds, thirty pictures a second. There is no `device` and no `door`: everything happens inside the house. The shots `record` and `screen` are left out to keep it short.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 5 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 5 to 13 | illustration | `arp-spoofing-detection` |
| 3 | `floors` | 13 to 18 | architecture | `os/kernel/kernel/src/packet.rs:classify_tiers_n` |
| 4 | `method` | 18 to 31 | architecture | `arp-spoofing-detection`, `os/kernel/kernel/src/rules.rs:arp_binding_conflict`, `os/kernel/kernel/src/rules.rs:ARP_BIND_SECS` |
| 5 | `decision` | 31 to 37 | architecture | `observe-by-default`, `device-names` |
| 6 | `ending` | 37 to 45 | illustration | `no-account-no-cloud` |

### 1 · `night`, 0 to 5

- **shows:** The field at night, with the lit dot and its ring. The white dots of the house are calm. Nothing travels.
- **position, camera:** Close and low above the field, inside the house. A slow drift to the right, which goes on to second 13.
- **sound:** `bed`. `node` at 1.6.
- **moves, techniques:** `grid.reveal`, `node.activate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** One white dot on the right gets bright.

### 2 · `arrival`, 5 to 13

- **shows:** No question travels through the field. All the same, one white dot gets bright and sends a thin white line along the rows to every other dot at once. Each dot that it reaches
  turns a little towards the sender. The lit dot is one of those it reaches.
- **light:** Unchanged. Nothing looks wrong: the message is an ordinary one.
- **particles:** The line leaves at 8.0 and has reached every dot by 10.5.
- **sound:** One `step` at 8.0, alone. The step of a question that should come before it is missing, and the ear notices.
- **moves, techniques:** `signal.propagate`, `network.connect`; [`signal-journey`](../records/techniques/signal-journey.json).
- **becomes:** The camera follows the line into the lit dot, and falls.

### 3 · `floors`, 13 to 18

- **shows:** The announcement lands on the first floor, which asks two things: is the message damaged, and does somebody lie about an address? The first answer is "No." The second
  stays open, and the floor turns.
- **place:** Inside the software: the first floor of dots.
- **position, camera:** Falls with the announcement, then turns until the floor is seen as a plan.
- **sound:** One low step at 14.6.
- **moves, techniques:** [`detection-layers`](../records/techniques/detection-layers.json), with notes over the scene.
- **becomes:** Two dots of the floor stay bright, with space between them.

### 4 · `method`, 18 to 31

- **shows:** Two dots, and one address written between them in the code face. Beside the left dot a note appears, in three short lines: the address, a network card, "4 minutes ago".
  Beside the right dot a second note: the same address, another card, "now". Under the two notes a third line appears, with its label and nothing after it: "Asked by:". After a moment
  the word "nobody" stands there.
- **position, camera:** Square to the floor, at rest.
- **light:** Flat. This is a drawing, and it looks like one.
- **particles:** The first note from 19.0, the second from 23.5. The empty line at 27.5, the word at 29.0.
- **sound:** A soft tick for each line of a note. `dull` at 29.0.
- **moves, techniques:** `typography.reveal`; [`words-in-space`](../records/techniques/words-in-space.json), which is tested.
- **becomes:** A ring begins to close around the right dot.

### 5 · `decision`, 31 to 37

- **shows:** An amber ring closes around the dot that announced itself. Its name appears beside it, as the device knows it. The white line of the announcement is still there: the other
  dots still look towards the sender.
- **position, camera:** At rest. At 35.0 it begins to rise.
- **sound:** `latch` from 31.2, its click at 31.9. `node` at 33.0 for the name.
- **moves, techniques:** `detection.confirm`.
- **becomes:** The floor is the field, seen from above.

### 6 · `ending`, 37 to 45

- **shows:** The field from above, with the lit dot and its ring. One white dot has an amber ring and a small name. The logo arrives at 42.0.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 41.5. Then it rests.
- **light:** From 42 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 37.6.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `inside` | 1.0 | 4.4 | Inside your own network. Night. | 2.7 s |
| `nobody` | 5.6 | 7.6 | Nobody asked. | 1.7 s |
| `says` | 8.4 | 12.6 | One device says: I am the router now. | 3.7 s |
| `notes` | 14.0 | 17.0 | The device keeps notes. | 2.3 s |
| `ago` | 19.6 | 23.0 | Four minutes ago, another one was. | 3.0 s |
| `card` | 24.0 | 27.0 | Same address. Another card. | 2.3 s |
| `seen` | 32.2 | 36.0 | Seen, and named. Nothing was stopped. | 3.0 s |
| `local` | 37.6 | 41.6 | No account. No cloud. | 2.3 s |

From 42.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration" from 5 to 37.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| Floor 1 | Damaged? · No. |
| Floor 1, second question | Lying about an address? |
| Left note | address · card · 4 minutes ago |
| Right note | address · another card · now |
| Third line | Asked by: nobody |
| Beside the ring | the device's name |

## Before the rough film

- **The limits of the code.** A claim counts when another card held that address within the last 10 minutes (`rules.rs:ARP_BIND_SECS`), and when the claim was not an answer to a
  question of the last two seconds. The film uses four minutes, which lies inside the limit.
- **Honest devices do this too.** A range extender answers for others, and a device that has just joined announces itself. The first is an answer to a question, and the second meets no
  fresh note, so neither is an event. The film must not say that every announcement is a lie.
- **It only observes.** The ring is amber. The line of the announcement stays in the picture to the end, so nobody thinks the lie was undone.
- **The address and the cards** are made up: an address from a range reserved for examples, and card numbers that no maker owns. Say so in the project.
- **The name** comes from what the device announced and from the maker of its card (`device-names`). Use a plain one, such as "smart plug".
- **No person in the picture**, and no hooded figure. The one who lies is a dot like the others, and that is the point.
- **What is new here:** nothing. The notes are words in space, and the ring is the ring of a detection.
- **Never:** "prevents ARP spoofing".
