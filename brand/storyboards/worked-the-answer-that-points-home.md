<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: The answer that points home

[Scenario 40](scenarios-3.md#40--the-answer-that-points-home) taken through [the five acts](template.md), shot by shot, for 45 seconds. It can be copied into
`brand/films/the-answer-that-points-home/film.json`.

**State: a storyboard, proposed on 2026-12-31.** There is no film project, no rough film and no approval. The operator sees the idea first.

**It waits for one yes:** a dot that lights because an answer names it is a new picture.

The claim is `private-answers-in-dns`, and it is tested in QEMU. So "Works in QEMU. Not yet run on hardware." stands in the corner for as long as the answer is looked at.

It stands well after [Who asked for that?](worked-who-asked-for-that.md): there the audience learns that each question keeps its sender. Here it learns that the answer is looked at too.

## The idea

| Entry | Answer |
|---|---|
| `subject` | How HookProbe OS notices an answer that gives a public name a private address |
| `meaning` | The printer and the camera at home trust whoever is inside the house. A name on the internet whose answer is an address at home can point a page in a browser at them |
| `conflict` | The audience thinks an answer to a name is only an address. Nobody reads it, and one address looks like another |
| `takeaway` | The device reads where each answer points. A public name with an address of a home network is written down, with the device that asked. The answer goes on as it came |
| `feeling` | Ease, then a small start when the wrong dot lights, then calm: somebody noticed, and nothing was broken |
| `idea` | Every answer lights the place it names. All of them light a dot far away. One lights a dot of the house |
| `arc` | From a house whose answers all point far away, to one answer that points indoors, to two notes side by side, to a ring around the answer |
| `carries` | The light of the place that is named. It is seen three times at the edge of the field, once on the printer, and then as lit numbers in a note |

## What the pictures stand for

| We see | It means |
|---|---|
| A short row of dots that leaves a device | A question: where is this name? |
| One white point that comes back | The answer |
| A grey dot far away that lights for a moment | The address in the answer: a place on the internet |
| A white dot of the house that lights in the same way | The address in the answer is one of a home network |
| A note with two lines | An answer, written out: the name that was asked for, and the address that was given |
| The first numbers of an address, lit | How the device knows a private address: by its first numbers, and by nothing else |
| An amber ring around the answer | The device has noticed it, and written down who asked and which address was given |

## The shots

Forty-five seconds, thirty pictures a second. There is no `device`, no `door` and no `floors`: the film stays above the house.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 4 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 4 to 12 | illustration | `names-by-device` |
| 3 | `method` | 12 to 27 | architecture | `private-answers-in-dns`, `os/kernel/kernel/src/dnswatch.rs:reply`, `os/kernel/kernel/src/dnswatch.rs:private_answer` |
| 4 | `decision` | 27 to 38 | architecture | `private-answers-in-dns`, `os/kernel/kernel/src/rules.rs:dns_private_verdict` |
| 5 | `ending` | 38 to 45 | illustration | `no-account-no-cloud` |

### 1 · `night`, 0 to 4

- **shows:** The field at night, with the lit dot and its ring. Four white dots of the house are calm. At the edge of the field lie grey dots, far apart.
- **position, camera:** Low above the field, on the side of the house. A slow drift along it, which goes on to second 12.
- **sound:** `bed`. `node` at 1.4.
- **moves, techniques:** `grid.reveal`, `node.activate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** One white dot of the house sends a short row of dots.

### 2 · `arrival`, 4 to 12

- **shows:** The dot with the label "laptop" sends a short row of dots. It travels to the lit dot and on, out of the house. One white point comes back the same way. As it passes the
  lit dot, a grey dot at the edge of the field lights white for a moment, and goes grey again. The point goes on to the laptop. The same happens a second and a third time, and each
  time another far dot lights. At the end the laptop sends a fourth row.
- **light:** Unchanged. Every point is white.
- **particles:** Questions leave at 4.6, 7.0 and 9.2. Their answers pass the lit dot at 5.8, 8.2 and 10.4, and a far dot lights for 0.8 seconds each time. The fourth question leaves
  at 11.2.
- **sound:** `bed`. `step`, soft, each time an answer passes the lit dot.
- **moves, techniques:** `signal.propagate`; [`signal-journey`](../records/techniques/signal-journey.json).
- **becomes:** The fourth answer is on its way back.

### 3 · `method`, 12 to 27

- **shows:** The fourth answer comes back like the others. As it passes the lit dot, no far dot lights. The dot that lights is in the house: the one with the label "printer", two
  dots from the laptop. The picture stops, with the answer at the lit dot. Two notes appear side by side. The left one is the answer before: `video.example`, and under it
  `203.0.113.7`. The right one is this answer: `prizes.example`, and under it `192.168.1.20`. Then the first numbers of the right address, `192.168`, are lit, and the rest of both
  notes goes grey.
- **place:** The house, close. The far dots are out of the picture.
- **position, camera:** Stops at 13.0. Square above the lit dot by 16.4, then at rest.
- **light:** Flat from 16.4 on. This is a drawing, and it looks like one.
- **particles:** The answer reaches the lit dot at 12.6 and waits there. The printer lights at 13.0 and stays lit. The notes appear at 16.8. The numbers are lit at 21.0.
- **sound:** `step`, soft, at 12.6. `dull` at 13.0. Nothing for the notes.
- **moves, techniques:** `signal.propagate`, `typography.reveal`; [`signal-journey`](../records/techniques/signal-journey.json), notes over the scene.
- **becomes:** The left note fades, and a ring begins to close around the answer.

### 4 · `decision`, 27 to 38

- **shows:** An amber ring closes around the answer at the lit dot. A note stands beside the ring: "seen", under it "laptop", and under that `192.168.1.20`. Then the answer goes on
  to the laptop. Its note travels with it and has the same two lines as before: nothing in it was changed. The printer goes back to its ordinary white.
- **position, camera:** At rest until 34.6. Then it pulls back.
- **particles:** The ring closes from 27.0 and is closed at 27.6. The note from 27.8. The answer leaves the lit dot at 31.0 and reaches the laptop at 32.2.
- **sound:** `latch` at 27.6. `node` at 27.8. `step`, soft, at 32.2.
- **moves, techniques:** `detection.confirm`, `signal.propagate`; notes over the scene.
- **becomes:** The field, seen from above.

### 5 · `ending`, 38 to 45

- **shows:** The field from above, with the lit dot and its ring. The house is calm. The logo arrives at 42.0.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 41.5. Then it rests.
- **light:** From 42 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 38.6.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `where` | 4.6 | 8.0 | Every answer says where a name lives. | 3.3 s |
| `far` | 8.6 | 11.4 | Out there, somewhere far away. | 2.7 s |
| `home` | 13.4 | 16.4 | This answer points into your house. | 3.0 s |
| `pair` | 17.4 | 20.4 | A public name. A private address. | 3.0 s |
| `form` | 21.4 | 24.4 | The first numbers give it away. | 3.0 s |
| `seen` | 27.8 | 30.8 | Seen: who asked, and which address. | 3.0 s |
| `on` | 31.0 | 34.4 | It goes on unchanged. Nothing is stopped. | 3.3 s |
| `why` | 34.7 | 37.7 | Some software does this on purpose. | 3.0 s |
| `local` | 38.6 | 41.6 | No account. No cloud. | 2.3 s |

From 42.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration" from 4 to 38. "Works in QEMU. Not yet run on hardware." from 12 to 38.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| Beside the dot that asks | laptop |
| Beside the dot that lights | printer |
| Under the left note | out there |
| Under the right note | in your house |
| Under the lit numbers | a home network |
| The note beside the ring | seen |

## Before the rough film

- **What counts as private.** An address that begins with 10, with 172.16 to 172.31 or with 192.168, an address of the asking machine itself (127), and `0.0.0.0`. Of the long
  addresses (IPv6): those kept for a site or a single cable, the machine itself and the empty address (`dnswatch.rs:private_answer`). The film shows one address, of the short kind.
- **The device does not know the printer.** It knows a private address by its first numbers. It does not look up which device of the house has that address, and the address need
  not belong to anything. The printer lights to show the audience what such an address means. No word in the film says that the printer was the aim.
- **Nothing proves an attack.** Media servers and routers give public names that lead to an address at home, on purpose. That is why the event is low, and why nothing is blocked.
  The headline `why` says so in the film itself. No Raspberry, no dark patch, and the printer is never drawn as harmed.
- **The answer is not held.** The film stops while the two notes are read. The device does not: it reads the answer as it passes, and the answer is never changed
  (`dnswatch.rs:reply`). If the stop reads as a hold in the rough film, the notes move beside a point that keeps travelling.
- **What the event holds.** The device that asked, and the address. For a long address (IPv6) it holds no address. It does not hold the name: the names a device asked for are kept
  apart, as in [Who asked for that?](worked-who-asked-for-that.md). So the note beside the ring has no name in it.
- **What raises nothing.** A name that is local by its form: `.local`, `.lan`, `home.arpa`, a name of one word, and some more. A public address. A question, an answer that says
  "no such name", and an answer that was cut short. The name and address with which Windows tests its connection.
- **How often.** One event for a device in five minutes, however many such answers it gets. An answer of `0.0.0.0`, which a filtering DNS service gives for a blocked name, is
  reported once for a device in a day at most. Every answer is counted.
- **Which answers are read.** The answers in plain DNS that pass the device on their way to a device of the house: port 53, over UDP and TCP, with addresses of both kinds, also
  behind a second name (a CNAME). A device that asks inside an encrypted connection is not seen in this way (the kernel side, 2026-12-31). The film does not show that case, and no text may say "every answer".
- **Everything in the picture is made up.** Both names lie under a domain reserved for examples, and `203.0.113.7` lies in a range reserved for them. `192.168.1.20` has to be a
  real private address, or the film would not show the rule.
- **The page.** The event's own words are "A public name was answered with an address inside the home (DNS rebinding sign)" (`rulecat.rs`). I did not look at a page that shows it,
  so the film has no `screen`.
- **What is new here:** a dot that lights because an answer names it, far away or in the house, and numbers in a note that are lit. They use white only. The operator has not seen
  them yet.
- **Never:** "stops DNS rebinding", "proves an attack".
