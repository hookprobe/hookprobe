<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: Who asked for that?

[Scenario 32](scenarios-3.md#32--who-asked-for-that) taken through [the five acts](template.md), shot by shot, for 45 seconds. It can be copied into
`brand/films/who-asked-for-that/film.json`.

**State: a storyboard, proposed on 2026-12-30.** There is no film project, no rough film and no approval. The operator sees the idea first.

The claim is `names-by-device`. Nothing is wrong in this film. There is no attack, no amber ring and no Raspberry.

It stands well before [Names no person would type](worked-names-no-person-would-type.md): first the audience learns that each question keeps its sender, then what a question can
give away.

## The idea

| Entry | Answer |
|---|---|
| `subject` | How HookProbe OS keeps each question for a name together with the device that asked |
| `meaning` | When a strange name turns up, the first question in a house is "who was that?" An ordinary router knows only that somebody under this roof asked |
| `conflict` | Seen from outside, a whole house is one address. All its questions look alike, and a list of them is a heap |
| `takeaway` | Every question passes the device on its way out and keeps its sender. So the page lists the names under the device that asked for them. It keeps the name, and never what was sent |
| `feeling` | Puzzlement in front of a heap, the pleasure of things that fall into place, and ease about what is not read |
| `idea` | Every name that rises from the field remembers the dot it came from. So the heap sorts itself |
| `arc` | From a house whose questions gather in one heap, to a plan with four headings where each name finds its device, to the real page |
| `carries` | One name that nobody expected. It lies in the heap, then under "TV", then on the page |

## What the pictures stand for

| We see | It means |
|---|---|
| A short row of dots that leaves a device | A question: where is this name? |
| A heap of names at the lit dot | What a network knows without the sender: somebody asked |
| A heading with the kind of a device | One device of the house |
| A name that travels from the heap to a heading | The question is kept with the device that asked |
| A short list under a heading | What the page shows for that device |

## The shots

Forty-five seconds, thirty pictures a second. There is no `device`, no `door` and no `floors`, and there is no `decision`: nothing is decided. The real page stands in its place.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 4 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 4 to 12 | illustration | `router-and-access-point` |
| 3 | `method` | 12 to 28 | architecture | `names-by-device`, `os/kernel/kernel/src/dnslog.rs:note_query`, `os/kernel/kernel/src/ja4.rs:observe` |
| 4 | `screen` | 28 to 37 | footage | `names-by-device`, `console-on-the-device`, `os/mission-control/src/components/DeviceReach.tsx` |
| 5 | `ending` | 37 to 45 | illustration | `no-account-no-cloud` |

### 1 · `night`, 0 to 4

- **shows:** The field at night, with the lit dot and its ring. Four white dots of the house are calm.
- **position, camera:** High above the field. It begins to sink, and goes on sinking to second 12.
- **sound:** `bed`. `node` at 1.4.
- **moves, techniques:** `grid.reveal`, `node.activate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** The first white dot sends a short row of dots.

### 2 · `arrival`, 4 to 12

- **shows:** Short rows of dots rise from the four white dots, now from one and now from another, and travel to the lit dot. There each turns into a name in the code face, and the
  names lie one over the other in a heap: `mail.example`, `news.example`, `weather.example`, `video.example`, `print.example`, `mail.example` once more. The seventh is
  `prizes.example`. It lies on top, a little brighter than the rest.
- **position, camera:** Sinks towards the heap.
- **particles:** The questions leave at 4.4, 5.2, 6.0, 6.8, 7.6, 8.4 and 9.6.
- **sound:** `stream`, as single plucks, one for each question, at an uneven pace.
- **moves, techniques:** `signal.propagate`, `typography.reveal`; [`signal-journey`](../records/techniques/signal-journey.json).
- **becomes:** The heap lies on plain ground, seen as a plan.

### 3 · `method`, 12 to 28

- **shows:** The heap in the middle of a plan. Four headings appear around it: "Laptop", "Phone", "TV" and "Printer". One name after the other leaves the heap and goes to its
  heading, and under each heading a short list grows. `prizes.example` is the last one left. It goes to "TV".
- **place:** Plain ground, seen as a plan.
- **position, camera:** Square to the plan, at rest. From 20.0 a slow push towards "TV".
- **light:** Flat. This is a drawing, and it looks like one.
- **particles:** The headings at 13.0. The names leave the heap at 14.5, 15.5, 16.5, 17.5, 18.5 and 19.5. `prizes.example` leaves at 20.5 and arrives at 21.5.
- **sound:** A soft `step` for each name that finds its place. A slightly lower one for the last.
- **moves, techniques:** `typography.reveal`; [`words-in-space`](../records/techniques/words-in-space.json), which is tested.
- **becomes:** The list under "TV" is a list on the page.

### 4 · `screen`, 28 to 37

- **shows:** Mission Control, on the page that lists the names one device asked for. It is the TV, and the same names stand there.
- **place:** The real page, photographed by `film.py` with sample data.
- **position, camera:** Square in front of it. A slow push towards the list, which rests at 32.0.
- **sound:** `bed`.
- **moves, techniques:** [`mission-control-reveal`](../records/techniques/mission-control-reveal.json).
- **becomes:** The page is the field, seen from above.

### 5 · `ending`, 37 to 45

- **shows:** The field from above, with the lit dot and its ring. The four white dots are calm. The logo arrives at 42.0.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 41.5. Then it rests.
- **light:** From 42 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 37.6.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `somebody` | 4.6 | 8.4 | Somebody in this house asked for that. | 3.3 s |
| `who` | 9.4 | 11.6 | But who? | 1.7 s |
| `keeps` | 12.6 | 16.0 | Each question keeps its sender. | 2.7 s |
| `sorts` | 17.0 | 20.2 | So the heap sorts itself. | 2.7 s |
| `tv` | 21.0 | 23.8 | The TV. Not the laptop. | 2.7 s |
| `only` | 24.4 | 27.8 | Only the name. Never what was sent. | 3.3 s |
| `page` | 28.8 | 32.4 | The same list, on the real page. | 3.3 s |
| `device` | 33.2 | 36.4 | A device. Never a person. | 2.7 s |
| `local` | 37.6 | 41.6 | No account. No cloud. | 2.3 s |

From 42.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration, sample data" from 4 to 28. "Real screen, sample data" from 28 to 37.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| The four headings | Laptop · Phone · TV · Printer |
| Under "Laptop" | mail.example · news.example |
| Under "Phone" | weather.example · mail.example |
| Under "TV" | video.example · prizes.example |
| Under "Printer" | print.example |

## Before the rough film

- **Why the device can do this.** It answers the questions for names of the whole house, so each one reaches it with the address of the device that asked (`dnslog.rs:note_query`).
- **A device that asks somewhere else** is still seen: the name stands in the opening of its connection, and it is read there (`ja4.rs:observe`). The film does not show that way.
  A picture for a closed connection still needs a yes.
- **Only the name.** Nothing inside a connection is read. The headline says so, and no picture may show a page, a message or a film that somebody watches.
- **A device, never a person.** The headings are kinds of devices. No first name, no room of a child, no face.
- **Nothing is wrong here.** `prizes.example` is a name that nobody in the house typed, and a television asks for many such names by itself. The film does not say that the TV is
  dangerous, and no ring closes.
- **Which page.** On 2026-12-30 two places list names by device: the page of the DNS filter, and under an alert the button "Where else did this device try to go?", which lists
  domains. Choose one before the film is made and read its headings there. The sample data must hold the names of the drawing, or shot 4 does not answer shot 3.
- **How long the names are kept.** The newest 256 questions of the whole house, as they were asked. Beside that, which device asked for something in which domain, for up to seven
  days, and for less when that table is full. Both are in memory only, so a restart clears them; saved detections stay. The kernel side read this in the code on 2026-12-30 and
  did not try it on a device. The film gives no time. A text that gives one says "until the next restart, at most".
- **Everything in the picture is made up.** All names lie under a domain reserved for examples, and "Sample data" stands in the corner.
- **What is new here:** a heap of names, and names that travel to a heading. They use white only. The operator has not seen them yet.
- **Never:** "reads what you send", "identifies the person".
