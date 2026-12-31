<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: Four kinds of welcome

[Scenario 23](scenarios-2.md#23--four-kinds-of-welcome) taken through [the five acts](template.md), shot by shot, for 45 seconds. It can be copied into
`brand/films/four-kinds-of-welcome/film.json`.

**State: a storyboard, proposed on 2026-12-31.** There is no film project, no rough film and no approval. The operator sees the idea first.

**Status to show in the film:** "Works in QEMU. Not yet run on hardware." The claim is `device-access-rules`.

This film has no attack and no event. Nothing is noticed, and no ring closes: a person has made four choices, and the film shows what each of them means.

## The idea

| Entry | Answer |
|---|---|
| `subject` | The four kinds of access that the owner can give to a device of the house |
| `meaning` | A home network treats a laptop, a guest's phone and a cheap camera alike. Most people have never been asked whether they want that |
| `conflict` | On ordinary Wi-Fi everything may talk to everything. To change that, one needs a second network, or a manual |
| `takeaway` | Each device gets as much of the house as it needs: everything, the internet only, the house only, or nothing but an address. The owner chooses |
| `feeling` | Order. The quiet of a house where each guest knows which rooms are open |
| `idea` | Four dots, and the points that leave each of them. Where a point may go shows the rule, without a word |
| `arc` | From four dots whose points go everywhere, to each of them alone with the ways that are open to it, to the real page with the same four |
| `carries` | The points of one device at a time. All of them go as far as the lit dot, and the lit dot passes some of them on |

## What the pictures stand for

| We see | It means |
|---|---|
| Four white dots in a row, each with a name | Four devices of the house: a laptop, a guest's phone, a printer, and one that is new |
| White points that leave a dot and reach the lit dot | Everything a device sends passes the device first |
| A point that goes on to the edge of the field | It may reach the internet |
| A point that goes on to a neighbour | It may reach another device of the house |
| A point that stops at the lit dot, gets small and dark, and is gone | The device does not pass it on. That is the rule, and nothing is wrong |
| A short row of dots that goes to the lit dot and comes back | Getting an address, or asking for a name. Every device may do that |

## The shots

Forty-five seconds, thirty pictures a second. There is no `door`, no `floors`, no ring and no `record`. The real page stands in the place of the decision.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 4 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 4 to 10 | illustration | `router-and-access-point` |
| 3 | `method` | 10 to 30 | architecture | `device-access-rules`, `os/kernel/kernel/src/devpolicy.rs:Pol`, `os/kernel/kernel/src/devpolicy.rs:allows` |
| 4 | `screen` | 30 to 38 | footage | `device-access-rules`, `console-on-the-device`, `os/mission-control/src/components/NetworkLive.tsx` |
| 5 | `ending` | 38 to 45 | illustration | `no-account-no-cloud` |

### 1 · `night`, 0 to 4

- **shows:** The field at night, with the lit dot and its ring. Four dots near it are a little brighter than the rest.
- **position, camera:** Above the field, at an angle. A slow move towards the four dots, which goes on to second 10.
- **sound:** `bed`. `node` at 1.4.
- **moves, techniques:** `grid.reveal`, `node.activate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** The four dots get their names.

### 2 · `arrival`, 4 to 10

- **shows:** Four dots of the house in a row, each with a name under it: laptop, guest's phone, printer, and "new device". White points leave all four. They pass the lit dot and
  go on in every direction: to the edge of the field, and to each other. Nothing holds any of them.
- **light:** Unchanged. Every point is white.
- **particles:** Each of the four sends a point about every 0.6 seconds. Half go on to the edge, half to a neighbour.
- **sound:** `stream`.
- **moves, techniques:** `typography.reveal`, `signal.propagate`; [`signal-journey`](../records/techniques/signal-journey.json).
- **becomes:** The camera rises until the four dots, the lit dot and the edge are seen as a plan. Three of the four get dim.

### 3 · `method`, 10 to 30

- **shows:** One device after the other, five seconds each. The three that are not its turn are dim and send nothing.
  **The laptop.** Its points pass the lit dot and go on to the edge and to the neighbours. None stops.
  **The guest's phone.** Its points pass the lit dot and go on to the edge. A point that is meant for the printer reaches the lit dot, gets small and dark, and is gone.
  **The printer.** Its points pass the lit dot and go on to the laptop. A point that is meant for the edge reaches the lit dot and is gone.
  **The new device.** A short row of dots goes to the lit dot and comes back: it has an address. A point that is meant for the edge is gone at the lit dot, and so is a point that
  is meant for a neighbour.
- **place:** The field, seen as a plan. No dot leaves its place.
- **position, camera:** Square above the field, at rest. It does not move from one device to the next: the light does.
- **light:** Flat. This is a drawing, and it looks like one. The lit dot is Sunlit Clay, as always. Nothing else has a colour.
- **particles:** The laptop from 10.4: points at 10.8, 11.6, 12.4, 13.2 and 14.0. The phone from 15.4: to the edge at 15.8, 17.4 and 19.0, and one for the printer at 16.6 that is
  gone at 17.2. The printer from 20.4: to the laptop at 20.8, 22.4 and 24.0, and one for the edge at 21.6 that is gone at 22.2. The new device from 25.4: the short row at 25.8,
  back at 26.6; one for the edge at 27.2 and one for a neighbour at 28.2, each gone 0.6 seconds later.
- **sound:** `stream`, soft. `step` for each point that arrives where it was meant to go. `knock`, soft, for each point that is not passed on.
- **moves, techniques:** `typography.reveal`, `signal.propagate`; [`particle`](../records/techniques/particle.json), with notes over the scene.
- **becomes:** The four names stay, and the plan becomes the page.

### 4 · `screen`, 30 to 38

- **shows:** Mission Control, on the page that lists the devices of the house. The same four stand there, each with its kind of access in the words of the page: "Full access",
  "Internet only", "Local only", "Quarantine".
- **place:** The real page, photographed by `film.py` with sample data.
- **position, camera:** Square in front of it. A slow push towards the four rows, which rests at 34.0.
- **sound:** `bed`.
- **moves, techniques:** [`mission-control-reveal`](../records/techniques/mission-control-reveal.json).
- **becomes:** The page is the field, seen from above.

### 5 · `ending`, 38 to 45

- **shows:** The field from above, with the lit dot and its ring. The four dots are calm. The logo arrives at 42.0.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 41.5. Then it rests.
- **light:** From 42 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 38.6.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `all` | 4.6 | 8.0 | On most Wi-Fi, everything reaches everything. | 3.0 s |
| `full` | 10.6 | 13.6 | The laptop: full access. | 2.3 s |
| `net` | 15.6 | 18.8 | The guest's phone: the internet only. | 3.0 s |
| `house` | 20.6 | 23.6 | The printer: the house only. | 2.7 s |
| `new` | 25.6 | 29.2 | A new device: an address, no more. | 3.3 s |
| `you` | 30.8 | 34.0 | You choose, device by device. | 2.7 s |
| `local` | 38.6 | 41.6 | No account. No cloud. | 2.3 s |

From 42.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration" from 4 to 30. "Sample data" from 30 to 38. "Works in QEMU. Not yet run on hardware." from 10 to 38.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| Under the four dots | laptop · guest's phone · printer · new device |
| Beside the device whose turn it is | Full access · Internet only · Local only · Quarantine |
| Beside a point that is gone | not passed on |

## Before the rough film

- **The four kinds, as the code has them** (`devpolicy.rs:allows`). Full access: everything. Internet only: the internet, and neither the other devices of the house nor Mission
  Control. Local only: the other devices and Mission Control, never the internet. Quarantine: nothing but getting an address and asking for names.
- **The words are those of the page:** "Full access", "Internet only", "Local only", "Quarantine" (`NetworkLive.tsx`). The headlines say the same in plain words. If the page
  changes its words, the labels change with it.
- **A new device gets full access, unless the owner chose otherwise.** The owner can set that new devices get the internet only, or Quarantine. The film shows a house where the
  owner chose Quarantine. The scenario said "nothing, for now" as if that were always so, and it is corrected. A film never says that an unknown device is kept out by itself.
- **That setting has a claim of its own.** `new-devices-wait` was approved on 2026-12-31 and is tested in QEMU. This storyboard was written before that, so the fourth device of
  the film is still one that the owner put into Quarantine by name, which `device-access-rules` covers, and its label is "camera" and not "new device". A version with a new device
  waits for the operator's word. No word says "on by default", and none says "no unknown device gets in".
- **A rule is not a suspicion.** The owner sets it, and nothing was noticed. So no ring closes, no point is Raspberry, and no dark patch lies anywhere. A point that is not passed
  on gets small and dark and is gone, as the lexicon has it for a frame that is not passed on, without a ring.
- **Mission Control counts as the house.** A device with "Internet only" cannot open Mission Control, and one with "Local only" can. The film does not show it. A film that does
  must show it this way round.
- **What does not pass the device is not ruled by it.** Two devices on one cable behind a switch of their own reach each other directly. What they send each other never reaches
  the device, so none of the four kinds holds between them. The kinds hold for everything that passes the device: the internet, the Wi-Fi side, the management side, and the device
  itself (the kernel side, 2026-12-31). The four in this film are on Wi-Fi. A film with two wired devices must not show a kind between them.
- **An isolation that the owner sets for a time** puts a device into Quarantine, whatever its kind (`devpolicy.rs:check`). It is not mixed in here.
- **What was proven.** In QEMU. On hardware the rules have not been run yet, and the mark in the corner says so.
- **The page** is photographed with made-up devices, and "Sample data" stands in the corner. Read the page for its route and its real rows before the rough film.
- **What is new here:** nothing. The dots, the points, the short row for a question and the point that is not passed on are all in the lexicon.
- **Never:** "protects devices that cannot protect themselves", "isolates infected devices automatically".
