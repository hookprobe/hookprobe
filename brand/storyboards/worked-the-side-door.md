<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: The side door

[Scenario 18](scenarios-2.md#18--the-side-door) taken through [the five acts](template.md), shot by shot, for 45 seconds. It can be copied into
`brand/films/the-side-door/film.json`.

**State: a storyboard, proposed on 2026-12-31.** There is no film project, no rough film and no approval. The operator sees the idea first.

**It waits for one yes:** the point with a dark middle is a new picture of the [lexicon](lexicon.md#traffic).

This film has two decisions in one moment. The device is seen, and one connection is refused. One ring says both. The film also shows what is not refused, because the claim
says so itself.

## The idea

| Entry | Answer |
|---|---|
| `subject` | A device of the house that goes around the filter for names, and what HookProbe OS does with the connection it then tries |
| `meaning` | A filter for names works only if a device asks it. Some devices carry an address with them, or ask somebody else. Then the filter is a wall with a side door |
| `conflict` | The owner chose that a name is refused. The device has the address all the same, and its connection is closed, so nobody can look inside |
| `takeaway` | The name stands on the outside of the connection. HookProbe OS reads it there, refuses the connection, and names the device. HTTP/3 and a hidden name still get through |
| `feeling` | The quiet of a choice that holds. And the plain tone of somebody who says where it stops holding |
| `idea` | The same name twice: once beside a question, and once in a note over a closed point |
| `arc` | From a question that is refused, to a closed point that sets off all the same, to the name that can be read on it, to the ring, to what still passes, to the real page |
| `carries` | The name. It is the label of the question, then the line of the note, then a word on the page |

## What the pictures stand for

| We see | It means |
|---|---|
| A white dot of the house, with a name | A television |
| A short row of dots that rises from it to the lit dot | It asks for a name |
| A short row that comes back dark | The answer was "no such name". The filter refused it |
| A white point with a dark middle | A closed connection. Nobody but its two ends can read what is in it |
| A note over the point, with one line and a dark bar | What can be read from outside: the name it asks for. The bar is the inside, and it stays dark |
| An amber ring that closes in front of the point | The device has noticed, and decided |
| The point stops, gets small and dark, and is gone | The opening of the connection is not passed on |
| A note with no name in it | A connection that hides its name |

## The shots

Forty-five seconds, thirty pictures a second. There is no `door`, no `floors` and no `record`.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 4 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 4 to 11 | illustration | `dns-filter-levels` |
| 3 | `method` | 11 to 21 | architecture | `dns-filter-bypass-detection`, `os/kernel/kernel/src/tlshello.rs:client_hello`, `os/kernel/kernel/src/ja4.rs:record` |
| 4 | `decision` | 21 to 28 | architecture | `dns-filter-bypass-refused`, `dns-filter-bypass-detection`, `os/kernel/kernel/src/rules.rs:tls_bypass_verdict`, `os/kernel/kernel/src/shield.rs:record_tls_block` |
| 5 | `limit` | 28 to 33 | architecture | `dns-filter-bypass-refused` |
| 6 | `screen` | 33 to 38 | footage | `dns-filter-bypass-detection`, `console-on-the-device`, `os/mission-control/src/components/NetworkLive.tsx` |
| 7 | `ending` | 38 to 45 | illustration | `no-account-no-cloud` |

### 1 · `night`, 0 to 4

- **shows:** The field at night, with the lit dot and its ring. One dot near it is a little brighter than the rest.
- **position, camera:** Above the field, at an angle. A slow move towards that dot, which goes on to second 11.
- **sound:** `bed`. `node` at 1.4.
- **moves, techniques:** `grid.reveal`, `node.activate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** The dot gets its name.

### 2 · `arrival`, 4 to 11

- **shows:** The dot of the house, with its name under it: television. A short row of dots rises from it to the lit dot, with a label beside it: the name it asks for. A row comes
  back, and it is dark. The label of the name stays beside the lit dot. Then nothing moves for two seconds.
- **light:** Unchanged. Everything is white. A dark row is the white of a dot that is not lit, and it has no other colour.
- **particles:** The row rises at 5.2 and reaches the lit dot at 6.2. It comes back from 7.6 and arrives at 8.6. From 8.6 to 11.0 the dot of the house is still.
- **sound:** `bed`. `step` at 6.2. `step` at 8.6, and `dull`, soft, with it.
- **moves, techniques:** `signal.propagate`, `typography.reveal`; [`signal-journey`](../records/techniques/signal-journey.json).
- **becomes:** A point leaves the same dot.

### 3 · `method`, 11 to 21

- **shows:** A point with a dark middle leaves the dot of the house and moves along its row towards the lit dot, slowly. Nothing shows where the address came from. A note opens
  over the point. It has one line in the code face, the name, and under it a dark bar of the same width. The bar stays dark. Then the name in the note and the label beside the
  lit dot get a little brighter at the same moment, and go back. They are the same name.
- **place:** The field, close to the row between the two dots.
- **position, camera:** Low and close, moving with the point. At rest from 15.0, with the point, the note and the lit dot in one picture.
- **light:** Unchanged. The lit dot is Sunlit Clay, as always. Nothing else has a colour.
- **particles:** The point leaves at 12.0 and moves to the end of the shot. The note opens at 15.0: the line at 15.2, the bar at 15.8. The two names brighten from 19.2 to 20.4.
- **sound:** `bed`. `stream`, thin, from 12.0. `node`, soft, at 19.2.
- **moves, techniques:** `signal.propagate`, `typography.reveal`; [`signal-journey`](../records/techniques/signal-journey.json), with notes over the scene.
- **becomes:** The point reaches the lit dot.

### 4 · `decision`, 21 to 28

- **shows:** An amber ring closes in front of the point. The point stops at it, gives way a little, once, gets small and dark, and is gone. The note closes with it. No row goes
  back to the dot of the house. Then the name under that dot gets larger for a moment: the device is named.
- **position, camera:** Rises a little, until the dot of the house, the ring and the lit dot stand in one picture. At rest from 23.0.
- **light:** The ring is Sunlit Clay, like the lit dot. The film has no other colour.
- **particles:** The ring closes from 21.4 and is closed at 21.8. The point stops at 21.8 and is gone at 22.6. The name of the device gets larger from 24.8 to 25.4.
- **sound:** `bed`. `latch` at 21.8. `knock`, outside, at 22.0. `node` at 24.8. Then half a second in which nothing sounds.
- **moves, techniques:** `detection.confirm`, `typography.reveal`; the stop of a point as in [Follow the Dot](../films/follow-the-dot/README.md), scene `hundred`.
- **becomes:** The ring stays, and the camera moves to the row beside it.

### 5 · `limit`, 28 to 33

- **shows:** The amber ring stays where it closed. On the row beside it two more points with dark middles leave the dot of the house, one after the other. The note over the
  first has one line: "HTTP/3". The note over the second has only the dark bar, and beside it the words "name hidden". Both reach the lit dot and pass on. No ring closes.
- **position, camera:** As before, a little to the side. At rest.
- **light:** Unchanged. Both points are white. Nothing here is grey, because grey means planned.
- **particles:** The first point leaves at 28.6 and passes the lit dot at 30.4. The second leaves at 29.8 and passes at 31.6.
- **sound:** `bed`. `stream`, thin.
- **moves, techniques:** `signal.propagate`, `typography.reveal`; [`signal-journey`](../records/techniques/signal-journey.json), with notes over the scene.
- **becomes:** The field becomes the page.

### 6 · `screen`, 33 to 38

- **shows:** Mission Control, on the page "My Network", with the sheet of the television open. Under "Encrypted connections" stands the sentence of the page: "Went around Shield:
  tried to reach ads.example, a name Shield blocks (rule 126)."
- **place:** The real page, photographed by `film.py` with sample data.
- **position, camera:** Square in front of it. A slow push towards that sentence, which rests at 35.6.
- **sound:** `bed`.
- **moves, techniques:** [`mission-control-reveal`](../records/techniques/mission-control-reveal.json).
- **becomes:** The page is the field, seen from above.

### 7 · `ending`, 38 to 45

- **shows:** The field from above, with the lit dot and its ring. The dot of the house is calm. The logo arrives at 42.0.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 41.5. Then it rests.
- **light:** From 42 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 38.6.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `asks` | 4.6 | 8.0 | A device asks for a blocked name. | 3.3 s |
| `no` | 8.4 | 10.8 | The answer is no. | 2.3 s |
| `knows` | 11.4 | 14.8 | It has the address from somewhere else. | 3.3 s |
| `read` | 15.2 | 19.0 | The name can be read. Nothing inside is. | 3.7 s |
| `refused` | 22.0 | 24.6 | The connection is refused. | 2.3 s |
| `seen` | 24.9 | 27.9 | Seen: this device tried another way. | 3.0 s |
| `through` | 28.4 | 32.4 | HTTP/3, or a hidden name, still gets through. | 3.7 s |
| `page` | 33.6 | 36.8 | The page says which device tried. | 3.0 s |
| `local` | 38.6 | 41.6 | No account. No cloud. | 2.3 s |

From 42.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration" from 4 to 33. "Sample data" from 33 to 38.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| Under the dot of the house | television |
| Beside the row that rises, then beside the lit dot | ads.example |
| The note in `method` | ads.example |
| The notes in `limit` | HTTP/3 · name hidden |

## Before the rough film

- **"Tried to reach", never "went to".** The connection did not come about. The page says "tried to reach", and so does every word of the film.
- **What "refused" is in the code.** The device does not pass on the opening of the connection, and it does not pass on the same opening when the program sends it again. It sends
  nothing back. The program on the television waits and then gives up. So no row goes back to the dot of the house, and no word says that the television was told.
- **Two decisions, one ring.** The alert is rule 126, and it only observes (`rules.rs:tls_bypass_verdict`). The refusal is counted apart and stands in the log of the filter
  (`shield.rs:record_tls_block`). Both happen when the opening is read, so the film has one ring.
- **Only what that device's filter blocks.** The refusal follows the filter of the very device. A device whose filter is switched off passes, a name that the owner allowed passes,
  and another name over the same way passes. The film shows one device and one name, and no word says that a way is closed.
- **Where the address came from.** The code names three ways: another service for names, an address that is built into a program, and an answer from before the name was blocked.
  The film shows none of them. A connection to a well-known DNS service over HTTPS is refused by name as well, under a setting of its own. No claim says so yet, and the film does
  not show it.
- **Nothing is decrypted.** The name is read from the opening of the connection, which is not encrypted. The bar in the note stays dark to the end.
- **The limit, as the claim has it.** A connection over HTTP/3 is not refused, and neither is one that hides its name. The code names two more cases that pass: an opening without
  any name, and one that arrives in pieces that the device cannot put together. The film does not say whether such a connection is noticed.
- **The filter itself** is the film of [scenario 33](scenarios-3.md#33--the-same-name-two-answers). This one follows it well. Here the television has the level of the house, at which
  ads are refused.
- **The page** is "My Network", and the sentence stands in the sheet of a device, under "Encrypted connections" (`NetworkLive.tsx`). The page says "Shield" for the filter. The
  headlines say "the filter", and the page keeps its own word. Read the page with sample data first: if the sample data has no such device, the shot stays a drawing.
- **The log of the filter** has the same event. In its row a number stands where the kind of question stands, "443". The film does not show that page, and the software side is told.
- **The name in the picture** is under a domain reserved for examples. The run on hardware used the name of a real advertising service. The film does not.
- **What was proven on hardware.** On 2026-11-10 the check passed three of three: the connection was refused, the refusal stood in the log, and another name over the same way
  passed. On 2026-11-24 it passed again, three of three.
- **What is new here:** the point with a dark middle, which needs a yes, and a note with one line and a dark bar under it. One ring that says two things, seen and
  blocked, is new as well. The operator has seen none of these in a picture.
- **Never:** "cannot be bypassed", "blocks every way around", "blocks all ads", "keeps children safe".
