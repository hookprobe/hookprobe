<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: Names that are not names

[Scenario 10](scenarios.md#10--names-that-are-not-names) taken through [the five acts](template.md), shot by shot, for 45 seconds. It can be copied into
`brand/films/names-that-are-not-names/film.json`.

**State: a storyboard, proposed on 2026-12-31.** There is no film project, no rough film and no approval. The operator sees the idea first.

**Status to show in the film:** "Works in QEMU. Not yet run on hardware." The claim is `bulk-uploads-and-dns-tunnels`. The device observes here, and blocks nothing.

It is the sister of [Names no person would type](worked-names-no-person-would-type.md). There the letters of a name are odd. Here the name is far too long, because something is
packed into it.

## The idea

| Entry | Answer |
|---|---|
| `subject` | How HookProbe OS notices that something is carried out of the house inside the names a device asks for |
| `meaning` | Asking where a name is, is the most harmless thing a device does, and every network lets it through. That makes a question a good hiding place |
| `conflict` | A question that carries something out is a correct question. It is asked in the ordinary way and gets an ordinary answer |
| `takeaway` | The device looks at the length. A name that people use is short. One of a hundred characters or more is written down, with the name of the device that asked |
| `feeling` | Ease at something everyday, then wonder at a row that will not end, then calm: it is noted |
| `idea` | A name is a row of dots, one for each character. Two rows are short. The third runs out of the picture, and a number counts it |
| `arc` | From a house where devices ask for names, to three names laid side by side, and back to the house, where the device that asked has a ring and a name |
| `carries` | The question. It is a short row of dots that leaves a device, then a row with its name under it, then a number |

## What the pictures stand for

| We see | It means |
|---|---|
| A short row of dots that leaves a device | A question: where is this name? |
| A name in the code face under a row | The name that was asked for |
| One dot of the row | One character of the name |
| A mark across the rows | A hundred characters |
| The amber ring and a name | The device has noticed it and says which device asked. The question was answered as always |

## The shots

Forty-five seconds, thirty pictures a second. There is no `device`, no `door` of the port and no `floors`: this is noted by an observer after the floors, and it never stops a frame.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 4 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 4 to 12 | illustration | `router-and-access-point` |
| 3 | `method` | 12 to 30 | architecture | `bulk-uploads-and-dns-tunnels`, `os/kernel/kernel/src/behavioral.rs:DNS_TUNNEL_QNAME_LEN`, `os/kernel/kernel/src/behavioral.rs:dns_qname_anomaly` |
| 4 | `decision` | 30 to 38 | architecture | `observe-by-default`, `device-names` |
| 5 | `ending` | 38 to 45 | illustration | `no-account-no-cloud` |

### 1 · `night`, 0 to 4

- **shows:** The field at night, with the lit dot and its ring. The white dots of the house are calm.
- **position, camera:** Low and close above the field, inside the house. A slow drift, which goes on to second 12.
- **sound:** `bed`. `node` at 1.4.
- **moves, techniques:** `grid.reveal`, `node.activate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** A short row of dots rises from one white dot.

### 2 · `arrival`, 4 to 12

- **shows:** Devices ask for names. A short row of white dots rises from a device, goes to the lit dot, and an answer of the same size comes back. One here, one there. One
  device asks more often than the others, and its rows are longer each time.
- **light:** Unchanged. The rows of that device are as white as all the others.
- **particles:** Rows from three devices at 4.8, 6.0 and 7.0. From 8.0 one device asks every 0.9 seconds, and its fourth row is three times as long as the first.
- **sound:** `stream`, as single plucks. The plucks of the one device get longer.
- **moves, techniques:** `signal.propagate`; [`signal-journey`](../records/techniques/signal-journey.json).
- **becomes:** One row stays in the air, and the camera turns until it is seen from the front.

### 3 · `method`, 12 to 30

- **shows:** Names side by side, each as a row of dots with the name written under it in the code face. The first: `example.org`, eleven dots. The second:
  `printer.example.net`, nineteen dots. The third begins like the others and does not stop. It grows to the right, past a thin mark that stands across all three rows, and on. The
  writing under it is letters and digits without a word in them, and it runs with the row. A number above the row counts its dots. The camera follows the row to its end, at 140.
- **place:** Plain ground, seen as a plan.
- **position, camera:** Square to the rows, at rest until 19.0. Then it follows the third row to the right.
- **light:** Flat. This is a drawing, and it looks like one.
- **particles:** The first row at 13.0, the second at 15.4. The third begins at 18.4 with forty dots and gains twenty-five every two seconds. It passes the mark, at one hundred, at
  23.2 and ends, at 140, at 26.4.
- **sound:** A soft tick for every tenth dot, each a little higher than the one before. `dull` at 23.2.
- **moves, techniques:** `typography.reveal`; [`words-in-space`](../records/techniques/words-in-space.json), which is tested, with notes over the scene.
- **becomes:** A ring begins to close around the long row.

### 4 · `decision`, 30 to 38

- **shows:** An amber ring closes around the long row. The camera goes back to the left, the three rows get small, and the ring lies around the device of the house that asked,
  with a small name beside it. A short row comes back to that device: its question was answered.
- **position, camera:** At rest until 32.5. Then it rises, and the field comes back.
- **sound:** `latch` from 30.2, its click at 30.9. `node` at 33.4 for the name. One pluck at 36.0 for the answer.
- **moves, techniques:** `detection.confirm`.
- **becomes:** The field, seen from above.

### 5 · `ending`, 38 to 45

- **shows:** The field from above, with the lit dot and its ring. One white dot has an amber ring and a small name. The logo arrives at 42.0.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 41.5. Then it rests.
- **light:** From 42 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 38.6.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `begins` | 4.6 | 7.8 | Every visit begins with a name. | 3.0 s |
| `carry` | 8.6 | 11.8 | A question can carry something out. | 3.0 s |
| `short` | 13.2 | 15.6 | A name is short. | 2.3 s |
| `end` | 19.0 | 22.0 | This one does not end. | 2.7 s |
| `long` | 26.6 | 29.6 | 140 characters. Nobody types that. | 2.7 s |
| `seen` | 30.6 | 33.8 | Seen, and the device is named. | 3.0 s |
| `yours` | 34.4 | 37.4 | Nothing was stopped. You decide. | 2.7 s |
| `local` | 38.6 | 41.6 | No account. No cloud. | 2.3 s |

From 42.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration, sample data" from 4 to 38. "Works in QEMU. Not yet run on hardware." from 12 to 38.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| Under the first row | `example.org` |
| Under the second row | `printer.example.net` |
| At the mark | 100 characters |
| Above the long row | the count |
| Beside the ring | the device's name |

## Before the rough film

- **The limits of the code.** A name of a hundred characters or more, with its dots, or a single part of more than fifty (`behavioral.rs:DNS_TUNNEL_QNAME_LEN`,
  `behavioral.rs:DNS_TUNNEL_LABEL_LEN`). The scenario said "more than 100" and is corrected. The film's name has 140, in three parts, and the camera does not stop at the mark.
- **Only questions asked in the open.** The device reads questions that are sent in the ordinary way (`behavioral.rs:dns_qname_anomaly`). A device that hides its questions
  inside an encrypted connection is not read by this, and the film must not look as if every question were.
- **It reads the length, not the content.** It does not know what is packed into the name, and a film never shows a document, a password or a picture inside the row.
- **It is sometimes honest.** Some services for mail and for checking files ask for very long names. The last headline leaves the decision to a person for that reason, and no dot
  of the long row is Raspberry.
- **It only observes.** The question is answered as always, and the answer comes back at 36.0.
- **One event, then quiet.** The same device is not reported again by this rule for five minutes (`rules.rs:BEHAVIORAL_COOLDOWN_SECS`), however many such names it asks for.
- **The names are made up.** All three lie under names reserved for examples, and "Sample data" stands in the corner. The long one is three parts of letters and digits, none
  longer than a name allows, and no word can be read in it.
- **The same rule** also notices names whose letters look made by a program. That is another film: [Names no person would type](worked-names-no-person-would-type.md). Show
  the two one after the other, and never the two reasons in one film.
- **A room of its own.** HookProbe OS reads these messages for its own answers in a separate process without kernel rights (`network-messages-isolated`). A film of 90 seconds
  can show that room. This one does not.
- **What is new here:** nothing. A row of dots for a name is from the sister film, and the mark is a line of the drawing.
- **Never:** "prevents data theft", "stops data leaks".
