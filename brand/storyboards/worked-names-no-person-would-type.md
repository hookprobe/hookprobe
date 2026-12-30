<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: Names no person would type

[Scenario 17](scenarios-2.md#17--names-no-person-would-type) taken through [the five acts](template.md), shot by shot, for 45 seconds. It can be copied into
`brand/films/names-no-person-would-type/film.json`.

**State: a storyboard, proposed on 2026-12-30.** There is no film project, no rough film and no approval. The operator sees the idea first.

The claim is `beaconing-and-generated-names`. The device observes here, and blocks nothing.

## The idea

| Entry | Answer |
|---|---|
| `subject` | How HookProbe OS notices a device that asks for names which a program made up |
| `meaning` | Every visit on the internet begins with a name. Some programs make up a new one every hour, so that nobody can put them on a list |
| `conflict` | A made-up name is not on any list, because it did not exist yesterday. Nothing is known about it. There is only the name itself |
| `takeaway` | The device looks at how a name is built. People choose names that they can say. A name of sixteen different letters without one vowel collects points, and from 600 it is written down |
| `feeling` | Curiosity, then the small pleasure of seeing a pattern with one's own eyes, then calm: it is noted, and nothing was broken |
| `idea` | Under each letter stands a dot. A vowel is bright, and every other letter is dim. A name that people chose flickers. A made-up one is a dim row |
| `arc` | From a house where one device asks three odd questions, to a page where three names stand one under the other, and back to the house, where that device has a ring and a name |
| `carries` | The name. It is a point that leaves a device, then a row of letters with dots under them, then a number |

## What the pictures stand for

| We see | It means |
|---|---|
| A short row of dots that leaves a device | A question: where is this name? |
| A name in the code face | The name that was asked for |
| A bright dot under a letter | A vowel |
| A dim dot under a letter | Any other letter |
| Short bars beside a name | The points that the name collects, and for what |
| The amber ring and a name | The device has noticed it and says which device asked. The question was answered as always |

## The shots

Forty-five seconds, thirty pictures a second. There is no `device`, no `door` and no `floors`: names are read by the DNS filter, not on the floors, and a picture for that place still needs a yes.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 4 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 4 to 12 | illustration | `names-by-device` |
| 3 | `method` | 12 to 31 | architecture | `beaconing-and-generated-names`, `os/kernel/kernel/src/dga.rs:score`, `os/kernel/kernel/src/dga.rs:DGA_THRESHOLD` |
| 4 | `decision` | 31 to 37 | architecture | `observe-by-default`, `device-names` |
| 5 | `ending` | 37 to 45 | illustration | `no-account-no-cloud` |

### 1 · `night`, 0 to 4

- **shows:** The field at night, with the lit dot and its ring. The white dots of the house are calm.
- **position, camera:** Low and close above the field. A slow drift, which goes on to second 12.
- **sound:** `bed`. `node` at 1.4.
- **moves, techniques:** `grid.reveal`, `node.activate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** One white dot on the left gets bright.

### 2 · `arrival`, 4 to 12

- **shows:** One device asks for a name: a short row of dots leaves it and travels to the lit dot. Then it asks for another, and for a third. The three rows are of different lengths. An
  answer goes back each time.
- **particles:** The questions leave at 5.5, 8.0 and 10.5.
- **sound:** A dry `step` for each question. They do not come at an even pace: this is not the film about the clock.
- **moves, techniques:** `signal.propagate`; [`signal-journey`](../records/techniques/signal-journey.json).
- **becomes:** The third row of dots stops at the lit dot and turns into letters.

### 3 · `method`, 12 to 31

- **shows:** Three names stand one under the other in the code face, each with a row of dots under its letters. The first is `weather.example`, and its dots flicker: dim, bright, bright,
  dim, dim, bright, dim. The second is `printer.example`, and it flickers too. The third is `xkqzvwplhtrbnmdg.example`. Its sixteen dots are all dim. Then four short bars appear beside
  the third name, one after the other, each with a word and its points. A number adds them up and stands at 830. A thin mark at 600 lies far behind it. The first two names have no bars.
- **place:** Plain ground, seen as a plan.
- **position, camera:** Square to the names, at rest.
- **light:** Flat. This is a drawing, and it looks like one.
- **particles:** The names at 13.0, 15.0 and 17.5. The bars at 21.0, 23.0, 25.0 and 27.0. The total at 28.5.
- **sound:** Each row of dots is heard as it appears: a pluck for a bright dot and a dull tap for a dim one. The first two names have a rhythm. The third is sixteen dull taps. A soft
  tick for each bar.
- **moves, techniques:** `typography.reveal`; [`words-in-space`](../records/techniques/words-in-space.json), which is tested.
- **becomes:** A ring begins to close around the third name.

### 4 · `decision`, 31 to 37

- **shows:** An amber ring closes around the third name. Beside it appears the name of the device that asked. Behind the ring a small white point goes back to that device: the question
  was answered.
- **position, camera:** At rest. At 35.0 it begins to rise.
- **sound:** `latch` from 31.2, its click at 31.9. `node` at 33.0.
- **moves, techniques:** `detection.confirm`.
- **becomes:** The ground is the field, seen from above.

### 5 · `ending`, 37 to 45

- **shows:** The field from above, with the lit dot and its ring. One white dot has an amber ring and a small name. The logo arrives at 42.0.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 41.5. Then it rests.
- **light:** From 42 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 37.6.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `asks` | 5.0 | 8.4 | One device asks for a name. | 3.0 s |
| `another` | 9.0 | 11.6 | Then another. And another. | 2.3 s |
| `say` | 13.4 | 16.8 | People pick names they can say. | 3.0 s |
| `program` | 18.0 | 20.8 | A program does not care. | 2.7 s |
| `sixteen` | 22.0 | 25.0 | Sixteen letters. No vowel. | 2.3 s |
| `points` | 28.6 | 30.8 | 830 of 1,000. | 2.0 s |
| `seen` | 31.8 | 35.8 | Seen, not blocked. It could be a mistake. | 3.7 s |
| `local` | 37.6 | 41.6 | No account. No cloud. | 2.3 s |

From 42.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration" from 4 to 37.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| First bar | all letters different · 300 |
| Second bar | no vowel · 250 |
| Third bar | five consonants together · 200 |
| Fourth bar | long · 80 |
| The mark | noted from 600 |
| Beside the ring | the device's name |

## Before the rough film

- **The points are worked out with the arithmetic of the code**, for exactly this name (`dga.rs:score`). Sixteen letters that are all different give 300. Fewer than one vowel in
  ten letters gives 250. Five letters in a row that are not vowels give 200. A length of 15 or more gives 80. Together 830. If the name in the picture changes by one letter, work
  it out again.
- **The first two names give 0.** They are short and have vowels. A long name of ordinary words gets some points and stays far below 600: check any other example before it is used.
- **The letter y counts as a vowel** in the code. The made-up name has none.
- **Who sees the name.** The device is asked for names because it is the DNS server of the house. A device that asks somewhere else is another film:
  [scenario 18](scenarios-2.md#18--the-side-door).
- **A name must have been allowed** to be scored this way. A name that the filter refuses is handled by the filter, and is not this event.
- **It never blocks.** The answer goes back in the picture, so nobody thinks the question was refused. A made-up name can belong to an honest service, and the last headline says so.
- **Only names under a domain reserved for examples.** No real name, and no name of a company.
- **A second check exists** in the packet path, for long parts with many different characters and many digits (`behavioral.rs:DNS_DGA_MIN_LABEL`). The film does not show it.
- **What is new here:** dots under letters, bright for a vowel and dim for the rest, and bars with points. They use white only. The operator has not seen them yet.
- **Never:** "finds all malware", "detects every infected device".
