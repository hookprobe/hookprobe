<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Production notes

How a storyboard from [the pool](scenarios.md) becomes pictures: pace, camera, the way from the network into the device, Blender, and how a picture stays true and simple.

**State: notes, proposed.** The rules are in [Motion](../10-motion.md) and [the motion library](../11-motion-library.md). This page only gathers what a storyboard needs from them, and adds what was
learned while Follow the Dot was made.

## Pace

| Act | Share of the film | Pace | Why |
|---|---|---|---|
| 1 | An eighth | Slow, one long drift | The audience needs the quiet to feel what is lost later |
| 2 | A fifth | Faster and faster | The only act that hurries |
| 3 | A quarter | Slow again, and at rest in `method` | Here somebody must read and count. No act gets more time |
| 4 | A quarter | Calm, with one pause | A decision needs half a second of nothing after it |
| 5 | The rest | At rest | The last picture is one that we could print |

- **Give the time to `method`.** A film that hurries through its one idea to show more floors has no idea.
- **Reading time.** Words stay one second, and a third of a second for each word. Nine words need four seconds. Count it for every line before a picture is drawn.
- **One long way is better than five short ones.** A thing stops only where the story stops.
- **A count needs a rhythm.** Up to twenty, every tick is heard. Above that, tick each tenth and let the number run. Slow the last three.
- **One silence.** The [held silence](../records/techniques/held-silence.json) stands before the most important moment, once. It ends with something that one sees.
- **Three flashes a second in one place is the limit.** A count that lights a hundred doors in six seconds is near it. Measure it in the rough film, and leave room under the limit.

## Camera

- **It moves because it follows something or shows how large something is.** If it has no reason, it stands.
- **It has weight.** It never starts, stops or turns at once. Give `Stage.camera` fewer points, not more, and it rounds the way between them.
- **One lens for a whole film,** 50 mm. A change of size is a move of the camera, not a zoom.
- **It always comes to rest square** to the field, the plan or the page. While somebody reads, it rests.
- **Sharp where the story is,** soft in front and behind, and one strength for the whole film. At rest everything is sharp.
- **It never shakes,** not at a hit either. The thing that is hit gives way once. The camera does not.
- **Measure the speed from picture to picture,** and look at the pictures as well. A camera that stands and then rushes was the first fault the operator saw in Follow the Dot.

## From the network into the device

The brief asks for a way from a world map down to a trace on a circuit board. We start one step lower, at the field of dots, because a map claims places that no claim covers. The way has six
passages, and at each one something keeps its place and its size, so the audience never loses the thread.

| From | To | What goes across | By which means | What the passage tells |
|---|---|---|---|---|
| The field | The device | The ring around the lit dot. It has the place, size and colour of the gold ring on the board | A match cut, with the camera straight above | The dot is no sign. It is this thing |
| The device | The port | The point of the story, among the white ones | One take: the camera pushes in through the opening | It came the same way as everybody else |
| The port | The software | The point, as the last light before the dark | The dark opens, and the camera goes on | From what you can touch to what it asks |
| The floors | The plan of one floor | The point, which stays on the floor that holds it | The camera turns until it looks straight down | Now it counts |
| The plan | The record | The counted points | They draw together | Many tries are one event |
| The record | The real page | The record, which lies down under its own words | The page stands in the space, and the camera ends square in front of it | This is not a picture for an idea. This is the product |

- **The scale changes twice:** from a field of metres to a board of centimetres, and to a contact of millimetres. Do not skip a step, and do not add one: each costs about five seconds.
- **Go in once.** The dive into the device happens once in a film. The way back is a cut to the field, and needs no journey.
- **Inside the software there is no scale.** A floor is not smaller than a contact. So the passage is the dark, and not a further zoom into the chip.
- **Do not fly along a trace into the processor** as if the software lived in a place on the board. The frame reaches the processor, and then the picture changes its kind: from `illustration` to `architecture`.

## Blender

Everything is drawn in Blender, on [`film_kit.py`](../../tools/brand/film_kit.py), and words and real pages by a Chromium browser. No picture comes from an AI model. Take an example from
[`film_examples.py`](../../tools/brand/film_examples.py) before you build anything new.

| For | Use | Take care |
|---|---|---|
| The field | `Stage.grid`, and `Net.dots` for instances on its points | Every dot has a number that stays. Without it, motion blur draws streaks between dots that have nothing to do with each other |
| Life in the field | `Net.noise` and `Net.drift` on the light and the size | Never on the place. Dots do not travel |
| Traffic | Points that follow a curve: the row, the wire, the way over the copper | Each a little different in pace. The way is the real way of the signal |
| Counted things | One point for each thing counted, placed by a list | The number in the picture is the number in the code. Name the constant in `proof`, as `file:symbol`, and a change of the code names your film |
| Something that was here | `Net.simulate`: a Simulation Zone that keeps only the memory | What moves the shape stands after the zone. `Stage.draw` calculates the simulation first and draws then |
| The ring | `Stage.ring`, with the share that is closed as a function of time | It closes once, and at rest it is closed or open, never half |
| Words in the picture | `Net.room` darkens the dots behind them, wherever the camera is | No letter stands on a dot |
| Notes with numbers | `Stage.seen` and `Stage.moment` write down where and when. Our page draws the note there | The camera rests while a note is read |
| The board | `Stage.device`: the board of Follow the Dot, built once from the maker's datasheet | Light from the side, and something bright that the metal can show. "Illustration" beside it |
| The sound | `Stage.moment` for everything that is heard | The sound takes its times from the picture, never the other way round |

- **Draw the rough film first:** `film.py make brand/films/NAME --draft`. It has few samples and no blur, and shows the timing alone. The operator sees it before anything is drawn in full.
- **A finished film takes ten to twenty minutes for each format.** Look at the load of the machine before you start a long drawing. Other work shares it.
- **Each format has its own camera.** Upright, wide and square are composed anew.
- **The last seconds are flat:** the exact colours of the palette, without light and shade.
- **Watch the film, not only one picture.** An agent sees still moments and can measure them. It cannot say that it watched or heard a film: a person does that.

## True, and still simple

**Four tests for a picture.**

1. **Take the words away.** Does it still say something? A row that is too even does. A shield does not.
2. **Is the number from the code?** Then name the place, and show the number large. If there is no number, do not make one up.
3. **Is the order the order of the code?** A step that is not there is not drawn. A floor that asks later does not ask first.
4. **Does the scene say what kind it is?** `footage`, `architecture`, `illustration` or `planned`, with "Sample data", "Illustration" or "Planned" where a viewer could take it for more.

**One new term in a film.** The picture explains it, and the words on the screen use the language of a neighbour.

| An engineer says | The screen says | The picture |
|---|---|---|
| Source address | The stranger, the visitor | A point that comes from one place |
| Port | A door | A dot in a row of dots |
| Port scan | Looks for an open door | Many doors, tried once each |
| Rate limit | Held back | A queue at a ring |
| Alert, detection | Seen | A ring that closes |
| Observe only | Nothing was stopped | The traffic goes on through the ring |
| Beaconing | Calls home, to the second | An even row on a line of time |
| Lateral movement | Goes visiting | Neighbours that go dark, one by one |
| TLS, encrypted | Sealed | A point with a dark middle |
| DNS query | Asks for a name | A short row of dots that rises |
| Signature check | Signed? Yes | A question and its answer |
| Evidence | What it saw | The real page |

**What a film never says.** Each claim has its own list of sentences that go too far, in its record under `never`. Read it before the words are written. The words that we never use at all are in
[Voice](../02-voice.md#words-we-do-not-use).

**When the picture and the truth disagree, the truth wins.** If the strongest picture needs the device to do something that it does not do, the picture goes, and the scenario goes to
[Parked](scenarios.md#parked).

## Before you show it

```sh
python3 tools/brand/lint.py                          # the story is complete, the words are ours
python3 tools/brand/film.py make  brand/films/NAME --fonts DIR --draft
python3 tools/brand/film.py check brand/films/NAME   # size, loudness, flashes, reading time, the last picture
python3 tools/brand/library.py repeats NAME          # what it has in common with our other films
python3 -I tools/factory/links.py show CLAIM         # the code behind the claim, and whether it changed
```

Then somebody who did not make the film says in one sentence what it is about. If the sentence is a list of features, begin again. The last question is the operator's: is this merely an
animation of something, or does it make people understand and feel something?
