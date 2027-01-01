<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# The motion design library: what we had, what others use, what we measured (2026-12-29)

Research and report for [ADR 0098](../adr/0098-motion-library.md). How to use the library is in [its chapter](../../brand/11-motion-library.md).

The questions: how do people who are good at this make their films, which open programs could make ours better, and what should we keep from one film to the next?

**Answer.** What makes their films good is not a program that we lack. It is one idea carried by one thing, light with a reason, and a system that moves by a rule. Blender does all of it on this
computer. We built a library and a small kit on it, and added no program, no model and no subscription. The one other program we tried gave the same picture as our own page.

Every fact about a program or a licence below was read at its source on 2026-12-29. It is no legal advice: before a model or a program is used in commercial work, the operator approves its terms.

## 1. What we had

| Part | State on 2026-12-29 | What we did with it |
|---|---|---|
| `tools/brand/film.py`, the studio | Works: words, Blender scene, sound, cut, check, page | Reused. Not changed |
| `film_moves.py`: camera with weight, soft ends | Works | Reused by the kit |
| `film_sound.py`: eight voices, driven by events of the scene | Works | Reused for every example |
| `film_measure.py`: reads a finished film back | Works, for our own films | Reused to study the films of others |
| `film_journey.py`: "Follow the Dot", with a device model from the maker's datasheet | Works. In the hands of another session | Read only. The kit takes the device from it, so there is one model |
| `brand/motion.json`: nine movements, times, sounds | Complete. The operator approved the nine movements on 2026-12-30; times and sounds beside them are proposed | Named by the entries, not changed |
| Records with states, seals and a check (ADR 0091) | Works for claims, assets, productions, pages | Extended by two kinds |
| FigCraft | Works, for flat sketches. It has no space, light, camera or sound | Not used for films |

**Missing:** a place for a technique, a catalogue of what others do, parts that a second film can use, a way to see that films repeat each other, a way to measure a film of somebody else.
**Twice:** a few helpers (colour, light, smooth steps) stand in `film_scene.py` and `film_journey.py`. The kit is their third home, and should become the only one when the film is finished.

## 2. How others do it

The catalogue is in [the chapter](../../brand/11-motion-library.md#what-we-learn-from), with links: twenty works, each with what we make of it. What they have in common:

- **One system, not many effects.** Ducky 3D builds a flow from one noise field and changes its numbers. We do the same with a rule that means something: from neighbour to neighbour.
- **Memory.** Simulation Zones let a dot know what happened before. That gave us the afterglow, the lag of a swarm, and the signal that spreads.
- **The camera decides what matters.** Focus, distance and a slow start do more than any glow.
- **Something small stays the same through the whole film**, and leads the eye over every cut.
- **They plan it.** The breakdowns by Jack Vaughan, Mikey Dowdle and Arsacre spend much of the time before the first key frame.
- **Agents that write scripts** are how the newest channels work: a tool that a program can run without a window, a set of written skills, and a loop of drawing and looking. Our studio already
  works like that. What we lacked were the skills and something to begin from.

**Read, and not watched.** We read pages, titles and texts. Nobody has watched and measured these films yet, so every one has the state `found`. Two that the operator named could not be found: the
video by Robin Ruud (we found the author's page), and the work of Khamurai (we found one mention). A link from the operator would close both.

## 3. Other programs

"Here" is this computer: Apple M5 Pro, 24 GB of memory, macOS.

| Program | What it solves | Better than what we have? | Licence of the code | Runs here | Decision |
|---|---|---|---|---|---|
| **Blender 5.3**, Geometry Nodes and Simulation Zones | Space, light, camera, systems | It is what we have | GPL-3.0-or-later. Films made with it are ours | Yes, in use | **Build on it** |
| [Motion Canvas](https://github.com/motion-canvas/motion-canvas) 3.17.2 | Exact diagrams and words, written as code | No. Same picture, same time in our test | MIT. Commercial use is allowed | Yes, tried in a folder outside the repository | **Do not add.** Look again if a film has minutes of diagrams |
| [Revideo](https://github.com/midrender/revideo) 0.11 | The same, made for servers | No | MIT | Yes | Watch |
| [HyperFrames](https://github.com/heygen-com/hyperframes) 0.10 | A web page as a film, made for agents | No: `film.py` works the same way | Apache-2.0 | Yes, needs FFmpeg | Watch. It confirms our way |
| [Remotion](https://github.com/remotion-dev/remotion) | Films from React | No | **Not open source.** Free for a business of up to three people, a paid licence above that | Yes | No |
| [Manim CE](https://github.com/ManimCommunity/manim) 0.22 | Mathematics that moves | Only for formulas, and we have none | MIT | Yes | No need |
| [Natron](https://github.com/NatronGitHub/Natron) | Joining layers with nodes | No: Blender's compositor does it | GPL-2.0-or-later. Last stable release 2022 | Yes | No |
| [ComfyUI](https://github.com/Comfy-Org/ComfyUI) 0.50 | Pictures and films from models | Only for a mood, never for the product | GPL-3.0. **Each model has its own licence, see below** | Yes, with small models, slowly | Wait for a film that needs it |
| [TRELLIS](https://github.com/microsoft/TRELLIS), TRELLIS.2 | A 3D shape from a picture | No: it invents what it does not see, and our hardware must be exact | MIT; parts that it needs have licences of their own | **No.** Linux with an NVIDIA card of 16 or 24 GB | No |
| [AI Motion Studio](https://github.com/gmidave/ai-motion-studio) | Skills and tools for agents that make motion graphics | Its idea is good, and we took it: written skills, and looking at each result | MIT in its README; GitHub could not confirm it. Twelve days old | Yes, with HyperFrames, Remotion and FFmpeg | Do not add |
| [Blender MCP](https://github.com/ahujasid/mcp-for-blender) and the [one from Blender Lab](https://projects.blender.org/lab/blender_mcp) | An agent works in an open Blender | Faster for trying things out | GPL-3.0 | Yes | **No.** It runs any code that the model writes, and the first one also sends usage data. Our scripts go through a pull request |

### Models: the licence of the weights is not the licence of the code

| Model | Makes | Licence of the weights | For a business in Romania | Size, and does it fit |
|---|---|---|---|---|
| FLUX.2-klein-4B | Pictures | Apache-2.0 | Allowed | 16 GB of weights. Tight |
| Z-Image-Turbo | Pictures | Apache-2.0 | Allowed | 33 GB. Only a smaller version |
| Qwen-Image | Pictures | Apache-2.0 | Allowed | 58 GB. No |
| FLUX.2-dev | Pictures | Non-commercial | **Not allowed** without a paid licence | — |
| SDXL | Pictures | OpenRAIL++-M, with rules on use | Allowed within its rules | 7 GB. Yes |
| Wan 2.2 | Films | Apache-2.0 | Allowed | 34 to 126 GB. No. Somebody reports 82 minutes for two seconds on an Apple M1 Max |
| LTX-2 | Films | A community licence with conditions on size of the business | Read it before use | Large |
| HunyuanVideo, Hunyuan3D | Films, 3D | Tencent's community licence | **Not allowed: it does not apply in the European Union** | — |

A licence that allows commercial use does not say who owns the picture, or what the model was trained on. If the operator ever wants one, we propose to begin with FLUX.2-klein-4B, for one picture of a
mood, with its record beside it.

## 4. The benchmark: one brief, three ways

**The brief.** A glowing HookProbe node is attacked. The audience discovers that it is no dot on a screen but a monitored device, and that HookProbe sees the attack.

**The idea, the same in all three.** One dot is many. The dot is hit. It opens, and out come its connections, about a hundred points in a heap. They stand in rows: a row is a visitor, a column is a
port. Every visitor uses a few ports. One row is full. Nobody has to explain an attack to somebody who sees that. Then everything goes back into the dot, the full row becomes one red point, and the
amber ring closes around it. The picture is the method: our detector counts the different ports of one source, and from fifty on the device slows it down
(`SCAN_PORTS_RATELIMIT` in [`ratelimit.rs`](../../os/kernel/kernel/src/ratelimit.rs)). The connections are made up, and the film says so all the time.

It is a film of its own, [`follow-the-dot-lab`](../../brand/films/follow-the-dot-lab/README.md). "Follow the Dot" itself was not changed.

| | A. Everything in Blender | B. Blender, and notes drawn over it | C. Blender, and a plate for the sky |
|---|---|---|---|
| What is different | Two words stand in the space. The camera leans more | A calmer camera. Addresses, ports, a count and the limit, drawn at places that Blender measured | The ground is replaced by a soft sky far behind |
| The notes, the plate | — | Our own page in the browser. Tried with Motion Canvas too | **A stand-in that our own code calculates.** No model was used, and ComfyUI is not installed |
| Length, size | 17 s, 1280 × 720, 30 pictures a second | The same | The same |
| Time to draw, four at once on one computer | 246 s, the scene 217 s | 253 s, the scene 212 s, the notes 11 s | 258 s, the scene 233 s |
| File | 15.8 MB | 15.9 MB | 16.0 MB |
| Code beside the shared scene | None | 33 lines | About 20 lines, and a picture that needs a source, a licence and a yes |
| Computer | This one | This one | This one for the stand-in. A model needs 16 GB of memory for itself, and more time |
| Draws the same twice | Yes. Two separate drawings of the scene of B had the same pixels in all 51 pictures that we compared | Yes | Yes with the stand-in. A model only with the same version, seed and machine |
| To look after | Blender | Blender and a page | Blender, a second program, a model, and its licence |

**What the makers think.** The operator chose the way (below), and has not given marks for the single questions.

| | A | B | C |
|---|---|---|---|
| Visual quality | Good. Calm, deep, clear | Good, and the richest picture to look at twice | Weaker. The haze takes the contrast from the dots, and the dot loses the light that it throws on the ground |
| Originality | The idea carries it | The same | The sky could be from anybody |
| Storytelling | **Best for a first look.** One understands the full row without reading | **Best for somebody who asks how.** The count passes the limit in front of one's eyes | Nothing is added |
| Brand | Fits | Fits | A sky behind the grid says something that we never decided |
| Technical accuracy | True | True and exact: addresses, ports, the limit | True, behind a picture that means nothing |
| Can be used again | The scene, the kit | The same, and the page for any other list | The check for a plate |

**Decided by the operator on 2026-12-29: A is the way to make films, and B when a film has to explain. No AI model is added.** That is what we had proposed. A and B are one scene with one switch, and C is not worth a model
today. The decision is in [ADR 0098](../adr/0098-motion-library.md#decided-by-the-operator-2026-12-29-how-we-make-films).

**Motion Canvas against our own page.** The same notes, drawn twice over the same places: 255 pictures in 10.8 seconds with Motion Canvas and in 10.9 with ours. We could not tell the pictures apart. The code is 47 lines
against 33. It would add 33 packages, and its last release is two years old. Its way of writing time as a story ("do this, then that") is pleasant for long diagrams. We have none.

**Compare them yourself:** `python3 tools/brand/bench.py make a b c --fonts DIR`, then `python3 tools/brand/bench.py page`. The page plays all of them together, and has a row for each question.

## 5. What was built, and what is only proposed

| | State |
|---|---|
| 29 techniques in six groups | **23 were drawn and looked at.** The operator approved ten of them on 2026-12-30. **6 are proposed:** `light-in-air`, and five about sound that no person has heard yet |
| Fifteen examples: code, film, picture, sound | Built, the last three on 2026-12-30. Two were drawn a second time, and the pictures were identical |
| 20 references with links | Pages read. No film watched and measured |
| Seven skills in `.claude/skills/` | Written, and a test checks that what they name exists. Not yet used in real work |
| Check: rules K2 and A2, 17 tests | Built, in gate g0. While we worked, A2 stopped us once: an example had been changed after it was recorded |
| Search, catalogue page, comparison with older films, study of a film | Built and used |
| The benchmark | Drawn: A, B, C, and B with the notes from Motion Canvas. The operator chose A, and B to explain |
| [ADR 0098](../adr/0098-motion-library.md), the chapter | Accepted by the operator on 2026-12-29. No technique is approved by this |

**Two mistakes that only the moving film showed**, and that the kit now prevents: motion blur joined dots that have nothing to do with each other, and it pushed a Simulation Zone on by itself, which made a dark disc
grow in the middle of the network. Both were invisible in every single picture that we had tested. That is why a technique needs a film, and somebody who watches it.

**Three entries did not keep their own promise**, although we had recorded them as tested. In `ethernet-passage` a contact hid the red one for four pictures. In `macro-dive` the amber dot moved by a fifth of the
picture. And `evidence-graph` spoke of cause and effect, while the device only links things and knows no order. All three are corrected, the first two were measured. So whoever approves an entry goes through its `checks` one by
one. Some of them only a person can answer, such as "a person who knows the board recognises it".

**The other fifteen were measured on 2026-12-30**, picture by picture, before any of them is shown to the operator. Five examples were corrected:

| Example | What was wrong | Now |
|---|---|---|
| `particle` | The camera stopped within one picture while the ball went on. 720 motes stood for nothing that is counted | It goes on until the cut. 100 motes, the number of doors that makes a port scan certain in `ratelimit.rs` |
| `network-awakens` | After two seconds every dot in the picture knew it, so nobody saw an edge | 1 % of the picture at 1.5 s, 29 % at 3 s, 98 % at 5 s |
| `signal-journey` | Slow at the end, although the approved movement says "slow at first, then faster". The last dot was black for three pictures | As the movement says. The last dot is grey until the amber one grows |
| `hardware-reveal` | The camera went away and not nearer, and the processor was sharp for less than a second | Nearer, then still. Sharp from 3.5 s to the end |
| `evidence-graph` | The camera stopped a little before it had come to rest | It comes to rest |

`macro-dive` had the same fault at its last point, 0.2 s before the end. It is approved, so it was shown to the operator first, beside the repair, and repaired after their yes. Its picture is the same. The words of `ethernet-passage`, `detection-layers` and `camera-with-weight` said more than
the films show, and were corrected. **`cause-to-effect` has no example that keeps its words:** the device knows no order, and the approved movement `network.connect` says "these two belong together".

**Three ideas got their film on the same day.** `data-moves-it` and `one-dot-is-many` read one file of made-up connections, and nothing in the code names the attacker: the film finds who tried a hundred ports. With a file in
which nobody does, the first film stays white, and the second one refuses to be drawn. Before that check, it would have coloured a harmless visitor with nine ports red. `match-on-shape` is one ball and one camera for two
worlds: the dot jumps by 0.2 pixels at the cut. **`light-in-air` was tried outside the library**, with and without the beam. The beam gives size, and it hides the ports behind it in grey. By its own check ("the scene is worse
without it") it did not win. The operator decides.

## 6. What this does not show

- **B is not in the film engine yet.** The benchmark tool lays the notes over the scene. `film.py` has no step for it, so the first film that explains needs one.
- **Nobody has heard the sound.** It begins at the right pictures; if it is good, a person must say.
- **The quality is a draft:** 960 × 540 for the examples and 1280 × 720 for the benchmark, with 16 samples.
- **The times** were measured while other drawings ran. They compare the ways, and they are no promise. B was drawn once more after that, because some points had crossed a line of text.
- **The device** in three examples is the model of "Follow the Dot". If that film changes it, those examples must be looked at again, and the fingerprint does not
  see that. A test only sees when the device needs a name that our kit does not give it. We added that test because it happened: the finished film uses one colour and one measure more, and all three examples
  stopped, while git saw no conflict and our tests were green.

## 7. Why our films looked like drafts

On 2026-12-30 the operator said that our films look like drafts, even though they are made in Blender, and sent sources to learn from. The operator is right. Our first answer was wrong, and it is
written down here because the mistake is the finding.

### The first answer, and why it failed

We read the pages of the sources and their chapter lists, and concluded that a picture looks drawn because of how it is calculated and what its surfaces are made of. We built a look for that: light
that is followed where it goes, full HD, round edges, a skin on every surface. It kept the lamps and the shapes of each scene. The operator saw the pictures and said that they looked like the first
draft, and then that they did not like the look. It is taken out.

We had not looked at one picture of the films that the operator sent. A film has to be taken apart as pictures, not as a page about it.

### The sources, picture by picture

We then looked at the films themselves: a sheet of stills for each, at known seconds, and the spoken text where there is one. No picture, sound or file of them is in the repository.

| Source | What its pictures show |
|---|---|
| A designer's video of 32 minutes about films that a language model writes | The rooms that look like photographs are not drawn in 3D. A model that makes pictures gives a still of a room and a second still of the same room in another light, and a model that makes video gives the change between them. The product screens are the real ones, laid over the picture with depth and shadow. The operator decided on 2026-12-29 that no such model is added, so this way is closed to us |
| A castle by a lake at night, built in Blender by a program, 46 s ([the record](../../brand/records/references/stefan-night-castle.json)) | The film shows the grey build and the finished picture of the same plain cones and boxes. The grey build looks like our drafts. The finished picture does not, and only light and colour changed: a blue sky that is lighter at the horizon, dark hills in layers, warm light only in the castle, water that mirrors it, and much empty space |
| A small synthesizer on black, made in Blender, 10 s, in a gallery of such films | Light from above and behind, so that edges shine and the sides to the camera stay dark. A pool of light on the floor that fades to black. Close shots with a very soft front and back first, the whole device last, small, with more than half of the picture dark. The key that is pressed lights up |
| A journey through a particle collider, made in Blender, 34 s, same gallery | Lamps that one sees, as long bright lines on glossy round surfaces. The camera always travels forward. The brightest picture is the climax |
| A glass skull of a robot, made in Blender, 30 s, same gallery | A charcoal background, not black. Soft light from above. A close shot needs true small detail |
| Two flat films of the same gallery, 40 s and 26 s | No 3D at all. They win by structure, rhythm and letters: one idea and one number in a scene, a small figure that carries the story, an end that returns to the start |
| A lesson on lighting a product in Blender, 14 minutes ([the record](../../brand/records/references/onlyrj-light-behind.json)) | No lamp in front of the subject: the lesson calls that boring. A large lamp above, through a sheet that scatters it. A second lamp at the side and a little behind. Bright panels behind the subject, a dark floor that mirrors, and the lamp switched on as an event |
| A course on cinematic light in Blender, 13 hours, for money | Read: its page and its free trailer. It names a key light from behind, a night built in layers, and projectors. Not bought: a purchase is the operator's decision |
| A free guide to light in 3D | Read: its outline, which ends with "Every light must have a job". The guide itself asks for an e-mail address. None was given |

What we read before, and what it was worth: a skill for films made in Blender (MIT licence) says that a picture gets real from its scene and not from an effect afterwards, which is right and which we
applied to surfaces only. The course of Blender Studio needs a subscription, and we read its chapter list alone. A shop for stock films showed dense detail, a short depth of field, strong contrast and
much neon; the brand has no neon and no glow.

### What the films that look real share

None of them lights its subject from the front, and none of them is evenly bright. From that we took seven rules, which are `light` in [`motion.json`](../../brand/motion.json) and are shown in
[the motion chapter](../../brand/10-motion.md#light): the lamp behind, the dark picture, one warm light, the ground that mirrors, depth, the light that answers, and one job for every lamp.
They fit the brand without a new colour: our night is the colour of our ground, and our one warm light is our amber.

### What we built

- **The principles as numbers, and a program that asks a film about them:** `craft` in `motion.json`, `film_craft.py`, `library.py review` ([ADR 0098](../adr/0098-motion-library.md)). It found words too near the edge in five
  films, and in two of them words that stood too briefly to be read. Two of the five were ours to repair. Three are approved and stay as they are.
- **One still, before anything was built.** Our dot field at night, with the same dots and the same three colours as the first draft. Eight rounds, each for one named fault: a pale sky over half of the
  picture, a ground burnt white because it mirrored the lamp, a far field that was too bright, a mirror image brighter than the dot. The operator saw it beside the first draft and said that it fits the brief.
- **The light as a part of the engine:** [`film_light.py`](../../tools/brand/film_light.py), with its numbers in `light`. The engine draws that still again from the data.
- **A film of ten seconds from a beat sheet:** [`one-light-at-night`](../../brand/records/techniques/one-light-at-night.json), two shots and one cut. The review found that the first version was cut
  while its camera had nearly stopped, and now asks every cut for its speed.

### The device, in the same kind of light

The operator said that the film of the dot field fits, and the next step was the device. The numbers of `night` do not carry over, and the seven rules do.

| What we tried | What the picture showed | What we keep |
|---|---|---|
| The lamp somewhere behind the device, as in `night` | Only the nearest edge of the processor was lit. The lid and every other part stayed black | The lamp stands exactly behind the device **as the camera sees it**: camera, device and lamp are on one line |
| That lamp at the height of `night` | The flat metal lid mirrored the lamp into the lens. It was plain white, and the amber dot was no longer the brightest thing | The lamp stands higher than that angle. The lid is dim with a gradient, and its edges still catch the light |
| An open lens, as for the dots | The small parts were a soft band without shape | A smaller opening: front and back are still soft, and the parts read as parts |
| The second lamp of `night`, for a pool on the ground | With it, without it and with ten times as much, no point of the picture changed by more than 3 of 255 | By the rule `job` it is not there. `bench` has one lamp |
| The dot's own small lamp, from its first picture | While the dot was still half grey, its own lamp made it white | Its light comes when the dot is amber |

Seventeen stills at a quarter of the size, each for one named fault, and then one at full size. The operator saw it beside the picture of today's film and said that it fits.
The numbers are `light.bench`, and the example is [`device-at-night`](../../brand/records/techniques/device-at-night.json): seven seconds, two shots, one cut. The sharp place travels
from the near corner of the processor to the middle of its lid, the dot arrives there, the light answers, and the film is cut to the whole device with the dot on the same spot of the picture.
It is tested from eight of its pictures at full size and from numbers over all 210: from one picture to the next it changes by 0.11 of 255 in the middle and by 1.1 at most, except at the cut;
the amber is our amber to the last digit, nothing else in a picture is brighter once the dot is lit, and the dot stands at 39 % and 61 % of the picture before the cut and after it.
Two things in it are thin: for a second before the cut, and for all of the second shot, nothing happens but the camera coming nearer. The operator watched it on 2026-12-30 and said that it fits.

The amber dot on the device is our sign for "this is watched". The device has no such lamp. The entry says so, and a film with it says "Illustration" on the screen.

### From the map to the table

The operator said that the film of the device fits, and the next step was ours to choose. We tried two things.

**A real page of Mission Control in the same light.** We photographed the page with the sample data and stood it as a panel on the ground of `night`. It gains little, and it is not built in.
A page is its own light, so no lamp shapes it, and the approved film of the page already shows it near and slanted, with one line sharp. The panel would also be a thing that does not exist.

**One film in both lights.** The operator chose it: a dot of the field lights up, the camera goes to it, the picture is cut, the dot stands where it stood, and around it is the device.
The beat sheet came first, then stills of the cuts.

| What we tried | What the picture showed | What we keep |
|---|---|---|
| The camera of the field worked out from the tested near view of the device | At the cut the dot stood at the same place within 0.4 % of the picture, and was as wide within 1 % | The tested view is the given one, and the others come to it |
| The tested far view of the device as the last shot | The lid and the parts around it, and not the whole device | A new view from further away |
| That view from above, 14 to 21 degrees with a short lens | A black table: it mirrors what is above the far wall, and the wall of `bench` is low | The camera stays low |
| A far wall of 700 mm in place of 120 | The table mirrors the wall everywhere. The tested near view changes by up to 32 of 255 | Not changed. It is the operator's decision |
| Far and low with a long lens, 8 degrees and 105 mm | The table mirrors the wall in the upper part of the picture, and the whole device is seen | The last shot |

Six stills at full size, the last picture before and the first after each cut. The operator saw them on 2026-12-31, said that they fit, and asked for the film to be built in.
The example is [`map-to-table`](../../brand/records/techniques/map-to-table.json): ten seconds, four shots, three cuts. It names its second light as `then`. Both stages are built at the
start, and every thing is shown on its own side of the match cut only. It is tested from twelve of its pictures at full size and from numbers over all 300.
At the match cut the dot stands at 39.9 % and 60.9 % of the picture before and at 40.0 % and 60.6 % after, 10.0 % and 10.05 % wide, and it is our amber to the last digit on both sides.
From one picture to the next the film changes by 0.21 of 255 in the middle and by 0.9 at most, except at the three cuts. All three cuts come at 43 % of the camera's top speed.
We have not watched it as a film or heard its sound. The operator saw the test film on 2026-12-31 and said that it fits. Nothing is approved by that.

**The last picture.** The last shot was half as light as every other shot: a mean light of 22 of 255 against 36 to 65, and 47 % of it under 16 of 255, which is nearly black.
The rule `dark` says that the dark is never black. The cause is the far wall of `bench`: it is 120 mm high, and from 380 mm away the table mirrors what is above it.

| What we tried | What the picture showed | What we keep |
|---|---|---|
| A far wall of 300, 500 and 700 mm, the same view | The table is navy. Nearly black: 14 %, 12 % and 12 % of the picture. At 300 a dark corner is left | 700 |
| That wall, and the camera 12, 16 and 20 degrees above the lid in place of 8 | From higher the lid, the gold rings and the parts of the board show. The table mirrors less from higher up: a mean light of 29, 25 and 23 | 16 degrees |
| The tall wall in the last shot only, and the low one in the near shot | The near view is the picture that was tested, with other grain: in blocks of 16 by 16 points it differs by 0.16 of 255 in the mean and by 1.0 at most. Pictures of the field, which no wall of the device reaches, differ as much | Built in |

The operator saw the last picture three ways on one sheet, as it was, with the tall wall, and with the tall wall and the camera at 16 degrees, and chose the third.
`light.bench` has a second height for its far wall since then, `tall`. The film shows the low wall in its near shot and the tall one in its last shot.
The film was drawn again, and it is tested again from twelve of its pictures at full size and from numbers over all 300.
In the last shot 14 % of the picture is nearly black, and its mean light is 25 of 255: it is still the darkest shot, and no longer a black one.
The dot stands at 39.5 % and 60.9 % of the picture before the last cut and at 39.5 % and 60.3 % after it. The pictures before that cut are those of the first test, with other grain.
From one picture to the next the film changes by 0.23 of 255 in the middle and by 0.9 at most, except at the three cuts.
We have not watched it as a film or heard its sound, and nothing is approved by it.

**The near shot of the device.** After the match cut the film showed a soft slab with a dot on it for 2.2 seconds, and nothing in the shot changed: it did not say "device".
The lens was as open as the match cut needs it, 14, and at 45 mm only the dot is sharp then.

| What we tried | What the picture showed | What we keep |
|---|---|---|
| The lens closes during the shot, to 32 | The lid of the processor has an edge. The board stays a blur | No |
| To 64 | The lid, the line of light on its near corner and the small parts of the board are sharp | Built in |
| To 128 | No more than at 64, and the far wall shows as a line | No |

The lens closes on the camera curve between 5.1 and 6.5 seconds, while the lamp behind answers. The stage sets the lens of a shot once, as before; the film
closes it for this shot only, so the two older films are drawn as they were. The operator saw the end of the shot three ways on one sheet, as it was, at 32 and at 64, and chose 64.
The film was drawn again, and it is tested again from seventeen of its pictures at full size and from numbers over all 300.
The first picture after the match cut and the pictures of the three other shots are those that were tested before: taken out of the two film files,
they differ in blocks of 16 by 16 points by 0.07 of 255 at most in the mean. The dot keeps its place and its width at the match cut, and it is our amber exactly in every shot.
From one picture to the next the film changes by 0.25 of 255 in the middle and by 0.9 at most, except at the three cuts.

What the sharp picture shows as well: the black block on its left is the back of a network port, and in our model that is the dark material of the inside of the port,
0 to 1 of 255. With the lens closed 36 % of the shot is under 16 of 255, against 28 % at the cut. No lamp changes a black material. The maker's photos show both
ports in one housing of bright metal over the top and the sides; none of them shows its back. So the next step is the board itself, true to the real one, and not another lamp.
The warm strip at the right edge of the shot is the light of the dot on the chip beside the processor, at 15 of 255, as the rule `warm` wants it.
We have not watched the film as a film or heard its sound, and nothing is approved by it.

It is weak in four places. The picture gets darker at every cut, and the last shot is the darkest. The third shot shows a soft slab and does not say "device"; only the last shot does.
The gold rings of the device are near our amber. And the ground mirrors the dot, while the lid hardly does.

### The real board

The operator asked whether the device could be the real board, for the look of a photograph. We read the measured drawing and the photos of the maker of our bench carrier
board in a browser, on 2026-12-31, and downloaded nothing.

| What the drawing says | In millimetres |
|---|---|
| The carrier board | 68.00 by 55.00 |
| One metal housing for both network ports | 21.55 deep, 32.3 wide, 13.5 high. It stands 2.75 out over the edge |
| The two USB ports in one housing | 17.6 deep, 15.1 wide, 15.6 high. It stands 3 out over the edge |
| The row of 40 pins | a foot of 5.2 by 51.5 |
| Four holes | 3.5 and 51.5 from one edge, 24.3 and 57.3 from the other, 1.35 in radius |

[`film_board.py`](../../tools/brand/film_board.py) builds the board from these, with two buttons on its side and two small plugs. The module on it is the one of the first
films, turned half round its processor: on the real board the side with the processor faces the network ports. The drawing does not say how thick the board is; it is as thick
as our model before had it. The colours are ours, and there is no lettering and no mark of the maker. No photo of the maker shows the back of the housing of the network ports,
so it is plain metal. The review measures the built scene against the numbers above: the board comes out 68.12 by 55.12, because its edge is rounded, and every housing exact.

Real metal brought a new fault at once. A face of metal that looks at the camera mirrors what is behind the camera, and behind our camera was nothing: the face was black, and
no lamp changes a mirror image of nothing. A navy card behind the camera repaired it. It lights nothing; only a mirror shows it. A camera that looks down at the table had the
same fault with the low far wall, so both views of the device in `map-to-table` stand before the tall one. In the near shot 7 to 10 % of the picture is under 16 of 255; with
the old device and the low wall it was 24 to 34 %.

The match cut holds with the new board: the dot stands at 41.1 % and 63.3 % of the picture before the cut and at 41.1 % and 63.2 % after it, and has the same width. After
the cut the camera stands a little higher than before it, so one sees a little more of the top of the dot.

**The shapes of the photos (2027-01-01).** The board had the right measures and still read as a model: its parts were plain blocks. The maker's product photos show how the parts
are shaped, and the drawing has no measure for that. So we read the shapes off the photos by eye, in a browser, and again downloaded nothing.

| What the photos show | How it is built | Read by eye |
|---|---|---|
| The lid of the processor is stepped | a low flange, and a raised middle with round corners; the outer measures and the height stay | the middle stands 0.5 over the flange and begins 1.9 in |
| The radio stands under a can | a frame, and on it a lid that is a little smaller | the lid stands 0.14 over the frame |
| The housing of the network ports is folded | one sheet of 0.3 over the top, the sides and the back, with round folds, open to the outside | a fold of 0.55 |
| Its springs bow up | per port two springs that rise out of cut-outs in the top, rooted behind | 1.6 wide, 1.15 high |
| The housing of the USB ports is stamped | two tongues in its top, each with a slit on three sides, and a window in each side | a slit of 0.2, a window of 4.4 by 2.0 |
| Every pin has a collar | 40 collars with a gap between them; the row is as long and as wide as the drawing says | a gap of 0.16 |
| The small parts are mixed | a part that grows takes the room of its neighbours. Of the 241 parts that stand on the module then, 25 are large, 49 of middle size and 167 as small as before, and 70 of the small ones are black with tin ends | by one seed, so every drawing has the same parts |

These numbers stand in `SEEN` of `film_board.py`, apart from `DRAWING`. The review measures the built scene as before: the board comes out 68.12 by 55.12, and both housings and the
row of pins exact. What no photo shows is not made up: the back of the housing of the network ports stays plain, and the small
socket for an aerial beside the radio is left out, because its place is not sure. The real collars are coloured; ours are black, because a film has one warm thing.

The operator chose it from one still: a trial outside the repository that laid these shapes over the scene of `map-to-table`, beside the board as it was. Built into the generator,
the near view of the device is the trial's picture point for point (no point differs by more than 1 of 255), and the last picture differs from it in two places that were meant:
the collars reach the edge that the drawing gives, and the foot of the network housing is metal. The dot stands where it stood (it differs by 0.2 of 255 on average in the near
view and by 0.9 in the last picture), and the pictures are as bright as before: 45.1 against 44.6 of 255 in the near view, 24.0 against 23.8 in the last picture.

Two faults of the model came out on the way, and both were in the board of 2026-12-31. The wall between the two ports was as tall and as deep as the housing, so it lay in the
faces of the housing and drew a line down its back. And the floor of the housing was as wide as the housing, so it lay in the side walls: two faces in one place, and the two
drawings of the same picture disagreed there. Both stand inside the sheet now.

Both films with the device were drawn again on 2027-01-01, and the rules of the look were asked while their pictures were there.

| Film | Drawn | The rules of the look | The dot at the cuts |
|---|---|---|---|
| `map-to-table` | 300 pictures, 7.1 s each, 36 minutes | breaks none. Its strip is the one on file, within 1.5 of 255 | as before: its middle moves by 0.04 % of the picture's width at the match cut, its top by 0.2 % of the height |
| `device-at-night` | 210 pictures, 7.4 s each, 26 minutes | breaks two: `depth` in its dark opening, as before, and now `subject` | on the same spot before and after the cut |

One thing changed that no trial picture of `device-at-night` had shown. A round step mirrors the lamp behind as a line of cool light, and from the low camera of that film the
line lies right in front of the dot. Just before the dot arrives it is the brightest part of the picture, 8.4 % of the picture's width from the watched place where the rule
`subject` allows 8 %. After the cut it reads 255, and the dot, which was the brightest thing there with 239, is not any more. The same line is in the near shot of
`map-to-table`, where it was in the still that the operator chose. `device-at-night` was proposed before and is proposed still.

Looking at those pictures showed one more thing, which is older than the shapes: for a few pictures before the dot of `device-at-night` arrives, a dark point of about a dozen
picture points stands where it will come. It is the dot before it is lit, and it is in the film of 2026-12-30 as well. It is not repaired here: that is a change of the film's own code.

### Thirteen rules, and what a program can check

The operator asked for rules that give the look each time. A helper read fifteen lessons on cinematic pictures as text: the makers' words, not their pictures. We did not
watch them, and when we tried to read the texts again ourselves the pages did not load, so a number may be a caption heard wrong. We kept what at least two lessons say and
what a program can measure, set it beside our own light, and wrote thirteen rules, each with a number. The operator saw them as a proposal and asked for them as checks.

| What a rule needs | Rules | When it is known |
|---|---|---|
| The scene alone | lamps and their jobs, the side of the lamp, sizes and lenses, surfaces, a camera that never stands dead still, the finishing, the pace | In seconds, without drawing |
| Drawn pictures | the brightest part on the subject, navy and not black, one warm thing, the top of the scale, depth in three | When the film is drawn, or from about 35 pictures in three to five minutes |
| A person | whether the sound is right | Never by a program |

How the harder ones are measured. For **depth**, a ray through each of 2300 places of a picture says how far away the thing there is, and the lens says how wide it draws a
point of it: 1 % of the picture's width or more is soft, a quarter of a percent or less is sharp. For **surfaces**, the same rays say which material fills how much of a
picture, and the material says whether anything changes its shine across it. For **warm**, the colour of every point that has one is counted by its place on the colour wheel.
For the **camera**, the keys of the scene say whether anything else changes while it stands.

Where we read a rule more exactly than we proposed it, and why:

- **"No third family of colours"** is under 0.1 % of a picture. A drawn picture has a few stray points of every colour.
- **The brightest point** has to reach 240 once in every shot. A soft picture, such as the first one after a match cut, has no point that bright, and should not.
- **"The camera starts faster than it stops"** is not asked. The lessons say so; our camera curve is the operator's, and it is even on both sides.
- **A film may end on its movement.** With the camera curve, a glide that ends under a tenth of its top speed stands for a third of a second before it, and nothing else
  moves. `craft` allows an end on a cut at speed, and the two films with the device take it. Whether that reads well, a person has to see.

One number of the proposal was wrong. It said that in the last shot of the third film the brightest part lay 9.5 to 9.7 % from the subject, and that the rule was broken.
The tool of that day counted the height of the picture in percent of the height, and the rule says "of the picture's width". Measured as the rule is written, the same
kind of shot is at 6 %, and the rule holds.

What the three films score, on every tenth picture and on the first and the last one of each shot:

| Rule | `one-light-at-night` | `device-at-night` | `map-to-table` |
|---|---|---|---|
| The brightest part lies on the subject | Holds: 1.7 % to 5.8 % | **Broken**: 2.9 % to 8.5 %, too far in shot 1 (0.0 to 4.4 s) | Holds: 0.8 % to 7.0 % |
| The dark is navy, not black | Holds: 2 % to 8 % | Holds: 1 % to 7 % | Holds: 2 % to 14 % |
| One warm thing, everything else cool | Holds: warm up to 3.4 %, a third family up to 0.00 % | **Broken**: warm up to 3.6 %, a third family up to 0.26 %, a third colour in shot 2 (4.4 to 7.0 s) | Holds: warm up to 4.1 %, a third family up to 0.03 % |
| The top of the scale is used, and nothing large burns out | Holds: the brightest point is 255 to 255 of 255, and up to 0.06 % burns out | **Broken**: the brightest point is 239 to 255 of 255, and up to 0.00 % burns out, too dull in shot 2 (4.4 to 7.0 s) | Holds: the brightest point is 255 to 255 of 255, and up to 0.04 % burns out |
| The lamp is never on the camera's side | Holds: 167 degrees at the least | Holds: 178 degrees at the least | Holds: 167 degrees at the least |
| Every light has one job, and the sky gives no light | Holds: every one has a job; the sky gives 0.012 | Holds: every one has a job; the sky gives 0.012 | Holds: every one has a job; the sky gives 0.012 |
| Depth in three | **Broken**: something soft stands in front in shot 1 (0.0 to 6.0 s), shot 2 (6.0 to 10.0 s); it is not darker than the sharp part in shot 1 (0.0 to 6.0 s) | **Broken**: something soft stands in front in shot 1 (0.0 to 4.4 s), shot 2 (4.4 to 7.0 s); it is not darker than the sharp part in shot 1 (0.0 to 4.4 s) | Holds: something soft stands in front in shot 1 (0.0 to 2.6 s), shot 2 (2.6 to 4.8 s), shot 3 (4.8 to 7.0 s) |
| Real things at their real size, and a long lens for a near view | Holds: no real board in it, lenses of 85, 40 mm | Holds: the board matches its drawing, lenses of 85, 95 mm | Holds: the board matches its drawing, lenses of 40, 85, 85, 105 mm |
| No perfect surface | **Broken**: a dot (27 %, one even shine) | **Broken**: metal (37 %, one even shine); tin (16 %, one even shine); gold (15 %, one even shine, an edge of 90 degrees); chip (11 %, one even shine) | **Broken**: metal (44 %, one even shine); a dot (27 %, one even shine); tin (18 %, one even shine); chip (12 %, one even shine); part (5 %, one even shine) |
| The camera never stands dead still | **Broken**: it stands from 8.7 to 10.0 s, and nothing else changes | Holds: it never stands for long while nothing else changes | Holds: it never stands for long while nothing else changes |
| Finishing in one order | **Broken**: the picture goes out as it is drawn: none of the steps is there | **Broken**: the picture goes out as it is drawn: none of the steps is there | **Broken**: the picture goes out as it is drawn: none of the steps is there |
| The pace is planned and changes | Open: shots of 6.0, 4.0 s; the film does not say where its peak is: look | Open: shots of 4.4, 2.6 s; the film does not say where its peak is: look | Holds: shots of 2.6, 2.2, 2.2, 3.0 s; the peak at 4.8 s is at a shortest shot |
| Every event has a sound | Open: the sound is not made yet. A person has to hear it | Open: the sound is not made yet. A person has to hear it | Open: the loudest moment is at -3.6 dB. A person has to hear it |

What a program still cannot say: whether a picture is beautiful, whether the pace feels right, and what the sound is like. And a rule that passes is not a look: a film can
meet all thirteen and still be dull.

### Surfaces and a finishing

Two rules failed in every film with the device: no surface had a shine that changes across it, and no picture was finished after it was drawn. Both are a look, so they
were tried outside the repository first, on three pictures of `map-to-table` at full size: the field, the near view of the board, and the last shot. One picture was
compared with another point by point, and looked at in cut-outs at full size.

| What was tried | How much it changes a picture, of 255 on average | What a person sees at full size |
|---|---|---|
| Surfaces: a satin lid, the lines of rolled sheet, the grain of moulded parts, rounded edges, pins in tin | 0.4 in the field and in the last shot, 0.9 in the near view | Soft clouds in the sheen of the lid; the pins are grey and no longer olive |
| Soft dark corners and grain, on top of the surfaces | 2.9; with corners that were darker at first, 4.1 | A fine texture everywhere. The picture is less clean |
| A glow around points that burn out | 0.01 near the device, 0.14 in the field | Nothing: under a tenth of a percent of a picture burns out |
| A card behind the camera that is brighter in a band | 0.3 | Nothing. Not built |
| Hairlines on the lid | | Scratches that read as dirt. Not built |

A small picture of such a sheet fooled the eye once: a difference that we thought we saw was 0.3 of 255. So a look is compared with a number and in a cut-out at full
size. The operator saw the sheet on 2026-12-31 and chose the third picture, with surfaces, corners and grain and without a glow, and then asked that it looks natural,
"1:1". We read that as natural at full size, like the real thing and not like an effect.

It is built into the stage, so every film in a light has it, and the numbers are `surfaces` and `finishing` of `look`. A picture of the built look is within 0.04 to 0.25
of 255 of the picture that the operator chose. Grain is a number for every point of every picture, and the same number whenever that picture is drawn again: a film can
still be drawn twice with the same result. What the grain does, measured on the near view: in the far dark a point is spread by 1.7 of 255 where it was 0.5, on the lid by
1.3 where it was 0.6, and on the lit dot by 2.8 where it was 1.9. Where the dot faces us, nine by nine points are our amber within 0.3 of 255 on average; a single point
is up to 4 away from it. An edge is rounded in the light only: the shapes keep the measures of the drawing.

What the three films score in the look, on the same pictures as before:

| Rule | `one-light-at-night` | `device-at-night` | `map-to-table` |
|---|---|---|---|
| The brightest part lies on the subject | Holds: 2.4 % to 7.4 % | Holds: 2.9 % to 6.0 % | Holds: 1.5 % to 7.1 % |
| The dark is navy, not black | Holds: 2 % to 9 % | Holds: 1 % to 7 % | Holds: 2 % to 14 % |
| One warm thing, everything else cool | Holds: warm up to 3.4 %, a third family up to 0.00 % | Holds: warm up to 1.2 %, a third family up to 0.00 % | Holds: warm up to 4.0 %, a third family up to 0.00 % |
| The top of the scale is used, and nothing large burns out | Holds: the brightest point is 255 to 255 of 255, and up to 0.06 % burns out | **Broken**: the brightest point is 239 to 255 of 255, and up to 0.00 % burns out, too dull in shot 2 (4.4 to 7.0 s) | Holds: the brightest point is 246 to 255 of 255, and up to 0.04 % burns out |
| The lamp is never on the camera's side | Holds: 167 degrees at the least | Holds: 178 degrees at the least | Holds: 167 degrees at the least |
| Every light has one job, and the sky gives no light | Holds: every one has a job; the sky gives 0.012 | Holds: every one has a job; the sky gives 0.012 | Holds: every one has a job; the sky gives 0.012 |
| Depth in three | **Broken**: something soft stands in front in shot 1 (0.0 to 6.0 s), shot 2 (6.0 to 10.0 s); it is not darker than the sharp part in shot 1 (0.0 to 6.0 s) | **Broken**: something soft stands in front in shot 1 (0.0 to 4.4 s), shot 2 (4.4 to 7.0 s); it is not darker than the sharp part in shot 1 (0.0 to 4.4 s) | Holds: something soft stands in front in shot 1 (0.0 to 2.6 s), shot 2 (2.6 to 4.8 s), shot 3 (4.8 to 7.0 s) |
| Real things at their real size, and a long lens for a near view | Holds: no real board in it, lenses of 85, 40 mm | Holds: the board matches its drawing, lenses of 85, 95 mm | Holds: the board matches its drawing, lenses of 40, 85, 85, 105 mm |
| No perfect surface | Holds: every large surface changes, and no edge is a knife | Holds: every large surface changes, and no edge is a knife | Holds: every large surface changes, and no edge is a knife |
| The camera never stands dead still | Holds: it never stands for long while nothing else changes | Holds: it never stands for long while nothing else changes | Holds: it never stands for long while nothing else changes |
| Finishing in one order | Holds: corners, then grain, then grain of the dark | Holds: corners, then grain, then grain of the dark | Holds: corners, then grain, then grain of the dark |
| The pace is planned and changes | Open: shots of 6.0, 4.0 s; the film does not say where its peak is: look | Open: shots of 4.4, 2.6 s; the film does not say where its peak is: look | Holds: shots of 2.6, 2.2, 2.2, 3.0 s; the peak at 4.8 s is at a shortest shot |
| Every event has a sound | Open: the loudest moment is at -3.1 dB. A person has to hear it | Open: the loudest moment is at -3.6 dB. A person has to hear it | Open: the loudest moment is at -3.6 dB. A person has to hear it |

`map-to-table` breaks no rule and is tested. The two other films open in the dark: before their dot is lit, what is soft in front is brighter than what is sharp.
Tin pins took the third colour out of `device-at-night`. Its second shot still has nothing brighter than the dot, 239 of 255, so it breaks the rule about the top of
the scale as before. Grain would have hidden that: a single point of the dot reads 242 with it. So the brightest point is now read as the mean of five by five points.

In the film file two thirds to nine tenths of the grain are left, and in the dark part of it is the texture of the encoder and not ours. At full size the file shows no blocks and
no bands, and where the dot faces us it is our amber within 0.6 of 255. Drawing takes longer: 9 to 13 seconds for a picture on a machine that others used at the same
time, where the film without surfaces took 6.8 seconds alone. A picture of the film is the same as the still that was judged before it: at most 1 of 255 apart.

It is our view, and nobody else's yet, that the larger gap to a photograph is now the model: its housings and chips are plain boxes without markings.

### White light, three lamps and a grey card

On 2027-01-01 the operator said that the pictures of the device still look like a draft, and named three things: the light, with side light, shadows and mirror images; the
colour, "at the moment you have a teal/blue tint"; and the contrast, because a setting needs detail, and what matters has to stand out from it, or the mood is washed and unclear.

**The tint was real, and it had two causes.** Measured on the last picture of `device-at-night`, outside the amber: every place had the hue of our ground, 206 degrees, and
26 to 52 % colour, at every brightness. Our greys have 6 to 14 %. The lamp's light went 70 % of the way from white to the colour of our ground, and all metal mirrored a navy
card. A dark room in the colour of our ground is the brand; metal in that colour is a tint.

**What the sources say,** read as text on 2027-01-01 and not watched:

| Source | What we took from it |
|---|---|
| A lesson on the basics of lighting in Blender ([the record](../../brand/records/references/blender-guru-light-basics.json)) | A light is set for one camera. Where a lamp stands comes first, because a shadow shows a form. A large lamp is soft, and a near one falls off fast. A second, weaker light keeps detail on the dark side. A narrow lamp leaves out what does not matter. One lamp is changed at a time |
| A lesson on colour in eighteen steps ([the record](../../brand/records/references/flux-colour-in-steps.json)) | Black, white and one colour are enough. Most of a picture has one quiet colour, less of it a second, and a small part the accent |
| An article on colour for moving pictures ([the record](../../brand/records/references/lottiefiles-colour-for-motion.json)) | Contrast says where to look, and greys make one colour stand out |
| A talk by a maker of abstract films about what to learn first | Light and a simple setting count for more than technique. Only its spoken text was read; its pictures were not taken |

**What the trials showed.** Each was one still of the last picture at a quarter of the samples, laid beside the one before it.

| What we tried | What the picture showed | What we keep |
|---|---|---|
| Light that is nearly white, a grey card, and a side light on everything | The tint was gone and the picture was washed: the lid was 1.4 to 1.5 times as bright as the housing behind it, where it had been 4.2 | A flag, as on a set: the side light does not light the housings behind the lid. And it stands to the right and behind, 120 degrees from the camera, near and narrow, so it is strongest on the lid |
| The housings with the flag | Still lighter than before, 31 against 19 of 255. Four trials: it is not the uneven metal, not the card and not the size of the lamp. They mirror the lit lid | Kept. Real metal does that |
| That lamp at 60 000 and at 2 500 000 watts | Hardly seen, and pale | A spot at this distance needs a few hundred thousand: 253 000, and 380 000 once the light has answered |
| The lamp behind at its size of 90 | Two points of white in the step of the lid, in front of the dot | Size 200 at the same strength: a soft patch |
| A second spot from the left at 450 000 watts | The brightest part left the subject, 10.4 % of the width away where the rule allows 8 %, and the first shot was fogged | 160 000 watts once the light has answered, and a flag that also keeps it off the lid |
| Faint lights far behind, at a level of 4 to 10 | Large pale balls with mirror images: with this lens a far point is a disc an eighth of the picture wide | Shown as picture 4 at a level of 0.6 to 1.4. The operator did not choose it |
| Sheet metal with wide, shallow waves | What the housings and the lid mirror bends a little, as on real sheet | Kept, for the lid less than for a thin housing |

**The four pictures.** The operator saw the first shot and the last picture of each, and chose the third ("Picture 3, build it"). Measured at full size on the last picture:

| Picture | The brightest part, from the subject (8 % allowed) | Under 16 of 255 (15 % allowed) | Lid, housing behind it, far wall | Lid over housing | Colour in bright places |
|---|---|---|---|---|---|
| 1, as it was | 4.9 % | 4.5 % | 83, 19, 35 | 4.2 | 28 % |
| 2, white light from the right and behind, a larger lamp behind, a grey card | 6.1 % | 5.0 % | 96, 25, 35 | 3.8 | 9 % |
| 3, the same with a second light on the small parts | 7.0 % | 1.8 % | 100, 25, 35 | 3.9 | 9 % |
| 4, the same with faint lights far behind | 7.0 % | 1.8 % | 100, 25, 39 | 3.9 | 9 % |

**Built in.** `light.bench` has three lamps, each with a job and the two spots with a flag, and a grey card. The stills that the generator draws are the chosen ones within 0.2
of 255 on average, and within 1.0 in the worst block of 16 by 16 points. The rule `side` now asks a spot where it stands, as it asks a large lamp: seen from above, the nearest
lamp is 99 degrees from the camera. `light.night` was left as it was at that point.

**Both films of the device, drawn again.** The rules of the look were asked while their pictures were there.

| Film | Drawn | The rules of the look | The dot at the cuts |
|---|---|---|---|
| `device-at-night` | 210 pictures, 10.6 s each, 37 minutes, while tests and trial pictures ran beside it | breaks two: `subject` in its first shot, and `depth` in its dark opening, as before | on the same spot before and after the cut |
| `map-to-table` | 300 pictures, 8.0 s each, 40 minutes | breaks two: `subject` in the near view of the device, and `top` in its last shot. It was tested, and is proposed again | as before: the same place within 0.1 % of the picture's height at the match cut, the same width within 1 %, and the same amber within 0.1 of 255 |

**What the chosen picture costs in the rules.** The brightest fiftieth of a near view was the dot and the lamp's mirror image right in front of it. Now it is the dot and a line
of white light on the rim and on the step of the lid, where the side lamp mirrors itself. That line reads 255, the dot 239, and it lies to the right of the dot: the middle
of the brightest part is 12 to 16 % of the picture's width from the dot, where the rule `subject` allows 8 %. In the far view the larger lamp behind no longer mirrors itself
as a point of white, so the brightest thing is the dot, and the rule `top` asks for 240 where our amber ends at 239.

A trial, outside the repository, shows the other way. With the side lamp of size 60 for 9, the line on the rim is soft and dull, the dot is the brightest thing in every view,
and the brightest part lies 4 to 7 % from it. The lid is 4.5 times as bright as the housing behind it, and colour in the bright places is 10 %. It is another picture than the
one the operator chose: the rim no longer has its line, and no view of the device reaches 240. Both are for the operator to see side by side.

**The field, in the same white.** `map-to-table` is cut from the field into the device, and with white light on the device alone the field kept its tint: outside the amber a
bright place had 29 % colour before the match cut and 9 % after it. The operator saw a trial of the field with its lamp at the same white, beside the field as it was, and
asked for it. It is one number, the `cool` of the lamp `behind` of `light.night`, and the stills of the generator are the trial, point for point.

| Film | Drawn | The rules of the look | Colour in the bright places, outside the amber |
|---|---|---|---|
| `one-light-at-night` | 300 pictures, 11.4 s each, 57 minutes, while others built software on the machine | breaks one, as before: `depth` in its dark opening | near view 24 % before and 8 % now; far view 39 % and 36 %, which is the pool of light on the ground |
| `map-to-table` | 300 pictures, 8.2 s each, 41 minutes | breaks the same two as above, both in its views of the device. Its field meets every rule | near field 29 % before and 15 % now; first picture of the device 9 % |

The rules `subject`, `dark` and `top` were read off a near and a far still of the field before the long drawing, and they stood as before. The ground, the far wall and the
pool of light on the ground keep the colour of our ground: in a far view most of what is bright is that pool, so the number hardly moves there, and it should not.

### One view

A view decides how the light of a scene becomes the colours of a picture. We drew the same moments in three views, with the look that is gone. The finding holds for any light.

| View | Our amber and our ground | Bright areas |
|---|---|---|
| Standard | Exact | Burn to plain white where a lamp is too strong |
| Khronos PBR Neutral | About a tenth darker | Stay soft |
| AgX | Amber gets pale, the ground grey | Stay soft |

So the view is **Standard**, and the light has to fit it: the engine says how much of a picture is plain white, and the maker gives the scene less light. In the night it is under a tenth of a percent.

### What it costs

Measured on the operator's computer, on its graphics chip alone, because other people work on it.

| Way | One picture | Ten seconds of film |
|---|---|---|
| As the library draws its approved examples, 960 × 540 | about a quarter of a second | about a minute |
| In the light `night`, 1920 × 1080, up to 220 samples | 7.4 s on average over 300 pictures | 37 minutes |
| In the light `bench`, the same size and samples | 5.4 s on average over 210 pictures | 27 minutes; the film of seven seconds took 19 |
| In the light `bench` with its three lamps, since 2027-01-01 | 8 to 10.6 s, on a machine that ran tests and trial pictures beside it | `map-to-table` took 40 to 41 minutes, `device-at-night` 37 for its seven seconds |
| In both lights, `map-to-table`: 144 pictures in `night`, 156 in `bench` | 7.0 to 7.1 s on average over 300 pictures; 6.6 s before its last shot had the tall wall; 6.8 s with the real board in it, while a few trial pictures were drawn on the same chip | 34 to 36 minutes |
| A page alone, 1920 × 1080: words, numbers and data, no light and no depth | 0.04 s | about 20 seconds with the cut |

### What this does not show

- **We have not watched the film.** We looked at sixteen of its pictures and at numbers: from one picture to the next it changes by less than 1.5 of 255 on average, except at the cut. A program
  cannot say whether a picture is beautiful, and it cannot listen. The operator watched it on 2026-12-30 and said that it fits.
- **The second shot is weaker than the first.** Its pool of light has a harder edge than in the films we learned from, and from further away less of the picture is soft.
- **They are two scenes.** The dot field has plain round shapes, which light alone can carry. The device has a light of its own and, in the films in a light, the board of its
  maker's drawing. It still has no markings and no tracks. Its surfaces change now, but the check only asks whether a shine changes and an edge is rounded, not how good that looks.
- **All three films in a light break a rule of the look.** `one-light-at-night` in its first seconds, and the two films of the device by the light that the operator chose
  on 2027-01-01: a line of white light on the rim of the lid is brighter than the dot. Nobody has watched any of the three as a film: we looked at stills taken out of the
  film files.
- **The far view of the field is still mostly blue.** That is the ground and the pool of light on it, in the colour of our ground. Whether that reads as the dark of the
  brand or as a tint, a person has to say.
- **Rooms that look like photographs are out of reach this way.** In the sources they come from a model that makes pictures.
- **The approved films are as they were.** Each of them in this light is another picture, and needs a new yes.
- **Most of the sources were read in part.** Of the two galleries we took seven films apart. The course for money and the guide behind an e-mail address were not read.
