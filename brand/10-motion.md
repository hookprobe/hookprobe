<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Motion

How HookProbe moves and sounds: in a film, on a page, in the product. The decision behind it is
[ADR 0096](../docs/adr/0096-story-first-creative-work-and-motion.md). The numbers are in [`motion.json`](motion.json), and this chapter
takes its tables from there.

**In one line:** a movement of ours says something. If it says nothing, it is left out. How the movements are made, with examples to take, is in [the motion library](11-motion-library.md).

**State: partly approved.** The art standard is the operator's and holds since 2026-12-29. [The nine movements](#the-movements) are approved since 2026-12-30, with their times. The sound, the weight and
the rest wait for a yes: see [what is proposed](#what-is-proposed).

## Start with the idea

**Never start with an animation. Start with an idea.** That is the HookProbe Art Standard, and it holds for a page, a drawing and a presentation as it does for a film. Seven questions come first:

1. What does the subject actually represent?
2. What is its significance?
3. What conflict, opportunity or transformation makes it interesting?
4. What should the audience discover?
5. What emotional response should the work create?
6. What visual metaphor can communicate the idea? Everything we see stands for something, and the project says for what.
7. What journey takes the audience from the beginning to the conclusion?

The answers, the way the scenes join, and the camera, light, movement and sound are the stage **Creative Direction / Narrative Design**. It comes before the storyboard, always. Then the storyboard,
where every scene says **what it becomes in the next one**, then a rough film, then the operator's yes, and only then the real one. A moving picture of one screen answers the same
seven questions in one sentence each, and has its proof.

Before anybody shows a result, one last question: **is this merely an animation of something, or have we created a compelling visual experience that makes people understand and feel something?** If it
is merely an animation, it goes back. All eleven steps are in the [ADR](../docs/adr/0096-story-first-creative-work-and-motion.md), D6.

## What things mean

| Thing | Means | Rule |
|---|---|---|
| The grid of dots | A network | One step is 16 units, in every film and format. Dots change their light and size, never their place |
| The lit dot, Sunlit Clay | A node that HookProbe watches. What it has seen, the scene says | One at a time |
| An amber ring that closes | Here a decision was made, by the device or by a person | Only in a film, and only at a decision |
| White dots | No alarm: ordinary traffic, an event once its record is shown, or a neighbour that was told | They are white, so the lit dot stays the only colour |
| A dark patch without a shape | Something is wrong, and nobody has seen it yet | No face, no skull, no lock that breaks |
| Raspberry | A hostile event, at the moment it happens | Only in a film, only for the event, and never for a whole scene. It ends when the event is on record |
| A line between two things | These two belong together, or this goes on to there | Only in a graph, or as the way of a piece of work. The dots of the grid are never joined |

## The movements

Nine movements are shared by everything we make. They are names for a meaning, not for a program. A film may have others of its own, such as falling or counting, and its project says what each one means.

<!-- BEGIN GENERATED:motion-primitives -->
| Movement | It says | What happens | Time | Without movement |
|---|---|---|---|---|
| **The grid wakes** `grid.reveal` | This is a network | The dots appear in their places, in no order a person can guess. The last one begins after about 2 seconds. None of them travels | Cinematic | The whole grid is there from the start |
| **One dot lights up** `node.activate` | This node is watched | The dot grows from 3 to 8 units and turns to the accent colour. Just after it begins, its ring opens to 22 units and stays | Emphasis, then cinematic | The lit dot and its ring fade in together |
| **The signal walks** `signal.propagate` | This one tells the next | From neighbour to neighbour, up, down, left and right, never across and never as a circle. Slow at first, then faster. A dot it reaches turns white and calms down again | Emphasis for the first step | The reached dots change together |
| **A shadow passes** `shadow.pass` | Something is wrong here | The dots under it go dark and small. It has no face, no skull and no colour | As long as its scene; one dot goes dark in about a quarter of a second | The dark dots, without movement |
| **Seen** `detection.confirm` | This is an event, and it is on record | An amber ring closes around what happened, while everything else is calm. The next movement waits half a second | Emphasis | The closed ring and the word |
| **Two things belong together** `network.connect` | These two belong together | A line of 1 unit grows from one thing to the other, and a word says how they belong together. Only in a graph, never between the dots of the grid | Standard | The line is there |
| **Words arrive** `typography.reveal` | Read this now | Line by line, 80 ms apart, each line rises 12 units and appears. Never letter by letter. Words leave together | Emphasis in, fast out | The words appear at once |
| **The logo** `logo.intro` | This was HookProbe | It arrives like a line of words, whole and in its place. It never turns, grows, breaks apart or draws itself | Emphasis | The logo is there |
| **One picture becomes the next** `scene.transition` | We are still in the same story | The camera moves on, or a thing of the first picture becomes a thing of the second. A plain cut is the second choice. No wipes, no glitches | Cinematic | A cut |
<!-- END GENERATED:motion-primitives -->

"Without movement" is what a person sees who has asked their computer for less motion, and what a printed page shows.

### Where each one is built

Each one has its version, its state and its approval in [`motion.json`](motion.json). A movement starts as `proposed`. The operator approves it, and
nobody else: not the maker, and never a program. The approval has a seal over the words and the times, so a changed one fails the check (rule A2) until the operator says yes again. A change gets a new
version, and an old one that nobody should use any more is `deprecated`.

<!-- BEGIN GENERATED:motion-cards -->
| Movement | In a film | On a page | Version | State |
|---|---|---|---|---|
| `grid.reveal` | [one-node](films/one-node/README.md), [follow-the-dot](films/follow-the-dot/README.md) | [`motion.html`](templates/motion.html) | 1.1 | approved |
| `node.activate` | [one-node](films/one-node/README.md), [follow-the-dot](films/follow-the-dot/README.md) | [`motion.html`](templates/motion.html) | 1.1 | approved |
| `signal.propagate` | [one-node](films/one-node/README.md) | [`motion.html`](templates/motion.html) | 1.1 | approved |
| `shadow.pass` | [one-node](films/one-node/README.md) | — | 1.1 | approved |
| `detection.confirm` | [follow-the-dot](films/follow-the-dot/README.md) | — | 1.1 | approved |
| `network.connect` | [follow-the-dot](films/follow-the-dot/README.md) | — | 1.1 | approved |
| `typography.reveal` | [one-node](films/one-node/README.md), [follow-the-dot](films/follow-the-dot/README.md) | [`motion.html`](templates/motion.html) | 1.0 | approved |
| `logo.intro` | [one-node](films/one-node/README.md), [follow-the-dot](films/follow-the-dot/README.md) | — | 1.0 | approved |
| `scene.transition` | [one-node](films/one-node/README.md), [follow-the-dot](films/follow-the-dot/README.md) | — | 1.0 | approved |
<!-- END GENERATED:motion-cards -->

## Time

<!-- BEGIN GENERATED:motion-timing -->
| Name | Token | Time | For |
|---|---|---|---|
| **Micro** | `--hp-motion-duration-fast` | 120ms | The answer to a press, a hover, a switch |
| **Fast** | `--hp-motion-duration-base` | 200ms | Words that leave; menus and panels |
| **Standard** | `--hp-motion-duration-slow` | 320ms | Drawers, dialogs, a change of page |
| **Emphasis** | `--hp-motion-duration-slower` | 480ms | Words that arrive; the dot that lights up |
| **Cinematic** | `motion.json`, films only | 900ms | The ring that opens; one scene that becomes the next. Films only, never in the product |
| **Ambient** | `--hp-motion-duration-pulse` | 2400ms | A living sign. The only loop |
<!-- END GENERATED:motion-timing -->

- **A page never uses the 900 ms of the films.** Where a movement says Cinematic, a page takes Emphasis.
- **Curves** are the four in [`DESIGN.md`](../DESIGN.md): standard, enter, exit, linear. They hold for pages, for the product and for words. What moves in the space of a film follows [Weight](#weight) and the two curves of [Craft](#craft). Nothing bounces, swings or overshoots.
- **One thing at a time.** While words arrive, the picture is calm. While the picture tells something, no words arrive. On a page the words come first, so nobody waits for the picture.
- **Time to read.** Words stay at least a second and a third of a second for each word.
- **Three flashes a second in one place is the limit** for anything brighter than its ground. The film check counts them as WCAG 2.2 does, where a quarter of a field flashes that is a third of the
  picture wide and high, and counts a bright shape that passes as one.

## Weight

The operator asked on 2026-12-29 that motion feels natural. How we do that is ours, and proposed: what moves in a film has weight.

- **Nothing starts, stops or turns at once.** What changes its place gets faster and slower on the way, with the least jerk. The camera is heavy: it rounds the way between its points, and never goes past them.
- **What falls gets faster.** What is held back is braked, as if in something soft.
- **What is hit gives way a little and comes back, once.** It does not swing.
- **One long way is better than five short ones.** A thing stops only where the story stops: at a person, at a failed test.
- **Nobody walks exactly as fast as the others.** Many equal things differ a little.

`tools/brand/film_moves.py` has these movements, and "Follow the Dot" is made with them. "One node" is older and has its own. No program can tell whether something feels natural: a person looks at it.

## Craft

The operator gave these principles on 2026-12-30, so that a film of ours looks made and not drafted. They hold for every film from now on. A film that the operator approved before stays as it is
until the operator decides again.

<!-- BEGIN GENERATED:motion-craft -->
| Rule | Number | What it means |
|---|---|---|
| **Something takes its place** `settle` | `cubic-bezier(0.16, 1, 0.3, 1)` | Fast at first, then calm, and never past its place. Nothing that arrives or leaves moves at one even speed |
| **The camera goes from rest to rest** `camera` | `cubic-bezier(0.65, 0, 0.35, 1)` | It starts softly and stops softly. Along a path, the heavy camera of `film_moves.py` does the same |
| **The things of a group arrive one after another** `stagger` | 30 to 60 ms | First the one that matters, then its names, then the ground. At 30 pictures a second that is one or two pictures. Lines of words keep their approved 80 ms |
| **A hold is never dead** `push` | up to 1.04 times | While the picture waits, the camera comes up to 4 % nearer, or the grid breathes. One of the two |
| **Room** `air` | 30 % | At least 30 % of the picture is calm ground, with nothing on it |
| **Words keep away from the edge** `margin` | 10 % | A tenth of the width and of the height stays free on every side |
| **Time to read** `hold` | 1.2 s | A number or a name stays 1.2 s or more, and never less than the second and a third for each word of [Time](#time) |
| **Words on a phone** `phone` | 12 px | Letters are 12 pixels high or more when the film is 390 pixels wide |
| **The camera has no step** `step` | 10 % | From one picture to the next its speed changes by a tenth of its top speed at most |
| **A cut has momentum** `cut` | 30 % | A film ends at rest, or on a cut at 30 % of the camera's top speed or more. Never while it brakes |
<!-- END GENERATED:motion-craft -->

**The order of work is strict.**

1. **Take the reference apart, if there is one.** Its beats in seconds, its curves, its colours as numbers, what its camera does. Never its words, its pictures or its marks.
2. **The beat sheet comes before any code.** Second by second: what one sees, what the camera does, how the scene leaves. In a project of ours that is the storyboard in `film.json`.
3. **Build from parts, with the numbers in one place.** Colours and letters in `tokens.json`, times and these rules in `motion.json`, the parts in `film_kit.py`. A change of pace is one edit.
4. **Ask the film before a person sees it.** `python3 tools/brand/library.py review ID` builds the scene without drawing it and answers in a second: no words on words or near the edge, time to read, a
   camera without a step, an end with momentum, room.

## Light

A picture of ours looked like a draft, and the operator said so on 2026-12-30. A look that changed how light is calculated and what a surface is made of did not help, and the
operator did not like it: it is gone. What helped was where the lamps stand. Films that look real do not light their subject from the front, and they are not evenly bright.

<!-- BEGIN GENERATED:motion-light -->
| Rule | What it means |
|---|---|
| `behind` | The lamp that shows a shape stands above and behind it: its edge is lit, and its side to the camera stays dark. No lamp stands beside the camera |
| `dark` | Most of the picture is dark, and the dark of the room has the colour of our ground: never grey, never black. The light on a thing is white or nearly white, so metal is grey as metal is and a dot is grey, and no picture has one tint all over |
| `warm` | One warm light, our amber, exact on the screen. Everything else is cool |
| `mirror` | The ground mirrors. A mirror image is never brighter than the thing |
| `depth` | Something soft in front, the subject sharp, soft lights behind |
| `answer` | When something happens, the light answers |
| `job` | Every lamp has one job. A lamp without a job is taken out |
<!-- END GENERATED:motion-light -->

The first light that is built this way is `night`: our dot field at night, with one dot that is lit.

<!-- BEGIN GENERATED:motion-night -->
| In the light `night` | Its one job |
|---|---|
| The lamp `behind` | An edge of light on every dot, while its side to the camera stays dark. The cone is narrow, so the far field stays dark. Its light is nearly white, as on the device: the edge of a dot is grey, and only the ground and the dark are navy |
| The lamp `floor` | One soft pool on the ground, which fades into the dark |
| The far wall | The dark is navy and not black, and the ground has something to mirror |
| The ground | It mirrors what is lit, and not quite evenly |
| A dot | A dot is a dome with a satin skin: it has an edge that catches light |
| The lit dot | The one warm light. A small lamp above it lights the ground and the neighbours; no camera and no mirror sees that lamp, they see the dot |
<!-- END GENERATED:motion-night -->

The second is `bench`: the device on a table, seen very near. The rules are the same, and four things are different. The large lamp stands exactly behind the device
**as the camera sees it**, so the camera, the device and the lamp are on one line; a lamp that is only somewhere behind leaves the flat parts black. It stands higher than
the angle at which the lid of the processor would mirror it into the lens: lower, and the lid is plain white and the amber is no longer the brightest thing. The lens is
less open than a small thing invites, so that the small parts read as parts. And the light is white or nearly white. At first it went towards the colour of our ground,
as the light of `night` did; metal in such a light is blue, and the whole picture has one tint.

**Three lamps, since 2027-01-01.** With one lamp behind it, the device was an outline: every face that the camera sees was dark. Since the lid of the processor has its
step, that lamp also mirrored itself there as two points of white in front of the dot. The operator said that the pictures still look like a draft and have a teal-blue
tint, saw four stills of `device-at-night`, and chose the third. Three things came of it:

- **The lamp behind is larger at the same strength,** so its mirror image on the step is a soft patch and no point of white.
- **The lamp `side` gives the lid its shape.** It is a spot from the right and behind, near and narrow: strongest on the lid, and it falls off around it.
- **The lamp `left` shows the setting.** The small parts of the board get a lit side, so they read as parts and not as one dark field.

A lamp may have a flag, as on a set: `off` names the parts that it does not light. Both spots are kept off the housings behind the lid. Those stay dark, so the lid
stands out; their metal still mirrors the lit lid, as real metal does. The first repair had no flag and was washed: the lid was 1.4 times as bright as the housing
behind it. Measured on the last picture of `device-at-night`, outside the amber: a bright place had 28 % colour and has 9 %, which is what our greys have, and the
lid is 3.8 times as bright as the housing behind it, where it was 4.2 with the one lamp.

**The field has the same white.** With white light on the device alone, `map-to-table` was cut from a field with a tint into a device without one. The operator saw
a trial of the field beside the field as it was and asked for it. The lamp behind the dots gives nearly white light now, so the edge of a dot is grey: outside the
amber, a bright place of the near field had 29 % colour and has 15 %. The ground, the far wall and the pool of light on the ground keep the colour of our ground: that
is the dark of the brand, and it is no tint.

<!-- BEGIN GENERATED:motion-bench -->
| In the light `bench` | Its one job |
|---|---|
| The lamp `behind` | An edge of light on every part, and a soft sheen on the lid of the processor. It stands exactly behind the device as the camera sees it, and higher than the angle at which the lid would mirror it into the lens: lower, and the lid is white. It is large, so its mirror image on the step of the lid is a soft patch and no point of white |
| The lamp `side` | The shapes of the lid. Almost white light from the right and behind, near and narrow: it is strongest on the lid and falls off around it. Its flag keeps it off the housings behind the lid, so they stay dark and the lid stands out |
| The lamp `left` | The setting. The small parts of the board get a lit side, so they read as parts and not as one dark field. From the left and behind, weaker than the lamp `side`, and its flag keeps it off the lid and the housings |
| The far wall | The dark is navy and not black, and the table has something to mirror. A far view takes the height `tall`: from far away the table mirrors nothing of a low wall, and is black |
| The card behind the camera | A grey card behind the camera. It is no lamp and lights nothing: only what mirrors shows it. Without it, metal that faces the camera mirrors the black behind us, and no lamp changes that. It is our grey and not our ground: metal that mirrors a navy card is blue, and the picture has one tint all over |
| The table | The table under the device. It mirrors the far wall, so the device does not hang in black |
| The dot before it is lit | Too small to be seen. The device has no such part, so the dot is not there before it is lit |
| The lit dot | The one warm light, on the lid of the processor. It is our sign, and no lamp of the device. A small lamp above it lights the parts beside it; no camera and no mirror sees that lamp, they see the dot. Heights are above the lid |
<!-- END GENERATED:motion-bench -->

The amber dot on the device is our sign for "this is watched". The device has no such lamp, so a film with it says "Illustration" on the screen.

**A film may be cut from one light into another.** Its example names the second light as `then`, and both must draw a picture in the same way: the same size, view,
samples and air. `library.py` says so before anything is drawn. Both stages are built at the start, and every thing is shown on its own side of the cut only: what is
taken away mirrors nothing and lights nothing. [`map-to-table`](records/techniques/map-to-table.json) is the first such film. It goes into the dot field in `night`,
is cut on the lit dot, and comes out at the device in `bench`. The dot keeps its place in the picture through all three cuts, and at the match cut also its width.
The near view of the device is the tested one, and the field comes to it: the cameras of the other shots are turned until the dot stands where the cut needs it.

`bench` was made for near views from low down, and its far wall is low: a camera that looks down at the table sees it mirror nothing of that wall, and the
table is black. So the light has a second height for that wall, `tall`. `map-to-table` looks down at the table in both of its views of the device, the near
one from above the near corner of the lid and the last one from 16 degrees above the lid with a long lens, so it builds the tall wall and no other.
`device-at-night` looks along the table, and keeps the low wall.

**The device is the real board.** The films that have to look real show the carrier board of our bench device as its maker drew it: 68 by 55 mm, one metal
housing for both network ports, the two USB ports in one housing, two buttons, two small plugs and the row of 40 pins. [`film_board.py`](../tools/brand/film_board.py)
builds it from the numbers of the maker's drawing, in our colours, without lettering and without the maker's mark, and the module on it is the one of the
first films, turned as it sits on the real board. The drawing gives the measures, and the maker's photos give the shapes: the lid of the processor is stepped,
the radio stands under a can, the housing of the network ports is one folded sheet whose springs bow up out of cut-outs, the housing of the USB ports has tongues
cut into its top and a window in each side, every pin stands in a collar of its own, and the small parts are of several sizes. Those shapes are read off the
photos by eye, and their numbers stand apart from the numbers of the drawing. The back of the network housing is plain metal: the maker's photos do not show it. Real metal that faces
the camera mirrors what is behind the camera, and there was nothing: such a face was black. So `bench` has a `card` behind the camera. It is no
lamp and lights nothing; only a mirror shows it. It was navy at first, and is our grey since 2027-01-01: metal that mirrors a navy card is blue. The films that the operator approved keep the device as it was.

**A lens may close within a shot.** At a match cut the picture after the cut is as soft as the one before it, or the cut is seen. A lens that open shows a
slab with a dot on it, and not a device. So in the near shot of `map-to-table` the lens closes after the cut, from 14 to 64 in 1.4 seconds on the camera curve,
while the light answers: the lid of the processor, its near corner and the small parts of the board come out sharp. The stage sets the lens of a shot once,
as before, and the film closes it for this shot only.

The numbers are `light` in [`motion.json`](motion.json), and [`film_light.py`](../tools/brand/film_light.py) builds the scene from them. An example of the
[library](11-motion-library.md) names its light, and `library.py render` draws it that way: [`one-light-at-night`](records/techniques/one-light-at-night.json) is the first one, [`device-at-night`](records/techniques/device-at-night.json) the second, and [`map-to-table`](records/techniques/map-to-table.json) has both lights.
A picture costs about 7 seconds at 1920 by 1080 in `night` and about 5 in `bench`, on the graphics chip, so ten seconds of film take 37 or 27 minutes, and 35 in both lights. The operator saw one still of `night` on 2026-12-30 and asked for it to be built in, then saw the test film and said that it fits. The same day the operator saw one still of `bench`, asked for it to be built in, and said of its test film that it fits. On 2026-12-31 the operator saw six stills of the three cuts of `map-to-table`, asked for it to be built in, and said of its test film that it fits. The same day the operator saw the last picture of that film three ways and chose the one with the taller far wall and the camera higher, and saw the end of its near shot of the device three ways and chose the one where the lens closes until the chip and the board are sharp.
The same day the operator saw four stills of the real board, and asked for it in the films that have to look real.
On 2027-01-01 the operator saw one still of the board with the shapes of the maker's photos beside the board as it was, and asked for it to be built in.
No film that is drawn with it is approved, and an example that the operator approved before is drawn as before.

### A look that is real, as numbers

"It looks real" is a judgement, and a judgement cannot be repeated. So what makes a picture look real is written as thirteen rules, each with a number and
with the way a program checks it. They come from fifteen lessons on cinematic pictures, which were read as text and not watched, and from our own light; the
study is in [the research note](../docs/research/motion-design-library-2026-12.md). The operator saw them as a proposal on 2026-12-31 and asked for them as checks.

<!-- BEGIN GENERATED:motion-look -->
| Rule | What is asked | How it is checked |
|---|---|---|
| **The brightest part lies on the subject** `subject` | The middle of the brightest fiftieth of a picture lies within 8 % of the picture's width from what the film watches | Read from every tenth picture, and from the first and the last one of each shot. The film says what it watches; where it does not, that is the lit dot |
| **The dark is navy, not black** `dark` | At most 15 % of a picture is under 16 of 255 | Read from the same pictures |
| **One warm thing, everything else cool** `warm` | Warm colours fill at most 5 % of a picture, and a third family of colours fills none of it: under 0.1 %. Warm is within 40 degrees of our amber on the colour wheel, cool within 45 degrees of our ground | The colour of every point that has one is counted, in the same pictures |
| **The top of the scale is used, and nothing large burns out** `top` | In every shot the brightest point reaches 240 of 255, and at most 0.7 % of a picture is over 235. A point is the mean of 5 by 5 points, so that grain does not count as light | Read from the same pictures. The brightest block of points is looked for, not the brightest single one |
| **The lamp is never on the camera's side** `side` | Seen from above, the angle from the camera over the subject to a lamp is over 90 degrees, at the first and at the last picture of every shot | Computed from the scene, without drawing |
| **Every light has one job, and the sky gives no light** `jobs` | Every lamp, wall and card has a job in its data, no lamp stands in the scene without one, and the sky is no brighter than 0.02 | Read from the scene and from `light` |
| **Depth in three** `depth` | Somewhere in the film something soft stands in front and fills 2 % of a picture or more, and it is darker than what is sharp. Where 10 % of a picture or more is soft behind the subject, the sharp part has the stronger edges. Soft: the lens draws a point 1.0 % of the picture wide or more. Sharp: 0.25 % or less | A ray through each of 2300 places of a picture says how far away the thing there is, and the lens says how soft it draws it. The edges and the light are read from the drawn picture |
| **Real things at their real size, and a long lens for a near view** `size` | A real board in the film matches the drawing of its maker within 1 %, and the lens is 50 mm or longer where the subject fills more than 33 % of the picture's width | The parts of the board are measured in the scene and compared with the numbers of the drawing in `tools/brand/film_board.py` |
| **No perfect surface** `surface` | Every surface that fills more than 5 % of a picture has a shine that changes across it, and no edge sharper than 50 degrees | Read from the materials and the shapes of the scene |
| **The camera never stands dead still** `rest` | While the camera stands for more than 0.3 s, something else changes | Read from the keys of the scene. The curve of the camera is asked by `step` of `craft` |
| **Finishing in one order** `finish` | After the noise is taken out of a picture: soft dark corners, then grain last. No glow: nothing of ours has a halo | The steps between the drawn picture and the file are read in their order, by the names of their nodes |
| **The pace is planned and changes** `pace` | The shortest shot is at least 10 % shorter than the longest, and the peak of the film lies in or beside a shortest shot. A film says where its peak is; where it does not, a person looks | Read from the shots of the film |
| **Every event has a sound** `sound` | Every moment that the film names has a sound of its own, no sound is played twice in the same way, and the loudest moment stays at -1.0 dB or under. Whether it sounds right, only a person can say | Read from the sounds that the film asks for, and from the finished sound |
<!-- END GENERATED:motion-look -->

`python3 tools/brand/library.py review ID` asks every film that is drawn in a light. What a scene says is answered in seconds: the lamps, the lenses, the
sizes, the surfaces, the rests, the finishing, the pace. What only a picture says is measured when the film is drawn, on every tenth picture and on the first
and the last one of each shot, and kept with the film; `review ID --draw` draws only those pictures, in minutes. [`film_look.py`](../tools/brand/film_look.py)
measures, and `looks` in [`film_craft.py`](../tools/brand/film_craft.py) says what is right. **A film in a light is recorded as tested only when it breaks no
rule:** `library.py record` refuses it otherwise, and names the rules.

Four things are read more exactly than the proposal said them. "No third family of colours" is under 0.1 % of a picture, since no drawn picture has none at
all. The brightest point has to reach 240 once in every shot and not in every picture: a soft picture has no point that bright. The lessons ask a camera to
start faster than it stops; our camera curve is the operator's and is even on both sides, so that is not asked. And a film whose camera would stand at its
end is allowed to end on the movement, as `craft` allows a cut: the rule against a camera that stands dead still and the rule for a last picture at rest
cannot both be met by a slow glide. A fifth came with the grain: the brightest point of a picture is the mean of five by five points, because grain lifts a single
point of the lit dot to 242 and the rule would be met by grain alone.

**The look that the operator chose.** The operator saw a sheet of stills on 2026-12-31, today's picture, one with surfaces, and one with surfaces and a finishing,
and chose the third: "Picture 3, build it". The operator then asked that it looks natural, "1:1"; we read that as: at full size, like the real thing and not
like an effect. It is built into the stage of every film in a light, and its numbers are `surfaces` and `finishing` of `look` in
[`motion.json`](motion.json):

- **No surface is even.** The shine of a surface swings softly across it, as a hand or a cloth leaves it. Sheet metal has the fine lines of its rolling; moulded
  parts and the satin lid of the processor have a fine grain; and an edge is rounded in the light, while the shape keeps its measure. Every dot of the field has
  a smudge of its own.
- **Sheet metal is never flat.** It bends what it mirrors a little, a thin housing more than the thick lid of the processor. Only a mirror image shows it.
- **The pins of the board are tin.** In gold they turned olive under the navy light that the device first had, a row of gold is warm in any light, and a film has one warm thing.
- **A picture is finished as a lens and a sensor would.** The corners are up to 16 % darker, softly. Grain comes last: new in every picture, and the same
  whenever a picture is drawn again.
- **No glow.** The operator chose the picture without it, the brand has no halo, and the rule `finish` now refuses one.

It is a small step, and the numbers say so: at full size the surfaces change a picture by under 1 of 255 on average, the corners and the grain by about 3. A
person sees it in a cut-out at full size, not in a small picture. The pictures of the built look are within 0.3 of 255 of the one that the operator chose. With
grain, a point of the lit dot is our amber on average and no longer point for point.

**Where the three films stand.** All three are proposed, and all three were drawn again on 2027-01-01 in the white light that the operator chose.
`one-light-at-night` opens in the dark: before its dot is lit, what is soft in front is brighter than what is sharp. The two films of the device each break two rules. In their near views the
side lamp mirrors itself on the rim of the lid as a line of white light. It is brighter than the dot and lies away from it, so the brightest part is not on the
subject. `device-at-night` also opens in the dark, and the far view of [`map-to-table`](11-motion-library.md) has nothing brighter than its dot, which is under what
the rule `top` asks. Whether a line of light on the rim may be brighter than the dot is a question for the operator. Nobody has watched any of the three as a film
or heard its sound. The rules about pictures say the rest, film by film, in the [decision](../docs/adr/0098-motion-library.md).

**What the numbers do not say**

- **First the one that matters.** A group arrives in an order that a person can feel: the thing, then its names, then the ground.
- **A cut joins.** Two scenes share a shape, a place or a direction, as in [`match-on-shape`](11-motion-library.md) and [`macro-dive`](11-motion-library.md). A scene never just ends.
- **Words have two voices.** A large line says it. A small line gives the number, the source, or "Sample data".
- **A hold lives without glow.** The grid breathes, something drifts slowly, or the camera comes a little nearer. The brand has no glow around a thing, and a hold does not change that.
- `review` knows nothing about beauty. A person looks at the film, and for the sound a person listens.

`tools/brand/film_craft.py` has the two curves (`settle`, `glide`), the step between things (`stagger`) and the questions (`judge`).

## Words and the logo

- Words stand on the plain ground. In a film the dots under them go dark first, so no letter ever stands on a dot.
- A sentence arrives line by line, in reading order. It never types itself, spins, stretches or flies in from a side.
- At most two short sentences at a time, nine words at most in each. The film must work with the sound off, so everything that matters is written.
- The logo arrives whole, in its place, with the clear space of the [logo rules](03-visual-identity.md). It is the last thing that moves.

## Camera and light, in films

- The camera moves because it follows something or shows how large something is. It never shakes.
- It may see the grid from the side. **It always comes to rest square to it**, in one of the approved layouts, so the last picture of a
  film is a picture that we could also print.
- One soft light from the upper left. The ground is Jet Black in its shade. The lit dot throws its own light on the ground near it and has no halo.
- Sharp where the story is, soft in front and behind. At rest everything is sharp.
- The last seconds show the exact colours of the palette, without light and shade.

## Sound

<!-- BEGIN GENERATED:motion-sound -->
| Sound | What it is | When |
|---|---|---|
| `node` | One struck note, D5, clear and short | The dot lights up |
| `everyone` | The same note with its chord, D major | The brand line, and nowhere else |
| `step` | One soft pluck for each step of the signal | The signal walks |
| `shadow` | Two low tones a half step apart, and a rising breath of air | Something is wrong |
| `bed` | A low D and A, almost not there | Under everything else |
| `run` | Dry knocks or ticks, faster and faster | Somebody tries again and again |
| `stream` | Many soft ticks | Ordinary traffic |
| `dull` | Two low tones, short | A test failed |
| `air` | Moving air, louder and brighter the faster the picture goes past | The camera moves |
| `knock` | Short, low and dry | Something is hit, or lands |
| `latch` | A breath that grows and ends in a small click | A ring closes |
<!-- END GENERATED:motion-sound -->

**A sound belongs to something that one sees.** What strikes (a note, a knock, a click) starts at that moment and comes from that side. The picture program writes down what happens when, and
the sound reads it, so when a movement changes, its sound goes with it. A low tone that warns, and a silence, end with something that one sees. Only what lies under a whole scene has times of its own.
The check refuses a score that breaks this, and the picture program stops before its first picture when a sound waits for something that never happens. "One node" is older and has its own score.

**The faster the picture goes past, the louder and brighter is the air.** While the picture rests, there is none.

The sound is calculated by `tools/brand/film_sound.py`. No recording and no library is used, so nobody else holds a right in it. There is no voice:
whose voice it could be is not decided. Never an alarm, a boom or a heartbeat. The loudness is −14 LUFS with a peak of −1 dB.

## Less motion

- **Interfaces** follow `prefers-reduced-motion`. Movements become the still version in the table; a fade may stay.
- **Films** cannot ask. They have captions, no flashes, and the whole message in the written words.
- **Nothing important is said by movement alone.** The still version says the same.
- **Nothing runs without end** except the sign of life in the product, and that stops when the page is hidden.
- **A moving picture on a page** starts still when the visitor wants less motion, has a text alternative, and can be stopped if it is longer than five seconds.

## The same movement everywhere

| Place | How | State |
|---|---|---|
| Film | Blender draws the grid, a Chromium browser the words: `tools/brand/film.py` | Built |
| Web page | CSS alone, with the durations and curves of `tokens.css`: [`templates/motion.html`](templates/motion.html), 9 KB | Built |
| Mission Control | The product keeps its own short transitions from `tokens.json`. The grid is not used there | Exists |
| Design program | FigCraft has timelines, keyframes and an export to MP4 and GIF. Four of the movements were made in it on 2026-12-29 and came out the same. It is for sketches; the result comes from the project | Tried |
| Slides, print, a mail | The still version | Exists |

A place that cannot do an effect does less, in this order: keep the words, keep the order of importance, keep the lit dot, then fade instead of moving.

**What it may cost.** A page moves only `transform` and `opacity`, stays at 60 pictures a second, and loads under 20 KB for a movement. A moving picture for a page is
at most 2 MB. In the product, work comes first: no movement may delay a click.

## Truth

Each scene says what it shows: `footage`, `architecture`, `illustration` or `planned` ([ADR 0096](../docs/adr/0096-story-first-creative-work-and-motion.md), D5). In practice:

- A screen is a real screen. If its data is made up, "Sample data" stands beside it for as long as it is seen.
- A film that shows a real screen or a device writes "Illustration" beside every drawn picture that somebody could take for a real one: a device, the inside of the software, a graph. The field of dots needs none.
- The inside of the device is drawn from the code, with the steps in their real order. A step that is not there is not drawn.
- What is planned says so in words, in the same scene.
- "One node's detection. Everyone's protection." is an aim. A film that ends with it says so.
- A film never names the company, a customer, a person or a price.

## Platforms

Read on the pages of the platforms themselves on 2026-12-29, unless the last column says otherwise. They change, so read them again before a campaign.

<!-- BEGIN GENERATED:motion-platforms -->
| Place | Shape | Length | File at most | Also |
|---|---|---|---|---|
| [Instagram reel](https://developers.facebook.com/docs/instagram-platform/instagram-graph-api/reference/ig-user/media/) | 9:16 | 3 seconds to 15 minutes | 300 MB | H.264 or HEVC, AAC up to 48 kHz, no edit list, index first |
| [Instagram story](https://developers.facebook.com/docs/instagram-platform/instagram-graph-api/reference/ig-user/media/) | 9:16 | 3 to 60 seconds | 100 MB | As the reel |
| [Facebook reel](https://developers.facebook.com/docs/video-api/guides/reels-publishing/) | 9:16 | 3 to 90 seconds | Not stated | 1080 × 1920 recommended, AAC 48 kHz stereo. As a story 60 seconds |
| [YouTube Short](https://support.google.com/youtube/answer/15424877) | 9:16 | 1 seconds to 3 minutes | Not stated | Upright or square and up to three minutes makes it a Short |
| [YouTube](https://support.google.com/youtube/answer/1722171) | 16:9 | Long films too | Not stated | MP4 with the index first, H.264 High, no edit list, 1080p at 8 Mbit/s or more, AAC 48 kHz |
| [TikTok](https://developers.tiktok.com/doc/content-posting-api-media-requirements) | 9:16 | 1 seconds to 3 minutes | 4 GB | Some accounts may post up to 10 minutes |
| [LinkedIn](https://www.linkedin.com/help/linkedin/answer/a548372) | 1:1 | 3 seconds to 15 minutes | 5 GB | Ratio from 1:2.4 to 2.4:1 |
| [WhatsApp status](https://faq.whatsapp.com/823886715479103/) | 9:16 | 1 to 90 seconds | 16 MB | 90 seconds stands in WhatsApp's help, read through a search engine. 16 MB is our own cautious limit |
<!-- END GENERATED:motion-platforms -->

- **Nobody publishes how far their buttons reach** into the picture in pixels. Ours is a cautious choice: 270 px free at the top, 380 px at the bottom and 96 px at the sides
  of an upright film.
- **Each format is composed anew.** Upright: words above, grid below. Wide: words left, grid right. Square: the same, with smaller words. Nobody crops one from the other.

## Make one

```sh
python3 tools/brand/film.py make  brand/films/one-node --fonts DIR --draft     # the rough film (animatic)
python3 tools/brand/film.py make  brand/films/one-node --fonts DIR             # each format, about seven minutes
python3 tools/brand/film.py check brand/films/one-node                         # measures the files and writes the report
python3 tools/brand/film.py screen brand/films/open-an-alert --fonts DIR       # a real page that moves: MP4, GIF and a still picture
```

The project is one file, `film.json`: the story, the storyboard, the words, the times, the camera. The same file and the same programs give the same pictures and the same
sound; the packed file may differ in a few bytes. Finished films go to `out/films/`, which git does not keep: an MP4 for each format, a small copy for messengers, a cover
picture, captions, and the timeline as a file that opens in Blender.

`film.py screen` opens a real page on this computer, does the steps of the project in it (open, click, type, look closer) and photographs each answer. The pointer and the
camera are ours, the page is not touched. The example is [From an alert to its proof](films/open-an-alert/README.md).
A step can also `do` what a visitor did before, such as answering the question about visits. `--site DIR` takes another built site, for example the documentation. If the
GIF is over 2 MB, the tool says so: make it narrower with `gif` (960 pixels if nothing is said), or shorter.

**A guide that the reader steps through.** A project with `guide` also gets the folder `guide/`: one small picture for each answer, and `guide.json` with the steps, the times and
the place of each press. A web page can then show one picture beside numbered steps, play them, stop, and show one step alone. Each step has `at` (it begins), `see` (the moment it
rests on), `text` and `alt` (what the picture shows). The tool refuses a step that is too short to read. The page scrolls by itself to what is pressed; `show` scrolls without a
press, and `"whole": true` types a text in one go. For a change that the page sends, the sample data has `"POST /api/…"`: a list of rules with `if`, `say` and `then`, where `then` is
what the device answers from now on. A step can carry such a `then` too, for what happens between two steps, such as a new device that joins. `"$from"` in the sample data
names the file in the same folder that it lies over, so a home is described once. The example is [Give a camera only what it needs](films/camera-access/README.md).

`film.py` refuses to draw when the story is not complete, and to draw the final film before the operator's yes to the rough one is written in the project (`looks`). The finished project stays in
`out/films/NAME/project/`: `NAME-FORMAT.blend` is the timeline, and `NAME-FORMAT-grid.blend` draws its pictures again. `film.py check` measures the finished file: size, ratio, pictures a second, codec, index, length and file size for
each platform, loudness, black or frozen pictures, flashes, whether words stand in the free area, whether they are long enough on screen, and whether the last picture has
exactly our colours. What it cannot see, a person answers: the questions in ADR 0096, D9.

## What is proposed

The operator approved the nine movements on 2026-12-30: that the grid moves, that the lit dot means a node that is watched, that an amber ring closes around an event, and the 900 ms for films.
These points still wait:

| New | Why | What the brand said before |
|---|---|---|
| An amber ring that closes when a person decides | A film has to show that somebody decided. Around an event it is approved | — |
| A film may see the grid from the side | A network has depth. It ends square | "It does not tilt" |
| Light of the lit dot on the ground, in films | It shows that the dot matters to its neighbours | "No glow". It still has no halo, and none at rest |
| Weight, and a sound for each thing one sees | The operator asked on 2026-12-29 for motion that feels natural, and for sound that is better aligned with it. These rules are our way to do it | — |
| Raspberry for a hostile event | The operator asked for red. It is the colour that means critical already | Only a status in the product |
| The sound | Until now there was none | "Until then: none" ([audit](06-audit-and-benchmark.md)) |
| [Light](#light) for a film that has to look real: lamps above and behind, a dark picture, one warm light, a ground that mirrors | The operator said on 2026-12-30 that our films look like drafts, saw one still and then a test film in this light, and said that they fit. No film with it is approved | — |

The motion standard that the operator sent on 2026-12-29 proposes six durations. Five of them lie on tokens that are approved already, so the approved ones are used. It also names
"dark navy" as a colour: that is Jet Black, `#1B2B36`.
