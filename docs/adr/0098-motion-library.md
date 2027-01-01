<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0098 — The motion library: what we know about moving pictures, kept as brand records

**Status:** ✅ **Accepted by the operator 2026-12-29**, D1 to D7 and [the way to make films](#decided-by-the-operator-2026-12-29-how-we-make-films). Written at the operator's direction ("Build the HookProbe Motion Design
Library"). No single technique is approved by this: that is a decision for each one ([what is open](#open-for-the-operator)).
It extends [ADR 0091](0091-brand-brain.md) (records) and [ADR 0096](0096-story-first-creative-work-and-motion.md) (the story comes first). It replaces nothing.

How to use it: [the chapter](../../brand/11-motion-library.md). What it was built from, the other programs and the measurements: [the research](../research/motion-design-library-2026-12.md).

## Context

The studio can make a film that nobody mistakes for a template. But what one film taught us stayed in that film: the scene of "Follow the Dot" is one program of its own, and the
next one began with an empty file. Nobody could look up how we show an attack, whether it was tried, or whether we have used it three times already. And when somebody saw good
work elsewhere, the link was in a chat.

The operator asked for a library by creative purpose, a catalogue of professional work, skills for agents, twelve working examples, and a comparison of other tools, without a second
factory and without anything that approves or publishes by itself.

## Decision

### D1. A technique is a brand record

It is a JSON file in `brand/records/techniques/`, beside the claims and the assets, with the same check (K2) and the same report of what is due. What we learned from others is a
record in `brand/records/references/`. There is no database, no service and no second list: the tables in the chapter are generated from the records.

### D2. It says what it communicates before it says how it is made

Purpose, feeling, when to use it and when not are fields that cannot be empty. The search looks at them, not at the effect. A library sorted by effect would give us more effects.

### D3. Four states, and one of them is the operator's

`proposed`, `tested`, `approved`, `deprecated`. An agent may write the first two. `tested` needs an example that was drawn, its picture, and a sentence that says what somebody saw. A
sound needs a person who heard it. `approved` needs the pull request in which the operator said yes.

### D4. An approved technique cannot change quietly

- **The seal** covers every word of its meaning and behaviour, and its picture. This is the seal of ADR 0091.
- **The fingerprint** covers the function that draws the example, and the kit below it. If the code changes, the entry must be drawn and looked at again (rule A2).
- **The picture** on file is compared with the new one when it is drawn again. An approved entry whose picture changed cannot be recorded: it needs a new version and a new yes.

An entry may name one of the nine brand movements. It cannot add one or change what one means: they stay in `motion.json`, and the operator decides on them.

### D5. Blender first, with one small kit

The examples are plain functions on `tools/brand/film_kit.py`: fields, a memory, a camera with weight, room for words. The kit is code and not an add-on, so a change is a line in a pull request.
It uses the device that was measured for "Follow the Dot", so there is still one model of it. The film engine is not changed.

**No agent gets an open door into Blender.** A program that lets a model run any code in Blender can also read and send any file of this computer. Our way is a script in a pull request.

### D6. A new program or a model is a decision of its own

The library may describe a technique that needs something new. It then stays `proposed`, and the check refuses to call it tested. A picture that a model made is refused by the benchmark
until its file names the model, its licence, the words, the day, the cost and the pull request of the operator's yes.

### D7. Skills, not more agents

Seven skills in `.claude/skills/` tell any agent how to do one part of the work, and use the commands of this library. The number of our agents stays 11
([ADR 0013](0013-cortex-evolution-apis.md)).

## Alternatives

| Alternative | Why not |
|---|---|
| A folder of videos and links | Nobody can search a meaning in it, and nobody knows what is allowed |
| Blender asset files | They cannot be read in a pull request, and a check cannot say what changed |
| Motion Canvas for diagrams | We tried it. The picture and the time are the same as with our own page, and it adds 33 packages. The last release is from December 2024 |
| A visual service with a database | A second truth beside the records, and somebody has to run it |

## Consequences

- **Good:** the next film starts from what works. A reviewer sees which techniques are only an idea. What repeats is found.
- **Cost:** each change of the kit asks for all examples to be drawn and looked at again: about four minutes of drawing, and the time to look. That is intended.
- **Risk:** a library invites people to put films together from parts. That is why the story comes first, `avoid` cannot be empty, and `repeats` compares a film with our other ones.
- **Not solved:** whether something is beautiful. The checks know if an entry is complete and unchanged. A person says if it is good.

## Decided by the operator, 2026-12-29: how we make films

Three ways to make one film were drawn and compared ([the benchmark](../research/motion-design-library-2026-12.md#4-the-benchmark-one-brief-three-ways)). The operator chose:

1. **A is the normal way.** Everything is made in Blender, on our kit.
2. **B when a film has to explain.** Blender draws the scene, and our own page draws the notes over it: names, numbers, a limit. The notes stand at places that Blender measured, and the camera is calm while somebody reads.
3. **No AI model is added.** The third way, a picture from a model as the sky, is not used. If somebody wants a model later, that is a new decision (D6).

## Decided by the operator, 2026-12-29: accepted

1. **D1 to D7 as a whole.** That includes what we had added to the order: the form of the record, rule A2 with its fingerprint, that a sound needs a listener, and the kit.
2. **No technique is approved by this.** All entries stay `proposed` or `tested`. Each one needs a yes of its own (D3).

## Decided by the operator, 2026-12-30: the first five techniques

`living-dot`, `attack`, `macro-dive`, `mission-control-reveal` and `logo-resolution` are approved ([the pull request](https://github.com/hookprobe/hookprobe/pull/3334)). Their meaning, picture and behaviour change only with a new yes. The nine brand movements in
`motion.json` are not part of this. The operator approved them later on the same day ([ADR 0096](0096-story-first-creative-work-and-motion.md)).

## Decided by the operator, 2026-12-30: five more, and one repair

1. **`ethernet-passage`, `particle`, `detection-layers`, `evidence-graph` and `signal-journey` are approved** ([the pull request](https://github.com/hookprobe/hookprobe/pull/3345)), under the same rule.
2. **The camera of `macro-dive` comes to rest** in place of stopping with a jerk. The operator saw both versions first. The words and the picture are the same, so the approval holds.

## Decided by the operator, 2026-12-30: how a film is made well

The operator said that our films look like drafts, gave five principles and a strict order of work, and allowed us to change how the engine makes films.

1. **The principles are numbers.** Two curves, the step between things that arrive, room, the free edge, time to read, a camera without a step and an end with momentum are in `craft` of
   [`motion.json`](../../brand/motion.json). [The motion chapter](../../brand/10-motion.md#craft) explains them, and `tools/brand/film_craft.py` reads them.
2. **The order is strict:** take the reference apart, write the beat sheet, build from parts with the numbers in one place, ask the film before a person sees it.
3. **The last step is a program.** `library.py review ID` builds the scene of an example without drawing it and says in about a second what is wrong. It is a tool and no gate: an approved film that it
   faults stays as it is, and the operator sees the finding.
4. **What exists does not change.** `film_moves.py`, `film_kit.py` and the approved entries are as they were. A new film takes its curves from `film_craft.py`.
5. **One point is left out: a glow that pulses during a hold.** The brand has no glow. A hold lives by a slow drift, by the grid that breathes, or by a camera that comes a little nearer. The operator can decide otherwise.

## Decided by the operator, 2026-12-30: how a film is lit

We first answered "our films look like drafts" with a look that changed how light is calculated and what a surface is made of, and kept the lamps and the shapes. The operator saw its pictures, said that
they looked like the first draft, and then that they did not like the look. The operator asked us to take the references apart first.

1. **That look is taken out:** `finish` in `motion.json`, `film_real.py` and `render --finish`. No entry was tested with it.
2. **Light is where the lamps stand.** The films that look real do not light their subject from the front, and they are not evenly bright. Seven rules and the numbers of one light, `night`, are `light` in
   [`motion.json`](../../brand/motion.json): a lamp above and behind, a dark picture in the colour of our ground, one warm light, a ground that mirrors, an open lens, light that answers, and one job for
   every lamp. [The motion chapter](../../brand/10-motion.md#light) shows them, and [what we found](../research/motion-design-library-2026-12.md#7-why-our-films-looked-like-drafts) says where they come from.
3. **One still came first.** The operator saw one still in this light beside the first draft, said that it fits the brief, and asked for it to be built in.
4. **It is a part of its own.** `tools/brand/film_light.py` has the stage `Night` and the first example, [`one-light-at-night`](../../brand/records/techniques/one-light-at-night.json). An example names
   its light, and `library.py render` draws it that way. `film_kit.py`, `film_examples.py` and the fingerprint of every approved entry are as they were.
5. **A cut is asked for its speed.** `library.py review` measures a film on its own stage, does not take a cut for a movement, and says when a shot is cut while its camera has nearly stopped.
6. **The operator saw the test film and said that it fits.** `one-light-at-night` is tested, from sixteen of its pictures and from numbers.
7. **The device has a light of its own.** The operator saw one still of the device beside the picture of today's film, said that it fits, and asked for it to be built in. `light.bench` has the same
   rules and other numbers: the camera, the device and the lamp are on one line, the lamp stands higher than the angle at which the lid would mirror it into the lens, and there is one lamp, because a
   second one changed nothing. Since 2027-01-01 it has three, and point 14 says why. The example is [`device-at-night`](../../brand/records/techniques/device-at-night.json), tested from eight of its pictures and from numbers. Its amber dot is our sign and no lamp of the device, so it says
   "Illustration". The operator saw the film and said that it fits.
8. **A film may be cut from one light into another.** The operator chose a film that goes from the dot field to the device, saw its beat sheet and six stills of its three cuts on 2026-12-31,
   said that they fit, and asked for it to be built in. An example names its second light as `then`. Both lights draw a picture in the same way, and `library.py` refuses the film if they do not.
   The example is [`map-to-table`](../../brand/records/techniques/map-to-table.json): far, near, a match cut on the lit dot, near, far. The tested near view of the device is the given one, and the
   cameras of the other shots are turned until the dot stands where the cut needs it. `Night`, `film_kit.py` and the fingerprints of the two tested films are as they were. It is tested
   from twelve of its pictures and from numbers over all 300: the dot keeps its place and its width at the match cut, the amber is ours on both sides, and nothing flickers. The operator then saw the test film and said that it fits.
   The same day the operator saw its last picture three ways and chose the one with a taller far wall and the camera higher. `light.bench` has a second height for its
   far wall since then, `tall`, and a far view takes it: from far away the table mirrors nothing of the low wall and is black. A near view is drawn as before.
   The operator also saw the end of the near shot of the device three ways and chose the one where the lens closes during the shot, until the lid of the processor and the small
   parts of the board are sharp: before, the shot showed a soft slab with a dot on it. The first picture after the match cut is the tested one, point for point.
9. **The device of a film in a light is the real board.** The sharp picture of the closing lens showed what the model was: a board built by hand, with a black block where a port
   is. The operator saw four stills of a trial on 2026-12-31 and asked for the real board in the films that have to look real. [`tools/brand/film_board.py`](../../tools/brand/film_board.py)
   builds the carrier board of our bench device from the measured drawing of its maker, which was read in a browser and not downloaded: 68 by 55 mm, one metal housing for both network
   ports, the two USB ports in one housing, two buttons, two small plugs, four holes and the row of 40 pins. The numbers stand once, in `DRAWING`, and the review compares the scene with
   them. The module is still the one of `film_journey.py`, turned as it sits on the real board. Our colours, no lettering, no maker's mark. `light.bench` has one more part, `card`: a navy
   card behind the camera that lights nothing, for metal to mirror. It is our grey since 2027-01-01, see point 14. `device-at-night` and `map-to-table` are drawn with the board; the films that the operator approved keep the device
   they have. The two films name the board inside themselves, so `one-light-at-night` keeps the code that was tested. Like the device before it, the board is not in a film's fingerprint.
   **The parts have the shapes of the maker's photos.** On 2027-01-01 the operator saw one still of the board with those shapes beside the board as it was, and asked for it to be
   built in ("Picture 2, build it"). The lid of the processor is stepped, the radio stands under a can, the housing of the network ports is one folded sheet whose four springs bow
   up out of cut-outs, the housing of the USB ports has two tongues cut into its top and a window in each side, every pin stands in a collar of its own, and the small parts are of
   several sizes, some of them black with tin ends. The drawing has no measure for any of this. These numbers are read off the photos by eye, and they stand once, in `SEEN`, apart
   from `DRAWING`: nobody takes an estimate for a measure. The outer measures of every part are still those of the drawing, and the review still compares them. Two faults of the
   model went with it. The wall between the two network ports stood in the faces of the housing and drew a line down its back, and the floor of the housing stood in its side walls,
   so that no one could say which of two faces a picture shows. Both stand inside the sheet now.
10. **"It looks real" is thirteen rules with numbers, and a program checks them.** The operator asked on 2026-12-31 for rules that give the effect each time, saw thirteen as a proposal,
   and asked for them as checks. They are `look` in [`motion.json`](../../brand/motion.json), and [the motion chapter](../../brand/10-motion.md#a-look-that-is-real-as-numbers) shows them.
   [`film_look.py`](../../tools/brand/film_look.py) measures a scene and its drawn pictures, `looks` in `film_craft.py` says what is right, `library.py review` asks, and
   **`library.py record` refuses a film in a light while a rule is broken.** They come from fifteen lessons on cinematic pictures and from our own light. A helper read the lessons as
   text; we did not watch them, and a number may be a caption heard wrong. Where a lesson and the brand disagree, the brand wins: the lessons want a background of pure black, and our
   dark is our ground.
   Four rules are read more exactly than the proposal said them: a third family of colours is "none" under 0.1 % of a picture; the brightest point reaches 240 once in every shot and
   not in every picture; a camera is not asked to start faster than it stops, because the camera curve is the operator's; and a film may end on its movement, as `craft` allows a cut,
   where a slow glide cannot both end at rest and never stand.
11. **None of the three films meets all thirteen, so all three are proposed again.** That includes `one-light-at-night`, whose code is as it was tested: asked today, it does not pass.
   Their pictures are out of the library until they do, and the films themselves are not changed by that.

   - `one-light-at-night` breaks 4: what is soft in front is brighter than what is sharp, even surfaces, the camera stands dead still, no finishing. Read from 32 of its pictures
   - `device-at-night` breaks 6: the brightest part is not on the subject, a third colour, a shot without a bright point, what is soft in front is brighter than what is sharp, even surfaces, no finishing. Read from 24 of its pictures
   - `map-to-table` breaks 2: even surfaces, no finishing. Read from 36 of its pictures

   Two rules fail in every film with the device and say what comes next: no surface has a shine that changes across it, and no picture is finished after it is drawn. Both are a look,
   and the operator sees one still of a look before it is built.
12. **Nothing is approved by this.** `light` and `look` are proposed, and the approval of an entry is a decision of its own.
13. **The look is picture 3 of a sheet of stills: surfaces that are not even, soft dark corners and grain, and no glow.** Two rules failed in every film with the device and said
   what came next, and the operator saw one sheet before anything was built: today's picture, one with surfaces, and one with surfaces and a finishing. The operator chose the third
   on 2026-12-31 ("Picture 3, build it") and then asked that it looks natural, "1:1". We read that as: natural at full size, like the real thing and not like an effect. It is built
   into the stage of every film in a light (`worn` and `finish` in [`film_light.py`](../../tools/brand/film_light.py)), and its numbers are `surfaces` and `finishing` of `look`:

   - The shine of a surface swings softly across it. Sheet metal has the fine lines of its rolling, moulded parts and the satin lid of the processor have a fine grain, and an edge
     is rounded in the light while every shape keeps its measure. Every dot of the field has a smudge of its own.
   - The pins of the board are tin. In gold they are olive under a navy light: a third family of colours, where a film has one warm thing.
   - The corners of a picture are up to 16 % darker, softly. Grain comes last: a point goes up to 3.5 % of its own light up or down, new in every picture and the same whenever a
     picture is drawn again, so a film can still be drawn twice with the same result.
   - **No glow.** The operator chose the picture without it, and the brand has no halo. The rule `finish` asks for the corners and then the grain, and now refuses a glow. Measured,
     a glow changed a picture by 0.01 to 0.14 of 255, because almost nothing in our pictures burns out.

   It is a small step, and the numbers say so. At full size the surfaces change a picture by under 1 of 255 on average, the corners and the grain by about 3. A graded card behind the
   camera changed 0.3 and is not built; hairlines on the lid read as dirt at full size and are not built. The built pictures are within 0.3 of 255 of the ones that the operator chose.
   With grain, a point of the lit dot is our amber on average and no longer point for point: its spread grows from about 2 of 255 to about 3.
   One rule is read differently because of the grain. A single point of the dot now reads up to 242, and the rule that asks for 240 once in every shot would be met by grain alone. So
   the brightest point of a picture is the mean of five by five points. That is the stricter reading, and `device-at-night` breaks that rule in its second shot as it did before.
   This is not the look that the operator stopped on 2026-12-30. That one changed the way of drawing and left the lamps as they were; this one lies on the light that the operator
   accepted, and was chosen from stills.

   Asked again in this look, on every tenth picture and on the first and the last one of each shot:

   - `one-light-at-night` breaks 1: what is soft in front is brighter than what is sharp. Read from 32 of its pictures
   - `device-at-night` breaks 2: a shot without a bright point, what is soft in front is brighter than what is sharp. Read from 24 of its pictures
   - `map-to-table` breaks none. Read from 36 of its pictures
14. **The light of the device is white, and it has three lamps and a grey card.** On 2027-01-01 the operator said that the pictures of the device still look like a draft,
   asked for side light, shadows and mirror images, named a teal-blue tint, and said that a setting needs detail while contrast has to bring out what matters, or the mood is
   washed and unclear. The tint was real. Outside the amber, every place of a picture had the hue of our ground at 26 to 52 % colour, where our greys have 6 to 14 %: the lamp's
   light went 70 % of the way to the colour of our ground, and all metal mirrored a navy card. The operator saw four stills of `device-at-night` and chose the third
   ("Picture 3, build it"). It is built into `light.bench`, and [what we found](../research/motion-design-library-2026-12.md#white-light-three-lamps-and-a-grey-card) has the trials:

   - The light on the device is white or nearly white. The room stays dark in the colour of our ground: far wall and table are as they were.
   - The lamp `behind` is larger at the same strength, so the step of the lid mirrors it as a soft patch and not as two points of white in front of the dot.
   - The lamp `side` is a spot from the right and behind, near and narrow. It gives the lid its form, and it is the strongest light.
   - The lamp `left` is a weaker spot from the left and behind. The small parts of the board get a lit side.
   - A lamp may have a flag: `off` names the parts that it does not light. Both spots are kept off the housings behind the lid, which stay dark, so the lid stands out. Without
     the flag the picture was washed: the lid was 1.4 times as bright as the housing behind it. It is 3.8 times now, and was 4.2 with the one lamp.
   - The card behind the camera is our grey. It still lights nothing.
   - Sheet metal is never flat: it bends what it mirrors a little.

   The rule `dark` of the light says both halves now: the dark of the room has the colour of our ground, and the light on a thing of metal is white, so no picture has one tint
   all over. The rule `side` asks a spot where it stands, as it asks a large lamp. `light.night`, the light of the dot field, was as it had been at that point: its dots were lit by light that goes
   towards the colour of our ground, and `map-to-table` was cut from that light into the white one. Point 15 changes that. `light` stays proposed, and nothing is approved by this.

   Both films of the device were drawn again on 2027-01-01, and they are the chosen pictures. Asked again, on every tenth picture and on the first and the last one of each shot:

   - `device-at-night` breaks 2: in its first shot the brightest part is not on the subject, and in its dark opening what is soft in front is brighter than what is sharp, as before. Read from 24 of its pictures
   - `map-to-table` breaks 2: in the near view of the device the brightest part is not on the subject, and its last shot has no bright point. Read from 36 of its pictures

   So `map-to-table` is proposed again, and its picture is out of the library until it meets the rules. Its dot stands where it stood at all three cuts and has the same amber
   on both sides of the match cut. Both new breaks come from the chosen light, and open point 10 has them: the lamp `side` mirrors itself on the rim and on the step of the
   lid as a line of white light, and the far view no longer has a mirror image that is brighter than the dot.
15. **The dot field has the same white light.** With white light on the device alone, `map-to-table` was cut from a picture with a tint into one without. The operator saw a
   trial of the field beside the field as it was on 2027-01-01 and asked for it ("Field in white light"). The lamp `behind` of `light.night` gives nearly white light, as the
   one of `light.bench` does. The pool of light on the ground, the ground and the far wall keep the colour of our ground. The stills of the generator are the trial, point for
   point. Outside the amber, a bright place of the near field had 29 % colour and has 15 %; in `one-light-at-night` it had 24 % and has 8 %.

   Both films that show the field were drawn again, and the rules were asked of a near and a far still before the long drawing this time:

   - `one-light-at-night` breaks 1, as before: in its dark opening what is soft in front is brighter than what is sharp. Read from 32 of its pictures
   - `map-to-table` breaks the same 2 as in point 14, both in its views of the device. Its field meets every rule. Read from 36 of its pictures

   All three films in a light are proposed. `light` stays proposed, and nothing is approved by this.

## Open for the operator

1. **The other techniques:** ten are tested and wait for a yes, one by one. We propose to drop `cause-to-effect`: the device does not know what led to what.
2. **Light in the air** (`light-in-air`) meets our rule against glow. It stays an idea until the operator says if such light is allowed for hardware.
3. **The approved films keep the light they have.** One of them in the light of 2026-12-30 is another picture, so each needs a new yes. The device has a light of its own now, `bench`; the approved
   hardware films are not drawn in it.
4. **A film drawn by a page alone,** for words, numbers and data. It would be a third way beside the two of 2026-12-29. A trial exists outside the repository; nothing of it is in the engine.
5. **Three approved films do not keep the new free edge,** and one of them shows two words too briefly: `detection-layers`, `evidence-graph`, `mission-control-reveal`. They stay as they are. A repair
   changes the picture, so it needs a new yes.
6. **True detail of the device.** In the films in a light the carrier board has the sizes and the parts of its maker's drawing since 2026-12-31, and it has its pins. Since 2027-01-01
   its parts have the shapes that the maker's photos show. It has no markings and no tracks, and its colours are ours and not the real ones. The maker's file of the board in three
   dimensions would give more. That is a file to download, with a licence to read first.
7. **Two entries say that one thing is another, with a cut that keeps a dot in its place:** `match-on-shape` in the look of the first films, and `map-to-table` in the light of 2026-12-30.
   One of them may be enough.
8. **A course about light that costs money,** and a guide that asks for an e-mail address. The operator named both as sources. Nothing was bought and no address was given: both are the operator's to decide.
9. **How the back of the housing of the network ports looks, nobody here has seen.** The real board repaired the black block: the housing is metal, and it mirrors the card behind the camera. No photo of
   the maker shows its back, so it is drawn as plain metal. A photo of our own bench device would say.
10. **The brightest point of a picture, and our amber.** The rule `top` asks for 240 of 255 once in every shot. Our amber is 238 at its brightest, a drawn dot measures 239, and the light asks
   that the dot is the brightest thing. A shot of the device in which nothing but the dot shines misses the rule by one step: the second shot of `device-at-night`. Either the number becomes
   239, or a line of light on metal may be brighter than the dot. Grain does not settle it: with grain a single point of the dot reads 242, so the rule reads a block of points now.
   Since 2027-01-01 the lid of the processor is stepped, and the lamp behind mirrors itself in the round step as a line of cool light that reads 255. In the second shot of
   `device-at-night` and in the near shot of `map-to-table` that line lies in front of the dot and is brighter than the dot, which still measures 239. `device-at-night` meets the
   rule by it, and its dot is no longer the brightest thing after the cut. So the shape took the second way, and nobody has chosen that way yet.
   With the white light of the same day (point 14 above) the lamp behind is larger, and that line is a soft patch. The far view of `map-to-table` has nothing brighter than
   its dot now and reads 238: it misses the rule `top` by two steps. In the near views the lamp `side` mirrors itself on the rim and on the step of the lid as a line of
   white light. It reads 255 and lies to the right of the dot: the rule `top` is met by it, and the rule `subject` is broken by it, with 12 to 16 % of the picture's width
   where 8 % is allowed. The operator chose that picture from stills. So it is one question: may a line of light on the rim of the watched thing be brighter than the dot?
   If yes, the rule `subject` is read from the watched thing and not from the dot alone, and the far view needs 239. If no, the side lamp becomes larger and softer. A
   trial of that, outside the repository, has the dot as the brightest thing in every view and the brightest part within 4 to 7 % of it; the rim is duller, it is another
   picture than the chosen one, and every view of the device then needs 239.
11. **Two films open in the dark, and the rule about depth fails there.** Before their dot is lit, the sharp place of `device-at-night` and of `one-light-at-night` has less light than
   what is soft in front of it. The dark opening is meant: the light answers when the dot arrives. Either the rule is read from the moment at which the watched thing is lit, or the
   openings get a darker foreground, which is a change of the picture and starts with a still of each. Until then both films are proposed.
   Since 2027-01-01 `device-at-night` misses the rule `subject` in the same opening as well. Just before its dot arrives, the brightest part of the picture is the lamp's mirror
   image in the step of the lid, 8.4 % of the picture's width from the watched place, and the rule allows 8 %. Once the dot is lit the film is within the rule: 7.0 % at first, then 5.7 %. Reading the rules from the
   moment at which the watched thing is lit would settle both.
   With the white light of the same day that no longer settles the rule `subject`: in the first shot of `device-at-night` it is broken after the dot is lit too, by the
   line of light of point 10.
12. **What a checksum holds.** A review by the software factory on 2026-12-31 found that a technique stays tested when its light has changed: the checksum holds the file of the
   example and the kit, and not the numbers of `brand/motion.json` that a film is drawn with, nor the files that its file imports. For a film in a light these are most of the
   picture. The proposal: the checksum also holds those files and those blocks, every technique is drawn again, and an approved one keeps its state only when its strip is the same as
   the one on file. That touches every approved record, so it waits for the operator. Until then the record of a film in a light says in its checks what its checksum does not hold.
13. **How much of the real board is drawn.** The board has the measures of its maker's drawing and, since 2027-01-01, the shapes of its photos, read by eye. It has no tracks and
   no markings, the back of the housing of the network ports is plain, and the small socket for an aerial beside the radio is left out, because its place is not sure. The maker's
   own model in three dimensions would be exact, and it would show the back of that housing. Its page for the board offers one as a file of 3.1 MB (`CM5-DUAL-ETH-MINI-3D.zip`,
   read on 2026-12-31) and names no licence for it. We have not fetched it: whether we may draw films from it is a question for its maker first. The operator was offered the
   download on 2027-01-01, for its measures only, and chose to build from the photos.
