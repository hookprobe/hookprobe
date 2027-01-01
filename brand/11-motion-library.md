<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# The motion library

What we know about making moving pictures, so that the next film starts from it. An entry says what a way of moving **communicates**, when to use it, when not to, and how it is
built. The decision behind it is [ADR 0098](../docs/adr/0098-motion-library.md). [Motion](10-motion.md) says how we move; this chapter says how we do it.

**State: the library is accepted.** Which entries are approved stands in the tables below, and approved ones come first. An agent may propose an entry and show that it works. Only the operator approves one.

## Before you look for a technique

Have the idea first. A technique answers "how"; the story in `film.json` answers "why", and it comes first ([Motion](10-motion.md#start-with-the-idea)). Then ask of each scene: **what must
the audience understand or feel here that it did not before?** If a technique does not help with that, leave it out, however good it looks.

Never: pictures that every security company uses, particles that stand for nothing, light without a reason, a made-up control panel, a camera that moves because it can.

## Use it

```sh
python3 tools/brand/library.py find "who is connected to whom"     # the entries that fit, by what they say
python3 tools/brand/library.py show evidence-graph                 # one entry in full
python3 tools/brand/library.py render evidence-graph --fonts DIR   # draws it: a film, a picture, the .blend file. With --at 0.5,2 only a try
python3 tools/brand/library.py review evidence-graph --fonts DIR   # asks it the questions of craft, without drawing: words, camera, room
python3 tools/brand/library.py render one-light-at-night --at 4,7 --fonts DIR   # an example that names a light of motion.json is drawn in it, in full HD: seconds for each picture
python3 tools/brand/library.py board                               # all entries with their films, on one page
python3 tools/brand/library.py repeats NAME                            # what this film has in common with our other ones
```

1. **Find** by meaning, not by effect. Read `use` and `avoid` before you look at the picture.
2. **Watch** it. `render` draws it in about a minute.
3. **Take the code** from [`film_examples.py`](../tools/brand/film_examples.py). Each example is one function; its parts are in [`film_kit.py`](../tools/brand/film_kit.py). Change what `reuse` names.
4. **Name it in the scene**: `"techniques": ["evidence-graph"]` in `film.json`. The check then tells you if the entry is gone or was given up.
5. **Give it its own place in the story.** The same technique with the same meaning twice in one film is a repetition. `repeats` finds it across our films too.

## Which way to make it

Decided by the operator on 2026-12-29 ([ADR 0098](../docs/adr/0098-motion-library.md#decided-by-the-operator-2026-12-29-how-we-make-films)):

- **Everything in Blender** is the normal way, on [`film_kit.py`](../tools/brand/film_kit.py).
- **Notes drawn over the scene** when the film has to explain: names, numbers, a limit. Our own page draws them, at places that Blender measured. The camera is calm while somebody reads. The model to start from is
  [`notes.html`](films/follow-the-dot-lab/notes.html) with [`film_lab.py`](../tools/brand/film_lab.py); [`bench.py`](../tools/brand/bench.py) puts the two together.
  The film engine, `film.py`, has no step for such notes yet.
- **No picture from an AI model.** Whoever wants one asks the operator first.

The studio makes the film, as before: [`film.py`](../tools/brand/film.py). The library has no factory of its own, no database and no way to publish.

## Entries

<!-- BEGIN GENERATED:techniques -->
### Camera

| Entry | What it says | Use it | Not | Picture | State |
|---|---|---|---|---|---|
| [The journey of a signal](records/techniques/signal-journey.json) `signal-journey` | This one tells the next, and so it gets there | to join two places of a story, when the way itself matters | for a distance that nobody has to understand. A cut is shorter | [picture](motion-library/signal-journey.jpg) | approved 0.1.0 |
| [A camera with weight](records/techniques/camera-with-weight.json) `camera-with-weight` | Somebody is there and looks | in every scene in which the camera moves | for a camera that has no reason to move. Then it stands still | [picture](motion-library/signal-journey.jpg) | tested 0.1.0 |
| [Light finds the hardware](records/techniques/hardware-reveal.json) `hardware-reveal` | This is a real thing, made with care | when hardware is shown for the first time, and only then | for a list of features, or when the board in the picture is not the one that somebody can buy | [picture](motion-library/hardware-reveal.jpg) | tested 0.1.0 |
| [The sharp place moves](records/techniques/rack-focus.json) `rack-focus` | Not this. This | to go from many to one, or from the outside to the inside, without a cut | as decoration, or while words must be read | [picture](motion-library/hardware-reveal.jpg) | tested 0.1.0 |

### Things that move by a rule

| Entry | What it says | Use it | Not | Picture | State |
|---|---|---|---|---|---|
| [Many become one](records/techniques/particle.json) `particle` | These many small things are one event | when many small tries have one cause, such as the hundred doors of a port scan | as an opening for a logo, as weather in the background, or where the motes stand for nothing that was counted | [picture](motion-library/particle.jpg) | approved 0.1.0 |
| [The attack](records/techniques/attack.json) `attack` | Something ordinary was hit, and from now on it is not the same | at the turning point of a story, once | for a warning that has no consequence, twice in one film, or to make a dull scene louder | [picture](motion-library/attack.jpg) | approved 0.1.0 |
| [The living dot](records/techniques/living-dot.json) `living-dot` | This dot stands for something real, and somebody watches over it | at the beginning of a story about one device, before anything happens to it | where nothing will happen to the dot later, or as a loop behind a text | [picture](motion-library/living-dot.jpg) | approved 0.1.0 |
| [Dots that remember](records/techniques/remembered-state.json) `remembered-state` | Something was here | when the picture must tell what happened before | for a thing that a plain function of the time can do. That is simpler and can start anywhere | [picture](motion-library/detection-layers.jpg) | tested 0.1.0 |
| [Quiet noise](records/techniques/quiet-noise.json) `quiet-noise` | It is alive, but nothing happens | under a scene that must wait for something | where people must read, or where a change of light means an event | [picture](motion-library/living-dot.jpg) | tested 0.1.0 |
| [The data moves it](records/techniques/data-moves-it.json) `data-moves-it` | This is what happened, as it happened | when the pattern in the data is itself the story, such as a scan of a hundred ports in a few seconds | when the data shows no pattern without an explanation | [picture](motion-library/data-moves-it.jpg) | tested 0.1.0 |
| [The network wakes up](records/techniques/network-awakens.json) `network-awakens` | What one knows, soon everybody knows | at the end of a story, when one case becomes something for many | to say that devices already share what they learn, if the product cannot do that yet | [picture](motion-library/network-awakens.jpg) | tested 0.1.0 |

### Light, air and matter

| Entry | What it says | Use it | Not | Picture | State |
|---|---|---|---|---|---|
| [Light in the air](records/techniques/light-in-air.json) `light-in-air` | This place is large, and there is air in it | once, for a room or a device that needs size | for the grid, for words, or because a scene looks empty | — | proposed 0.1.0 |
| [One light at night](records/techniques/one-light-at-night.json) `one-light-at-night` | This is a real place, and one thing in it matters | for the picture that has to look real: an opening, a hero picture, the moment in which one device matters | for a diagram, for words, or for a film that has to be drawn in a minute | — | proposed 0.3.0 |
| [The device at night](records/techniques/device-at-night.json) `device-at-night` | This is a real thing on a table, and one place on it is watched | when the device itself has to look real: a hero picture, or the moment in which a story arrives at the thing in the house | to explain what the device does, for a list of parts, or when the board in the picture is not the one that somebody can buy | — | proposed 0.5.0 |
| [The dark opens](records/techniques/opening-dark.json) `opening-dark` | Under what you saw there is more | to change the environment while the camera goes on | as a plain fade to black. A cut is more honest | [picture](motion-library/macro-dive.jpg) | tested 0.1.0 |
| [The dot is a lamp](records/techniques/light-from-the-dot.json) `light-from-the-dot` | It is there, in this place | when a dot matters more than all others | for more than one dot at a time, or as a glow around words | [picture](motion-library/living-dot.jpg) | tested 0.1.0 |

### Words and drawings

| Entry | What it says | Use it | Not | Picture | State |
|---|---|---|---|---|---|
| [One question on each floor](records/techniques/detection-layers.json) `detection-layers` | It is not magic: it asks one plain question after the other | to explain how a decision is made, when the audience already cares about the result | for more than four steps, or when the code asks in another order | [picture](motion-library/detection-layers.jpg) | approved 0.1.0 |
| [The evidence comes together](records/techniques/evidence-graph.json) `evidence-graph` | These three belong together, and this is why | after the event, when somebody asks how we know | as a picture of a network, where our dots have no lines, or to say what came first: the device links these things and knows no order | [picture](motion-library/evidence-graph.jpg) | approved 0.1.0 |
| [The real page](records/techniques/mission-control-reveal.json) `mission-control-reveal` | This is not a picture for an idea. This is the product | after the idea was understood, to show where a person finds it | in the first seconds, or for a page that does not show what the story told | [picture](motion-library/mission-control-reveal.jpg) | approved 0.1.0 |
| [A line with a direction](records/techniques/cause-to-effect.json) `cause-to-effect` | This led to that | in a graph, for a relation that the product knows | between the dots of the grid, for things that only stand near each other, or for a link of which the product does not know what led to what | [picture](motion-library/evidence-graph.jpg) | tested 0.1.0 |
| [Words that stand in the place](records/techniques/words-in-space.json) `words-in-space` | This is the name of that | for names and questions of up to four words, beside the thing | for a sentence. That is a headline: it lies flat on the picture and Chromium draws it | [picture](motion-library/detection-layers.jpg) | tested 0.1.0 |

### From one place to the next

| Entry | What it says | Use it | Not | Picture | State |
|---|---|---|---|---|---|
| [In through the port](records/techniques/ethernet-passage.json) `ethernet-passage` | The danger comes in through the same door as everybody else | where a story goes from the network into the device, and the attack goes with it | for ordinary traffic without an event. Then the way is long and nothing happens | [picture](motion-library/ethernet-passage.jpg) | approved 0.1.0 |
| [The logo has room](records/techniques/logo-resolution.json) `logo-resolution` | This was HookProbe | as the last three seconds of a film that already felt like us | as an opening, or to rescue a film that could be from anybody | [picture](motion-library/logo-resolution.jpg) | approved 0.1.0 |
| [The macro dive](records/techniques/macro-dive.json) `macro-dive` | The dot on the map is this device, on this table | where a story goes from the idea of a network to the thing that stands in the house | to show hardware for its own sake, or twice in the same film | [picture](motion-library/macro-dive.jpg) | approved 0.1.0 |
| [From the map to the table](records/techniques/map-to-table.json) `map-to-table` | The dot on the map is a real thing on a table | when a story goes from the picture of a network to the thing itself: the opening of a product film, or the step from an explanation to the device | to explain what the device does, as a loop, or with a board that nobody can buy | — | proposed 0.7.0 |
| [One dot is many](records/techniques/one-dot-is-many.json) `one-dot-is-many` | What looked like one dot is a device with a life of its own | where a story must say what a dot on a map really is | where the number of points stands for nothing | [picture](motion-library/one-dot-is-many.jpg) | tested 0.1.0 |
| [Two scenes, one shape](records/techniques/match-on-shape.json) `match-on-shape` | This is that | to say that two things are the same thing, seen twice | for two things that only look alike | [picture](motion-library/match-on-shape.jpg) | tested 0.1.0 |

### Sound

| Entry | What it says | Use it | Not | Picture | State |
|---|---|---|---|---|---|
| [Notes that climb](records/techniques/climbing-notes.json) `climbing-notes` | It gets further, and it gets more | when something spreads or a count goes up, for at most ten steps | for bad news, or for more steps than one can count | — | proposed 0.1.0 |
| [The air of the camera](records/techniques/air-of-the-camera.json) `air-of-the-camera` | We are moving | under every scene in which the camera travels | as a sound effect at a cut | — | proposed 0.1.0 |
| [The held silence](records/techniques/held-silence.json) `held-silence` | Now it matters | once in a film, before its most important moment | in a film of less than ten seconds, or in the first three seconds | — | proposed 0.1.0 |
| [The note of recognition](records/techniques/note-of-recognition.json) `note-of-recognition` | Now it is clear | when the lit dot wakes, when a ring closes, when the evidence is complete | for a hit, a warning or a click | — | proposed 0.1.0 |
| [The sound is what one sees](records/techniques/sound-on-the-event.json) `sound-on-the-event` | It has weight, and it is there | for each event that matters, and for no other | for a movement that means nothing, or to cover a cut | — | proposed 0.1.0 |
<!-- END GENERATED:techniques -->

## States

| State | Means | Who sets it | The check asks for |
|---|---|---|---|
| `proposed` | An idea with a description | Anyone, an agent included | Every field |
| `tested` | It was drawn, and somebody looked at it | Anyone, with `library.py record` | An example, its picture, and what was seen |
| `approved` | May be used in our films without asking again | The operator, in a pull request | The number of the pull request, and a seal |
| `deprecated` | Not for new films | The operator, for an approved one | The reason, and what to take in its place |

**An approved entry cannot change quietly.** The seal is made from everything that says what it means and how it behaves. The code that was tested has a fingerprint, and the picture that was
looked at has one too. Change one of them, and the check asks for a new look (rule A2). A new meaning is a new version, and it starts as `proposed`.

No entry changes a movement of the brand. The nine movements and what they mean are in [Motion](10-motion.md#the-movements). An entry may name the movement that it carries out, and nothing more.

## Add an entry

1. Write `brand/records/techniques/ID.json`. Copy the nearest one. Every field is explained below.
2. Write the example as one function in `film_examples.py`, and name it in `EXAMPLES`. An idea without an example may stay `proposed`.
3. `library.py render ID`. **Watch the film, not only the picture**: some mistakes appear only in the moving one.
4. `library.py record ID --seen "What I saw, in one sentence"`. It files the picture and the fingerprint. It refuses if the code changed after the drawing. An entry about sound needs `--heard` too,
   from a person: a program cannot listen.
5. `python3 tools/brand/build.py`, then `python3 tools/brand/lint.py`, then a pull request.

| Field | What it says |
|---|---|
| `purpose`, `feels`, `looks` | What the audience understands, what it feels, and what one sees |
| `use`, `avoid` | When it is right, and when it is wrong or worn out |
| `category`, `also` | Where it stands in the tables, and other words that people search for |
| `inputs`, `assets` | What the next person must decide, and what it is drawn from |
| `behaves`, `camera`, `light`, `sound` | How it moves, and what the three others do meanwhile |
| `build`, `engines`, `cost` | How it is made, with what, and how long the drawing takes |
| `needs` | Anything that we do not have today. An entry that needs something cannot be `tested` before the operator has said yes to it |
| `reuse` | What may be changed without breaking it |
| `brand`, `movements` | Which brand rules it touches, and which of the nine movements it carries out |
| `origin`, `references`, `licence` | Whose idea it is, what we learned it from, and what may be done with it |
| `checks` | What a person looks at before they say that it is right |

## What we learn from

People whose work teaches us something. We take the principle and never the picture: no composition, no colour, no sound and no file of theirs. `found` means that we read the page.
`studied` means that somebody watched the film and measured it with `library.py study FILE`: cuts, pauses, light.

<!-- BEGIN GENERATED:references -->
| Work | By | What it shows | What we make of it | Needs | State |
|---|---|---|---|---|---|
| [Motion Canvas in More Depth](https://www.youtube.com/watch?v=5j_TENM6I0E) | aarthificial | Explaining drawings that are written as a program, with exact times | The same in our words: a drawing over a film reads the places that Blender has measured | Nothing | found |
| [Particle Trails with Simulation Nodes in Blender 3.5](https://www.youtube.com/watch?v=WsC93zbUvpE) | Alaskan FX | A Simulation Zone that remembers where a particle was | What passed a floor leaves an afterglow that fades. It is a memory of the light and not a line between dots | Nothing | found |
| [Creating Zelios Style SaaS Explainer Ad](https://www.youtube.com/watch?v=9Yo3GFsKN-E) | Arsacre | Screens of a product that stand in a space, with a camera that goes from one to the next | The real page stands in the space, unchanged, and the camera ends square in front of it so that it can be read | Nothing | found |
| [The Ultimate SaaS Motion Graphics Masterclass - After Effects/Blender](https://www.youtube.com/watch?v=JMAJ1JSjatM) | Arsacre | A product film from the idea to the last cut, with 3D scenes and screens | We plan in film.json and draw nothing before the story is complete (ADR 0096) | Nothing | found |
| [Dynamic Particle Explosion with Particle Trails & Physics, Blender Simulation Zones Tutorial](https://www.youtube.com/watch?v=3lzW9TcbHPM) | Augury Blender | Trails and growth with Simulation Zones | A dot of the grid knows that something happened, and since when. So the news walks from neighbour to neighbour | Nothing | found |
| [This Animation Technique Works Every Time](https://www.youtube.com/watch?v=ythBGTLjot8) | Ben Marriott | One principle of motion design, by its title and text | Our forms stay a dot, a ring and a line. The timing in brand/motion.json carries the feeling | Nothing | found |
| [Simulation Nodes: Making Nodes Come to Life](https://www.youtube.com/watch?v=H2NRCcsX9Xo) | Blender | What a Simulation Zone is and what it remembers | A film draws its pictures in their order, or not at all. film_kit.py steps through every one | Nothing | found |
| [Cameras, Blender manual](https://docs.blender.org/manual/en/latest/render/cameras.html) | Blender Foundation | Lens, sensor, depth of field | One lens of 50 mm for a whole film, and softness as a part of the picture and not as an f-number | Nothing | found |
| [Simulation Zone, Blender manual](https://docs.blender.org/manual/en/latest/modeling/geometry_nodes/simulation/simulation_zone.html) | Blender Foundation | The exact behaviour of a Simulation Zone | What must move after that stands behind the zone. Our first version of the swarm failed because of this | Nothing | found |
| [The basics of lighting in Blender](https://www.youtube.com/watch?v=ENnEYoUpFfU) | Blender Guru | One object on a nearly black ground, lit step by step: where a lamp stands, how large it is, how fast its light falls off, what colour it has | The device keeps its large lamp behind and gets a near, narrow one from the side for the form of the lid, and a weaker one for the small parts. Each was set alone, and every trial was laid beside the picture before it | Nothing | found |
| [10 Minute Tutorial - Particle Flow Animation Loop](https://www.youtube.com/watch?v=eBNolzjnHtE) | Ducky 3D | A field of particles that noise pushes, and that closes into a loop | Only the light and the size of our grid dots follow the noise. Their places never do | Nothing | found |
| [Abstract Particle Flow Tutorial in Blender 4.5](https://www.youtube.com/watch?v=dhYL2OTMR9o) | Ducky 3D | A flow with depth, light and a soft background | Depth of field makes the grid a place. Its strength is one number of the camera, the same in every scene | Nothing | found |
| [Particle Flow Logo Animation in Blender (Geometry Nodes Tutorial)](https://www.youtube.com/watch?v=oC6guqEK9J4) | Ducky 3D | Particles that flow and settle into a form, with Geometry Nodes | The form is never our logo, which arrives whole. We gather the many tries of one attacker into one event | Nothing | found |
| [Colour in eighteen steps](https://www.youtube.com/watch?v=TwaWKfEkMRk) | Flux Academy | Colour for design, from black and white with one colour up to whole schemes | Our ground is the large quiet colour, our greys the second, and our amber the small accent. So metal is grey and not navy: a picture in which every place has the hue of the ground has no second colour | Nothing | found |
| [How To Build A Text Grid In Geometry Nodes](https://www.youtube.com/watch?v=S2MPE_wcmBg) | Ilir Beqiri | Letters that appear in a grid because the dots inside them change | Not for words that must be read, and never for the logo. Kept as a warning and as an idea for a large single number | Nothing | found |
| [Behind The Scenes Of A Motion Design Project](https://www.youtube.com/watch?v=0ULwK7IKqLs) | Jack Vaughan | The steps of a professional project: sketch, style pictures, rough film, animation, sound | Our rough film is `film.py make --draft`. The operator sees it before the final one is drawn | Nothing | found |
| [Pull focus and smooth camera motion](https://www.youtube.com/watch?v=6IdfvRshNPo) | Kenan Proffitt | The sharp place moves from one thing to another while the camera hardly does | The sharp place goes from the small parts to the processor: from the crowd to the one that decides | Nothing | found |
| [Colour theory for motion design](https://lottiefiles.com/blog/tips-and-tutorials/color-theory-for-motion-design) | LottieFiles | An article about choosing colours for moving pictures | What a film watches is the brightest and the sharpest thing, and what stands behind it is darker: a side light that lit everything alike made the picture flat, so a flag keeps it off the housings behind the lid | Nothing | found |
| [3D Motion Design - Behind The Scenes Process Breakdown](https://www.youtube.com/watch?v=z-J8IdB6TCc) | Mikey Dowdle | How a 3D motion piece grows from blocks to light and surface | film.py draws a draft with few samples and without blur, to judge the timing alone | Nothing | found |
| [A lesson on lighting a product in Blender](https://www.youtube.com/watch?v=EjSQGpt56Uc) | OnlyRJ | A product on a dark glossy floor, lit only from above and from behind | The lamp above and behind, the dark floor that mirrors, and the light as an event. We use no sky video: our far wall has the colour of our ground | Nothing | found |
| [How to Make Particles Follow a Path](https://www.youtube.com/watch?v=55NBuxUDs0E) | Rasheed's Edit | Particles that travel along a curve with places of their own around it | Traffic follows the real way of the signal in the device, from the port to the processor | Nothing | found |
| [Blender 3D Design Essentials, and the channel Robin Squares](https://bringyourownlaptop.com/bio/robin) | Robin Ruud, Bring Your Own Laptop | Reusable node groups for movement in Blender | film_kit.py: the camera, the swarm and the news from neighbour to neighbour are parts with a few numbers | Nothing | found |
| [Match cuts](https://www.schoolofmotion.com/tutorials/match-cuts) | School of Motion | Two scenes that are joined by a shape or a movement that both have | The lit dot stays in its place in the picture while everything around it changes | Nothing | found |
| [Procedural Blender Cinematic Motion](https://www.inspoai.io/motion-graphics/procedural-blender-cinematic-motion) | Stefan 3D AI | A castle of plain cones and boxes by a lake at night, built in Blender by a program. The film shows the grey build and the finished picture of the same shapes | Our night is navy, our one warm light is amber, and our ground mirrors. The shapes stay plain | Nothing | found |
| [Videos about films written by an AI agent](https://www.youtube.com/watch?v=t6HWvc1II1M) | Tool Drop, The AI Drill, The Tech Girl | An agent writes a film as a program, mostly with Remotion | We work like this already: film.json and Python. What such films lack is a story, and our rule A1 asks for it first | Nothing | found |
<!-- END GENERATED:references -->

To add one, write `brand/records/references/ID.json` with the link, what it shows, why it works, what we make of it, its licence, and the day you looked.

## What goes wrong

Found while the first twelve were drawn. The kit takes care of the first three; the others are yours.

| What one sees | Why | What to do |
|---|---|---|
| Streaks between dots that have nothing to do with each other | Motion blur compares two moments by number. When a dot vanishes, all numbers after it move | `Net.dots` gives every dot a number that stays |
| A disc or a jump that no single picture shows | The open shutter looks between two pictures and pushes a Simulation Zone on by itself | `Stage.draw` calculates the simulation first and draws then |
| A cloud that never becomes a shape | A Simulation Zone takes the shape from the first picture only | Only the memory goes into the zone. What moves the shape comes after it |
| A word that cannot be read | A dot is behind it, or a camera brought one there | `Net.room` darkens the dots behind words, wherever the camera is |
| A machine that looks like plastic | One light from the front | Light from the side, and something bright that the metal can show |
| A camera that feels like a computer | It starts, stops and turns at once | `Stage.camera` has weight. Give it fewer points, not more |

## Other programs

Our films are made with Blender, a browser that draws the words, and our own sound program. All three are here, and the first two are free. What else we looked at, what it may be used for and what its
licence says is in the [research of December 2026](../docs/research/motion-design-library-2026-12.md). In short: nothing was added, because nothing did more for our pictures than it costs.

**A model that makes pictures needs a yes first**: for its licence, its terms and its cost, each time a new one is used ([ADR 0096](../docs/adr/0096-story-first-creative-work-and-motion.md), D4). It may
never draw our screens, our devices, or what the product does.
