<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0096 — The story comes first: how HookProbe makes films and motion

**Status:** 🟡 **Proposed 2026-12-29.** The direction is the operator's own, given on 2026-12-29 in four briefs: the film studio, the
motion standard, "Follow the Dot", and the art standard. The operator accepts it, point by point if wanted.
It extends [ADR 0090](0090-brand-factory.md) (the brand factory) and [ADR 0091](0091-brand-brain.md) (the brand brain). It replaces nothing.

How we move and sound is written in [Motion](../../brand/10-motion.md), with its numbers in `brand/motion.json`.

## Context

Until now the brand had no motion. `brand/09-channels.md` said "it stands still: motion is not decided", and the open list in
`brand/06-audit-and-benchmark.md` said "a sound or a voice for video: until then, none". The earlier films were made by a program that
joined pictures and moved over them. They are paused, because they show version 5 and all look the same.

The operator now asks for the work of a creative studio: an idea before an animation, pictures that mean something, one
story from the first second to the last, and nothing that is not true. Two things can go wrong, and both have happened elsewhere:

1. A machine makes many films quickly, and all of them are decoration.
2. A beautiful film shows something that the product does not do.

## Decision

### D1. An idea before an animation

Nobody starts with scenes, transitions or a prompt. Every project first answers what its subject means, what changes in it, and what
the viewer should understand and feel. The work goes through these steps, in this order:

| Step | What comes out | Who |
|---|---|---|
| 1. Understand | The facts, each with its place in the code, a test, or a record of a run | The maker |
| 2. Interpret, conceive, narrate | The **story**: subject, idea, picture language, arc, feeling, takeaway, and why this idea fits | The maker |
| 3. Connect, direct | The **storyboard**: scene by scene, with what each scene becomes in the next one | The maker |
| 4. Preview | The **animatic**: the whole film, rough, with its words and its sound | The maker |
| 5. Look | Yes, or what has to change. The story is presented here with its reasons | The operator |
| 6. Produce | The film in each format, composed again for each and never cropped | The maker |
| 7. Check | The measured report, then the questions in D7 | The check, then somebody who did not make it |
| 8. Refine | The second version. The first one is not the last | The maker |
| 9. Publish | A separate act ([ADR 0091](0091-brand-brain.md), D9) | A person |

### D2. The story is part of the project, and the studio asks for it

A project is one file, `brand/films/NAME/film.json`. It holds the story, the storyboard, the words, the times and the camera. The film
is made from it, so the file that explains the film is the file that makes it.

`tools/brand/film.py` draws nothing, not even an animatic, when a part of the story is missing, when a scene does not say what it becomes, or when
the scenes leave a gap in time. That is the mandatory stage that the operator asked for. It is a check in a tool we have, and no second orchestrator.

### D3. Something carries the viewer from scene to scene

One thing goes through the whole film: in "Follow the Dot" it is the event. Each scene names what it hands to the next one: an
object, a shape or a movement. A plain cut is allowed, and it needs a reason. A transition that says nothing is left out.

### D4. Every scene says what kind of truth it shows

| `kind` | Means | What the viewer reads |
|---|---|---|
| `footage` | A real screen or a real device | "Sample data", when the data is made up for the picture |
| `architecture` | A drawing of what the code does, in its real order | Nothing more, if a claim or a line of code proves it |
| `illustration` | A picture for an idea. Nobody should take it for a view of the inside | "Illustration", when a reasonable viewer could be mistaken |
| `planned` | What does not exist yet | That it is planned or an aim, in the same scene or the next |

The first three need `proof`: the id of an approved claim, or a file in this repository. The check looks for it. The thing that
carries the viewer (D3) is a storyteller. The event in the film stands for its record; no network packet travels into the software factory.

### D5. One language of motion, for every program

[Motion](../../brand/10-motion.md) names nine movements, for example `node.activate` and `signal.propagate`, with their
meaning, time, and still version. A film, a web page and a drawing in a design program each build them with their own means. It
uses the durations and curves that `tokens.json` already has. One value is new, 900 ms for films.

### D6. Tools are chosen by the result

The rules name no program. Today the studio uses what is on the computer and costs nothing: Blender for space, light, cutting and encoding, a
Chromium browser for words and real screens, and numbers for sound. FigCraft draws and can play the same movements. The
comparison is in the [report](../research/film-studio-2026-12.md).

A model that makes pictures or film may be used for a mood and never for a product, a screen, a device or proof. Before its first use the operator
approves the cost, and the project records the model, the day and the licence. No film uses one today.

### D7. The last question

Whoever checks a film answers in writing, with a reason for each answer:

1. Does the viewer understand what the main thing stands for, with the sound off?
2. Does every scene follow from the one before?
3. Is every scene true, and does the viewer know what is a picture for an idea?
4. Would somebody know this is HookProbe before the logo appears?
5. Is this an animation of something, or does it make people understand and feel something?

If one answer is no, the film goes back. There is still no score ([Motion](../../brand/10-motion.md) and `brand/07-factory.md` say why). The maker does
not answer for the operator, and a program answers none of the five.

### D8. A small job stays small

A moving picture of one screen needs one sentence for the idea, one for the takeaway, and its proof. It needs no arc and no
animatic. The rules for truth (D4) and motion (D5) hold for it as they do for a film.

### D9. Where things live

The project, the tools and the rules are in this repository. The finished films are not: they are over 5 MB, so they go to the
storage that ADR 0091 names, with their checksum in the asset record. A project that names a person, a place or a price lives in the private repository.

## Alternatives

| Option | Why not |
|---|---|
| A template for each kind of film | It gives the same film many times. The parts are shared, the ideas are not |
| A film model for the whole film | It invents devices and screens, it never makes the same film twice, and it costs money for each try |
| A creative-direction step in a new service | The factory has a queue, a review and an owner. A new service would be a second one (ADR 0090 D1) |
| Only a written rule | A rule that nothing checks is forgotten under time pressure |

## Consequences

- **Better:** a film can be made again, changed in one place, and checked against the code it talks about.
- **Cost:** a story takes longer than a prompt. A film of 50 seconds in three formats draws for about an hour on one computer.
- **Risk:** a complete form is no good idea. The check sees only that the answers are there. The person in step 5 is the real gate.
- **To withdraw:** delete `brand/films/`, `brand/motion.json`, `brand/10-motion.md` and the `film*` tools. Nothing else depends on them.

## Open for the operator

1. This record, D1 to D9.
2. The motion of the dot grid, the new duration of 900 ms, and the sound: [Motion](../../brand/10-motion.md), "What is proposed".
3. Red for a hostile event in a film. It is Raspberry, the colour that already means critical.
4. A voice. None is used. A voice needs a decision about whose it is.
