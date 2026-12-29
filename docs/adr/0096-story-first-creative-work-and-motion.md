<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0096 — The HookProbe Art Standard: an idea before an animation

**Status:** 🟡 **Proposed 2026-12-29.** The operator set this standard in writing on 2026-12-29, together with the brief for the film "Follow the Dot". This record puts it into
the factory. **D1 to D9 have the order and the content of the operator's nine sections**, so the two can be read side by side. D10 to D12 are our additions, and
[the last section](#open-for-the-operator) lists what still needs a yes.
It extends [ADR 0090](0090-brand-factory.md) (the brand factory) and [ADR 0091](0091-brand-brain.md) (the brand brain). It replaces nothing.

How we move and sound is written in [Motion](../../brand/10-motion.md), with its numbers in `brand/motion.json`.

## Context

Until now the brand had no motion. The earlier films were made by a program that joined pictures and moved over them. They are paused, because they show version 5 and all
look the same.

The operator expects the thinking of a senior creative director, a motion artist, a film maker and a visual storyteller, for **all future creative work of the Brand Factory and
its Motion Graphics Factory**. "Follow the Dot" is an example of this standard. It is not a video idea, and it is not a template to copy.

Two things can go wrong. A machine makes many films quickly, and all of them are decoration. Or a beautiful film shows something that the product does not do.

## Decision

### D1. Never start with an animation. Start with an idea

Nobody starts with scenes, transitions or a prompt. First comes the subject, and seven questions about it. Each has a written answer, in `story`:

| Question | Entry |
|---|---|
| What does the subject actually represent? | `subject` |
| What is its significance? | `meaning` |
| What conflict, opportunity or transformation makes it interesting? | `conflict` |
| What should the audience discover? | `takeaway` |
| What emotional response should the work create? | `feeling` |
| What visual metaphor can communicate the idea? | `idea`, and `pictures` (D2) |
| What journey takes the audience from the beginning to the conclusion? | `arc`, and `carries` (D3) |

We look for the story inside the technology.

### D2. Think through visual metaphors

Everything we see has a meaning, and the project says which (`pictures`). In "Follow the Dot":

| We see | It represents |
|---|---|
| The amber dot | A monitored network node. In this film HookProbe itself stands on it: it is attacked, and it sees the attack |
| Its change to red | An attack |
| The particle | The hostile event |
| The CM5 | The physical security device |
| The Ethernet port | The entrance to the system |
| The detection layers | Analysis |
| Mission Control | Traceable evidence and relationships |
| The Software Factory | Learning, and engineering improvement that is governed |
| The wider network | What improved protection could mean for everyone |

It is not enough to show a CM5, a dashboard, a graph and a workflow. There must be a visual connection that makes them parts of one continuous story.

### D3. Design transitions as storytelling

Every transition advances the story. One that says nothing is left out. Six questions have an answer:

| Question | Where it is answered |
|---|---|
| What object moves between the scenes? | `join` of each scene: when, what goes across, by which means |
| How does its appearance change? Why does the camera follow it? | `carries` |
| How does one environment become another? | `becomes` of each scene |
| Can the transition reveal the architecture? | It does where the code has the same order. `proof` names the place |
| Does the audience experience the journey, or watch a row of screens? | The rough film, seen by a person (D6) |

The means are macro photography, extreme close-ups, camera pushes, match cuts, seamless passages through space, parallax, depth, a change of light, following a particle, a change of
scale, compositing, controlled motion blur, and movement that is choreographed with care. Each is used where it says something. A plain cut needs a reason.

### D4. Think like an artist and a technical storyteller

The target is the work of a professional creative studio.

| We aim for | We do not settle for |
|---|---|
| Original visual concepts | Generic stock pictures of cybersecurity |
| Strong composition | Random glowing particles |
| Cinematic storytelling | Neon without a reason |
| Exceptional motion design | Generic interfaces full of numbers |
| Sophisticated lighting | Basic animated slides |
| Deliberate pacing | Repeated templates |
| Strong visual continuity | Unrelated scenes joined by an effect |
| Beautiful typography, meaningful sound design | Pictures from a model without a creative rationale |
| Technical credibility | |

**Tools.** The tool with the strongest artistic result is used, and FigCraft is looked at first. If the best one costs money or needs an account, the maker says so and the operator
decides. Today the studio uses Blender for space, light, cutting and encoding, a Chromium browser for words and real screens, numbers for sound, and FigCraft for sketches. The
comparison is in the [report](../research/film-studio-2026-12.md).

A model that makes pictures or film may be used for a mood, and never for a product, a screen, a device or proof. Before its first use the operator approves the model and the
cost, and the project records the model, the day and the licence. No film uses one today.

### D5. Maintain technical truth

Whoever makes a film first inspects the real architecture, the capabilities, the hardware and the software. Nobody invents how the product behaves. Every scene says which kind of
truth it shows:

| `kind` | Means | What the viewer reads |
|---|---|---|
| `footage` | Actual product footage: a real screen or a real device | "Sample data", when the data is made up for the picture |
| `architecture` | An accurate visualisation of what the code does, in its real order | "Illustration", when the film also shows a real screen or a device |
| `illustration` | A picture for an idea | "Illustration", when a reasonable viewer could take it for more |
| `planned` | Proposed or future | That it is an aim or planned, in the same scene or the next |

The first three need `proof`: the id of an approved claim, or a file in this repository. The check looks for it.

**The storyteller is not a packet.** The particle in "Follow the Dot" is one object that lasts through the whole film. It represents the same event in different places. It does not
mean that a network packet travels into the Software Factory.

### D6. The mandatory creative process

Every significant project goes through eleven steps, in this order:

| Step | What happens | What comes out | Who |
|---|---|---|---|
| 1. Understand | Research the subject and the actual product | The facts, each with its place in the code, a test or a record | The maker |
| 2. Interpret | Identify its meaning and significance | The seven answers of D1 | The maker |
| 3. Conceptualise | Develop original visual metaphors | What each thing represents (D2) | The maker |
| 4. Narrate | Establish a compelling story | A conflict, a change, and an end that somebody feels | The maker |
| 5. Connect | Design the continuity between places and scenes | What goes across, and how (D3) | The maker |
| 6. Direct | Define camera, composition, lighting, motion and sound | `direction` | The maker |
| 7. Storyboard | Create detailed scenes and transitions | The fourteen entries of D8 | The maker |
| 8. Preview | Produce an animatic | The whole film, rough, with words and sound | The maker |
| — | **The creative rationale is presented, with the reason why this concept is appropriate** | Yes, or what has to change. It is written down in `looks` | **The operator** |
| 9. Produce | Use the most appropriate tools | The film in each format, composed anew for each and never cropped | The maker |
| 10. Evaluate | Review artistic quality, brand alignment and technical accuracy | The measured report, and `review` with the answers of D9 | The check, and somebody who did not make it |
| 11. Refine | Improve the work | The next version. The first output is not accepted as it is | The maker |

The final film cannot be drawn before the operator's yes is written down. To publish is a separate act of a person ([ADR 0091](0091-brand-brain.md), D9).

### D7. It holds beyond video

| Kind of work | What it goes through |
|---|---|
| Brand films, campaigns, social media content, educational content, event screens | All eleven steps |
| Product demonstrations | All eleven, with real screens only |
| Website animations, product UI motion, future product experiences | Steps 1 to 6, then the movements of D10. Calm comes first, and somebody who asked for less motion gets the still version |
| Technical architecture visualisations, presentations | Steps 1 to 7. The storyboard is the order of the pictures or pages |

The gate checks films (rule A1). For everything else the person who reviews the pull request asks for the answers.

A graph, a sensor, a packet, an Ethernet port, an agent or a software workflow can each become a story. We always search for the story within the subject.

### D8. A permanent capability of the Brand Factory

**The stage.** Steps 1 to 6 are the stage **Creative Direction / Narrative Design**. It is mandatory, and it comes before the storyboard. In the project it is `stage: planning`, one of
the words that ADR 0091 has already. A project in planning may not have scenes, and nothing can be drawn from it.

**The project** is one file, `brand/films/NAME/film.json`. The film is made from it, so the file that explains the film is the file that makes it. The page beside it is generated for
people to read. It keeps:

| Kept | Where |
|---|---|
| Creative rationale | `why`, and `answers` to the questions of the brief |
| Core idea, visual metaphor | `idea`, `pictures` |
| Narrative arc, audience takeaway | `arc`, `takeaway` |
| Scene progression, transition logic | `scenes`, with `becomes` and `join` |
| Camera and motion direction, sound direction | `direction`; then `camera`, `cues` and the entries of each scene |
| Technical evidence | `proof` of each scene, `sources` of the material |
| Brand compliance | The measured report of `film.py check`, and rule A1 |
| Creative quality review | `review`: every question of D9 with an answer and a reason, the day, and who gave it |

**The storyboard** has the fourteen entries that the operator asked for. For each scene: number, duration (`from`, `to`), camera position (`position`), camera movement (`camera`), subject (`shows`),
environment (`place`), lighting (`light`), particle behaviour (`particles`), typography (`words`, `labels`), transition into the next scene (`becomes`, `join`), sound design (`sound`), narration (`voice`, one
for the whole film), required assets (`needs`), and implementation tool (`tool`). A fifteenth, `proof`, is ours (D5).

**No other orchestration system.** `tools/brand/film.py` refuses to draw, and gate g0 refuses to pass, when a part is missing or the scenes leave a gap in time. That is a check in a
tool we have. The queue, the review and the owner are those of the existing factory.

**A small job stays small.** A moving picture of one screen has one scene. It needs one sentence for the idea, one for the takeaway, and its proof. D5 and D10 hold for it as for a film.

### D9. The final quality question

Before the operator sees any creative result, whoever made it asks the operator's question:

> **Is this merely an animation of something, or have we created a compelling visual experience that makes people understand and feel something?**

If it is merely an animation, it goes back and is thought through again. The answer goes into `looks`, beside what was shown.

A finished film answers ten more, each with a reason. A brief may bring its own.

1. Does the audience understand what the main thing stands for, with the sound off?
2. Does the conflict mean something to them?
3. Does every place and every passage feel physically convincing?
4. Can somebody follow it who does not know our trade?
5. Does the evidence explain itself on the screen?
6. Is the part of every place in the story clear?
7. Does the end give something to the heart and to the head?
8. Is it unmistakably HookProbe, before the logo appears?
9. Would it stand beside the work of a professional film studio?
10. Is every scene true, and does the viewer know what is a picture for an idea?

If one answer is no, the creative direction is revised. There is no score (`brand/07-factory.md` says why). The maker does not answer for the operator. A program may write down what it
sees as a reviewer, and it approves nothing.

The aim is a visual language that people recognise as HookProbe, and not a collection of videos.

### D10. One language of motion, for every program

[Motion](../../brand/10-motion.md) names nine movements, for example `node.activate` and `signal.propagate`, with their meaning, time and still version. A film, a web page and a drawing in
a design program each build them with their own means. They use the durations and curves that `tokens.json` already has. One value is new, 900 ms for films.

### D11. What a film project delivers

The fifteen deliverables of the brief: creative rationale, narrative structure, detailed storyboard, visual reference board, animatic, motion and transition specifications, the final master,
the versions in 9:16, 16:9 and 1:1, captions, sound design, an editable project, the origin of every asset, and a report on technique and brand. The project lists where each one is, in `delivers`.

### D12. Where things live

The project, the tools and the rules are in this repository. The finished films are not: they are over 5 MB, so they go to the storage that ADR 0091 names, with their checksum in the
asset record. A project that names a person, a place or a price lives in the private repository.

## Alternatives

| Option | Why not |
|---|---|
| A template for each kind of film | It gives the same film many times. The parts are shared, the ideas are not |
| A film model for the whole film | It invents devices and screens, it never makes the same film twice, and it costs money for each try |
| A creative-direction step in a new service | The factory has a queue, a review and an owner. A new service would be a second one (ADR 0090 D1) |
| Only a written rule | A rule that nothing checks is forgotten under time pressure |

## Consequences

- **Better:** a film can be made again, changed in one place, and checked against the code it talks about.
- **Cost:** a story takes longer than a prompt, and each film waits for a person twice: before it is produced, and before it is published.
- **Risk:** a complete form is no good idea. The check sees only that the answers are there. The real gate is the operator, between steps 8 and 9.
- **To withdraw:** delete `brand/films/`, `brand/motion.json`, `brand/10-motion.md` and the `film*` tools. Nothing else depends on them.

## Open for the operator

What the operator ordered on 2026-12-29 holds from that day. These points are ours, or were left open, and need a yes:

1. This record as the text of the standard, with our additions D10 to D12 and the four words for the kinds of truth in D5.
2. The motion of the dot grid, the new duration of 900 ms, and the sound: [Motion](../../brand/10-motion.md), "What is proposed".
3. Raspberry as the red of a hostile event in a film. It is the colour that already means critical.
4. A voice. None is used, and a voice needs a decision about whose it is.
5. Models from outside. None is connected to the studio; the first use needs a yes to the model, the cost and the terms.
