<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0096 — The HookProbe Art Standard: an idea before an animation

**Status:** The operator set this standard in writing on 2026-12-29, together with the brief for the film "Follow the Dot". It holds from that day for all creative work.
**D1 to D9 follow the operator's nine sections in their order**, so the two can be read side by side. What we added is 🟡 **proposed 2026-12-29**: it is marked as ours where it stands, and
[the last section](#open-for-the-operator) lists all of it.
It extends [ADR 0090](0090-brand-factory.md) (the brand factory) and [ADR 0091](0091-brand-brain.md) (the brand brain). It replaces nothing.

How we move and sound is written in [Motion](../../brand/10-motion.md), with its numbers in `brand/motion.json`.

## Context

Until now the brand had no motion. The earlier films were made by a program that joined pictures and moved over them. They are paused, because they show version 5 and all
look the same.

The operator expects the thinking of a senior creative director, a motion artist, a film maker and a visual storyteller, for **all future creative work of the Brand Factory and
its Motion Graphics Factory**. "Follow the Dot" is an example of this standard. It is not simply a video idea, and it is not a template to copy.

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

**Find the story inside the technology.** Without one, no scene is made.

### D2. Think through visual metaphors

Everything we see has a meaning, and the project says which (`pictures`). In "Follow the Dot":

| We see | It represents |
|---|---|
| The amber dot | A monitored network node |
| Its change to red | An attack |
| The particle | The hostile event |
| The CM5 | The physical security device |
| The Ethernet port | The entrance to the system |
| The detection layers | Analysis |
| Mission Control | Traceable evidence and relationships |
| The Software Factory | Learning, and engineering improvement that is governed |
| The wider network | What improved protection could mean for everyone |

It is not enough to show a CM5, a dashboard, a graph and a workflow. There must be a visual connection that makes them parts of one continuous story.

*Ours, for this film:* HookProbe itself stands on the monitored node. It is attacked, and it sees the attack.

### D3. Design transitions as storytelling

Every transition advances the story. One that says nothing is left out. Six questions have an answer:

| Question | Where it is answered |
|---|---|
| What object moves between the scenes? | `join` of each scene: when, what goes across, by which means, and what the passage tells |
| How does its appearance change? Why does the camera follow it? | `carries` |
| How does one environment become another? | `becomes` of each scene |
| Can the transition reveal the architecture? | The last value of `join`, what the passage tells. It may show the architecture only where the code has the same order, and `proof` names the place |
| Does the audience experience the journey, or watch a row of screens? | The rough film, seen by a person (D6) |

The means are macro photography, extreme close-ups, camera pushes, match cuts, seamless passages through space, parallax, depth, a change of light, following a particle, a change of
scale, compositing, controlled motion blur (from the brief of the film), and movement that is choreographed with care. Each is used where it says something. A plain cut needs a reason.

### D4. Think like an artist and a technical storyteller

The target is the work of a professional creative studio.

| We aim for | We do not settle for |
|---|---|
| Original visual concepts | Generic stock pictures of cybersecurity |
| Strong composition | Random glowing particles |
| Cinematic storytelling | Neon without a reason |
| Exceptional motion design | Generic HUD interfaces |
| Sophisticated lighting | Basic animated slides |
| Deliberate pacing | Repeated templates |
| Strong visual continuity | Unrelated scenes joined by transitions |
| Beautiful typography, meaningful sound design | AI-generated visuals without a creative rationale |
| Technical credibility | |

**Tools.** The tool with the strongest artistic result is used, and FigCraft is looked at first. If the best one costs money or needs an account, the maker says so and the operator
decides. Today the studio uses Blender for space, light, cutting and encoding, a Chromium browser for words and real screens, numbers for sound, and FigCraft for sketches. The
comparison is in the [report](../research/film-studio-2026-12.md).

*Ours, needs a yes:* a model that makes pictures or film is used for a mood, and never for a product, a screen, a device or proof. Before its first use the operator approves the model and
the cost, and the project records the model, the day and the licence. No film uses one today.

### D5. Maintain technical truth

**Artistic ambition must not compromise accuracy.** When the two disagree, accuracy wins. Whoever makes creative work first inspects the actual HookProbe architecture, the product's capabilities, the
hardware and the software, and only then draws them. Nobody invents how the product behaves. Every scene says which of the four it shows:

| `kind` | Means | What the viewer reads |
|---|---|---|
| `footage` | Actual product footage: a real screen or a real device | "Sample data", when the data is made up for the picture |
| `architecture` | An accurate visualisation of what the code does, in its real order | "Illustration", when the film also shows a real screen |
| `illustration` | A picture for an idea | "Illustration", when it shows a device, or when a reasonable viewer could take it for more |
| `planned` | Proposed or future | That it is an aim or planned, in the same scene |

*Ours:* the first three need `proof`, the id of an approved claim or a file in this repository, and the check looks for it. What the viewer reads is our rule too.

**The storyteller is not a packet.** The particle in "Follow the Dot" is one object from the network to the person who takes up the case. It represents the same event in different
places. There the evidence stays, and a new dot begins: the change that this person asks for. It does not mean that a network packet travels into the Software Factory. Every later
work keeps this distinction.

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
| 8. Preview | Produce an animatic or a visual prototype | A film: the whole film, rough, with words and sound. A page or the product: a prototype that can be tried | The maker |
| — | **The creative rationale is presented, with the reason why this concept is appropriate** | Yes, or what has to change. It is written down in `looks`, and so is what changed after it | **The operator** |
| 9. Produce | Use the most appropriate tools | The film in each format, composed anew for each and never cropped | The maker |
| 10. Evaluate | Review artistic quality, brand alignment and technical accuracy | The measured report, and `review` with the answers of D9 | The check, and somebody who did not make it |
| 11. Refine | Improve the work | The next version. The first output is not accepted as it is | The maker |

The operator asks that the rationale is presented and explained before production. *Ours:* the tool holds us to it, and does not draw the final film before the operator's yes is written down; and
whoever evaluates did not make the work. To publish is a separate act of a person ([ADR 0091](0091-brand-brain.md), D9).

### D7. It holds beyond video

| Kind of work | What it goes through |
|---|---|
| Brand films, campaigns, social media content, educational content, event screens | All eleven steps |
| Product demonstrations | All eleven, with real screens only |
| Website animations, product UI motion, future product experiences | All eleven steps. The storyboard is the list of states, and the preview is a prototype that works. They use the movements of D10, calm comes first, and somebody who asked for less motion gets the still version |
| Technical architecture visualisations, presentations | All eleven steps. The storyboard is the order of the pictures or pages, and the preview is a rough version |

This holds for every significant project. For a small one see D8. The gate checks films (rule A1). For everything else the person who reviews the pull request asks for the answers.

A graph, a sensor, a packet, an Ethernet port, an agent or a software workflow can each become a story. We always search for the story within the subject.

### D8. A permanent capability of the Brand Factory

**The stage.** Steps 1 to 6 are the stage **Creative Direction / Narrative Design**. It is mandatory, and it comes before the storyboard. In the project it is `stage: planning`, one of
the stages that the [brand brain](../../brand/08-brand-brain.md) has already. A project in planning may not have scenes, and nothing can be drawn from it.

**The project** is one file, `brand/films/NAME/film.json`. The film is made from it, so the file that explains the film is the file that makes it. The page beside it is generated for
people to read. It keeps:

| Kept | Where |
|---|---|
| Creative rationale | `why`, and `answers` to each question of the brief (`brief`), in its own words |
| Core idea, visual metaphor | `idea`, `pictures` |
| Narrative arc, audience takeaway | `arc`, `takeaway` |
| Scene progression, transition logic | `scenes`, with `becomes` and `join` |
| Camera and motion direction, sound direction | `direction`; then `camera`, `cues` and the entries of each scene |
| Technical evidence | `proof` of each scene, `sources` of the material |
| Brand compliance | `report.md`, which `film.py check` writes beside the project after it has measured the finished films, and rule A1 |
| Creative quality review | `review`: every question of D9 with an answer and a reason, the day, and who gave it. Without one a film cannot be approved |

**The storyboard** has the fourteen entries that the operator asked for in the brief for "Follow the Dot". We ask them of every significant film. For each scene: number, duration (`from`, `to`), camera position (`position`), camera movement (`camera`), subject (`shows`),
environment (`place`), lighting (`light`), particle behaviour (`particles`), typography (`words`, `labels`), transition into the next scene (`becomes`, `join`), sound design (`sound`), narration (`voice`, one
for the whole film), required assets (`needs`), and implementation tool (`tool`). A fifteenth, `proof`, is ours (D5).

**No other orchestration system.** `tools/brand/film.py` refuses to draw, and gate g0 refuses to pass, when a part is missing that its stage needs, or when the scenes leave a gap in time. That is a check in a
tool we have. The queue, the review and the owner are those of the existing factory.

**A small job stays small** (*ours, needs a yes*). A moving picture of one screen is not a significant project, so it has one scene and does not go through the eleven steps. It still answers the
seven questions of D1, in one sentence each, and the question of D9 before the operator sees it. D5 and D10 hold for it as for a film.

### D9. The final quality question

Before the operator sees any creative result, whoever made it asks the operator's question:

> **Is this merely an animation of something, or have we created a compelling visual experience that makes people understand and feel something?**

If it is merely an animation, it goes back and is thought through again. The answer goes into `looks`, beside what was shown.

A finished film answers ten more, each with a reason. The first nine come from the operator's brief for "Follow the Dot", in words that fit every film; that the sound is off, and the tenth, are
ours. A brief may bring its own nine, and then a film is asked those, in the words of the brief.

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

If one answer is no, the creative direction is revised, and the film cannot be approved. There is no score (`brand/07-factory.md` says why). The maker does not answer for the operator. A program may write down what it
sees as a reviewer, and it approves nothing.

The aim is a recognisable visual storytelling language of HookProbe, and not a collection of generic AI-generated videos. The operator expects **creative ambition, technical depth, artistic
originality and exceptional execution**. This is the standard for how we think next time.

### D10. One language of motion, for every program

[Motion](../../brand/10-motion.md) names nine movements, for example `node.activate` and `signal.propagate`, with their meaning, time and still version. A film, a web page and a drawing in
a design program each build them with their own means. They use the durations and curves that `tokens.json` already has. One value is new, 900 ms for films, and what moves in the space of a film moves as if it had weight.

### D11. What a film project delivers

The fifteen deliverables of the operator's brief for "Follow the Dot"; that every significant film has them is ours: creative rationale, narrative structure, detailed storyboard, visual reference board, animatic, motion and transition specifications, the final master,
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
- **To withdraw:** the operator made this a permanent capability, so only the operator can withdraw it. The tools can be replaced. `lint.py`, `build.py`, `DESIGN.md` and `brand/07-factory.md` use them and
  change with them.

## Decided by the operator, 2026-12-30: the nine movements

The nine movements of [Motion](../../brand/10-motion.md#the-movements) are approved, with their times and the 900 ms that only films use ([the pull request](https://github.com/hookprobe/hookprobe/pull/3335)). Two got a
clearer meaning: "Seen" is an amber ring that closes around the event, because a dot that lights up means that a node is watched; and a line says that two things belong together, not that one caused the other.
Sound, weight, any film and the website are not part of this.

## Open for the operator

What the operator ordered on 2026-12-29 holds from that day. These points are ours, or were left open, and need a yes:

1. **Our additions inside D1 to D9:** HookProbe on the amber dot (D2); `proof`, and what the viewer reads (D5); the yes as a lock in the tool, and a reviewer who did not make the work (D6);
   the small job, and the fourteen entries for every film (D8); ten questions for every film, no score, and what a program may answer (D9).
2. **Our additions beside them:** one language of motion (D10), the fifteen deliverables for every film (D11), and where things live (D12).
3. **Models from outside.** The brief for "Follow the Dot" allows OpenRouter and approved integrations where they are appropriate. The studio has connected none. We propose: for a mood only, never
   for a product, a screen, a device or proof, and the first use needs a yes to the model, the cost and the terms.
4. The rules of weight, the sound, and the check that a sound belongs to something one sees: [Motion](../../brand/10-motion.md), "What is proposed".
5. Raspberry as the red of a hostile event in a film. It is the colour that already means critical.
6. A voice. None is used, and a voice needs a decision about whose it is.
