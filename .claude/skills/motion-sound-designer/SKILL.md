---
name: motion-sound-designer
description: Design the sound of a HookProbe film so that each sound belongs to something one sees - impacts, mechanical movement, climbing notes, moving air, silence. Use when writing the cues of film.json or an example's sound, or when a film sounds empty, random or loud.
---

# Sound that belongs to something

The sound comes from the scene. In Blender, `s.moment(name, t, place)` says that something happened, when and where; a cue in `film.json` says what it sounds like. If the picture changes, the sound goes with it. Never write a time by hand when there is a moment for it.

1. List what happens in the scene. Most of it stays silent. Choose the two or three events that matter.
2. Choose the voice, from `tools/brand/film_sound.py`:

   | Voice | For |
   |---|---|
   | `node` | A lit dot wakes, something is recognised. The same notes every time: it is how we are remembered |
   | `knock` | Something hits. Once |
   | `latch` | A ring closes, something locks. It ends exactly when the ring is shut |
   | `note` | A step in a row: a hop, a floor, a line of a table. Up means more, never "better" |
   | `rush` | The camera moves through air. It follows the speed of the camera by itself |
   | `rub`, `hold` | A slow movement; the floor under a scene, very quiet |

   Techniques: `sound-on-the-event`, `climbing-notes`, `note-of-recognition`, `air-of-the-camera`, `held-silence`.
3. **Take the sound away before the most important moment.** Half a second of nothing is louder than any impact.
4. At most ten notes in a row. The place in the picture gives left and right by itself.
5. The film must work without sound, because most people see it without. And the sound must work without the film: listen with closed eyes and say what happens.
6. Levels and limits are in `brand/motion.json`. Do not raise one voice; lower the others.

**A person has to listen.** An agent can check that a sound begins in the right picture, and not that it is beautiful. Say so in the report. `library.py record ID --seen "..." --heard "..."` writes down what a person heard, and without it an entry about sound stays `proposed`. No music, voice or sample from elsewhere without its licence in `sources`, and no voice that a model made without the operator's yes.
