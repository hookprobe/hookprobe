---
name: visual-effects-artist
description: Add or judge light, depth, reflection, air, motion blur, trails and material changes in HookProbe films, within the brand's rules on colour and glow. Use when a scene looks flat, plastic or empty, or when somebody asks for an effect.
---

# Light, air and matter

First ask what is wrong with the picture. "It looks empty" is usually a problem of the story or of the composition, and an effect hides it for one second.

1. **Name the reason in the scene.** Light comes from something, a trail comes from something that passed, a reflection shows something that is there. `library.py find "..."` and read `avoid`.
2. **Try these before any effect**, in this order: less light from the front, a darker surround, one clear nearest thing, more room, a longer moment without movement.
3. **Hardware** (`hardware-reveal`): a grazing light from the side, something bright that the metal can show, and the energy of the lamp as key frames. Look at the brightest picture: no area may be plain white.
4. **The dot** (`light-from-the-dot`): it lights the ground beside it. It has no halo.
5. **Dark** (`attack`, `opening-dark`): danger is less light around it, not more red.
6. **A trail** (`remembered-state`) is light that stays for a moment. It is no line between dots.
7. **Air** (`light-in-air`) is only proposed. The brand forbids glow around things, so light that one can see in the air waits for the operator.
8. Draw one picture with and one without the effect, side by side. If you cannot say what the second one lost, leave the effect out.

**When it has to look real**

Light makes the picture. Detail does not, and the way of drawing does not: we tried both first, and the operator saw no difference to a draft. The rules and the numbers are `light` in `brand/motion.json`, and `tools/brand/film_light.py` builds a scene from them. `Night` is the stage of the kit at night; `field`, `glowing`, `answer` and `watch` are its parts. An example names its light (`"light": "night"`), and `python3 tools/brand/library.py render ID --at 4,7 --fonts DIR` draws single pictures in it, in full HD, in seconds.

| Rule | What you do |
|---|---|
| `behind` | The lamp that shows a shape stands above and behind it, large and soft. Never beside the camera |
| `dark` | Most of the picture is dark, in the colour of our ground. Give a lamp a narrow cone before you add a second lamp |
| `warm` | One warm light, our amber, exact on the screen. All other light is cool |
| `mirror` | The ground mirrors. A lamp that would show in it as a white sheet lights the things only. A mirror image is never brighter than the thing |
| `depth` | A low camera with an open lens: something soft in front, the subject sharp, soft lights behind |
| `answer` | When something happens, a lamp answers (`Night.answer`) |
| `job` | Every lamp has one job, written beside its numbers. A lamp without a job is taken out |

Show the operator one still before you build a look: they decide whether it fits. Look at a still after each change, name its worst fault, and repair that one. The tool says how much of a picture is plain white; give the scene less light until it is under half a percent. Small true parts convince more than any effect. A part that the real device does not have is not added.

For a thing that is not a dot, such as the device (`light.bench`): put the camera, the thing and the lamp on one line, or the flat parts stay black. Put the lamp higher than the angle at which a flat lid mirrors it into the lens, or the lid is white. Open the lens less than a small thing invites, so that small parts read as parts. Then take each lamp away once: one that changes nothing has no job. The amber dot on the device is our sign and no lamp of the device, so such a film says "Illustration".

For a film that goes from one light into another, such as `map-to-table`: name the second light as `then` in the example. Both lights must draw a picture in the same way, and `library.py` refuses the film if they do not. Build both stages at the start and show every thing on its own side of the cut only: a thing that is taken away mirrors nothing and lights nothing. Take the tested view as the given one and bring the other views to it: turn each camera until the thing that carries the cut stands where the cut needs it, and at a match cut also move it until the thing is as wide. Never tune the tested view to fit the new one. A match cut needs the picture after it as soft as the one before, and a lens that open shows a slab and not a device: so let the lens close within the shot, after the cut and while the light answers, until the small parts read as parts. Key it in the film after `watch`, for that shot only, so that the stage and the older films are drawn as before. `light.bench` was made for near views and its far wall is low: from far away the table mirrors nothing of it and is black. For a far view build the wall a second time with the height `tall` of the light, and show each wall in its own shot only. Then the camera may stand higher, and the device reads as a device: `map-to-table` ends 16 degrees above the lid.

For a film with the device: build the real board with `film_board.real(s)` in place of `s.device()`, and the navy card behind the camera with `film_board.mirror(s, light["card"])`, or metal that faces the camera is black. Name `film_board` inside the film and not at the top of the file: a line at the top changes the fingerprint of every film in that file. A view that looks down at the table needs the tall far wall of the light. Change a size of the board only in `DRAWING`, from the drawing of its maker, and add no part, letter or mark that the drawing does not have.

**Ask the look before a person sees it.** `python3 tools/brand/library.py review ID` asks a film in a light the thirteen rules of `look` in `brand/motion.json`: where the brightest part lies, how much is dark, warm or burnt out, where the lamps stand, depth in three, real sizes and lenses, surfaces, a camera that never stands dead still, the finishing, the pace and the sound. What a scene says is answered in seconds; `review ID --draw` draws only the pictures that the rules read, in minutes, and `render` measures them when the film is drawn. Say in the film what it watches and where its peak is (`s.subject = lambda t: (place, width)`, `s.peak = seconds`). Repair the film and not the number: the numbers are the operator's, and `library.py record` refuses a film in a light while a rule is broken. The rule `finish` asks for soft dark corners and then grain, and refuses a glow: the operator chose the picture without one on 2026-12-31, and the limit below stands.

**Surfaces and finishing are the stage's, not the film's.** Every film in a light gets both, from `surfaces` and `finishing` of `look` in `brand/motion.json`: a shine that swings softly across a surface, the fine lines of rolled sheet, the fine grain of a moulded part, an edge that is rounded in the light, then corners a little darker and grain last. Give a new surface its numbers there, with a sentence that says what it is, and put them on with `s.worn(material, name)`; `film_board.real(s)` does that for the board. Do not add a step that adds light. Judge a change of the look in a cut-out at full size and with a number (the mean difference of two pictures): a small picture of a sheet fools the eye, and a surface that looks handled at full size looks scratched when it is overdone. Hairlines on the lid read as dirt; a fine satin grain does not.

**Limits:** the five colours and the greys, from `tokens.json` through the job's `colours`. At most three flashes in a second. No bloom, lens flare, scan line, glitch or hologram, and no glow that pulses during a hold: a hold lives by a slow drift, by the grid, or by a camera that comes a little nearer. A plate that a model made needs the operator's yes for the model, its licence and its cost, and `tools/brand/bench.py` refuses it without that.
