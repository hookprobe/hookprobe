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

**When it has to look as a camera would see it**

`python3 tools/brand/library.py render ID --finish real --at 1,2.5,4 --fonts DIR` draws the same scene with light that is followed, in full HD. The look is proposed: the operator has not approved it, and it is never recorded. It costs seconds for each picture, so try single pictures first.

A picture looks drawn for five reasons, and each has a cure. The numbers of the cures are in `finish` of `brand/motion.json`:

| It looks drawn because | Cure |
|---|---|
| Every edge is sharp. No real thing has one | A round edge for the light (`bevel`) |
| A surface is the same everywhere | Roughness that differs from place to place (`blotch`), a fine skin (`grain`), lacquer on a circuit board (`coat`) |
| Nothing mirrors anything | Something bright and large beside the camera for metal to show, and a ground that is a little glossy |
| A thing floats | A shadow of its own where it touches the ground |
| Bright areas are plain white | Less light. The look keeps bright areas from burning out, and it cannot save a lamp that is too strong |

One light has a reason, and the others only help it. Look at a still after each change and repair the worst thing first: three rounds at least. Small true parts convince more than any effect. A part that the real device does not have is not added.

**Limits:** the five colours and the greys, from `tokens.json` through the job's `colours`. At most three flashes in a second. No bloom, lens flare, scan line, glitch or hologram, and no glow that pulses during a hold: a hold lives by a slow drift, by the grid, or by a camera that comes a little nearer. A plate that a model made needs the operator's yes for the model, its licence and its cost, and `tools/brand/bench.py` refuses it without that.
