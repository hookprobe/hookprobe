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

**Limits:** the five colours and the greys, from `tokens.json` through the job's `colours`. At most three flashes in a second. No bloom, lens flare, scan line, glitch or hologram. A plate that a model made needs the operator's yes for the model, its licence and its cost, and `tools/brand/bench.py` refuses it without that.
