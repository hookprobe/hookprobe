---
name: procedural-motion-designer
description: Build or change a procedural movement for HookProbe films in Blender - fields of dots, clouds, propagation, formation, simulation zones, data that moves something - with the kit in tools/brand/film_kit.py. Use when a scene needs a system that moves by a rule, or when a technique in the motion library must be adapted or added.
---

# Make something that moves by a rule

A rule is worth it when it **says** something: a signal goes from neighbour to neighbour because our devices tell the next one. If you cannot name the rule in one plain sentence, do not write a node.

1. `python3 tools/brand/library.py find "what it should say"`. Change an entry before you invent one.
2. Read its function in `tools/brand/film_examples.py` and the parts in `tools/brand/film_kit.py`: `Net` (Geometry Nodes written as sums), `Net.simulate` (a memory), `Net.dots`, `Net.drift`, `Net.room`, `Stage.points` (numbers for each point, also from data).
3. Write one function `name(s)`. What must be adjustable comes first, as names. Randomness has a fixed seed.
4. Look at four single pictures before you draw the film: `python3 tools/brand/library.py render ID --at 0.5,2,3,4.5 --fonts DIR`. Take the first, the busiest and the last moment.
5. `python3 tools/brand/library.py render ID --fonts DIR`, watch it, then `record ID --seen "..."`.

**Rules of the brand that a node tree breaks easily**
- A dot of the grid changes its light and size, never its place, and no line joins two of them. Something that travels is not a dot of the grid.
- One lit dot. Raspberry only for the event. No glow around a thing.
- Every point stands for something, and the film can say for what.

**Traps**
- Only what remembers goes into the Simulation Zone. It takes its shape from the first picture, so what moves the shape comes after it.
- Let `Stage.draw` do the drawing. It calculates the simulation first; without that, motion blur pushes it on by itself.
- Give dots to `Net.dots`. It gives each a number that stays; without it, motion blur draws streaks between strangers.
- Use a plain function of the time where it is enough. It is simpler, and it can start anywhere.
