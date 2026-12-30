---
name: cinematic-camera-director
description: Plan and set the camera of a HookProbe film - why it moves, where it rests, focus, scale changes, passages through things, and how one shot becomes the next. Use when writing the camera, position and join fields of a storyboard, or when a camera in a Blender scene feels mechanical, aimless or hard to follow.
---

# Decide where we stand and why we move

The camera is a person who wants to know something. Write that wish before any number: *it goes nearer because it does not trust the red dot.*

1. For each scene in `film.json`, fill `position`, `camera` and `join`. `camera` says the reason, not only the way. If there is no reason, the camera stands still, and that is a good choice.
2. Choose the move by what it says:

   | Move | Says | Library |
   |---|---|---|
   | Nearer | This one matters | `camera-with-weight` |
   | Back and up | There is more of it, and it has an order | `network-awakens`, `one-dot-is-many` |
   | Along with something | We follow it, we do not know the end | `signal-journey`, `ethernet-passage` |
   | Through something, from large to small | The one is inside the other | `macro-dive`, `opening-dark` |
   | Only the focus | Not this. This | `rack-focus` |
   | None | Read. Or: now it is decided | `held-silence` |

3. Build it with `Stage.camera`: a few points with `t`, `look`, `lean`, `turn`, `away`, `soft`. It has weight and does not overshoot. If a move feels wrong, remove a point before you add one.
   The numbers are in `craft` of `brand/motion.json`: the camera goes from rest to rest on its own curve (`film_craft.glide`), its speed changes by a tenth of its top speed at most from one picture to the next, and a film ends at rest or on a cut that still moves. `python3 tools/brand/library.py review ID --fonts DIR` measures all three.
4. **It rests square** when something must be read, and when a ring has closed. No shake, no roll, no swing past the target.
   A rest is not a dead picture: the grid breathes, or the camera comes up to 4 % nearer while one reads. One of the two, never both.
5. Focus follows meaning: `soft` below 0.02, and 0 where there are words. Say where words will stand (`Net.room`), so that no dot comes to lie behind them.
6. Check three things in the moving film: Can one always say where one is? Is the important thing in the picture *before* it acts? Does the move end when its reason ends?

One camera without a cut is not better in itself. A cut is right when the place changes and the way there says nothing.
