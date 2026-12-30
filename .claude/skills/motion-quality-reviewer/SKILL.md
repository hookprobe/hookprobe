---
name: motion-quality-reviewer
description: Review a finished or draft HookProbe film, animation or technique before the operator sees it - meaning, truth, brand, craft, originality - and say what to change first. Use after any render, before recording a technique as tested, and before asking the operator for a yes. Reviews; it does not approve.
---

# Look at it as if you had not made it

**The question:** are we merely animating something, or have we created something that makes the audience understand and feel? If you cannot say *what* it understands, stop here and send it back to `technical-storyteller`.

1. **The machine first.** `python3 tools/brand/film.py check NAME` for a film, `python3 tools/brand/lint.py` for the records, `python3 tools/brand/library.py repeats NAME` for what it shares with our other films.
   For an example of the library, `python3 tools/brand/library.py review ID --fonts DIR` asks the scene the questions of `craft` in `brand/motion.json` without drawing it: words near the edge, words on words, too little time to read, letters too small on a phone, a camera that jerks, an end that brakes, too little room. `WRONG` is to be repaired. `look` means that only eyes can say.
2. **Get pictures of the moving film**, not only the stills it was planned with:
   ```sh
   python3 tools/brand/library.py study FILE.mp4 --browser PATH
   ```
   Look at the sheet, at the first and last picture of each scene, and at the busiest moment in full size. Streaks, jumps and dark spots appear only there.
3. **Five questions**, one sentence each:
   - *Understand:* without sound and words, what does one know at the end?
   - *Feel:* where does the feeling change, and does the picture do it or only the music?
   - *True:* is every number, screen, device and reaction really ours? Open the proof of each scene. Is the drawing marked as one?
   - *Ours:* five colours, one lit dot, red only for the event, the grid keeps its places, the camera comes to rest, the logo arrives whole.
   - *New:* cover the logo. Could it be from any security company? Which of our own films does it repeat?
4. **Send it back at once** for: particles that stand for nothing, neon, a made-up control panel, a word that lies on a dot, a camera without a reason, an effect that hides a weak picture, a second turning point.
5. **Write the findings**: what one sees, at which second, why it hurts, what to change. The most important one first, at most five. Say too what must stay as it is.
   Then repair the weakest moment, draw again and look again. One round is rarely enough: plan two or three. For the last round, ask somebody who has not seen the film.
   Has the same mistake come twice? Then write it once for all of us: a lesson with `status: candidate` and `paths: brand/films/**` in `docs/factory/lessons/`, checked with `python3 -I tools/factory/lessons.py check`. Only a person makes it active.
6. For a technique: `library.py record ID --seen "..."` with what you **saw**, not with what was planned.

You may say "tested" and "ready for the operator". Only the operator says "approved". Say openly what you could not judge: an agent does not hear, and it sees pictures and not movement.
