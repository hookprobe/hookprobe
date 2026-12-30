---
name: motion-reference-analysis
description: Study a film, a tutorial or a creator's work and file what HookProbe can learn from it as a reference record. Use when somebody sends a link or a video file and says "make it like this", asks how a look was made, or when a film needs an approach that the motion library does not have. Not for copying a look.
---

# Learn from somebody else's film

We take the principle and never the picture. What comes out is one record in `brand/records/references/`, and sometimes a proposed technique.

1. **Is it known?** `grep -ril "creator or title" brand/records/references/`.
2. **Read the source itself**: title, creator, date, description, licence. Do not write from memory or from a search result. If the page cannot be opened, say so in `read` and stop at `found`.
3. **Measure it, if we have the file.** Only a file that the person gave you or that its licence lets us download. Never download a video from YouTube.
   ```sh
   python3 tools/brand/library.py study FILE.mp4 --browser PATH
   ```
   It gives the cuts, the pauses, how much moves in each second, the light, and a sheet of pictures. Look at the sheet. Then the state is `studied`.
4. **Take it apart as numbers.** Its beats in seconds. How long something takes to arrive, and whether it is fast at first and then calm. The step between the things of a group. What the camera does, and where it rests. Its colours as numbers. Never its words, its pictures or its marks: those stay theirs.
5. **Ask why it works**, in this order. What does one understand after it that one did not before? What holds the eye? What does the camera do at the most important moment? When is it quiet? Only then: which effect.
6. **Turn it into ours.** One sentence for `adapt` that names our dots, our device or our data. If the sentence only works with their picture, it is a copy: leave it out.
7. **Write the record.** Copy the nearest one. `ours` says whether our tools can do it today; `needs` names every new program, model or file. `licence` says what may be done with their files: usually nothing.
8. `python3 tools/brand/build.py && python3 tools/brand/lint.py`.

**Stop and ask the operator** when the idea needs a paid program, a new dependency or a model. Say what it costs, what its licence says, and what we could do without it.
