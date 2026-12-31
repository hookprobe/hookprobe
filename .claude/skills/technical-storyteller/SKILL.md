---
name: technical-storyteller
description: Turn a technical fact about HookProbe into a story that an audience understands and feels - the idea, the conflict, the discovery, and a storyboard whose every scene is true. Use at the start of any film, animation, product tour or explainer, before a technique or a tool is chosen, and when a draft is correct but boring.
---

# From a fact to a story

Nothing is drawn before this is done, and `film.py` refuses to. The questions are in `brand/10-motion.md`, "Start with the idea".

0. **Take what is known.** `python3 -I tools/factory/lessons.py match brand/films/NAME/film.json` prints the lessons that hold for films (nothing means there is none yet). Is the idea in `brand/storyboards/scenarios.md`? With a page `worked-NAME.md`, `python3 tools/brand/storyboard.py start NAME` makes the project from it and says what is still open. `python3 -I tools/factory/links.py show CLAIM` prints what a claim stands on and who uses it.
1. **Find the fact in the code, not in the marketing.** Which file does it, at which number, and what happens then? For the port scan: `os/kernel/kernel/src/ratelimit.rs`, fifty different ports. A true detail is often the best picture.
2. **Is there a claim for it?** Look in `brand/records/claims/`. A scene stands on a claim or on a file (`proof`). If it is planned, the film says "planned", or it leaves it out.
3. **Say what the audience believes at the beginning, and what it knows at the end.** The film is the way between the two. If both are the same, there is no film yet.
4. **Look for a picture that is the method itself.** Good: connections stand in rows, and the full row *is* the scan. Weak: a shield, a lock, a wall of code. Test: take the words away. Does it still say something?
5. **One conflict, one turning point, one discovery.** Let the audience see it a moment before the words say it.
6. **Must the audience understand a number or a name?** Then notes are drawn over the scene. If not, everything is made in Blender. `brand/11-motion-library.md`, "Which way to make it", has the operator's decision.
7. Write `story`, `pictures` and `scenes` in `brand/films/NAME/film.json`. Each scene says what it becomes in the next one.
   The scenes are the **beat sheet**, and it comes before any code: second by second, what one sees, what the camera does, what must be read, and how the scene leaves. What moves may be quick. What must be read gets its own time: 1.2 s or more, and a second and a third for each word (`craft` in `brand/motion.json`). Something new comes every few seconds, and one moment of quiet stands before the turning point.
8. `python3 tools/brand/lint.py` checks that it is complete. It cannot check that it is good: ask somebody to say in one sentence what the film is about. If it is a list of features, begin again.

**What is true must look true.** A real screen comes from `film.py`'s own photograph of Mission Control, with "sample data" on it. A drawing says "Illustration". Never draw a screen, a device or a result that we do not have.
