---
id: 0006
title: Show one still in the final light and wait for a yes before a film or a look is built
status: candidate
date: 2026-12-31
paths:
  - brand/films/**
  - brand/records/techniques/**
  - brand/motion.json
evidence:
  - docs/adr/0098-motion-library.md ("how a film is lit", points 1 and 3)
  - PR #3370
  - PR #3379
  - PR #3393
---
**What happened.** The operator said that our films look like drafts. We changed how light is calculated and what a surface is made of, built it into the engine and showed the result. The
operator saw no difference and did not like it, and all of it was taken out again. The next three attempts each began with one still beside the old picture. The operator said yes to each still, and
each of the three was built in once.

**Rule.** A new look, light or model is shown as one still beside what we have today, and is built in only after a yes to that still.

**How to apply.** Take the reference apart first and say in numbers what it does. Draw one picture outside the repository. Put it beside today's picture. The rest follows after the answer.
