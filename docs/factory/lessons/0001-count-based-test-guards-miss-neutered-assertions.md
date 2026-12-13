---
id: 0001
title: A guard that counts test lines does not notice an assertion replaced by one that is always true
status: candidate
date: 2026-12-13
paths:
  - tools/ci/heal/**
  - tools/factory/**
evidence:
  - PR #2328
enforced_by: tools/ci/heal/autofix_guard.py A2 (tautologies rejected, edited assertions flagged)
---
**What happened.** The autofix guard compared how many assertion lines a file lost and gained. Changing
`assert f() == 1` to `assert True` netted to zero, passed the guard twice, and the gate re-ran green.

**Rule.** A check on agent-written diffs must look at what an assertion says, not how many there are. Any
edited assertion goes in front of the human reviewer.

**How to apply.** When adding a guard rule, write the cheating diff first as a test fixture and confirm the
guard rejects it. Reported independently by StrongDM (`return true` passing narrow tests).
