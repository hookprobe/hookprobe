---
id: 0007
title: A fact in a work item is read in the function that does it, and the item names that function
status: candidate
date: 2026-12-31
paths:
  - docs/factory/backlog.json
  - brand/storyboards/**
  - brand/films/**
evidence:
  - issue #3413 (the run read the function, changed nothing and ended)
  - PR #3415
  - PR #3392
---
**What happened.** An item of the feature queue said that the device keeps the first 64 characters of a server name. It keeps the last 64 (`sni_keep` in `os/kernel/kernel/src/tlshello.rs`). The
item was written from a field's name. The run read the function and stopped, so a person had to correct the item and file it again. On the brand's side, several storyboards had to be
corrected against the code in the same week, for the same reason.

**Rule.** A number, a limit or a "first" and "last" in an item, a storyboard or a page is read in the function that does it, never in a name, a comment or another document. The item names the function.

**How to apply.** In `docs/factory/backlog.json` the function stands in `build`, in a storyboard in the column `proof`, as `file:name`. Whoever cannot name it has not read it.
