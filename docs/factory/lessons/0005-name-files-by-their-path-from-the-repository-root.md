---
id: 0005
title: Name a file in prose by its path from the repository root, never by its path inside a subproject
status: active
date: 2026-12-14
paths:
  - docs/**
evidence:
  - issue #2426
  - PR #2428
  - trace trc_232783a1f54d70beb42103ed9a3e6e2f (docs/factory/traces/0004-issue-2426.jsonl) the run that fixed it
  - trace trc_03c454fcf3fa6d21d1f1039a8bdbd919 (docs/factory/traces/0005-issue-2436.jsonl) the first run given it (PR #2437, one line)
enforced_by: tools/factory/eval/docs_fix.py (backticked paths in added lines must exist)
---
**What happened.** `docs/design/mission-control-ui-requirements.md` told operators to sign configuration with
`tools/policy-sign.py`. No such file exists; the script is `os/kernel/tools/policy-sign.py`, which is how the
same document names it 30 lines later. The short form is the script's path inside the `os/kernel` workspace,
and it reads as a dead path from the repository root, where every command in these docs is run. A scan of
`docs/` on 2026-12-14 found the same pattern in other dated design notes (`tools/mc-e2e.sh`,
`tools/gate-r-run.py`, `tools/vectors/…`).

**Rule.** In any document, a backticked file or directory path is the path from the repository root
(`os/kernel/tools/policy-sign.py`), so it can be opened or run as written. A path relative to something else is
written out as such ("`tools/mc-e2e.sh` inside `os/kernel/`").

**How to apply.** Before finishing a docs change, check every path you wrote or touched against the tree
(`git ls-files` or `ls`). When fixing a dead path, look for the same file under `os/kernel/`, `os/` or
`tools/` before concluding that it was removed, and keep the fix to the lines the issue names.
