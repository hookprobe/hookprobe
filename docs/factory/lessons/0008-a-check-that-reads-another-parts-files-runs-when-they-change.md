---
id: 0008
title: A check that reads files of another part must run in the pull requests that change those files
status: candidate
date: 2026-12-31
paths:
  - tools/ci/pr_scope.py
  - tools/factory/eval/**
  - tools/*/tests/**
evidence:
  - PR #3418 (green, and gate g0 red on main after the merge)
  - PR #3424
enforced_by: tools/ci/tests/test_pr_scope.py (the unit tests of the pages start the tests of the tools)
---
**What happened.** A self-test of the factory reads the unit tests of Mission Control. A pull request that changed only such a unit test did not start it, was green, and turned gate g0 red on `main`.
While it was red the planner started no feature, and other pull requests failed on something that they had not touched.

**Rule.** When a check reads files of another part, those files belong to its rule in `tools/ci/pr_scope.py`.

**How to apply.** Write the check and its rule in one pull request, and add a line to `tools/ci/tests/test_pr_scope.py` with one of the files that it reads.
