---
id: 0004
title: A proposal opened with the workflow's own token gets its CI held; a person re-runs it before merging
status: candidate
date: 2026-12-13
paths:
  - .github/workflows/factory.yml
  - .github/workflows/autoheal.yml
  - tools/factory/**
evidence:
  - PR #2363
  - issue #2361
---
**What happened.** The first live `docs-fix` run (issue #2361) opened draft PR #2363 with `github.token`, because
`AUTOFIX_TOKEN` was not set. GitHub created that PR's `ci`, `secrets-scan` and CodeQL runs in the state "action
required" and started no job. The only gate the change had passed was g0, run inside the factory's own regate job.
The PR was merged before any of its CI ran. Calling the run-approval API afterwards does not start such runs (it is
for pull requests from forks); a re-run by a person does.

**Rule.** A factory or heal proposal is not checked by its own CI until a person re-runs the held workflows. The
regate job's gates are the only automated evidence before that. No `AUTOFIX_TOKEN` is stored in the repository
(operator decision 2026-12-13), so this is the standing procedure, not a stopgap.

**How to apply.** Before merging a proposal, open its checks, choose **Re-run all jobs**, and merge only when they
pass. Do not approve held runs (it does not start them) and do not merge on the regate result alone.
