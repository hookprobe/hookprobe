---
id: 0004
title: A pull request opened with the workflow's own token gets its CI held for approval; set AUTOFIX_TOKEN before relying on a proposal's checks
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

**Rule.** A factory or heal proposal is not checked by CI until `AUTOFIX_TOKEN` is set. Until then, the regate job's
gates are the only automated evidence; a reviewer re-runs the PR's workflows before merging.

**How to apply.** Set `AUTOFIX_TOKEN` (a fine-grained token: contents and pull requests read/write on this repository
only). Before then, re-run a proposal's held workflows from the Actions tab before merging it.
