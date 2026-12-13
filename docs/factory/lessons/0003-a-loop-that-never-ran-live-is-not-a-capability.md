---
id: 0003
title: An automation that has only been validated locally is a design; run it live once before relying on it
status: candidate
date: 2026-12-13
paths:
  - .github/workflows/**
  - tools/ci/heal/**
  - tools/factory/**
evidence:
  - PR #2328
  - docs/adr/0063-autonomous-cicd-gate-spine-and-heal-loop.md (Evidence: "GitHub-side runs pending merge")
---
**What happened.** The heal loop was validated locally on 2026-11-08 and merged. A review on 2026-12-13 found
it could not have completed on GitHub: its commits failed the required identity check, attempts were recorded
with no model credential present, `syft` was missing so g4 could never re-run green, and a branch-wide
concurrency group let an unrelated green run cancel the triage of a real failure.

**Rule.** A workflow that triggers on `workflow_run`, a schedule or secrets is not done until one real run has
been watched from trigger to final state, including the path where nothing should happen.

**How to apply.** State in the PR body what was run live and what was only parsed. After merge, run the drill
(`tools/ci/heal/drill.sh`) and watch one real run; record the run in the lesson or the ADR.
