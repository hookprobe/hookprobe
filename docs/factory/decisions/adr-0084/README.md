<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0084, reconstructed: the decision provenance proof of concept (ADR 0088 D4)

`trace.jsonl` is the history of [ADR 0084](../../../adr/0084-software-factory-and-lessons.md) (the software
factory) as ADR 0088 decision events in the ADR 0085 envelope. **It is reconstructed, not observed:** written on
2026-12-15 (20:27 UTC) by

    python3 -I tools/factory/decisions.py reconstruct --adr 0084 --out docs/factory/decisions/adr-0084

from `origin/main` at `bff63756b4cfef8b7f3a5a0e63c0832c07f26669`, with git and `gh pr view` (read-only). Every
event has `provenance: reconstructed` and names its source (a commit or a pull request). Trace
`trc_a26e9fe0dbf68be3d2037334079711ad`, 59 events, head
`sha256:2766c1da983f613e51baf98e174a899f4bfa920bd8f688a5de54d5f6ded14117`.

**Status: reviewed and merged by the operator (#2516, 2026-12-15), as ADR 0088 D4 required before any further
producer.** Built on it since, each in a pull request the operator merged:
- `trace.py lineage --decision`, and decision traces in the weekly archive (#2534, ADR 0088 D3.2);
- the decision page `view.py decision` (#2535, ADR 0088 D5; ADR 0087 Amendment A1).

`decisions.py emit` (D3.2's observed producer) is built (2026-12-16); this reconstruction does not use it.

## What it holds

- `decision.opened` (83e158b01, #2332, status Proposed) and 26 `decision.revised`, one per later commit to the
  file, each with the file's git blob id at that commit, the previous one, the commit subject as the why, and the
  pull request from the subject's `(#N)` suffix. The amendments are among them: #2487 (D1/D2, the exit-test
  deadline) and #2495 (D5–D11).
- `decision.accepted`: actor `person:homepods`, `by_act` the merge of #2337 (`b2bca84e9`, the commit on `main`
  today; GitHub's merge commit id `569d733b3…`, from before the 2026-12-14 history rewrite, is kept beside it).
  No pull request of the file had an APPROVED or CHANGES_REQUESTED review, so there are no `by_act` candidates
  and no `objection.raised`.
- 31 `evidence.admitted`: 29 citations (three traces, 0006–0008; the research source; 25 pull requests), each
  at the commit that first added it to the ADR text; and two relationships, ADR 0085 and ADR 0087 extend ADR 0084
  (evidence, not supersession: neither says it supersedes it).

## What it does not show

- Who drafted the text: the actor of a revision is the commit's author identity (a GitHub noreply email), not
  necessarily who wrote the words.
- Commit 214c96930 has no `(#N)` suffix, so its pull request is `not_recorded`.
- Alternatives and the third-party proposal behind ADR 0084 appear only as the research source it cites; no
  `alternative.proposed` is inferred from prose.
- Workflow run ids the ADR text cites are not admitted as evidence in this version.

## Checking it

    python3 -I tools/factory/trace.py validate docs/factory/decisions/adr-0084/trace.jsonl
    python3 -I tools/factory/decisions.py show --trace docs/factory/decisions/adr-0084/trace.jsonl
