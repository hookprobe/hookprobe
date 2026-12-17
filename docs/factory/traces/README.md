<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Factory traces

A **trace** is the record of one factory or heal run: one JSON event per line, in the envelope
`hookprobe.factory.event/1` ([ADR 0085](../../adr/0085-factory-trace-contract.md), D2). Every event names the run
(`trace_id`, derived from the repository and the workflow run id, D1), its span, its actor, when it happened, what
it did (`op.name`, `op.status`), and the digests of what went in and what came out (D3). Each producer's lines are
hash-chained (`prev`, D7), so a changed or deleted line breaks the chain and changes the trace's head digest.

The contract is [`tools/factory/schema/factory-event-1.json`](../../../tools/factory/schema/factory-event-1.json);
[`tools/factory/trace.py`](../../../tools/factory/trace.py) writes, merges, validates and projects traces.

Traces normally live as the 90-day workflow artifact `factory-trace` (D7). Since step T1 every job of
`factory.yml` emits its own events while it runs, and the `record` job merges them into that artifact and states
its head digest in the record comment: a **live trace**, as against a reconstruction (see "Reading a run's trace"
in [../README.md](../README.md)). T1 is live since 2026-12-14 (0002). From 2026-12-15 a `judge` job writes the guard, scope and fixture events that earlier traces have under `regate` (gap S1). Traces worth keeping longer are committed
here by a person, in a reviewed pull request: `trace.jsonl` only. The artifact's `files/` (the bytes its digests
name) are not committed and expire with the artifact after 90 days (ADR 0085 Open 1; gap A3 in
[../gaps-and-build-plan-2026-12.md](../gaps-and-build-plan-2026-12.md)).
The weekly archive (`archive/`, below; built 2026-12-15, not yet seen live) keeps the rest, with their `files/`.

## The traces here

| File | Run | What it is |
|---|---|---|
| [`0001-issue-2361.jsonl`](0001-issue-2361.jsonl) | issue #2361 → run 49135686598 → PR #2363, merged | The first live factory run (2026-12-13). A **reconstruction** (producer `reconstruct`), built after the fact by `trace.py reconstruct` from GitHub's records. |
| [`0002-issue-2404.jsonl`](0002-issue-2404.jsonl) | issue #2404 → run 49223246885 → PR #2405 | The first trace **emitted by a live run** (2026-12-14, ADR 0085 T1): 38 events, complete, head `sha256:ea245c71…48c13f`, the same digest the run's record comment states. The files its digests name were in the run's `factory-trace` artifact (kept 90 days); only `trace.jsonl` is committed |
| [`0003-heal-run-49268757878.jsonl`](0003-heal-run-49268757878.jsonl) | autoheal run 49268757878, for `build-heqk` run 49262931196 (a cancelled PR run) | The first trace **emitted by a live heal run** (2026-12-14, ADR 0085 T3): 7 events, valid, head `sha256:ccc5fc80…1249a6c`. Triage found no failed job and routed the run to `nothing`; the record job merged and published the trace. It shows the trigger and the record path, not the model path |
| [`0004-issue-2426.jsonl`](0004-issue-2426.jsonl) | issue #2426 → run 49339145274 → PR #2428 | The third live factory run (2026-12-14), the first to publish its page (ADR 0087 V1): 40 events, complete, head `sha256:92c78ea7…d72e32`, the digest in the record comment and on the published `view.html` |
| [`0005-issue-2436.jsonl`](0005-issue-2436.jsonl) | issue #2436 → run 49350690929 → PR #2437 | The first run **given an active lesson** (2026-12-14, ADR 0084 P1, ADR 0085 T4): `lessons_injected: ["0005"]`, 38 events, complete, head `sha256:b17f144f…6e90fa` |
| [`0006-issue-2462.jsonl`](0006-issue-2462.jsonl) | issue #2462 → run 49384359167 → PR #2464 | The first run **judged by an evaluation fixture** (2026-12-14, ADR 0084 P2 step 1): `gate.ran` `eval:docs-fix`, links, paths and scope pass, naming the patch digest and the fixture digest (`sha256:ae30d1f4…14566f`, the `docs_fix.py` on main, so the trusted copy ran). Also the first claim with a declared path set (`early_overlap: none`). 39 events, complete, head `sha256:a76bb553…51936c` |
| [`0007-issue-2470.jsonl`](0007-issue-2470.jsonl) | issue #2470 → run 49464910896 → PR #2471 | The first **`mc-ui-fix`** run (2026-12-15, ADR 0084 F5): `gate.ran` `g0 g3` with substrate `qemu` (heqk booted in QEMU for mc-e2e; regate 14 minutes), `eval:mc-ui-fix` scope, deps, network and dom pass, the draft PR carries the shipping-payload line. 37 events, complete, head `sha256:a96be039…a94d8f` |
| [`0008-issue-2476.jsonl`](0008-issue-2476.jsonl) | issue #2476 (filed by the cleanup finder, run 49504023506) → run 49504169078 → PR #2477 | The first **`cleanup`** run (2026-12-15, ADR 0084 F6): the finder's unlabelled issue, labelled by a person; `eval:cleanup` links, paths, scope and `fewer` pass. 47 events, complete, head `sha256:2c0cf1ce…08fda9` |

## The archive (`archive/`)

Written only by the weekly pull request of `.github/workflows/factory-archive.yml` (ADR 0085 Amendment A1.1, A1.3;
how it works, its caps and what it refuses: "The trace archive" in [../README.md](../README.md)). Built
2026-12-15; no archive pull request has been opened yet, so the directory does not exist until the first is merged.

    archive/<YYYY-MM>/<trace id>/trace.jsonl       the run's published trace, byte for byte (never repaired; an
                                                   invalid one is kept as it is and named in the index); for a CI
                                                   run (ci.yml, nightly, arm-gates, release, metal: ADR 0085 A2.2)
                                                   its parts, one per job, merged as `trace.py merge` does
    archive/<YYYY-MM>/<trace id>/files/<sha256>    each stored artifact an event names, its bytes checked against
                                                   the name; at most 2 MiB per run and 50 MiB per pull request
                                                   (a CI trace has none)
    archive/<YYYY-MM>/<trace id>/append.jsonl      one event, `human.merged` or `human.closed` (producer `archive`,
                                                   `attrs.source: github-pull-request`): the person's decision on the
                                                   run's pull request, written once, possibly in a later week
    archive/<YYYY-MM>/index-<YYYY-MM-DD>.jsonl     the week's index, in the month of its last day: one line per
                                                   run collected (`trace_id`, `run`, `workflow`, `status`,
                                                   `problems`, `not_archived`, the head digest; for a CI run also
                                                   `kind`, `event`, `subject`, `parts`) and per decision

`<YYYY-MM>` is the month the run was created; `<trace id>` is derived from the repository and the run id
(`trace.py trace_id`), never taken from the trace. Every file is added once and never changed: a decision goes in
`append.jsonl` so that `trace.jsonl` stays byte-identical to the head digest the run stated. To check one with its
decision:

    python3 -I tools/factory/trace.py validate archive/2026-12/<trace id>/trace.jsonl
    cat archive/2026-12/<trace id>/trace.jsonl archive/2026-12/<trace id>/append.jsonl > /tmp/t.jsonl
    python3 -I tools/factory/trace.py validate /tmp/t.jsonl

This is the layout `tools/factory/checkpoint.py` builds a month's checkpoint over (ADR 0085 A1.2,
[checkpoints/README.md](checkpoints/README.md)): the index is one of the month's files, so it is signed with the
traces. A month that has a checkpoint is never changed by the archive: a run of that month collected late is listed
`not_archived`, and a decision that arrives after the checkpoint is named in the index (`decision_not_written`), not
appended. Sign a month once its pull requests are decided.

Which CI runs are kept (A2.2): pushes to `main`, the last CI run of each merged pull request, and every nightly,
arm-gates, release and metal run; the CI runs of unmerged pull requests are not.

The traces committed by hand above stay where they are, never edited; the archive skips their runs. When the pull
request one of them opened is merged or closed, `archive.py decisions` archives that trace like a run's:
`archive/<YYYY-MM>/<trace id>/trace.jsonl`, a byte-for-byte copy of the committed file (`install` and `verify`
refuse one that differs), beside the `append.jsonl` holding the decision. So every decision sits beside its
trace in the archive, the checkpoint signs both, and `trace.py lineage` reads the committed file and the copy as
one trace (the same event ids). 0001 already holds its (reconstructed) merge and 0003 opened no pull request,
so neither gets one.

## Commit IDs from before the 2026-12-14 history rewrite

On 2026-12-14 main's history was rewritten for the ADR 0086 licence cleanup (old head `81c97094d`, new head
`740d47ff3`; the files at the head are byte-identical). A trace is a hash-chained record of what happened, so the
commit IDs inside the traces above are left as they were recorded. Those that were commits **on main** now have
new IDs:

| Recorded in a trace | Now on main | Commit |
|---|---|---|
| `c123b72816408f3d9fdd79e90de435cf93fb766f` | `b38d9eaade43d87165b5d09f50139a1dc56b9573` | factory(docs-fix): issue #2361 (0001) |
| `3a85ad02e73770014fada7a38afd28a596f242b1` | `324526404c5ad4d5df7539b34f3070a181ef9412` | merge of #2363 (0001) |
| `b1fd3d5aecff4b338e7f15f91f9558f7a290fc97` | `a84959f5297e59508485bc8d7d90e75bc1c5af84` | the run's head commit (0001, `run.claimed` `head_sha`) |
| `4df07400514503ccc58aec6fa35446b53634903c` | `e198f3bd5f958f14ef0d253e7e299a3bf857fbab` | the patch's base (0002, `patch.created`) |
| `004fbad143ebd847070ac844985fa6fa958a1a64` | `01d107b8b52c00caf3acaf1ec3a789f8a3e87bb7` | the patch's base (0004, `patch.created`) |
| `7ed653b77f2d29dfeab9e5321b7f795e0eaf52b7` | `3e03167d41f566e3070fc2089682b6edd1bc2597` | the patch's base (0005, `patch.created`) |

The other commit IDs in the traces were never on main and are unchanged: the factory branches' heads
(`b091361b…`, `7201c45a…`, `d78be892…`, `17ddf4b6…`) stay reachable as the head of their pull request
(#2405, #2428, #2437, #2464), and the heal trace's `87d92876…` is the head of the pull request whose CI run it
answered.

`trace.py lineage` reads this table (its rows `| \`old\` | \`new\` | ...`, `trace.rewritten_ids`): a recorded id found
here is still shown as recorded, with a note naming its id on main now (ADR 0085 A3.2). A future rewrite adds its
rows to this table in the same form.

0001 was not emitted by the run: the workflow had no emitter yet (that is step T1). What GitHub shows (the
claim, the pull request, the record comment, the merge) is recorded with the status it had. Every hop that
happened inside a job but that GitHub cannot show (`context.assembled`, `model.request`, `model.result`,
`patch.created`, `scope.checked`, `guard.checked`, `gate.ran`, `review.ended`, `budget.checked`) has
`op.status: not_recorded` (D8). Its time is the enclosing job's start (`attrs.time_basis`), never a guessed
time, and its `attrs` quote what the job step, the PR body or the record comment reported. The digests in it are
real: the pull request's diff, the `factory-patch` artifact as GitHub reports it, the PR body, the record comment,
and the type file and prompt template at the run's commit. The cost is `free_unmetered` (a free model through
the gateway), not a measured 0 (D5).

To view one as a page that shows and replays the run: `python3 -I tools/factory/view.py render <file> -o /tmp/run.html`
(rendered pages are not committed here).

## Checking a trace

    python3 -I tools/factory/trace.py validate docs/factory/traces/0001-issue-2361.jsonl
    python3 -I tools/factory/trace.py head docs/factory/traces/0001-issue-2361.jsonl
    python3 -I tools/factory/trace.py schema1 docs/factory/traces/0001-issue-2361.jsonl

`validate` checks every field and closed list of the envelope, one trace id per file, that every parent span
exists, per-producer `seq` and the hash chain, duplicates, lineage, provider audit fields, cost honesty and the
metal-substrate rule. `--expect-producers claim,agent,…` also flags a trace that lacks a producer's events as
incomplete.
