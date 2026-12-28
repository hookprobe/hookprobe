<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0085 — Factory trace contract: one trace per run, a versioned event envelope, artifact digests and real run limits

**Status:** ✅ **Accepted by the operator 2026-12-15, as the v1 factory execution-trace contract** (proposed
2026-12-13; the operator set the direction that day, "take this direction", after two external reviews of the
factory). Accepted on live evidence: traces 0002–0008 in `docs/factory/traces/` (T1, T2, T4 live; T3's trigger and
record path live, its model path not yet). **What acceptance does not claim:** that engineering outside factory and
heal runs is traced (sessions, ordinary CI, QEMU, metal and releases are not; gap A1), or that evidence outlives
90 days or is signed. Open 1 and 2 below stay open (gaps A3, A4 in `docs/factory/gaps-and-build-plan-2026-12.md`). It extends
[ADR 0084](0084-software-factory-and-lessons.md) (software factory), [ADR 0063](0063-autonomous-cicd-gate-spine-and-heal-loop.md)
(gate spine and heal loop) and [ADR 0013](0013-cortex-evolution-apis.md) (lifecycle bus). It replaces none of them.

## Context

The factory ran live for the first time on 2026-12-13: issue #2361 → workflow run 49135686598 → draft PR #2363,
merged by the operator. It can say what landed on `main`. It cannot say, from its own records, which inputs
produced which output, what was sent to which model provider, which checks ran against which patch, or where a
unit of work is while it runs. Two external reviews (2026-12-13) reached the same conclusion; this ADR takes the
direction they share and checks their claims against the repository.

**What the reviews got right, checked:**

- **No joining key.** Run 49135686598 is known by an issue number, a workflow run id, a branch name
  (`factory/docs-fix-2361-49135686598-1`), commit SHAs and a PR number. Nothing names them as one unit. Joining
  them today is string matching on branch names and timestamps.
- **Three event producers, one thin format.** `.claude/hooks/cortex_emit.py` (dev sessions),
  `tools/ci/cortex/ci_to_cortex.py` (gate results in `ci.yml` and `nightly.yml`) and `tools/factory/lessons.py
  events` all write schema-1 events: `schema, kind, session, ts, summary, detail`. None carries an event id,
  a parent, an input or output, or an actor beyond a session string. Factory and heal runs write their own
  records (issue comments, `meta.json`, job outputs, `state.json`) in a fourth and fifth shape.
- **Artifacts have no identity.** The prompt, the patch, the agent notes, the review text and the gate results
  exist only inside a run, under file names. Nothing records their digests or which one was derived from which.
- **No turn or tool-call limit is applied.** Jobs have wall-clock limits (the factory agent job: 45 minutes),
  but no run passes a turn limit, so a stuck run can spend a free model's whole daily request allowance. (The
  CLI does have one; see D6.)
- **Cost hides uncertainty.** A gateway run is recorded as `0.0000`. That is "free model, unmetered", not a
  measurement of zero.

**What the reviews got wrong, checked:**

- **The graph store they would extend does not exist.** ADR 0011 D1 and ADR 0013 put the lifecycle graph in
  `crates/hookprobe-evidence` (SQLite at the edge, ClickHouse and NATS JetStream in the cloud). That crate was
  removed with the Linux tier on 2026-11-20 (commit 9626330b7, AB-21; 5fe287721 before the 2026-12-14 history rewrite). Where traces live is therefore a decision
  in this ADR (D7), not an extension of existing code.
- **Numbering.** The reviews proposed ADRs 0087–0089. The next free number is 0085; one ADR is enough until a
  trace exists (D10).

## Decision

### D1 · One trace per run, derived, not passed
Every factory or heal run has one `trace_id`, derived by every job independently from facts GitHub gives each
job, so no job depends on another to learn it:

    trace_id = "trc_" + sha256("github:" + repository + ":" + workflow_run_id)[:32]

A run attempt (`GITHUB_RUN_ATTEMPT`) is a span under the trace, not a new trace. Its id is derived too, so every
job can name it as a parent unaided: `"spn_" + sha256(trace_id + ":attempt:" + n)[:16]`; it is the only span
with a null `parent_span_id`. Each job is a span under the attempt; work inside a job (a model call, a guard
check, a gate) is a child span of the job. Other `span_id`s are random; `parent_span_id` names the enclosing span. Issue, PR, branch, commit SHAs, failure signature and merge commit are **attributes** of the
trace, recorded when they become known, not part of its identity. `correlation_id` is the work item:
`issue:<n>` for a factory run, `signature:<s>` for a heal run.

### D2 · A versioned event envelope: `hookprobe.factory.event/1`
One JSON object per line. Required fields:

| Field | Meaning |
|---|---|
| `schema` | `"hookprobe.factory.event/1"` |
| `event_id` | random, unique (`evt_` + 26 hex) |
| `producer` | the file or job that wrote the event (`claim`, `agent`, …, `reconstruct`); `seq` and `prev` are counted per producer, so a merged trace can still be checked |
| `seq` | 1, 2, 3 … per producer, no gaps; with `occurred_at` it orders events that arrive out of order |
| `trace` | `{trace_id, span_id, parent_span_id}` |
| `run` | `{kind: factory\|heal, type, attempt, correlation_id}` |
| `actor` | `{kind: job\|agent\|reviewer\|guard\|gate\|person\|bot, id, model?, credential_scope?}` |
| `time` | `{occurred_at, recorded_at}`, UTC, RFC 3339 |
| `op` | `{name, status: started\|ok\|failed\|blocked\|skipped\|unknown\|not_recorded}` |
| `inputs`, `outputs` | lists of `{digest, role}` (D3) |
| `causation_id` | the `event_id` that caused this one, when there is one |
| `prev` | digest of the previous line of the same producer file (D7) |

Optional: `evidence` (references: run URLs, gate result files), `attrs` (small, typed per event name).

Event names in v1 are a closed list, checked by the validator: `run.claimed`, `run.blocked`, `run.ended`,
`rerun.requested` (a heal run asked GitHub to re-run the failed jobs of the run it triaged),
`job.started` (opens a job's span, directly under the attempt span), `job.ended` (closes it: `ok`, `failed`,
`skipped` or `unknown`, with the job's outcome), `context.assembled` (prompt template digest, lessons injected by id, issue snapshot digest), `model.request`
(D4), `model.result` (usage, D5), `tool.invoked`, `tool.completed` (D6), `patch.created`, `scope.checked`,
`guard.checked` (each rule's verdict), `gate.ran` (gate, substrate, result), `review.ended`, `pr.opened`,
`human.merged`, `human.closed`, `budget.checked`, `lesson.proposed`, `trace.incomplete`. A new name is an
envelope change: it is added here and in the schema, in one reviewed PR. T1 added `job.started` and `job.ended`
(2026-12-14), so a job's span has its own events: a job that opened its span and never closed it makes the trace
incomplete, and a `job.ended` with no `job.started` is a continuity problem. T3 added `rerun.requested` (2026-12-14): the heal
loop's `rerun` job acts on another workflow run, and no other name says that (it judges no patch, so it is not
`gate.ran`; it starts nothing the trace can follow, so it is not `tool.invoked`). A trace from before T1 (the T0
reconstruction) represents the claim, propose and record jobs by `run.claimed`, `pr.opened` and `run.ended`, with
the job's times and conclusion in `attrs.job`.

**Compatibility.** Schema-1 consumers keep working: every v1 event has a schema-1 projection
(`kind: "factory"`, `summary: "<op.name> <op.status>"`, `detail: <the envelope as JSON>`), produced by the same
library. Schema 1 is not changed or retired by this ADR.

**Not captured.** No model tokens, no prompt or response text, no file contents in events: events carry
digests and references. Content lives in artifacts (D3).

### D3 · Artifacts are named by content, described by events
An artifact's identity is `sha256:<hex>` of its bytes. What made it, from what, is in the event that produced
it (`outputs`), not in the artifact. Identical bytes from two runs are one digest and two provenance records.
Artifacts in v1: the issue body snapshot, the rendered prompt, the injected lessons block, the patch, the agent
notes, the review text, the gate results file, the PR body. They are stored in the run's trace artifact (D7);
the repository is public and so are these.

### D4 · Every transfer to a model provider is an event
A `model.request` event records the provider, the endpoint host, the model id, the credential scope (`api_key`
or `gateway`) and the digests of the artifacts sent (prompt, lessons, issue snapshot). This answers "which
repository content went to which provider, for which task, with which model" from records, not memory. Files
the agent reads during the run reach the provider too; they are recorded as `tool.invoked` events (D6).

### D5 · Cost has a status, not just a number
`model.result` carries `usage` (tokens, requests) and a cost record with separate fields: `provider_reported`,
`client_estimated` (the CLI's `total_cost_usd`), `billed` (null until reconciled against an invoice) and a
`status`: `measured | estimated | free_unmetered | unreported`. A gateway run on a `:free` model is
`free_unmetered`, never `measured` at 0. The monthly cap (ADR 0084) keeps counting `unreported` runs at their
per-run cap; reconciliation against real billing is out of v1 because no billed run exists yet.

### D6 · A real per-run limit on turns and tool calls
The agent CLI has a turn limit: `--max-turns <n>` (print mode), documented in the CLI reference
(https://code.claude.com/docs/en/cli-reference.md) though absent from `claude --help`. It is present in the
version CI pins (2.1.319) and the local one (2.1.346), checked in both binaries on 2026-12-13. An earlier
factory note said no such limit exists; that was wrong and is corrected in T2.

- Each task type file gains `max_turns` (docs-fix: 25) and `max_tool_calls` (docs-fix: 60). The reviewer keeps
  one turn and no tools. The heal agent gets the same two fields in its configuration.
- **Turns:** passed as `--max-turns`. A run that reaches it ends with result subtype `error_max_turns`; the
  harness maps that to `blocked`, reason "turn limit", and keeps nothing.
- **Tool calls and observation:** the agent runs with `--output-format stream-json --verbose`
  (https://code.claude.com/docs/en/headless.md). The harness reads the stream line by line: each `tool_use`
  block becomes a `tool.invoked` event and each tool result a `tool.completed` event (D2), and the final
  `result` message still carries `num_turns`, `usage` and `total_cost_usd` for D5. When the tool-call count
  passes `max_tool_calls`, the harness stops the agent with SIGTERM, which the docs say records no result for the
  unfinished turn; the run ends `blocked`, reason "tool-call limit", and keeps nothing.
- The exit code for `error_max_turns` is not documented; the harness decides on the `result` subtype, never on
  the exit code alone. A local check of the real CLI (2.1.346) against a stand-in Messages API, with no model and
  no credentials (`tools/factory/tests/test_realcli.py`, opt-in), saw exit code 1, `num_turns` = limit + 1,
  `terminal_reason: "max_turns"`; and, when stopped for tool calls, exit 143 with no `result` line. The wall-clock job limits stay as the outer bound.

### D7 · Storage and integrity, v1
- Each job writes its events to `trace/<job>.jsonl` and uploads them; the `record` job merges them into
  `trace.jsonl`, validates it (schema, ordering, continuity, duplicates), and uploads it as the workflow
  artifact `factory-trace` (90 days, the maximum for a public repository).
- **Tamper evidence:** each producer file is hash-chained (`prev` = sha256 of the previous line). The `record`
  comment on the issue states the trace's head digest and whether the trace is complete. A rewritten trace no
  longer matches the digest in the comment.
- **Not signed.** No signing key for traces exists yet; signed checkpoints wait for a key decision (where the
  key is held, outside the repository, is the operator's call).
- **Long-term store: open** (see "Open"). v1 accepts the 90-day horizon; traces worth keeping longer (the
  first live run, incidents) are committed under `docs/factory/traces/` by a person, in a reviewed PR.

### D8 · Honest traces
- A reconstructed trace marks what was never captured as `op.status: not_recorded`; nothing is inferred and
  presented as observed.
- Emission never blocks or fails a run. If a producer cannot write, the run continues and the trace gets a
  `trace.incomplete` event; the record comment says "trace incomplete", never "complete".
- A view built on traces (D10) shows stale or unknown state as such, never as activity.

### D9 · Verification evidence says where it ran
`gate.ran` carries `substrate: host | qemu | metal`. For `metal` it also carries the device, board revision,
firmware and image digest. QEMU evidence is never reported as metal evidence (ADR 0084 lesson rules). No factory
or heal run reaches metal today; the field is reserved so it cannot be omitted later.

### D10 · Not in this ADR
- **The live view / animation.** Proposed in [ADR 0087](0087-factory-run-view.md) (2026-12-14): one self-contained page per trace, outside Mission Control. The original note follows.
  Mission Control is the product UI served by heqk on the device (ADR 0047), and
  ADR 0084 D10 keeps the in-product Cortex (Ring 2) out of the factory. Whether a factory view belongs in
  Mission Control or in a separate development page fed by trace artifacts is a decision for a later ADR, taken
  once T1 has produced real traces to show.
- **A graph store and query layer.** The ADR 0011 store was removed; a replacement is decided once traces exist
  and their queries are known.
- **Instrumenting interactive sessions.** `cortex_emit.py` keeps schema 1.

## Build order

Each step lands as its own PR, with tests and drill coverage, and is watched live once before the next relies on
it (ADR 0084 lesson 0003).

| Step | What | Done when |
|---|---|---|
| T0 ✅ | `tools/factory/trace.py` (envelope, ids, hash chain, schema-1 projection, validator) and `tools/factory/schema/factory-event-1.json`; `trace.py reconstruct --issue N` rebuilds a trace from GitHub's records | the #2361 → #2363 trace is reconstructed, validates, and marks every hop it cannot see as `not_recorded`; committed under `docs/factory/traces/` (it predates `job.started`/`job.ended`, see D2) |
| T1 ✅ seen live: run 49223246885 (issue #2404 → PR #2405, 2026-12-14), trace complete, 38 events, head in the comment matched (`docs/factory/traces/0002-issue-2404.jsonl`) | `factory.yml`: every job emits (`trace.py job-start`/`emit`/`job-end`, and `run.py --trace`); `record` merges, validates, uploads `factory-trace`, states the head digest | the drill asserts continuity, ordering and duplicate handling; one live run produces a complete trace |
| T2 ✅ seen live: run 49223246885 (issue #2404 → PR #2405, 2026-12-14), author limits 25 turns / 60 tool calls, used 6 / 5; not yet seen stopping a run | D6: `--max-turns` and the stream-read tool-call limit in `run.py` and `heal.py`; correct the "no turn limit" note in `gateway.py` and `docs/factory/README.md` | drill scenarios: an agent at the turn limit and one past the tool-call limit both end `blocked` with nothing kept |
| T3 🟡 built; seen live in part: autoheal run 49268757878 (2026-12-14, a cancelled `build-heqk` PR run: triage → `nothing` → record) published a valid trace (`docs/factory/traces/0003-heal-run-49268757878.jsonl`), proving the `workflow_run` trigger, the record checkout and the `heal-trace-*` merge. The model, gate and propose path waits for a real failure on main | `autoheal.yml` emits the same envelope (`--kind heal`: type `gate-heal`, correlated by `signature:<sig>`); every job keeps a span and uploads `heal-trace-<job>`; `record` runs whenever triage ran, merges, validates and publishes `heal-trace`, and states the head digest (`<!-- heal-trace sha256:… -->`) in the attempt comment when a model ran and in its job summary always; adds `rerun.requested` (D2) | `tools/ci/heal/trace_drill.py` (the workflow's own scripts, stand-ins for gh, the model and the gates): an honest fix ends proposed with a complete trace whose every check and pull request name the pushed patch's digest; a run routed to a person has triage and record only, complete; a lost job upload is incomplete. The first live heal run (ADR 0084 F0) produces a trace |
| T4 ✅ seen live 2026-12-14: run 49350690929 (issue #2436 → PR #2437) records `lessons_injected: ["0005"]`; the stored lessons block matches its digest and is among the digests `model.request` sent (`docs/factory/traces/0005-issue-2436.jsonl`) | Lesson provenance: `context.assembled` lists injected lessons; lessons cite trace ids as evidence | a run's trace shows which lessons it was given |
| T5 🟡 built 2026-12-14: `tools/factory/metrics.py report --month YYYY-MM [--fetch DIR]` (read-only gh and git); filed monthly as an issue by `factory-metrics.yml` since 2026-12-15 (November's, #2481, had no traced runs). The first report with traced runs, December's, is due 2027-01-01 | The ADR 0084 D9 metrics computed from traces, monthly, as text | first monthly report |

## Acceptance checks (validator and drill)

| Check | Pass |
|---|---|
| Continuity | every event in a run's trace has that run's `trace_id`; every `parent_span_id` exists |
| Ordering | events reorder correctly by `seq` per producer and `occurred_at` across producers |
| Duplicates | an event delivered twice is counted once (by `event_id`) |
| Lineage | every `patch.created` names its inputs; every `guard.checked`, `gate.ran` and `review.ended` names the patch digest it judged |
| Provider audit | every `model.request` has provider, host, model and the sent digests |
| Cost honesty | no event has cost `status: measured` without a provider or billed figure |
| Missing telemetry | a trace missing a job's events is flagged incomplete, not silently accepted |
| Tamper evidence | a changed or deleted line breaks the chain and the head digest |
| Substrate | a `gate.ran` with `substrate: metal` lacks no device field |

## Open (operator decisions)

1. **Long-term trace store** beyond 90 days (answered by Amendment A1.1 below, accepted 2026-12-15): an append-only branch written by the `record` job (adds a write
   path to one job), release assets, or committed by hand only (v1).
2. **Signed checkpoints:** needs a signing key held outside the repository; none exists yet (answered by
   Amendment A1.2 below, accepted 2026-12-15).
3. **Where the live view lives** (D10). Answered by [ADR 0087](0087-factory-run-view.md), accepted 2026-12-15.

## Amendment A1: durable, signed evidence (✅ Accepted by the operator 2026-12-15, #2500; answers Open 1 and 2)

Phase 2 of `docs/factory/gaps-and-build-plan-2026-12.md` (gaps A3, A4, O5). Accepted as written (decisions D3
and D4 of the plan); nothing below is built yet.

**A1.1 The store (Open 1, decision D3).** Recommended: a weekly workflow, `factory-archive.yml`, that lists the
week's completed factory and heal runs (read-only `actions: read`), downloads each `factory-trace`/`heal-trace`
artifact, validates it (`trace.py validate`, `verify`) and opens **one pull request** adding, per run,
`docs/factory/traces/archive/<YYYY-MM>/<trace id>/trace.jsonl` and its `files/` (every byte an event names by
digest), plus an index line. A person merges it, as any trace commit today.
- **Why a pull request, not a push by `record`:** `record` reads text an agent wrote; giving it `contents:
  write` would add a write path to the one job that handles the most untrusted input. The archive job writes
  only through a reviewed pull request, the same path as `propose`, and git history is the durable store.
- **Caps:** 2 MiB of `files/` per run, 50 MiB per pull request. A file over the cap is not archived; its event
  keeps the digest and the archive's index marks it `not_archived` (never silently dropped).
- **What it must refuse:** an invalid or incomplete trace is archived with its problem named, never repaired;
  a file whose bytes do not match its digest is not archived and is named.
- Rejected: release assets (mutable by anyone with release rights, outside review); an append-only branch pushed
  by a workflow (a new direct write path, and branch rules cannot express append-only).

**A1.2 Signed checkpoints (Open 2, decision D4).** Recommended: a monthly checkpoint file,
`docs/factory/traces/checkpoints/<YYYY-MM>.json`, written by a new `trace.py checkpoint` (every archived trace
id, its head digest and the sha256 of each archived file, in sorted order, and the digest of the previous
checkpoint, so checkpoints form a chain). The operator signs it **offline** with the project's hybrid scheme
(Ed25519 + SLH-DSA-SHA2-128s) and commits the two signatures beside it in a reviewed pull request.
- **A separate key and a separate signing context, never the boot key.** `os/build/heqk-sign` signs a payload's
  sha256 under the fixed context `HEQK-BOOT-v1`; a checkpoint signed with the boot key under that context would
  be a valid boot signature over 32 bytes an attacker can choose by shaping a trace. The checkpoint gets its own
  keypair (held by the operator, outside the repository and outside CI) and its own context,
  `HOOKPROBE-FACTORY-CHECKPOINT-v1`, as new `heqk-sign checkpoint-sign` / `checkpoint-verify` commands. Only the
  public keys are committed.
- **Verification:** `trace.py verify --checkpoint <file>` recomputes the checkpoint from the archive and calls
  `heqk-sign checkpoint-verify` (Python's standard library has neither Ed25519 nor SLH-DSA). A replaced trace,
  file, or checkpoint fails; a missing signature is reported as unsigned, not as valid.
- **What it proves and what it does not:** that the archive is what the operator saw and signed that month. It
  does not prove a trace was true when emitted (ADR 0085 D7's chain and the producers' own honesty still carry
  that), and nothing between the run and the monthly signature is signed.
- Rejected: a signing key in a GitHub secret (CI could then sign anything, including a forged archive); git tag
  signatures (no post-quantum option, and not the project's trust scheme).
- **Keys, rotation, revocation (implementation note, 2026-12-16).** The checkpoint names its key by id (sha256 of
  both public keys) inside the signed bytes, with the repository and each trace's path; public keys live under
  `docs/factory/traces/checkpoints/keys/<id>/` and are never removed, so a rotated key's checkpoints keep verifying;
  a revoked key (`keys/revoked.json`, from a month on) fails. Procedure: `docs/factory/README.md`.

**A1.3 The person's merge (gap O5).** The archive job appends `human.merged` / `human.closed` (who, when, the
merge commit) for a run whose pull request was decided, read from the pull request with a read-only call, actor
`person:<login>` and `"source": "github-pull-request"`. It is written once, when archived; a run archived before
its pull request is decided gets the event in a later week's archive (an `append` file beside the trace, so the
original stays byte-identical to its digest).

**Done when:** a run older than 90 days still renders with its files from the archive (ADR 0087 view); a
checkpoint verifies; and replacing one archived file makes `verify --checkpoint` fail.

## Amendment A2: one trace identity across engineering (✅ Accepted by the operator 2026-12-15, #2508)

Phase 3 of `docs/factory/gaps-and-build-plan-2026-12.md` (gap A1, with B3). Today only `factory.yml` and
`autoheal.yml` emit this envelope; ordinary CI, nightly, QEMU, metal, release and the operator's own sessions do
not, so one change cannot be followed from the session that wrote it to the release that shipped it. Accepted as
written, with D12 option (a) (decision D12 of the plan). Nothing below is built yet.

**A2.1 The join key.** Every trace gains a `subject` on `run.claimed`: the commit ids it is about (`commits`,
full sha) and, when there is one, the pull request number (`pr`). `correlation_id` keeps its meaning per run kind
(issue, signature) and gains `change:<pr>` for a pull request run and `commit:<sha>` for a push run. A change is
then the set of traces whose `subject` shares a commit or a pull request; no new identifier is minted for it, and
a squash merge is joined by the `(#N)` suffix of its subject (as `metrics.py after_merge` does). `trace_id` keeps
its derivation (`github:<repo>:<run id>`); a session uses `session:<random id>` (A2.4).

**A2.2 CI, nightly and QEMU (`ci.yml`, `nightly.yml`, `build-heqk.yml`, `arm-gates.yml`).** A new
`trace.py ci-emit` turns `out/ci/gate-results.json` into envelope events: `run.claimed` (kind `ci`, the workflow,
the subject), one `gate.ran` per gate with the substrate from `GATE_SUBSTRATE` (g2 and g3 are `qemu`), and
`run.ended`. It replaces `tools/ci/cortex/ci_to_cortex.py` (schema 1, whose consumer was removed; gap B3). Each run
publishes it as a `ci-trace` artifact. The archive (A1.1) keeps the traces of pushes to `main`, of release and
metal runs, and of the last CI run of each merged pull request; the CI traces of unmerged pull requests expire
after 90 days (volume: CI runs on every push to every pull request).

**A2.3 Metal and release (`metal.yml`, `release.yml`).** `metal.yml` emits `gate.ran` with `substrate: metal` and
the four device fields the schema already requires (`device`, `board_revision`, `firmware`, `image_digest`),
read from what the bench reports; a field the bench does not report makes the event `not_recorded` for it, never a
guess. `release.yml` emits `artifact.built` (each image and its sha256) and, from the operator's signing step,
`artifact.signed` (who signed, the public key ids, the signature digests): signing stays the operator's act (Red),
and the event records it, it does not perform it. Both are new names in the closed event list.

**A2.4 Sessions (decision D12).** Recommended: the session hook (`.claude/hooks/cortex_emit.py`, moved to the
envelope) records, per interactive or background Claude Code session on the operator's machines,
`session.started` / `session.ended` (a random session id, the start and end time, the repository) and
`session.changed` (the commit ids it created and the files they touch, the pull requests it opened). **Never the
conversation, prompts, tool output or file contents** (the repository is public: constraint 3 in section 3 of `docs/factory/gaps-and-build-plan-2026-12.md`).
The session trace stays on the machine (`.claude/cortex/`, git-ignored); what crosses into the public record is
only a line in the pull request body, `Session trace: session:<id> sha256:<head>`, so the archive can join the
pull request to a session without publishing the session. A collaborator's sessions on other machines are
included only if that collaborator turns the hook on. The hook is a protected path: an operator pull request.
Options for D12: (a) as above (recommended); (b) no sessions, CI onward only; (c) publish the session events
themselves in the archive (identity, times and files only).

**A2.5 The query.** `trace.py lineage --commit <sha> | --pr <n>` reads the archive and the hand-committed traces
and prints the chain for a change: session (if referenced) → factory or heal run (if any) → pull request → CI
gates (host, QEMU) → merge (`human.merged`) → nightly and metal runs on that commit → release artifacts and
signature. Each link is marked observed, reconstructed or missing (ADR 0085 D8); nothing is inferred to fill a gap.

**Done when:** one real change is followed by `trace.py lineage` from its pull request through CI, QEMU, the
merge and a metal run on that commit, with every link observed; and a session-written change shows its session
reference without any session content in the repository.

## Amendment A3: approvals bound to the patch, and evidence that outlives a history rewrite (✅ Accepted by the operator 2026-12-16, merged in #2564)

Two changes the operator's VAE v1 acceptance list (2026-12-16) asked to be recorded as decisions rather than left
in code and runbooks.

**A3.1 `human.approved`.** The closed event list gains `human.approved`: one per pull-request review whose state is
`APPROVED`, written by the archive's `decisions` step before the `human.merged` of that pull request. Actor
`person:<login>` (`bot:<login>` for a bot account), `occurred_at` the review's time, `attrs` `{pr, review_id,
commit}`, where `commit` is the commit the review was given on. `human.merged` then also states `head_commit`,
`approved_commit` (the newest approval's commit, or null) and `approved_matches_head` (true only when the approved
commit is the one merged; false when the pull request changed after approval; null when nobody approved). A
review list that cannot be read writes nothing for that pull request, so a missing approval never reads as
"merged without approval". An approval is a person's act on a patch; it is never a `decision.accepted` (ADR 0088
D2). Built in #2548 (VAE v1 M7); this amendment puts the name where D2 requires it.

**A3.2 Recorded evidence is immutable, including across history rewrites.** A trace, an archived `append.jsonl`,
an archive index and a signed checkpoint record what was observed at the time, with the commit ids that existed at
the time. A rewrite of the repository's history (as on 2026-12-14, ADR 0086) **never** authorises editing any of
them: their bytes and hash chains stay as written. Instead:
- the rewrite publishes a mapping from each recorded commit id that changed to its new id, beside the traces
  (`docs/factory/traces/README.md`, "Commit IDs from before the 2026-12-14 history rewrite", is the first);
- the rewritten history is the current source of truth for the code; the traces stay the source of truth for what
  happened;
- a tool that follows a recorded commit id (`trace.py lineage`, the archive, liveness) must report a recorded id
  that no longer exists as missing, never as invalid, and must never substitute a mapped id silently (a
  requirement on those tools; `trace.py lineage` meets it since 2026-12-17: it shows the recorded id and notes
  its id on main from the published mapping);
- whether to rewrite history at all stays an operator decision (Red), taken on its own merits; this amendment only
  fixes what a rewrite may not touch.

**Done when:** the operator merges this amendment (done 2026-12-16, #2564). The test that reads the closed list
(`tools/factory/tests/test_trace.py`) then reads `human.approved` from A3.1 instead of an "awaiting the ADR" list.

## Amendment A4: a single operator's binding, the person's merge of a verified head (🟡 Proposed 2026-12-16)

VAE v1 M7 asks that human governance be bound to the exact patch. A3.1 binds it through an `APPROVED` review, but
this repository has one operator: GitHub does not let the author of a pull request approve it, and none of the
last 30 merged pull requests has a review. With A3.1 alone M7 could never be seen here. The operator chose
(2026-12-16) to let the person's own act on the patch be the binding: **the merge of the exact head commit whose
required checks passed on that same commit.**

**A4.1 What is recorded.** For a merged pull request the archive's `decisions` step also reads, read-only (the
Actions API, within the archive job's existing `actions: read`), the runs of each required check's workflow on
exactly the merged head commit and their jobs. Today the required check is `ci.yml`'s final job `ci-ok` ("the ONE
required status check", its header). `human.merged` then also states:
- `head_checks`: `{check: conclusion}` for the required checks only, each the newest result on the merged head
  that completed no later than the merge (what the merge saw); `missing` when no run of it exists on that head
  (checks that passed on an earlier commit only do not count), `not_completed_before_merge` when it ran on the
  head but finished after the merge or never;
- `merged_head_verified`: true only when every required check concluded `success` on exactly the merged head
  before the merge; false otherwise; null (with `head_checks` null) when the head commit is not known.

Checks that cannot be read write nothing for that pull request, as an unreadable review list does under A3.1: a
later archive tries again, so a read failure never reads as "merged unverified". A merge archived before A4 states
neither attribute and stays as written (A3.2).

**A4.2 What it means.** The binding is a person's act (actor `person:<login>`; a bot's merge never binds) on a
named commit, checked by the gate spine on that commit. It is not a second pair of eyes: an approval by a second
person (A3.1, `approved_matches_head` true) remains the stronger form and is still recorded beside it. Liveness M7
is seen when an archived `human.merged` by a person states either comparison, true or false (a false is the
comparison working on a real merge); readiness `approval-binding` is current when the newest such merge is bound
by either form, and failed when it is not. `trace.py lineage` shows the merge binding in its `approval` link. An
approval or a merge is never a `decision.accepted` (ADR 0088 D2).

**Done when:** the operator merges this amendment.

## Consequences

- **+** Every run becomes explainable from its own records: inputs, outputs, checks, provider transfers, cost
  status, human decision.
- **+** A turn limit closes the "one stuck run spends the day" gap.
- **+** Metrics (ADR 0084 D9) and lesson evidence get a source that is not issue comments.
- **−** Every factory and heal job gains an emitter step; the drill grows; workflows are protected paths, so
  each step is a reviewed change.
- **−** Traces expire after 90 days until the store decision is made.

## Amendment A5: a repair pushed to an existing pull request (accepted 2026-12-28, with ADR 0084 A3)

**A5.1 `pr.updated`.** The closed event list gains `pr.updated`: the propose job of a heal pushed its repair to the branch
of a pull request that was already open. It carries the attributes of `pr.opened` and stands in its place: a heal of the
default branch still ends in `pr.opened`, and one run never records both. The `draft` attribute reads `not_recorded`,
because the pull request had that state before the run.
