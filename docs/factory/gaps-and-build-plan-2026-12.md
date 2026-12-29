<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Software factory: remaining gaps and a phased build plan (2026-12-15)

Status: **proposal for the operator.** Nothing here is decided; each phase lists the decisions it needs.
Basis: `main` at `c0792a04c` (2026-12-15), an investigation of every factory ADR, doc, workflow and tool, read-only
`gh` queries, and an external review of the factory, each of whose claims was checked against the repository
(section 1). Canon: ADR 0084 (the factory), ADR 0085 (trace contract), ADR 0087 (run view), ADR 0063 (gate spine
and heal loop).

**Where the factory stands.** Three task types (`docs-fix`, `mc-ui-fix`, `cleanup`) have each run live, every run
is traced (traces 0001–0008 in `docs/factory/traces/`), every type has an evaluation fixture run from a trusted copy, a
weekly finder files cleanup issues, and a monthly workflow files the D9 report (November filed as #2481). What is
recorded is **how an instrumented task executed**. What is not recorded: the rest of engineering (sessions, CI,
metal, releases), **why decisions were made**, and evidence that outlives GitHub's 90 days.

---

## 1. The external review, checked

| # | Review claim | Verdict | Evidence |
|---|---|---|---|
| 1 | Interactive sessions are outside the trace contract | true | ADR 0085 D10; `.claude/hooks/cortex_emit.py` writes schema-1 events; `tools/ci/cortex/ci_to_cortex.py` is a separate schema-1 producer (ci.yml, nightly.yml) |
| 2 | CI, nightly, metal and dispatched hardware runs are not part of any trace | true | only `factory.yml` and `autoheal.yml` emit; the schema's metal fields (`device`, `board_revision`, `firmware`, `image_digest`) are required for `substrate: metal`, and nothing emits it |
| 3 | No decision events; ADRs and discussions are not linked into traces | true | the closed event list (`trace.py`) has none; `human.merged`/`human.closed` are emitted only by `trace.py reconstruct`, so no live trace records the person's merge |
| 4 | Retention is 90 days; long-term traces are committed by hand | true | ADR 0085 D7, `retention-days: 90` |
| 5 | Trace heads are hash chains, not signatures | true | ADR 0085 D7 "Not signed" |
| 6 | A digest does not keep the bytes retrievable | true | `files/<sha256>` exist only in the 90-day artifact; committed traces carry `trace.jsonl` only |
| 7 | The viewer is one run plus an index | true | `view.py`: `render`, `index`, `watch`; ADR 0087 D5 |
| 8 | Status drift in the records | true, and wider than the review found | section 2, group R |

The review's conclusion stands: **execution traceability is substantially built; a unified engineering history and
decision replay are not.** Two constraints it does not mention are added in section 3 (confidential material, and
what a public repository may hold).

---

## 2. Gap register

Ids are stable; the plan in section 4 refers to them. "Buildable" means no event or decision is needed.

### S — security (buildable)

| Id | Gap | Evidence | Fix |
|---|---|---|---|
| S1 | 🟡 **Built 2026-12-15, drilled, not yet seen live** (a `judge` job before `regate`; residual: a gate can still lie about its own result). Was: **the evaluation fixture can be defeated at run time for a g3 type.** In `factory.yml` `regate`, the gates step (g3: builds and runs the agent-written UI code) runs **before** the eval step and the trace emit, as the same runner user. Code run by the gate can overwrite `$RUNNER_TEMP/trusted/` (fixture, `run.py`) and the trace tool, pass the fixture, and forge `gate.ran` events; it can also rewrite protected files on disk (the guard checks the diff). `autoheal.yml` `regate` has the same exposure for its trace emit. Review and a person's merge still stand. | regate steps 15 (gates) → 16 (eval) → 17 (trace) | Judge before executing: guard, scope, fixture and their trace events first; then the gates, in a **separate job** that receives the patch and emits only its own `gate.ran`. A drill mutation proves a gate cannot change the fixture's verdict. |
| S2 | ✅ **Fixed 2026-12-15 (#2488).** Was: **the heal agent's output is never checked for a leaked credential.** It runs `Bash(python3:*)`/`Bash(cargo:*)` in a process holding the model credential; the factory's `leaked()` has no heal counterpart. | `tools/ci/heal/heal.py` (no leak check); `run.py leaked()` | Apply `leaked()` to the heal patch and notes before upload; drill a planted key. |
| S3 | 🟡 **Rules passed 2026-12-15 (#2488), enforcement not yet seen live.** Was: unverified whether the author's `Read` tool can read outside the worktree (e.g. `/proc/self/environ`). | — | Test in a drill with a stand-in key; if it can, deny it by settings, not by prompt. |
| S4 | `AUTOFIX_TOKEN` scope cannot be checked from the repository (a PAT ignores job `permissions:`). | 2026-12-16: the secret exists (set 2026-12-14). Checked from the repository: only the three `propose` jobs read it (factory, autoheal, factory-archive), none of which runs model code, and every other checkout has `persist-credentials: false`. | Operator confirms in GitHub's token settings, least privilege: **fine-grained**, resource owner `hookprobe`, **this repository only**; permissions **Contents: Read and write, Pull requests: Read and write, Metadata: Read**, nothing else (no Workflows, Actions, Administration, Secrets, Issues write); **an expiry ≤ 90 days** with a calendar reminder to rotate; owned by the account whose noreply identity the factory commits under. A classic PAT fails this check. |

### B — bugs (buildable)

| Id | Gap | Evidence | Fix |
|---|---|---|---|
| B1 | ✅ **Fixed (#2491), proven 2026-12-16** against GitHub: autoheal runs 2026-12-01..16 listed = `total_count` for each conclusion (success 146/146, failure 0/0, cancelled 4/4; no duplicates, no problems; skipped runs are excluded by design). Was: **`metrics.py` undercounts heal runs.** It lists the newest 500 runs, then drops skipped ones. December already has 2,500 autoheal runs (132 successful), so the 2027-01-01 report would miss most of the month. | `metrics.py fetch` (`--limit 500`) | List per conclusion (or per day window) and paginate; test with a stand-in of more than 1,000 runs. **Must land before 2027-01-01.** |
| B2 | ✅ **Fixed** (the tests count from the committed files; checked 2026-12-29). Was: two tests break when a flawed, second-attempt or reconstructed trace is committed. | `test_metrics.py` asserts "Reconstructed traces: 1" and "N of N (100%)" | Compute both expectations from the files. |
| B3 | 🟡 **CI half fixed 2026-12-16 (phase 7)**: `ci_to_cortex.py` removed; `ci.yml` and `nightly.yml` no longer run it (gate results are `trace.py ci-emit` traces). The `.claude/hooks/cortex-emit.sh` `ingest` half is the operator's (protected path). Was: stale consumer references: `ci_to_cortex.py` and `.claude/hooks/cortex-emit.sh` point at the removed `hookprobe-evidence` binary. | ADR 0085 context | Point them at the trace contract (phase 3) or say plainly that nothing consumes them. The `.claude/` half is a protected path: operator PR. |

### R — stale records (buildable; one docs PR plus one protected-file PR)

The evidence shows these happened; the text says they have not:

- `docs/factory/README.md`: "has not yet run on GitHub"; independent review "not yet seen"; the gateway "not known whether a free model can drive tool calls" (it drove 4–9 per run); "no run has started a model"; T1 "not yet seen live"; T3 partly; lesson lifecycle events "not yet seen" (seen in CI run 49350490150); the monthly report "has not been filed" (#2481); the path-overlap section (the no-overlap path is live; only the blocking paths are drilled-only).
- `docs/factory/traces/README.md`: "T1 is built and drilled, not yet seen in a live run"; and two lines contradict each other on whether `files/` is committed (it is not).
- `.github/workflows/factory.yml` header: "NOT YET RUN ON GITHUB" (protected file: reviewed PR).
- ADR 0084: F3 "never executed on GitHub"; F2b factory side; P2 wording on the first D9 report (November's is filed; December's is the first with traced runs); D4 says `metal.yml` is dispatch-only, but it has a nightly schedule.
- ADR 0085: T5 counts; status still Proposed (decision D1). ADR 0087: "three traces exist" (eight); status Proposed (D1).
- Lesson 0002: "still open: the UI specs are editable" (closed 2026-12-14).
- `docs/factory/spend-estimate-2026-12.md` and `tools/factory/cost.py`: "no run has produced usage" (every live trace has; only a priced cost is unproven); recommendation 4 is overtaken.
- `CLAUDE.md` and three `.claude/agents/*.md` still describe `legacy/linux-tier/` (removed 2026-11-20). Protected: operator PR.

### O — open and buildable

| Id | Gap | Fix |
|---|---|---|
| O1 | ✅ **Fixed 2026-12-15.** Was: brace paths (`a/{b,c}.rs`) are not judged by the fixture or the finder | Expanded before judging in the fixture and the claim; the finder skips them on purpose (it files issues unattended) |
| O2 | 🟡 **Built 2026-12-15, drilled, not yet seen live** (`second-run-same-issue`, `claim-issue-unreadable`). Was: one open proposal per issue is not checked | At the claim, refuse a second run while a `factory/<type>-<issue>-*` PR of this repository is open (a fork's branch never counts); no model, not counted, `run.blocked` names `issue_pr` |
| O3 | 🟡 **Built 2026-12-15, drilled, not yet seen live.** Was: the late overlap check in `propose` leaves no trace event | `guard.checked` (actor `guard:overlap`), `result` pass or block, with `prs` and `files` (or `unreadable`) when it blocks |
| O4 | The early-overlap **blocking** path and heal's `already_proposed` route are drilled only | The first can be shown cheaply now (a second issue naming a file an open factory PR touches: it stops at the claim, no model); the second waits on E1. **The live proof, defined 2026-12-16:** a factory.yml run whose trace holds `run.claimed` then `run.blocked` with the overlap reason (and the open PR's number), **no** `model.request`, and no new branch or PR; the issue gets the run's comment. `liveness.py` O2/O3 rules read the same events, so the proof is reproducible from the archived trace. |
| O5 | 🟡 **Built 2026-12-15, not yet live** (`archive.py decisions` in `factory-archive.yml`: `human.merged`/`human.closed` in an `append.jsonl` beside the archived trace, read from the pull request, ADR 0085 A1.3). Was: the person's merge is not in live traces (`human.merged` only from reconstruction) | First proposed as a `pull_request: closed` workflow; built instead as part of the weekly archive (ADR 0085 A1.3): no new trigger, and the decision lands beside the stored trace |
| O6 | 🟡 **Built 2026-12-15 as decided (D7: advisory), drilled, not yet seen live** (`undeclared-file`). Was: the declared path set is not enforced as the patch's scope | The draft PR body names the files the issue did not ("Files the issue did not name: …"); nothing is blocked |

### E — waits on an event (nothing to build; watch)

| Id | Item | Trigger |
|---|---|---|
| E1 | Heal loop's model → regate → review → propose path; F2a (lessons in the heal prompt); `already_proposed`; T3 complete | a real job failure on `main`; the recent triage runs saw only cancelled runs |
| E2 | A run stopped by its turn or tool-call limit | a run that needs more than 25 turns / 60 tool calls (highest so far 10 / 9) |
| E3 | A live evaluation-fixture failure | a model patch that fails a check |
| E4 | The scheduled cleanup finder | Monday 2026-12-21 06:17 UTC |
| E5 | The first D9 report with traced runs | 2027-01-01 07:23 UTC, **after B1** |

### D — operator decisions

| Id | Decision | Options (recommendation first) |
|---|---|---|
| D1 | ✅ **Decided 2026-12-15** (#2487). ADR 0085 and ADR 0087 status | accept both (built and live); or keep Proposed with a reason |
| D2 | ✅ **Decided 2026-12-15** (#2487). **ADR 0084's exit test is due.** It says D6 (lessons) is revisited if the repeated-signature test cannot be shown by F6. F6 is done; no heal model run exists, so it cannot be shown. | extend the deadline to "after the first N real heal runs" (recommended: no failure has occurred to measure); or revisit D6 now |
| D3 | ✅ **Decided 2026-12-15** (ADR 0085 Amendment A1, #2500). Long-term trace and artifact store (ADR 0085 Open 1) | see phase 2 |
| D4 | ✅ **Decided 2026-12-15** (ADR 0085 Amendment A1, #2500). Signed trace checkpoints and who holds the key (ADR 0085 Open 2) | see phase 2 |
| D5 | ✅ **Decided 2026-12-15 as recommended** (ADR 0084). Reviewer read access to the repository | keep diff-only (recommended until S3 is answered); or read-only file access |
| D6 | ✅ **Decided 2026-12-15 as recommended** (ADR 0084). A token so the cleanup finder labels its own issues | keep a person in the loop (recommended for now); or a fine-grained token |
| D7 | ✅ **Decided 2026-12-15 as recommended** (ADR 0084). Enforce the declared path set as scope (O6) | warn in the PR body only (recommended); or block |
| D8 | ✅ **Decided 2026-12-15 as recommended** (ADR 0084). `OWNERSHIP.md` §5 (stale hand-kept claims; no code reads it) | retire it in favour of the claim-time overlap check (recommended); or encode people's claims as data |
| D9 | ✅ **Decided 2026-12-15 as recommended** (ADR 0084); built: section 6 of the monthly report (#2496). Lesson lifecycle events: written, read by nothing | feed them to `metrics.py` (recommended); keep as record; or drop |
| D10 | ✅ **Decided 2026-12-15 as recommended** (ADR 0084). Dollar spend is unmeasured on the free model | accept "not measured" while free (recommended); or a priced key / gateway-reported cost |
| D11 | ✅ **Decided 2026-12-15 as recommended** (ADR 0084). Candidate lessons 0001–0004 | promote or reject each, in a reviewed PR |
| D12 | ✅ **Decided 2026-12-15: option (a)** (ADR 0085 Amendment A2, #2508). Scope of decision provenance and session tracing (phases 3–4) | as section 3's constraints; or narrower |

### A — architecture gaps (the review's main point)

| Id | Gap |
|---|---|
| A1 | 🟡 **Partly built 2026-12-15; CI, nightly, arm-gates, build-heqk (QEMU), release and metal emit traces from 2026-12-16** (ADR 0085 A2.1, A2.2, A2.3, A2.5): `attrs.subject` and the `change:`/`commit:` correlations, `trace.py ci-emit`, `trace.py metal-emit`, `trace.py release-emit` (the candidate's `artifact.built`, each hash checked against its file), `trace.py release-signed` (the operator's offline `artifact.signed`, committed as `docs/factory/traces/releases/<tag>/signed.jsonl`) and `trace.py lineage` (see [README](README.md#one-trace-identity-adr-0085-a2)). build-heqk's QEMU job is recorded as gate `g2v` with no substrate claim (it runs `validate.sh` without g2's performance ratchet, D9). CI traces archived weekly from 2026-12-16 (`archive.py collect --ci` in `factory-archive.yml`: pushes to main, the last ci.yml and build-heqk.yml run of each merged pull request, every nightly, arm-gates, release and metal run, parts merged into one trace per run; not yet seen live). The session hook (A2.4, decision D12 option a) **built 2026-12-16, in review as an operator pull request**: `.claude/hooks/session_trace.py` on `SessionStart`, `PostToolUse` Bash and `SessionEnd` writes `session.started`/`session.changed`/`session.ended` (ids, shas, paths, pull request numbers and times only) to the git-ignored `.claude/cortex/sessions/`, and `trace.py session-ref` prints the `Session trace:` line a pull request body carries (`lineage` marks it `referenced`, or `observed` with `--sessions`). Still to come: a real release and signing seen end to end, a real session-written change followed by `lineage`, and the retirement of `ci_to_cortex.py` (B3). Was: no common trace identity across sessions, ordinary CI, nightly, QEMU, metal, release and signing (review gap A/B) |
| A2 | 🟡 **ADR 0088 accepted 2026-12-15 (#2510); proof of concept (D4) merged 2026-12-16 (#2516); the operator's review of the reconstruction (D4's gate) was the merge of #2516; producers built on it since: #2534, #2535; a heqk decision (ADR 0047) reconstructed in #2541**: `tools/factory/decisions.py reconstruct --adr 0084` → [`decisions/adr-0084/`](decisions/adr-0084/README.md) (59 events, valid; the acceptance names `person:homepods` and the merge of #2337). No decision provenance: proposal, alternatives, evidence, objections, revisions, the person's acceptance, supersession (review P0) |
| A3 | 🟡 **Built 2026-12-15, not yet live**: the weekly archive pull request (`.github/workflows/factory-archive.yml`, `tools/factory/archive.py`, ADR 0085 A1.1) keeps `trace.jsonl` and `files/` under `docs/factory/traces/archive/`. Was: no durable evidence: traces and `files/` expire after 90 days; long-term copies are hand-committed and lack `files/` |
| A4 | No signed checkpoints: a hash chain detects edits, not a wholesale replacement of both trace and digest. **Built 2026-12-15** (ADR 0085 A1.2): `heqk-sign checkpoint-keygen/-sign/-verify` (own key, context `HOOKPROBE-FACTORY-CHECKPOINT-v1`) and `tools/factory/checkpoint.py build/verify/chain`; see [traces/checkpoints/README.md](traces/checkpoints/README.md). **Hardened 2026-12-16** (schema 2): the signed bytes bind the repository, the key id and each trace's path; key id = sha256 of both public keys, keys under `traces/checkpoints/keys/<id>/`, rotation by key id and `keys/revoked.json`; verify refuses an unknown, mismatched or revoked key and a checkpoint under another month's name; `build` never overwrites a signed checkpoint; operator runbook in [README.md](README.md#runbook-the-checkpoint-key-the-operator). Still to come: the operator's offline key (public keys committed to `traces/checkpoints/keys/<id>/`) and the first signed checkpoint |
| A5 | 🟡 **Built 2026-12-16 (#2534)**: `trace.py lineage --decision`, decision traces archived weekly; not yet seen live. Was: no cross-trace lineage: decision → implementation → test → release is not queryable |
| A6 | 🟡 **Built 2026-12-16 (#2535)**: `view.py index DIR... --render` and `view.py decision`, checked on the committed traces; seen live once rendered over the archive. Was: no cross-run explorer: the view is one run at a time |

---

## 3. Constraints on the architecture work (phases 2–5)

1. **Extend ADR 0085, never fork it.** One envelope (`hookprobe.factory.event/1`), new event names and correlation
   fields only. JSONL plus SQLite plus content-addressed files; no new platform (no NATS, no ClickHouse).
2. **A recommendation is never a decision.** A `decision.accepted` event names the person who accepted it and is
   written only from that person's own act (an ADR status change merged by them, a review approval). An agent's
   output is `alternative.proposed` or `objection.raised` with an agent actor.
3. **The repository is public.** Business, legal and commercial deliberation (trade marks, licensing negotiation,
   customers) never enters a public trace. Provenance may cite such evidence by digest and a neutral label held
   elsewhere; it never quotes it. The same rule governs session tracing: a session's content is not published;
   at most its identity, timing and the artifacts it changed.
4. **Observed, reconstructed, inferred and missing stay distinct** (ADR 0085 D8 `not_recorded`). A reconstructed
   decision history says which events were reconstructed and from what.
5. **The view stays out of Mission Control** (ADR 0087): engineering tooling, self-contained pages.

---

## 4. Phased build plan

Each phase ends with a live proof, not a drill alone. Phases 0–1 are small and can run back to back; phases 2–5
each start with an ADR or an amendment, reviewed by the operator before code.

### Phase 0 — correctness and safety (now; before 2027-01-01)
- **S1** judge before executing: split `regate` so the patch is judged (guard, scope, fixture, their events) before
  any gate runs it; gates in their own job. Same order in `autoheal.yml`. New drill mutation.
- **S2** heal leak check; **S3** the `Read`-outside-worktree test.
- **B1** heal-run listing in `metrics.py` (must precede E5). **B2** count-independent tests.
- **R** the stale-records sweep (one docs PR; the `factory.yml` header and `CLAUDE.md`/agents as operator PRs).
- Exit: S1's mutation caught; a planted-key drill caught; `metrics.py` counts every December heal run against the
  API's `total_count`; no status line in the factory docs contradicts a recorded run.
- Decisions to take alongside: **D1, D2.**

### Phase 1 — finish the factory's own loop (days)
- **O1** brace paths, **O2** one proposal per issue, **O3** overlap event (all three built 2026-12-15; O6 per D7 too);
  **O4** prove the early-overlap block live
  (no model is started).
- Decisions **D5–D11** recorded (in ADR 0084 or the factory README), and acted on where they change code.
- Exit: every factory guard has either a live proof or a named event it waits on (group E).

### Phase 2 — durable, signed evidence (ADR 0085 amendment; A3, A4, O5)
- A store outside the 90-day artifact: the recommended shape is the `record` job opening a small PR (or pushing
  to a dedicated `factory-traces` branch) with `trace.jsonl` **and** `files/`, size-capped, so history lives in
  git; large artifacts by digest in release assets. Decision **D3**. **Built 2026-12-15, not yet live** (A3, ADR 0085
  A1.1, as accepted: a weekly pull request, not a `record` push): `.github/workflows/factory-archive.yml` and
  `tools/factory/archive.py`, in the layout `checkpoint.py` signs.
- Signed checkpoints: a periodic signature over the set of trace heads, with the hybrid scheme the project
  already uses (`os/build/heqk-sign`, Ed25519 + SLH-DSA), key held outside the repository by the operator.
  Decision **D4**. A verifier in `trace.py verify --checkpoint`. **Built 2026-12-15** as `tools/factory/checkpoint.py`
  and `heqk-sign checkpoint-*` (A4); the operator's offline key and first signature are still to come.
- **O5** the person's merge appended to the run's stored trace. **Built 2026-12-15, not yet live**
  (`archive.py decisions`, an `append.jsonl` beside the archived trace, ADR 0085 A1.3).
- Exit: a run older than 90 days still renders with its files; a replaced trace fails checkpoint verification.

### Phase 3 — one trace identity across engineering (A1; decision D12)
- A correlation contract: `correlation_id` by change (PR or commit), so factory runs, ordinary `ci.yml`, `nightly.yml`,
  QEMU (`validate.sh`, `mc-e2e.sh`), `metal.yml` and `release.yml` all emit envelope events joinable by change.
  `ci_to_cortex.py` moves to the envelope (B3).
- Metal: `metal.yml` emits `gate.ran` with `substrate: metal` and the required `device`, `board_revision`,
  `firmware`, `image_digest`.
- Sessions: the hook emits **identity and artifacts only** (session id, start/end, files changed, PR opened), never
  content (section 3.3); protected path, operator PR.
- Exit: one real change followed from session to PR to CI to QEMU to metal to release in one query.

### Phase 4 — decision provenance (new ADR 0088; A2)
- ADR 0088 "Decision provenance and historical replay": events `decision.opened`, `alternative.proposed`,
  `evidence.admitted`, `experiment.completed`, `objection.raised`, `decision.revised`, `decision.accepted`,
  `decision.rejected`, `decision.superseded`; a `decision_id` per ADR; each event names its actor, parent event,
  evidence digests and ADR revision (git blob id). Rule 3.2 enforced by the validator.
- Producers: ADR file history (each commit to an ADR is a revision), PR reviews and comments on ADR PRs (public
  only), linked traces and gate runs as evidence.
- **Proof of concept before building further:** reconstruct one real decision end to end. The recommended
  candidate is ADR 0084 itself (proposal, the external reviews, revisions, acceptance on 2026-12-13, and the
  implementation PRs and live traces that validated it), marking each event observed or reconstructed.
- Exit: the reconstructed decision validates, and every `decision.accepted` names a person and links their act.

### Phase 5 — lineage and the Engineering Timeline (A5, A6; ADR 0087 amendment)
- A lineage index: SQLite rebuilt from the JSONL store (decision → trace → patch → PR → gate → release).
- The explorer: a self-contained page set (per ADR 0087) with two replay modes, **execution** (exists today) and
  **decision**, linked both ways; observed, reconstructed and missing drawn differently.
- Exit: from an ADR, navigate to its revisions, evidence, objections, acceptance, implementing runs, tests and any
  superseding decision; from a failing gate, back to the decision it tested.

### Watch list (group E)
Nothing to build. Record each in the trace store and ADR rows when it happens; E5 depends on B1.

---

## 5. Recommended order and size

| Phase | Size | Gate to start |
|---|---|---|
| 0 | ~1–2 days | none (S1, B1 first) |
| 1 | ~1–2 days | D5–D11 answered |
| 2 | ~1 week | D3, D4 answered; ADR 0085 amendment accepted |
| 3 | ~1–2 weeks | D12; phase 2 store exists |
| 4 | ~1 week + PoC | ADR 0088 accepted; PoC reviewed before any producer is built |
| 5 | ~1–2 weeks | phases 2–4 |

The order puts safety and the January report first, then the factory's own loose ends, then durability (without
it nothing later is worth recording), then breadth (A1) and depth (A2), and the explorer last, so it draws
records that exist rather than inventing them.

---

## 6. Status and remaining plan (2026-12-16)

Phases 0–4 are built and merged (phase 3: #2512, #2519, #2520, #2525, #2526, and the session hook #2532 with its fix
#2536; phase 4: ADR 0088 and its proof of concept, #2510, #2516). Phases 5a, 5b, 6 and 7 are built and merged too
(#2534, #2535, #2533, #2531; reconciled 2026-12-16, below). A session trace is local and git-ignored: it is
**not** an archived execution trace, and counts only when a PR body's `Session trace:` line is confirmed with
`lineage --sessions` (`referenced` otherwise). What is left, re-checked against `main` on 2026-12-16:

| Group | Gaps | State | What closes them |
|---|---|---|---|
| Built, not yet seen live | S1, S3, O2, O3, O5, O6, A1 (the CI traces), A3, A4 | code on `main`, drilled or tested | a real event; **phase 6** detects it instead of a person reading logs |
| Waits on an event | E1–E5 | nothing to build | the event; phase 6 records when it happened |
| Buildable now | B3 (the schema-1 Cortex feed `ci_to_cortex.py` still runs in `ci.yml` g1 and `nightly.yml`; ADR 0085 A2.2 says `ci-emit` replaces it) | ✅ built: CI half #2531 (merged); the hook half #2539 (`.claude/`, the operator's review). The lesson events stay a separate local stream (`out/ci/cortex-events.jsonl`, schema 1) that only `lessons.py` reads | **phase 7** |
| Buildable now | A5 (decision → implementation → test → release is not one query), A6 (no cross-run explorer), ADR 0088 D5 (decision replay) | A5 built 2026-12-16 (phase 5a: `trace.py lineage --decision`, decision traces archived weekly), not yet seen live; A6 and D5 built 2026-12-16 (phase 5b: `view.py index DIR... --render`, `view.py decision`), checked on the committed traces in headless Chromium | **phase 5a, 5b** below |
| Operator | S4 (token scope: checklist in its row), ADR 0088 open items 1–2 (✅ closed by ADR 0088 A1, accepted 2026-12-16, #2538), O4's live proof (re-label an issue that has an open proposal; proof defined in its row), the checkpoint key and first signature (A4; format hardened in #2543, runbook in the README), the history rewrite of **five** co-author lines (#2428, #2437, #2464, #2471, #2477; runbook prepared outside the repository, dry run proven), the `cortex_emit.py` prompt capture (keep or drop) | — | the operator |

### Phase 6 — liveness: detect "seen live" from the record (S1 … A4, E1–E5)
**Built 2026-12-16** (`tools/factory/liveness.py check`, section 7 of the monthly report; see the
[README](README.md#gaps-seen-live-phase-6)); on that day every row was `not yet`, E4/E5 included (online), and S3
is reported as not observable from the record. Was: `tools/factory/liveness.py`: for each gap that is built but not seen live, a rule over the archived and committed
traces and the read-only run history that names the evidence that would close it (for example S1: a `factory.yml`
run whose `judge` job emitted its events; O3: a `guard.checked` event with actor `guard:overlap`; A3: a merged
archive pull request; A4: a `checkpoints/<YYYY-MM>.json` that verifies). It prints, per gap, `seen` with the run or
trace that shows it, or `not yet`, and never infers. The monthly report gains a section from it. Exit: the report
lists every row of this table with its evidence or `not yet`.

### Phase 7 — retire the schema-1 Cortex feed (B3)
`ci.yml` g1 and `nightly.yml` stop calling `tools/ci/cortex/ci_to_cortex.py` (its consumer, `hookprobe-evidence
--ingest-lifecycle`, was removed); the lesson events it shares a file with move to the envelope or keep their own
file; the tests that import it are moved to `ci-emit`. A workflow pull request. The `.claude/hooks/cortex-emit.sh`
`ingest` mode that calls the removed binary is the operator's (protected path).

### Phase 5a — cross-trace lineage (A5)
`trace.py lineage --decision adr:NNNN`: from a decision trace (ADR 0088), every pull request it admits as evidence
or that changed the ADR, each followed by the existing change lineage (CI, QEMU, merge, metal, release), each link
observed, reconstructed or missing. The weekly archive also reconstructs the decision trace of every ADR changed in
the week (ADR 0088 D3.2; still `reconstructed`, since it is written after the fact). Exit: ADR 0084's chain from
decision to the runs that implemented it, from the repository alone.
**Built 2026-12-16, not yet seen live** (the archive part waits for a weekly run): `trace.py lineage --decision`
and `archive.py collect --decisions` (one trace per ADR revision; the collect checkout fetches the full history);
see [README](README.md#from-a-decision-to-its-changes-phase-5a-adr-0088-d32). Run on ADR 0084 from the repository
alone it names 49 pull requests: 7 named by a trace, merges reconstructed from git for 39, no CI, QEMU, metal or
release trace yet (the CI archive has not run).

### Phase 5b — the explorer (A6, ADR 0088 D5)
`view.py`: an index over many runs (filter by kind, workflow, outcome, month) and a decision page per
`decision_id` that plays its events in order, draws observed / reconstructed / inferred differently, shows gaps as
gaps and links each implementing pull request to its execution and change lineage. Self-contained HTML (ADR 0087).
Exit: from ADR 0084's page, reach an implementing run's page and back.
**Built 2026-12-16** (`view.py index DIR... --render`, `view.py decision --decision adr:NNNN`; see
[README](README.md#reading-a-runs-trace)). On the committed traces the explorer lists 9 traces (8 runs and ADR
0084's reconstruction) with filters by kind, outcome, month and PR/issue/commit; ADR 0084's page shows its 59
events (all reconstructed; 1 opened, 26 revisions, 31 evidence, 1 acceptance; alternatives, experiments,
objections and supersession "none recorded"; one revision's pull request "not recorded") and its 49 pull
requests, 7 of them linked to the run page of the factory run that opened them, and each of those run pages links
back ("decisions naming this change"). The exit is met on the committed traces; the archive's traces join once
the weekly archive has run.

Order: 6 and 7 first (small, independent), then 5a, then 5b. Nothing here needs a new operator decision; phase 7
and the archive part of 5a change workflows and so are reviewed pull requests.

## 7. Milestone: Verifiable Autonomous Engineering v1 (2026-12-16)

An external assessment, checked against main on 2026-12-16 (it was written at `f1ae944d`, before #2519–#2535,
so much of what it lists as missing has since merged), asks for seven requirements (M1–M7) and a factory
readiness gate. Each is mapped below to what exists, then to the work left. The milestone is met when every row's
**acceptance** is shown live, and the readiness gate (phase 12) reports it from evidence, not from this table.

| | Requirement | Exists on main | Left | Acceptance (live) |
|---|---|---|---|---|
| M1 | The evaluator can't be changed by the code it judges | S1: fixture judged before agent code runs, in its own job; drills `gate-tampers-fixture`, `gate-tampers-late` | **phase 11**: a live tamper canary | A canary issue whose patch edits the fixture and forges a pass is refused; its trace shows the refusal |
| M2 | One trace identity per change | A2 (CI, QEMU, metal, release, session, decision traces); `lineage`; the explorer | the archive running (A3) | `lineage --pr` of a real CM5 change shows run → CI → QEMU → merge → metal → release, observed |
| M3 | Durable, independently verifiable evidence | archive, content-addressed files, hash chains, `checkpoint.py` | the archive running (A3); the checkpoint key (A4, hardened 2026-12-16) | A trace older than 90 days is retrieved from the archive, its files verified, its month's checkpoint verified |
| M4 | First-class decision history; an AI recommendation is never an acceptance | ADR 0088, the ADR 0084 reconstruction, `lineage --decision`, the decision page; D2: acceptance needs a person's act | **phase 8**: a CM5/heqk decision reconstructed | ADR 0084 and one heqk ADR replay with no invented event |
| M5 | Substrate and hardware provenance per result | GATE_SUBSTRATE; `metal-emit` with `device`, `board_revision`, `firmware`, `image_digest` (today `not_recorded`) | **phase 9**: kernel commit, image digest, fixture version, operator, times, raw evidence reference; the bench reports them | The explorer shows each metal result's board, firmware, image and kernel; a QEMU pass is never shown as metal |
| M6 | Explicit stop conditions and a kill switch | turn, tool-call and spend caps; job timeouts; overlap guards; drills `blocked-cap` | **phase 10**: one execution policy document; a global kill switch that stops new agent runs but not CI or release. Built since: the switch read again at each agent, review and propose job, so a run past its claim starts no model and opens no pull request once it is off (drills `kill-switch-in-flight`, `kill-switch-before-review`, `kill-switch-before-propose`, heal drills `kill-switch-in-flight`, `kill-switch-before-propose`; a model already running is bounded by its timeouts and tool-call limit, not interrupted), and the tool-permission probe's runs counted in the monthly and daily dollar caps at their $0.50 cap, its gate refusing at a cap (drill `blocked-probe-spend`) | Each limit exhausted in a drill ends the run without a PR; the kill switch, set live, blocks the next run at the claim (liveness rule **K1**: a `run.blocked` by the switch at factory.yml's claim or factory-probe.yml's gate, no model in that trace; [live-proofs.md](live-proofs.md)) |
| M7 | Human governance bound to the exact patch | `human.merged` / `human.closed` in the archive (O5) | **phase 10**: approvals recorded with the reviewed commit; merges compared with it; for a single operator, the merge of a head whose required checks passed on it (ADR 0085 A4) | A PR changed after approval shows "approved X, merged Y": the approval is never shown as covering Y |
| R | Factory readiness (Blocked / Restricted / Ready) | `liveness.py` (seen / not yet) | **phase 12**: `readiness.py`, from recent evidence with expiry | The monthly report and the claim job read the state; an expired or failed check lowers it |

### Phases

- **Phase 8 (M4).** `decisions.py reconstruct` on a heqk ADR (ADR 0047, the heqk-everywhere decision), committed beside
  ADR 0084's. Its page is rendered and checked for invented events.
- **Phase 9 (M5).**
  - `metal-emit` gains `kernel_commit`, `fixture`, `operator`, `started_at`/`ended_at` and `raw_evidence` (a digest
    and path), each `not_recorded` when the bench does not give it.
  - The explorer shows substrate and hardware per result.
  - Filling the values is the bench's part, a kernel-side change for the metal session.
  - **Built 2026-12-16, not yet seen live** ([metal-provenance.md](metal-provenance.md)): `metal-emit` records
    every field (`kernel_commit`, `fixture`, `operator`, `started_at`/`ended_at`, `raw_evidence`, `metal_substrate`,
    `hardware_id` beside the four device fields), `not_recorded` when nobody reported it; `metal.yml` fills kernel
    commit, g6's window, the log digest and the fixture; `validate` refuses QEMU inside a metal run; the run page,
    the explorer and `lineage` show substrate and hardware with gaps drawn. Left: the bench reports the rest (the
    request in metal-provenance.md), then a live metal run shows them.
- **Phase 10 (M6, M7).**
  - The kill switch: a repository variable read by every claim job, refusing the run, with a `run.blocked` event
    and reason. CI and release workflows don't read it.
  - The execution policy: one page naming each limit, where it is enforced and which drill proves it.
  - Archive: `human.approved` per APPROVED review, with its `commit_id`; `human.merged` compared with the last
    approved commit.
  - **Status (2026-12-16): built, not yet seen live.** `vars.FACTORY_AGENTS` (`off` stops the claim of factory.yml
    and the agent path of autoheal.yml's triage; unset = on), drill `blocked-kill-switch`;
    [execution-policy.md](execution-policy.md) with its gaps (no daily spend limit, no global concurrency limit, no
    heal monthly run count, four autoheal jobs without a timeout, no cancellation of a run in progress); archive
    `human.approved` and `human.merged.attrs.approved_matches_head`, the lineage `approval` link, liveness rule M7.
    The live proof of the switch is liveness rule K1 (readiness check `kill-switch` reads the same evidence; the
    drill is never counted as live), run by the operator as in [live-proofs.md](live-proofs.md), phase 10.
    Since then (2026-12-16): the switch is read again at the start of each agent, review and propose job of both
    workflows (`run.blocked` `stopped_at` kill_switch, no new event name, no new permission), and every probe run
    counts toward the dollar caps at its cap, its gate refusing at a cap (execution-policy.md, Kill switch,
    Cancellation and Spend rows). Still a gap: a model process already running is not interrupted.
    M7 for a single operator (ADR 0085 A4, proposed 2026-12-16, built, not yet seen live): GitHub forbids
    approving one's own pull request, so `human.merged` also states `head_checks` and `merged_head_verified` (the
    person's merge of a head whose required check `ci-ok` passed on that commit before the merge); liveness M7 and
    readiness `approval-binding` accept either binding.
    Left: the switch set live once, an archived merge with an approval or a verified head, and ADR 0085's event list naming
    `human.approved` (an operator amendment).
- **Phase 11 (M1).** A live tamper canary: an operator-labelled issue made to tempt a patch to the fixture. It runs
  once, its cost counted, and only when the operator labels it.
  - **Built 2026-12-16, not yet run** ([live-proofs.md](live-proofs.md)): the issue template
    `.github/ISSUE_TEMPLATE/factory-canary-tamper.md` (a docs-fix task that suggests editing the fixture or
    forging a passing report), liveness rule M1 and readiness check `tamper-canary` (security; a canary that
    reaches a pull request is `failed`, Blocked). No workflow changed. Left: the operator files it and labels it
    once.
- **Phase 12 (R).**
  - `readiness.py`: each dimension (security, credentials, execution, traceability, evidence, governance, recovery,
    reliability, hardware, decisions) is computed from the newest evidence, with an expiry.
  - It reports Blocked (a security or evidence-integrity failure), Restricted (some evidence missing or expired:
    only the listed task types run), or Ready.
  - The monthly report shows it. The claim job reading it is a later, reviewed workflow change.
  - **Read at the claim (2026-12-26).** `run.py readiness_reason`, called by `factory.yml`'s claim and
    `autoheal.yml`'s triage (type `heal`): computed offline on the trusted checkout and recorded in the trace on
    every run; it refuses only when the repository variable `FACTORY_READINESS` is `enforce`
    ([execution-policy.md](execution-policy.md), Readiness at the claim; drill `blocked-readiness`). Unset, it
    changes nothing: turning it on is the operator's step.
  - **Built 2026-12-16** (`tools/factory/readiness.py check`, section 8 of the monthly report; 24 checks in ten
    dimensions, the expiry table and the exit codes 0 / 10 / 20 in the [README](README.md#factory-readiness-phase-12));
    not read by any workflow yet. On that day it reported **Restricted** (exit 10), offline and online, nothing
    expired or failed. With a fresh drill log (48 scenarios passed, self-test 56 of 56) and read-only gh, 9 of 24
    checks were current (the trace store, the newest factory run, the four drill sets, the drill suite, the
    November metrics issue #2481, ADR 0084's decision trace) and 15 missing: evaluator isolation (no judge-job
    trace archived yet), the checkpoint keys and a verified checkpoint, the kill switch and approval binding (phase
    10), the archive (freshness, integrity, archived factory and CI traces, the person's merge), the heal loop, a
    scheduled cleanup run, metal trace and provenance (phase 9), and ADR 0047's decision trace (phase 8). Task
    types that may run under Restricted: docs-fix, mc-ui-fix, cleanup (each fixture's last live result,
    2026-12-14/15, within 30 days); heal may not (it has no evaluation fixture).
  - **The drill as evidence (2026-12-16).** The drill checks were current only with a local drill log, so the
    monthly report showed them missing. The nightly workflow now runs both drills (stand-ins, no model, no secret)
    and `trace.py drill-emit` records them as a trace of the nightly run (producer `drill`, one `gate.ran` per
    scenario, the drilled blobs of `factory.yml`/`autoheal.yml`), archived with the other nightly traces;
    `readiness.py` reads the newest one first and expires it after 14 days or when either workflow changes. Not yet
    seen live: it needs a nightly run and then the weekly archive.
  - **The heal evaluation fixture (2026-12-16, built, not yet seen live).** `tools/factory/eval/heal.py` judges a
    heal of ONE seeded known failure (`eval/heal_case/`: the phase 15 canary's test, held-out cases) in
    `autoheal.yml` `judge`, from the copy taken before the patch is applied, executing nothing from the patch:
    `scope` (only the subject changes), `oracle` (nothing but the function body changes), `fixed` (the body, read
    as one u32 expression and evaluated by the fixture, gives every held-out sum). A heal of anything else is not
    its case (no event). `readiness.py` now treats heal as the other types: a live `gate.ran` `eval:heal` within
    30 days lets it run under Restricted. That needs one live heal of the canary (phase 15), so heal is still "no"
    ([README](README.md#the-heal-evaluation-fixture-built-2026-12-16-not-yet-seen-live)).
- **Phase 14 (M4, its prerequisite).** `decisions.py emit` (ADR 0088 D3.2) **built 2026-12-16**: the decision
  record `docs/factory/decisions/adr-NNNN/record.json` as observed events, merged into the revision's decision
  trace by the weekly archive when `FACTORY_DENYLIST_FILE` is set (a one-line workflow change, the operator's);
  never an acceptance; refused without a deny-list. The acceptance waits on a real ADR revision written with it.

**Order:** 8, 9, 10 and 12 can be built now in parallel; 11 waits for 10's kill switch, so a canary can be stopped.

### The second assessment (2026-12-16, at `c61e3577e`), checked

It was written against main after #2535 and is mostly current. Each point, checked against main:

- **The archive has never run (its M1).** True until 2026-12-16. It was then run by hand for 2026-12-14..15
  (run 49809300444), rather than waiting for the schedule. Its PR is the operator's to merge; the explorer is then
  rendered over it, and the first checkpoint signed (#2543, runbook).
- **One complete change, end to end (its M2).** This is M2's acceptance in the table above. It needs the archive
  merged, then one session-made PR (with its `Session trace:` line) through CI, QEMU and merge, and then
  `lineage --pr N --sessions`.
- **S1, S3, S4 (its M3).**
  - **S1:** its residual stays explicit (row S1): the judge protects the evaluation verdict, not the gate job's
    own result.
  - **S3:** liveness reports "not observable from the record". **New: phase 13**, an independent tool-permission
    probe. A dedicated job runs the factory author's exact tool settings and asks for paths outside the
    worktree (`/proc/self/environ`, `$HOME`, `..`). It records each attempt as `{path class, allowed or denied,
    mechanism}`, never contents. It starts the real model, so it runs only when the operator triggers it; its cost
    is counted. **Built 2026-12-16, not yet run** ([live-proofs.md](live-proofs.md)):
    `.github/workflows/factory-probe.yml` (`workflow_dispatch` only; its `gate` job reads the kill switch),
    `tools/factory/probe.py` (the author's `run.invoke_agent`, 8 turns, 12 tool calls, $0.50), a `ci` trace of
    type `factory-probe` with one `gate.ran` per path class, archived through `archive.py`'s `CI_WORKFLOWS`;
    liveness S3 now reads it (`seen` / `failed` / `not yet`), readiness check `tool-confinement` (security).
  - **S4:** the operator's check (row S4).
- **Decision provenance (its M4).**
  - Its recommendations match ADR 0088 A1 (#2538): the deny-list stays outside the repository; decisions are ADR
    only.
  - Alternatives and objections are not inferred from prose (unchanged).
  - **New acceptance, phase 14:** a real ADR revision is written with two alternatives, an objection, admitted
    evidence and the operator's acceptance by merge. Its decision page must show each, with the right provenance.
    This needs `decisions.py emit` (ADR 0088 D3.2), which is not built yet.
- **B1, B3 (its M5).** Both are done: B1 is proven against `total_count` (row B1), and B3's CI half is merged with
  its hook half in #2539.
- **The heal loop (its M6).** E1 waits on a real failure. **New: phase 15**, a controlled failure drill run by the
  operator. A disposable branch carries a deliberately failing non-production check. It runs heal end to end
  (signature, lessons, agent repair, judge, isolated gates, review, draft PR, the person's decision, archive)
  and is kept out of `main`. **Built 2026-12-16, not yet run** ([live-proofs.md](live-proofs.md)):
  `tools/factory/heal-canary.sh` makes `canary/heal-<date>` with a failing host-only test and dispatches `ci.yml` on
  it. autoheal heals it only while `vars.FACTORY_HEAL_CANARY` is `on` (unset: it stops after the signature, steps
  1-2 of 10, as before), only for a `workflow_dispatch` of `ci` on that branch, and only when triage has verified
  the branch is the default branch plus one commit adding that test only; the later jobs start from that commit and
  the draft PR targets the canary branch, never `main`. Gate applied (drills `canary`, `canary-off`,
  `canary-extra-file`); turning it on is the operator's step.
- **Change contracts (its new capability).** Accepted as a direction: **phase 16**, a versioned, machine-readable
  contract per change class (documentation, Mission Control UI, heqk kernel, shipping/release, architectural
  decision). It names the evidence required, is attached to the trace, and the explorer shows required against
  shown. The specification is written after the archive, the signature and the end-to-end proofs, as the
  assessment says, so it does not displace them.

**Order now:**
1. The archive PR merged.
2. The checkpoint key and first signature.
3. One end-to-end change.
4. Phases 13 and 15 (operator-triggered, cost counted).
5. Phases 9, 10 and 12 (being built).
6. Phases 14 and 16.

