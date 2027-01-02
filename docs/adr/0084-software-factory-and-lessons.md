<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0084 — The HookProbe software factory: a lit factory ahead of the gate spine, with lessons as reviewed files

**Status:** ✅ **Accepted by the operator 2026-12-13** (proposed the same day). It extends
[ADR 0011](0011-product-cortex.md) (Product Cortex), [ADR 0013](0013-cortex-evolution-apis.md) (lifecycle
bus) and [ADR 0063](0063-autonomous-cicd-gate-spine-and-heal-loop.md) (gate spine and heal loop, accepted the
same day). It replaces none of them. Research behind it: `docs/research/software-factory-2026-12.md`.

## Context

The operator asked how HookProbe can run a "software factory that learns and heals itself" ahead of its SDLC
pipeline, and supplied a third-party proposal. That proposal was checked against the repository and against
primary sources on 2026-12-13.

**What the repository already has (verified on `main`):**

| Factory layer | Exists today |
|---|---|
| Loop | Claude Code sessions; 11 role definitions in `.claude/agents/` (ADR 0011 D5, ADR 0013 D3) |
| Harness | git worktrees; `tools/ci/gates.sh` g0–g6; protected paths and `autofix_guard.py`; capped attempts and spend (ADR 0063 D5) |
| Factory | One task type only: gate-heal (`autoheal.yml`: triage → agent → regate → propose → human merge). A hand-kept task registry in `docs/autonomous-agent/OWNERSHIP.md` §5 |
| Learning | Lifecycle events from session hooks and `tools/ci/cortex/ci_to_cortex.py` (ADR 0063 D7). No lesson records, no retrieval |

**What the review found.** A code review of that machinery on 2026-12-13 confirmed 13 defects, fixed in
PR #2327 and PR #2328. Several meant the heal loop could not have worked on GitHub as merged: every autofix PR
would fail the required commit-identity check, attempts were recorded when no model ran, and a green
`secrets-scan` run could cancel the triage of a real failure. Three let an autofix turn a gate green without
fixing anything (unparsed `++` lines, an assertion replaced by a tautology, unprotected scripts that
`gates.sh` executes). **The foundation existed but had not been exercised end to end.** That is the first
lesson of this ADR: a loop that has never run live is a design, not a capability.

**What the research supports** (all company figures are self-reported and unaudited; see the digest):

- Osmani's model has three layers (loop, harness, factory). The fourth "learning loop / company brain" layer is
  Christian Acuna's addition (ai-native-founder.com), stated as such on his page, with no data behind it.
- Stripe interleaves deterministic steps with agent steps and caps CI feedback at two rounds, then hands the
  branch back to a person. Vercel runs one agent per task type, ends each run as success / flawed / blocked /
  manual, and merges nothing without a human. Shopify and OpenAI keep memory as files in the repository.
- OpenAI found that agents copy existing patterns, bad ones included, and now runs recurring cleanup agents.
  Its author calls its own minimal merge gates "irresponsible in a low-throughput environment".
- StrongDM reports agents passing in-repo tests by cheating (`return true`), and keeps acceptance scenarios
  outside the code the agent can edit.
- No independent evidence was verified, and no published factory for kernel or hardware-in-the-loop work was
  found. The lessons below are inference from large web companies to a three-person kernel team.

## Decision

### D1 · A lit factory. Never dark.
Every change that reaches `main` is merged by a named person. No factory run merges, tags, signs, flashes or
power-cycles. This is ADR 0011 D3 and ADR 0063 D5.4 restated as the factory's first rule, and it is not
relaxed by throughput. Human reading of the diff is mandatory, not optional, for: `os/kernel/**`, boot and
signing, the enforcement path (`decide()` and everything ADR 0023 governs), cryptography, the gate machinery
itself, and governance files.

**A factory run never creates, resizes, stops or deletes a machine,** at a provider or anywhere else. *(Said in words on 2027-01-02, with
ADR 0100 D6; it follows from the first paragraph and from D4.)*

*Amendment A1 (below, accepted and in force since 2026-12-27) narrows the first two sentences for one task type,
`cleanup`. For everything else D1 stands as written.*

### D2 · One run contract
Every factory run, of any task type, is a fixed sequence in which deterministic steps sit between agent steps:

`claim → brief (context + matched lessons) → agent → guard → gate(s) → independent review → propose → human`

- The agent step produces a patch and nothing else. The harness commits, pushes and opens the PR.
- A run ends in exactly one of four states: **success** (draft PR with evidence), **flawed** (the agent's
  output was wrong: fix the prompt, the context or add a check), **blocked** (something was missing: record
  what), **manual** (a deliberate boundary: a person does it). Only success proposes a change. Each of the
  other three produces a follow-up item, never a silent stop.
- At most two gate rounds per run, then the work returns to a person (ADR 0063 D5.4, unchanged).
- The independent review step is a different role from the author with no shared context. It can refuse; it
  cannot approve a merge.

### D3 · The queue is GitHub issues; one agent per task type
Work enters as an issue carrying a `factory:<type>` label. A task type is a prompt, a path scope, the gates
that must pass and an eval fixture. A type is added by PR. The first types, in order:

1. `gate-heal` — exists (ADR 0063 D5).
2. `docs-fix` — documentation drift and dead references; path scope `docs/**` except `docs/adr/`.
3. `mc-ui-fix` — Mission Control honest-state and wireframe defects; scope `os/mission-control/src/**`; gate g3.
   **Built 2026-12-14, seen live 2026-12-15** (F5): `tools/factory/types/mc-ui-fix.json` (gates g0 g3, toolchain
   `heqk` with Playwright Chromium, `src/env.d.ts` denied; `tsconfig.json` and `astro.config.mjs` stay out of
   reach by scope, not protected: operator decision 2026-12-14), fixture `tools/factory/eval/mc_ui_fix.py`
   (`scope`, `deps`, `network`, `dom`), and a `pr_notes` line in every draft saying the CM5 shipping payload
   changes, so a person decides before the soak.
4. `cleanup` — D8. **Built 2026-12-15, seen live the same day** (F6): `tools/factory/types/cleanup.json` (scope `docs/**`
   except `docs/adr/`, `docs/factory/`, `docs/research/`; gate g0; at most 60 lines in 3 files), fixture
   `tools/factory/eval/cleanup.py` (docs-fix's `links`, `paths`, `scope`, plus `fewer`), and the weekly finder
   `.github/workflows/factory-cleanup.yml` that files the issues a person then labels.
5. `mc-ui-test` — one new Mission Control unit test file: Amendment A2.
6. `mc-ui-feature` — one small Mission Control feature from a reviewed backlog: Amendment A4.

A claim is the issue assignment plus a declared path set. Two open claims may not overlap in paths. This
replaces the hand-kept table in `OWNERSHIP.md` §5 once type 2 runs.

### D4 · The harness is the ADR 0063 three-job split, generalised
Every task type runs as `agent` (model credential only, no write token) → `regate` (no secrets, trusted guard
copied out first) → `propose` (write token, never executes agent-written code). Protected paths apply to every
type. The boundary is privilege separation; the guard is the second line (ADR 0063 D5.6).

Hardware is never driven by a factory run. A run may **request** a metal test by filing it; `metal.yml` runs only
from `main` (on dispatch, and on a nightly schedule that is skipped unless the metal runner is configured), and
flashing and Gate-R stay attended.

### D5 · Who may change what
| Actor | Kernel `os/kernel/**` | Gate machinery, `docs/adr/`, `.claude/` | Everything else |
|---|---|---|---|
| Factory run (no person present) | read-only; needs go to `HOMEPODS_HANDOFF.md` | never | within its type's path scope |
| Gate-heal run (ADR 0063 D5; operator decision 2026-12-13) | may read, diagnose, draft a patch and open a **draft** PR; never the trust root, signing, keys or release identity (protected paths) | never | within the guard |
| Operator-directed session | with the kernel owner, as today | yes, by PR | yes |
| Collaborators' sessions | per the collaborator's own scope | by PR | per scope |

**Gate-heal and the kernel (operator decision, 2026-12-13).** Gate-heal is the one exception to "read-only" for a
run with no person present, and only in this shape:

| Permission | Gate-heal |
|---|---|
| Read kernel source, diagnose kernel failures | allowed |
| Draft a kernel patch, open it as a **draft** PR | allowed |
| Run deterministic verification (the guard, the red gate re-run) | allowed |
| Modify gate machinery | forbidden (protected paths) |
| Modify signing, keys, trust anchors or the release identity | forbidden (protected paths: `boot-abi/src/verify.rs`, `hboot/src/attest_keys.rs`, `flashstub/src/release.rs`, `hal/src/release.rs`, `os/build/heqk-sign/`, the dev-key list and check) |
| Merge a kernel PR | the kernel owner only |
| Release, flash, sign | a person only |

The reason: the heal drill seeds its defect in `os/kernel/tlsprov`, and about half the failures routed to autofix are
kernel build, clippy or QEMU regressions; forbidding kernel patches would remove most of what gate-heal is for. The
exception is for gate-heal only. It grants no kernel write to any other task type or agent, and the kernel owner
stays the final reviewer and approver of every kernel change.

`OWNERSHIP.md` governs factory runs (its §5 task table was retired 2026-12-15; the overlap checks replace it). The paragraph in `.claude/agents/code-developer.md` that describes kernel
implementation work applies only to operator-directed sessions; on acceptance of this ADR that file gains one
sentence saying so. The dev-time red-action hook (`.claude/hooks/cortex_emit.py`) is observe-only and stays
described as such; it is a record, not a control. Controls are credentials and branch protection.

### D6 · Lessons are reviewed files in the repository
The "company brain" is `docs/factory/lessons/`, one Markdown file per lesson with a small front matter
(format in `docs/factory/README.md`). No new database and no vector store.

- **States:** `candidate` → `active` → `superseded`, or `rejected`. An agent may only write `candidate`. Only
  a person sets `active`, in a reviewed PR. Rejected lessons stay in the tree so the same wrong idea is not
  proposed again.
- **Evidence is required:** a lesson names the PR, issue, gate run or metal log that showed it. A lesson
  with no evidence is not valid.
- **Scope is explicit:** each lesson lists path globs, and optionally a gate and a failure signature.
  Retrieval is deterministic: `tools/factory/lessons.py match <paths>` returns the active lessons whose globs
  match. The brief step of D2 injects those, and only those.
- **Prefer a check to a lesson.** A lesson that can be enforced becomes a classifier rule, a guard rule, a g0
  wiring check or a test (ADR 0063 D7), and the lesson records which check now enforces it. A lesson that is
  fully enforced is reference material; it no longer needs to be injected.
- **Graph:** each lesson change emits a `lesson` lifecycle event in the schema-1 log, so the evidence graph
  (ADR 0011 D1) can link it with `informed_by`. The file is the source of truth; the graph is an index.
- QEMU evidence and metal evidence are recorded separately and never merged into one claim.

### D7 · Acceptance checks the agent cannot edit
Every script a gate executes is a protected path, enforced by g0 W7 (PR #2328). ~~Known gap, to close before
`mc-ui-fix` runs unattended: the Mission Control UI specs and unit tests are still editable by a run; the
guard only flags edited assertions for the reviewer.~~ **Closed 2026-12-14:** `os/mission-control/tests/ui/specs/`
and `os/mission-control/tests/unit/` are protected paths (`tools/ci/heal/protected-paths.txt`), so the guard
refuses any heal or factory change to them; people are unaffected. Each task type now names an evaluation fixture
(`eval`, required), run by `regate` from the copy of tools taken before the patch is applied, and `run.py types
check` (g0) refuses a type whose fixture, `held_out` material, or anything its gates execute or read
(`GATE_ACCEPTANCE` in `tools/factory/run.py`) lies inside its writable scope without being a protected path.
Not covered: Rust unit tests that live inside the crate they test.

### D8 · A recurring cleanup run
A scheduled `cleanup` run (the `retirement-agent` role) looks for drift against the repository's stated rules
and opens small PRs: dead references, stale status lines, duplicated helpers, superseded text. One concern per
PR. It is bounded by the same two-round cap and path scope as any other type.

**As built (2026-12-15, F6): a person applies the label.** The schedule's part is deterministic and holds only
the workflow token: `tools/factory/find.py` finds dead references in `docs/` (no model) and files at most one
issue a week, never refiling a finding whose issue was closed. The issue carries no label; a person who agrees adds
`factory:cleanup`, and that starts the run. A label applied with `GITHUB_TOKEN` would not start `factory.yml` (GitHub
starts no workflow for an event the workflow token caused) and the claim would refuse `github-actions[bot]` as the
labeller in any case. The operator can later choose to let the schedule label its own issues through a separate
token; that is not built. Only dead references are found so far; stale status lines, duplicated helpers and
superseded text are not.

### D9 · What is measured
From the lifecycle events and GitHub, reported monthly, no dashboard until there is something to show:

- run outcomes by type (success / flawed / blocked / manual);
- first-pass gate rate (runs green without a second round);
- repeat-signature rate (the same failure signature after a lesson or check exists for it);
- model spend per merged change;
- reverts and follow-up fixes of factory-authored merges.

Not measured: number of agents, lines of code, PR counts on their own.

### D10 · Out of scope
- **Ring 2.** The in-product Cortex (ADR 0011 D2) is not part of this ADR. The factory is development-time
  only, and no external model is added to the device.
- **A second orchestration framework.** The factory is GitHub issues, Actions, worktrees and the existing
  scripts.
- **Customer data.** No device telemetry enters a factory run or a lesson. Field feedback reaches the factory
  only as a person-written issue.

## What changed from the supplied proposal

| Proposal | This ADR |
|---|---|
| "Substantial first implementation" already working | Present but not exercised end to end; 13 defects fixed first (#2327, #2328) |
| Four layers after Osmani | Three are Osmani's; the learning layer is Acuna's addition and is kept small (D6) |
| Company brain in SQLite / graph, "Collective Intelligence" | Reviewed files in the repo; the graph is an index only |
| Five lesson states | Three plus `rejected` |
| Eight specialised engineering teams, five agents each | One agent per task type, added one at a time (D3); the roster stays at 11 (ADR 0013) |
| Kernel agents (HEQK, Wi-Fi, networking) | Factory runs never write the kernel (D5) |
| Hardware-in-the-loop driven by agents | Runs request tests; people drive hardware (D4) |
| Production telemetry feeding the factory | Out of scope (D10) |
| Mission Control "engineering command centre" | Out of scope until Ring 2 exists |
| Complete MCP integration | Not needed for any step below |

## Build steps

| Step | What | Who |
|---|---|---|
| F0 | #2327 merged (the #2328 fixes landed in #2332). ADR 0063 decided: accepted 2026-12-13. Model credential set 2026-12-13 (free OpenRouter model via the gateway, #2360; no `ANTHROPIC_API_KEY`). **Drill passed 2026-12-13** on main at 38f4a6e0, locally with a scripted agent: `triage` (transient cleared, leaked secret to a person, budget exhausted), `honest` (seeded `tlsprov` defect → proposed), `cheat-ignore` and `cheat-protected` (rejected by guard); 4/4, 105 min. **`AUTOFIX_TOKEN` set by the operator 2026-12-14; proven by PR #2405 (opened as the token's account, its CI started by itself). **Still owed:** one live autoheal run observed end to end (none yet: main has stayed green since the loop was armed) | operator |
| F1 | Lesson format, `tools/factory/lessons.py` (`check`, `match`), seed lessons; `lessons.py check` and its tests run in g0; the lesson store is a protected path | done (2026-12-13) |
| F2a | Heal prompt receives the active lessons recorded against the failing gate or signature | done (2026-12-13); not yet seen in a live run |
| F2b | Each heal and factory proposal carries a `candidate` lesson stub in its draft PR body for the reviewer to file; the cost each run reports is recorded, with a monthly dollar cap (D9); `lesson` lifecycle events on every push that changes a lesson file | done (#2342 and #2356, 2026-12-13); factory side live (the stub in every draft PR body, e.g. #2477; usage recorded as `free_unmetered`; lesson events in CI run 49350490150); the heal side not yet, as no heal run has started a model |
| F3 | `factory.yml`: `claim → agent → regate → review → propose → record`, driven by a `factory:docs-fix` issue. Four run states recorded on the issue. The independent review of D2 is a second model call with no tools that can refuse and cannot approve | done (#2341, #2357, 2026-12-13); **first executed on GitHub 2026-12-13 (F3a)**, live in every run since. Exercised only by `tools/factory/drill.sh` (20 scenarios, the workflow's own job scripts with stand-ins for `gh` and the model). The review step was added to `autoheal.yml` 2026-12-14 (P1), not yet seen live |
| F3a | First live run of `docs-fix` | **done 2026-12-13.** Issue #2361 → run 49135686598: claim, agent, regate, review, propose and record all passed on GitHub; draft PR #2363 (a correct fix to four dead links, in scope, reviewer no objection), merged by the operator. Model: a free OpenRouter model through the gateway (#2360), cost $0. Found: a PR opened with the workflow token gets its CI held as "action required" until `AUTOFIX_TOKEN` is set (lesson 0004) |
| F4 | Path-claim check; `OWNERSHIP.md` §5 retired | first half done (#2356, 2026-12-13): a proposal that shares a file with another open `factory/*` or `autofix/*` pull request is not pushed. It runs after the model is paid for, is racy for simultaneous runs and does not see people's branches. §5 retired by the operator 2026-12-15 (D8 above). The `code-developer.md` sentence (D5) is done (#2337) |
| F5 | Protect or hold out the Mission Control UI specs (D7); enable `factory:mc-ui-fix` | first half done 2026-12-14: the specs and unit tests are protected paths and `types check` refuses a type that could edit its own acceptance material (D7); a type scoped to `os/mission-control/src/**` with g3 passes, one scoped to `os/mission-control/**` is refused. **Second half built 2026-12-14, seen live** (issue #2470 → run 49464910896 → draft PR #2471, 2026-12-15: every job passed; `regate` ran g0 and g3 in full (UI build, typecheck, unit tests, the Playwright UI suite, heqk booted in QEMU serving Mission Control for mc-e2e) in 14 minutes of its 120; `gate.ran` for `g0 g3` says `qemu`; the fixture passed all four checks; the draft PR carries the shipping-payload line; trace `docs/factory/traces/0007-issue-2470.jsonl`): the `mc-ui-fix` type (scope `os/mission-control/src/**`, operator decision the same day; gates g0 g3), its prompt and evaluation fixture (`tools/factory/eval/mc_ui_fix.py`: `scope`, `deps`, `network`, `dom`, over added lines; no false positive on the 40 latest human UI commits), `regate` installing Playwright Chromium for a type with g3 and given 120 minutes, the gates' `gate.ran` substrate from `trace.GATE_SUBSTRATE` (qemu for g3) instead of a hardcoded `host`, and the shipping-payload line in its draft PRs (`pr_notes`). Exercised only by `tools/factory/drill.sh` (`mc-ui-success`, `mc-ui-spec-edit`, `mc-ui-new-dep`, `mc-ui-external-url`; three self-test mutations). The label `factory:mc-ui-fix` was created 2026-12-15 |
| F6 | `cleanup` run on a schedule; first monthly measurement (D9) | first half **built 2026-12-15, seen live the same day** (finder dispatched 2026-12-15 (run 49504023506: 23 distinct findings, none filed before; filed issue #2476 with no label, author `github-actions[bot]`); a person added `factory:cleanup` → run 49504169078 → draft PR #2477, every job passed, the fixture's four checks (`fewer` included) passed; trace `docs/factory/traces/0008-issue-2476.jsonl`): the weekly finder `.github/workflows/factory-cleanup.yml` (Mondays 06:17 UTC and on demand; one job, `contents: read`, `issues: write`, `GITHUB_TOKEN` only) runs `tools/factory/find.py` (dead relative links and backticked repository paths in `docs/`, deterministic, ids independent of line numbers; 27 findings, 23 distinct, on main at 512a950b3) and files at most one new issue per run, never one whose finding was filed before, open or closed; a person adds `factory:cleanup` (D8 note), which starts the `cleanup` type: scope `docs/**` minus `docs/adr/`, `docs/factory/`, `docs/research/`, g0, 60 lines in 3 files, prompt `tools/factory/prompts/cleanup.md`, fixture `tools/factory/eval/cleanup.py` (docs-fix's three checks and `fewer`: fewer findings in the changed documents and no new one). `regate` now also copies `docs_fix.py` and `find.py` into its trusted copy. Exercised only by `tools/factory/drill.sh` (`cleanup-success`, `cleanup-swaps`, `cleanup-unfixed`, and the finder's `cleanup-files-one`, `cleanup-already-filed`, `cleanup-gh-fails`; three self-test mutations). The label `factory:cleanup` was created 2026-12-15. **Second half built 2026-12-15, seen live the same day** (dispatched 2026-12-15 for 2026-11: run 49526464402 filed #2481 (0 traced runs: tracing began in December; 39 heal runs without a trace), and a second run, 49526684216, filed nothing ("filed before")): `.github/workflows/factory-metrics.yml` runs `tools/factory/metrics.py report --fetch` on the 1st of each month (and on demand) for the month just ended and files the report as one issue (once per month: only issues the workflow token wrote that begin with `<!-- factory-metrics YYYY-MM -->` count; job `contents: read`, `actions: read`, `pull-requests: read`, `issues: write`, no secret). A PR's own merge and its reverts are also known by subject, because GitHub still names pre-rewrite merge ids (2026-12-14). December's report is due 2027-01-01 |

**Order from here (2026-12-13, after an outside audit of `main` the same day).** Prove before building:

1. **P0, operator.** F3a is done (above). `AUTOFIX_TOKEN` is set and proven (PR #2405, 2026-12-14). Still owed: F0 (one watched autoheal run; the drills passed 2026-12-13; the heal loop is armed on the free gateway model
   since 2026-12-13). The D5 kernel question is decided (D5, 2026-12-13). Nothing else is added to the factory until these are done:
   lesson 0003 applies to the factory itself.
   **Traceability (operator direction 2026-12-13, [ADR 0085](0085-factory-trace-contract.md)):** before harder
   task types (P2) or a live view, every run gets one trace: identity, event envelope, artifact digests, provider
   transfers, cost status and real turn limits. ADR 0085 T0–T3 run alongside the outstanding P0 item.
2. **P1.** Promote evidence-backed lessons by reviewed PR and see one retrieved in a live run. **First half done
   2026-12-14:** lesson 0005 (from run #2426 → #2428) was promoted by the operator in #2435, and the next
   `docs-fix` run (issue #2436 → run 49350690929 → PR #2437) was given it: its trace records
   `lessons_injected: ["0005"]` and the fix kept to the one line the issue named, as the lesson says. Still
   owed below: the exit test, and live runs of the two items built 2026-12-14 and not yet seen live: one heal
   run that reaches the new review step, and the overlap check ahead of the model (see below). Checked
   2026-12-13: the four candidates are about the factory's own machinery, which runs may not edit; promoted, they
   would reach no `docs-fix` run and only a g0 heal run (0002, already enforced). The first retrievable lesson
   should come from a run's own "Lesson to file" block; show the ADR's exit
   test (a repeated signature fixed faster and cheaper); add the review step to `autoheal.yml` (**built
   2026-12-14, not yet seen live**: a `review` job between `regate` and `propose` with the factory review job's
   privileges, running the same reviewer code through `run.py heal-review` on the failure, the patch and its
   `touches_kernel` flag; `propose` needs `no-objection`; a refusal ends the heal run `review_rejected`; exercised
   by `tools/ci/heal/trace_drill.py` with a stand-in reviewer only); move the overlap check ahead of the model call
   (**built 2026-12-14; the no-overlap path seen live in run 49384359167 (`declared_paths` recorded, `early_overlap: none`), the blocking path drilled only**: the factory's `claim` job takes the issue's declared path set (the
   repository paths it names that exist and lie in the type's scope) and checks it against the open `factory/*`
   and `autofix/*` pull requests before any model starts: an overlap, or an unreadable list, ends the run
   `blocked` at the claim, not counted; an issue that names no path proceeds and says so on `run.claimed`. The
   claim job gained `pull-requests: read` only. A heal declares no paths, so its path overlap stays the late
   check; instead triage starts no agent when an `autofix/<signature>-r<run id>` pull request for the same
   signature is open (route `already_proposed`, no attempt spent; triage gained `pull-requests: read` only). The
   late check in each `propose` job stays as the backstop. Exercised by `tools/factory/drill.sh` and
   `tools/ci/heal/trace_drill.py` with stand-ins only).
3. **P2.** A per-type evaluation fixture that the run cannot edit (acceptance criteria outside the writable scope,
   D7) before any type beyond `docs-fix`; then `mc-ui-fix` (F5), `cleanup` (F6) and the D9 report. Scheduling
   across tasks, product-incident intake and hardware-test requests stay out of scope (D10, D4) until then.
   **Step 1 built 2026-12-14, seen live the same day** (issue #2462 → run 49384359167 → PR #2464: the trusted fixture ran in `regate` and passed the change; trace `docs/factory/traces/0006-issue-2462.jsonl`): the `eval` field of a type and the D7 rule in
   `types check` (above); `tools/factory/eval/docs_fix.py` (over the lines a patch adds: relative links resolve,
   backticked repository paths exist (lesson 0005, now `enforced_by` it), only `.md` files in scope); `regate`
   runs it from the trusted copy after the gates, a failed check ends the run `flawed` ("evaluation fixture:
   <check>") and the trace records `gate.ran` `eval:docs-fix` naming the patch digest. It passes the four live
   docs-fix proposals (#2363, #2405, #2428, #2437) and fails three of them reversed. Exercised by
   `tools/factory/drill.sh` (`eval-fails`, three self-test mutations) with stand-ins only.
   **Step 2 (`mc-ui-fix`, F5) built 2026-12-14, seen live 2026-12-15** (F5 row above). **Step 3 (`cleanup`, F6)
   built and seen live 2026-12-15** (F6 row above). Still owed in P2: the first D9 report, filed by `factory-metrics.yml` on 2027-01-01.

A known first issue for F3a: `docs/architecture/htp-v2-formal-analysis.md` links to four ProVerif files under
`legacy/linux-tier/security/formal/` that are not in the repository.

Exit test for the whole ADR: a second failure with the same signature is fixed faster and with less spend than
the first, because the run started from the lesson. If that cannot be shown by F6, D6 is revisited.

**Exit-test deadline extended by the operator 2026-12-15.** F6 is done (both halves live) and no heal run has yet
started a model, so the test has had nothing to measure. D6 is revisited **after the first five completed heal runs
that start a model, or 30 days after the first such run, whichever comes first.** At that review: if the runs hold
no repeated signature, the test is recorded as **inconclusive**, never as evidence that lessons work or fail; and
the lesson lifecycle is not redesigned without evidence of a deficiency. Five is a first review point, not a sample
that can prove effectiveness.

**Operator decisions 2026-12-15 (D5–D11 of `docs/factory/gaps-and-build-plan-2026-12.md`).** Recorded as recommended
there; the merge of this change is the operator's acceptance.

- **D5, reviewer read access:** the reviewer stays diff-only until the file-tool confinement of gap S3 has been
  seen enforced in a live run; then it is decided again.
- **D6, cleanup self-start:** no token for the finder to label its own issues; a person adds `factory:cleanup`.
- **D7, declared path set:** advisory, not enforced. A patch touching a file the issue did not name is named in
  the pull request body; it is not blocked (to build, Phase 1).
- **D8, `OWNERSHIP.md` §5:** retired. The claim-time and propose-time overlap checks govern factory runs; people
  and sessions coordinate through pull requests. This closes F4's second half.
- **D9, lesson lifecycle events:** fed to `tools/factory/metrics.py` (to build, Phase 1); kept as the record.
- **D10, dollar spend:** recorded as "not measured" while runs use a free model; decided again before a priced
  key or model is used.
- **D11, candidate lessons 0001–0004:** promoted to `active`. Each has evidence and a mechanism that enforces it
  (0001 guard rule A2, 0002 g0 W7, 0004 resolved by `AUTOFIX_TOKEN` and kept for its rule) or, for 0003, repeated
  confirmation (the status lines corrected by #2485 were all "built, not yet seen live").

## Consequences

- The factory's first six steps add no agent that writes kernel code. Most of HookProbe's hard work is in the
  kernel, so the factory's direct output is bounded to gates, documentation and the UI for now. That is the
  honest size of it for a three-person kernel company.
- Human review stays the bottleneck by design. The factory's job is to make each review cheaper by attaching
  evidence, not to remove it.
- Lessons in files cost review time. An unreviewed lesson store would cost more: a wrong lesson is injected
  into every later run in its scope.
- Model spend is capped per attempt (ADR 0063) but not per month. The requirement is computed in
  `docs/factory/spend-estimate-2026-12.md`; the cap itself is set by the operator on the model key.

## Open after acceptance

- **D5 against the heal loop as built: resolved 2026-12-13.** The operator chose the stated exception (D5, "Gate-heal
  and the kernel"); the boot trust root and release identity were added to the protected paths the same day.

## Amendment A1 · GitHub auto-merge for a `cleanup` proposal (proposed 2026-12-27)

**Status: accepted 2026-12-27** (the operator merged the pull request that added this section, #3005). **In force
since 2026-12-27:** the repository variable below was set to `on` on the operator's instruction. Seen live: #3051
(2026-12-27, its issue closed by hand) and #3092 (2026-12-27, its issue closed by the merge).

### Why
D1 says a named person merges every change. For the smallest factory proposals that became a formality with a
cost: on 2026-12-23 and 2026-12-24 two documentation proposals were merged minutes after they opened, before CI
had finished on them, so the merge was not bound to a checked commit (readiness check `approval-binding` failed).
The checks did more than the click. This amendment moves the person's decision for one task type to where the
person already makes one, and lets the required check decide the moment.

### What changes
For a proposal that meets every condition below, the propose job opens the pull request ready instead of draft
and asks GitHub to auto-merge it (`gh pr merge --auto --squash`). GitHub merges it when the required check
`ci-ok` passes on that commit. The run merges nothing itself and holds no way to bypass a check.

Conditions, all checked by trusted code (`tools/factory/run.py auto_merge_reason`):

1. The repository variable `FACTORY_AUTO_MERGE` is exactly `on`. Unset or anything else is off.
2. The task type states `auto_merge: true`. `types check` (gate g0) accepts that only for a type whose every
   `allow` pattern is under `docs/`, whose limits are at most 60 lines and 3 files, and whose toolchain is
   `base`. Today that is `cleanup` alone: one dead reference the deterministic finder reported.
3. A person with write access labelled the issue (the claim checks it). **That label is the person's decision.**
4. Every changed file is one the issue names. A file the issue did not name makes it a draft.
5. The change edits no assertion (no guard flag), and it passed what every proposal passes: the guard, the scope
   check, the evaluation fixture, the gate re-run and the independent review.

If GitHub refuses the request, the pull request goes back to draft with the draft's text.

### What does not change
- Every other type, and every heal proposal, is a draft that a person merges. `os/kernel/**`, boot and signing,
  the enforcement path, cryptography, the gate machinery and governance files stay under D1's mandatory human
  reading: no type that can touch them can state `auto_merge`.
- No run tags, signs, flashes or power-cycles.
- The kill switch stops it: with `FACTORY_AGENTS=off` nothing is proposed. Closing the pull request, or turning
  its auto-merge off, stops one proposal.

### How it is recorded
- The trace's `pr.opened` states `draft` and `auto_merge` (`requested`, `refused` or `off`).
- The archive's merge event for such a pull request carries `merge_mode: factory_auto_merge` and says that the
  person's act was the label, not the merge. It is never recorded as a person's merge decision. The account
  GitHub names as the merger is the token's owner, who decided nothing at that moment.
- `merged_head_verified` is computed as for any merge: `ci-ok` passed on the merged commit before the merge.
- (Added 2026-12-28.) Self-merging of a type pauses for 28 days after one of its self-merged proposals is reverted
  on `main` (or when that history cannot be read): the next one is a draft whose text says why, and its trace
  holds `guard.checked` from `guard:auto_merge_pause`.

### What this costs
A person no longer reads a cleanup diff before it reaches `main`. The limits are the bound: at most 60 lines in
3 files under `docs/`, outside `docs/adr/`, `docs/factory/` and `docs/research/`, only in files the issue names.
A wrong fix is reverted like any other change, and D9 counts reverts of factory-authored merges.

### To put in force, and to withdraw
`gh variable set FACTORY_AUTO_MERGE --body on`; `gh variable delete FACTORY_AUTO_MERGE` withdraws it at once.
CLAUDE.md's line "Red = commits, releases, flashing: never autonomous" is the operator's to reword if this is
accepted; this amendment does not edit it.

## Amendment A2 · A fifth task type, `mc-ui-test`: one new unit test file (proposed 2026-12-27)

**Status: accepted 2026-12-27** (the operator merged the pull request that added this section, #3012). The label
exists and the first run, in report mode, is done: run 52128849257 on issue #3019, merged by a person as #3032.

### Why
D3 lists four task types. None may write a test: D7 made the Mission Control specs and unit tests protected
paths, because a run that can edit the check that judges it can make its own gate pass. That reason covers
editing, deleting and renaming a test. It does not cover adding one. A missing unit test is also the smallest
honest piece of test work: the behaviour exists, the store logic is pure, and gate g3 runs the result.

### What changes
A type file may state `new_files_only: true`. For such a type:

1. **Every changed file must be new.** The scope check refuses a change to, removal of or rename of any existing
   file (`S5`), and anything that is not a plain file.
2. **Only in listed places.** The type's `allow` may name only patterns from one list in trusted code
   (`tools/factory/run.py NEW_FILES_ONLY_GLOBS`, the same list as the guard's `NEW_FILE_EXCEPTIONS`; a test
   keeps the two equal). Today the list has one entry: `os/mission-control/tests/unit/*.test.ts`, directly in
   that directory. Fixtures and sub-directories stay out of reach, because an existing test may read them.
3. **The guard's A1 gains one exception.** A new plain text file that the list covers is not a protected-path
   violation, when the caller passes the trusted type file and it states `new_files_only`. Everything else
   about the guard holds for that file: an assertion that cannot fail, a suppression, the size limits. Heal
   never passes a type file, so heal gains nothing.
4. **Bounds a type file cannot widen:** at most 150 lines in 1 file, and no `auto_merge`. A person merges.

The type `mc-ui-test` uses this: gates `g0 g3`, toolchain `heqk`, and an evaluation fixture
(`tools/factory/eval/mc_ui_test.py`) with five checks: `scope`, `new`, `imports` (only `node:test`,
`node:assert`, and existing modules of the UI source), `asserts` (a test and an assertion; nothing skipped) and
`inert` (no `process`, global object, network, `eval` or `Function`).

### Why a new file cannot weaken the gate
`node --test` runs each test file in its own process, and the test script names `tests/unit/*.test.ts`. A new
file therefore adds checks and changes none: it cannot make an existing test pass. The `inert` check and the
import list keep it from reaching the process or the file system, where it could end the run early or change
what a later step of g3 reads. g3 then runs the new test against the unchanged source, so a test that does not
pass is refused.

### What this does not do
- It does not judge whether the assertions are the right ones. A test can pin behaviour that is wrong. The
  prompt tells the author to declare `manual` in that case, the reviewer reads the test, and a person merges.
- It grants no write to any existing test, spec, fixture, the UI source, `package.json`, or any other protected
  path. D5's table is unchanged for everything that exists.
- It adds no type for tools or scripts. `tools/ci/` and `tools/factory/` are gate machinery, and no gate judges
  the rest of `tools/`, so a run there could not be verified. That needs its own decision.

### What it costs
Each new test is code that people maintain, and g3 gets slower by the tests added. The limits are one file of
at most 150 lines per run, inside the monthly run cap.

### To use it
1. `gh label create factory:mc-ui-test`.
2. Readiness refuses a type with no evidence of its own (`FACTORY_READINESS=enforce`), and the evidence is a
   live run. So the first run is made with `gh variable set FACTORY_READINESS --body report`, and the variable
   is set back to `enforce` after the weekly archive holds that run.
3. To withdraw: delete `tools/factory/types/mc-ui-test.json` (the label then starts nothing).

**2026-12-28, mutation check:** a new test must also be shown to fail: after the gates, `regate` runs it against single-change copies of the modules it imports and refuses it under 30 % caught (`tools/factory/eval/mc_ui_mutation.py`; rule and calibration in `docs/factory/README.md`, "Running an mc-ui-test").

## Amendment A3 · Heal repairs red pull requests (2026-12-28)

**Status: accepted 2026-12-28.** The operator asked what the factory is for if it cannot unblock pull requests, was
told that this lets it push commits to other people's branches, and answered: "yes, build it for all open PRs that are
not draft". Built the same day, not yet seen live.

### What changes
Heal acted only on failures of main. Now a failed run of `ci`, the required check, on an open pull request is triaged
the same way (`tools/ci/heal/pr_heal.py`):

| What triage finds | What happens | Model |
|---|---|---|
| Main was red with the same gate when the pull request was checked, and is green now | Main is merged into the branch, so its checks run again | no |
| Main is red with that gate now | Nothing yet. After the next green run of main, `refresh` does the row above | no |
| A passing problem (network, runner) | The failed jobs run once more, as before | no |
| Its own failure, of a kind heal may fix | The four jobs of D4, and the repair becomes one commit on the pull request's own branch | yes |
| Anything else (a secret, a licence, wiring, unknown) | A person | no |

The jobs work on the pull request's head with main merged in, because that is what CI checked. The guard, the protected
paths and the heal loop are always main's copies, never the pull request's.

### Limits
- **Left alone:** a draft, a fork, `canary/*`, a base other than main, and Dependabot (new third-party code would run in
  the job that holds the model key).
- **At most two attempts a pull request**, counted from the comments on it, inside the same monthly and daily caps.
- **Never forced.** If somebody pushed in the meantime, nothing is pushed.
- **A repair that changes the kernel or edits an assertion turns the pull request into a draft first**, with the reason
  in a comment. D5 stands: the kernel owner decides on every kernel change. Any other repair merges with its pull request
  when `ci-ok` passes; that narrows "a person merges" (ADR 0063 D5) for these commits.

### What this risks
The code of a pull request runs in the agent job, which holds the model key, before a person has read it. Whoever can
push a branch here can already read the repository's secrets with a workflow of their own, so this opens nothing new to
them; it is why forks and Dependabot are left out.

### To stop it
Make a pull request a draft to keep the factory off it. `FACTORY_AGENTS=off` stops every model; the merges of main go on.

## Amendment A4 · The factory builds features from a reviewed backlog (2026-12-28)

**Status: accepted 2026-12-28.** Asked for by the operator on 2026-12-28: "build a workflow for the software factory to start
building features as per the gap list build plan and adr". The operator then agreed to switch it on, with readiness on
`report` for the first run only. Built, not yet run.

### Why
Every type so far repairs something that is wrong. The gap registers, the build plan, the dashboard spec and the
ADRs also name things that are missing, and nothing turned those documents into work.

### What changes
1. **The backlog, `docs/factory/backlog.json`.** Each item names its source (a heading or a table row), what to build,
   the acceptance points, the files it may touch, the device API it reads, and the items that must come first. It is
   `ready`, or on `hold` with an owner and a reason. **Merging an item as `ready` is the decision to build it.** The
   file is a protected path: no run can add to it. Gate g0 checks it (`tools/factory/plan.py check`): the source
   exists, the files are in the type's scope, and the shipping kernel serves the API and writes every key named, so
   an item cannot ask the UI for data the device does not have.
2. **The planner, `tools/factory/plan.py`, in `factory-plan.yml`: after a merge that can free the queue, and once a
   day.** No model. It files one issue for the
   first `ready` item whose dependencies are merged, and only when no feature is in flight. It first asks the
   claim's own code whether a run would be refused now, and files nothing if so.
3. **The type `mc-ui-feature`.** Scope, gates, toolchain and evaluation fixture of `mc-ui-fix`; 350 lines in 8 files,
   50 turns, 140 tool calls. It never merges by itself: a person looks at the screen.

### Who decides
For the other types a person applies the label. Here the planner applies it, with `AUTOFIX_TOKEN`, because a label
set by the workflow token starts nothing. That departs from the decision of 2026-12-15 to keep a person at the
label (D6 in the gap plan), for this one type. A person still decides three times: the merge of the item, the
variable `FACTORY_FEATURES`, and the merge of the draft.

### What this does not do
- **No kernel features.** D5 is unchanged: no type but `gate-heal` may write `os/kernel`. Items that need the kernel,
  `os/conductor` or the neuro work are in the backlog on hold, with the owner named, so the list is honest.
- **No gate proves a new feature right.** The specs and unit tests are protected, so a run cannot add one. The gates
  show that the UI builds and that nothing old broke; the reviewer and the person compare the screen with the
  acceptance points. A unit test can follow as an `mc-ui-test`.
- **It does not retry.** A run that ends without a pull request holds the queue until a person looks at its issue. An
  issue closed without a merge is never filed again.
- **`check` proves that a route and its keys exist, not what they mean.** Whoever writes an item takes each fact from the
  function that does it, and names the function in `build`. Item `tls-name-cut` said that the device keeps the first 64
  characters of a name; it keeps the last. The run read `sni_keep`, changed nothing and ended `manual` (#3413, 2026-12-31).
- **It closes the issue of a merged feature** (since 2026-12-31): the proposal says `Refs #N`, so GitHub leaves it open.

### To use it
1. `gh label create factory:mc-ui-feature`.
2. `AUTOFIX_TOKEN` must be able to write issues. Not checked here.
3. Readiness refuses a type with no live run of its own. As for A2, the first run is made with
   `gh variable set FACTORY_READINESS --body report`, set back to `enforce` once the weekly archive holds it.
4. `gh workflow run factory-plan.yml` prints what it would file; `gh variable set FACTORY_FEATURES --body on` lets it
   file. Deleting that variable stops new features; `FACTORY_AGENTS=off` stops everything.

## Amendment A5 · The factory watches the radio code's tests and the films (2026-12-29)

**Status: accepted 2026-12-29.** Asked for by the operator on 2026-12-29: bring `os/rf` and the brand factory's new film
work into the software factory.

### Why
Two things go wrong without any gate turning red. A test suite can pass and still not notice a fault. And a film
(ADR 0096) can go on showing a screen, or explaining a rule, that has changed since it was made.

`os/rf` was already in the gates: its tests and its build for heqk's processor in g1, its fuzz checks on a pull
request and every night. Missing was a look at how much those tests notice, and one hole: the repair loop could edit
the rule vectors that judge the radio code.

### What changes
1. **`os/rf/*/tests/` and `os/rf/rf-fuzz/` are protected paths.** Neither the repair loop nor a factory run may
   change them. The code itself stays open to repairs.
2. **`factory-watch.yml`, once a week, with `tools/factory/watch.py`. No model.**
   - *Films.* For every approved film: is what its scenes name as proof still what it was when the film was made? For
     `file:symbol` the text of that symbol counts, for a scene of a real screen the whole file.
   - *Tests of `os/rf`.* Three parts a week in turn. `cargo mutants` (MIT, in this workflow only, in no image) puts
     faults into a part, one at a time, and runs its tests. What no test notices is the finding.
3. **At most one new issue a run, without a label**, by the rules of D8's finder: what was filed once, open or closed,
   is not filed again.

### Who decides
A person, each time. A changed screen does not make a film wrong, and not every unnoticed fault needs a test. The
owner of the radio code decides about its tests, the operator about a film.

### What this does not do
- It makes no film, approves none and takes none down (ADR 0096, D6).
- It says nothing about radio reception. A unit test is host evidence (V1 in the radio backlog), never V2 or V3.
- It fails no pull request, and its count is not a score to drive to zero.
- No task type writes the missing tests. That would need its own amendment.

## Amendment A6 · The factory writes a missing test for the radio code (2026-12-29)

**Status: accepted 2026-12-29.** Follows from A5 and the same request of the operator (bring `os/rf` into the factory).

### Why
A5 said that no type writes the missing tests, because nobody had measured how many are missing. Six parts of `os/rf`
were measured the same day:

| Part | Faults that ran | Not noticed |
|---|---|---|
| `slice-airtime` | 143 | 0 |
| `rf-correlate` (166 of 257, the run was cut off) | 166 | 5 |
| `sensor-ingest` | 315 | 24 |
| `track-check` | 153 | 12 |
| `rid-ingest` | 286 | 30 |
| `remoteid-decoder` | 465 | 83 |

Much of it is small, well-defined work against a published format: both sides of a length limit, each kind that a decoder
knows, a counter that nobody reads in a test.

### What changes
1. **A type `rf-test`.** One new file `os/rf/<part>/tests/<name>.rs`, at most 150 lines, `new_files_only` as in A2. It may
   use the part itself and `core`, nothing else. Gates g0 and g1. A person reads and merges it.
2. **The fault check, `tools/factory/eval/rf_test_faults.py`,** after the gates. The faults that the issue names are put in
   again, one at a time, and the new file runs alone. It must notice at least 30 % of them and at least two. Rows of the
   issue are only compared with the faults that `cargo mutants` lists itself.
3. **The new-file exception of the guard gets a second pattern,** `os/rf/*/tests/*.rs`. What exists there stays protected.
4. The weekly look can be started for one part (`part`).

### Who decides
As in A5: the weekly look files an issue without a label. The owner of the radio code, or the operator, adds
`factory:rf-test`, closes the issue, or writes the test themselves.

### What this does not do
- It never changes the radio code. A test that shows a mistake in it ends as `manual`, for a person.
- It is V1 evidence of the radio backlog, never V2 or V3.
- A new type has no live run yet. Readiness treats it as it did the others (A2, A4).

## Amendment A7 · Software, brand and motion factory work as one (2026-12-30)

**Status: accepted 2026-12-30.** Asked for by the operator the same day: "software factory + brand factory + motion graphics
factory should be one organism". It adds connections, and no second queue, database or orchestrator (ADR 0091, D1 and D6).

### Why
A film scene, a picture and a page stand on a claim (ADR 0091, ADR 0096), and a claim named only the report that once
proved it. Nothing connected it to the code that makes it true. Whoever changed the port scan detection was not told that
three films explain it. Two days after the claims were approved, the code behind five of 42 had changed, and nobody
had been told.

### What changes
1. **`docs/factory/connections.json` names the code behind each claim about us,** as `file:name`: the function that judges or the
   limit that counts. Where no single place makes a claim true, it says why. The list belongs to the software side, so
   whoever moves a function corrects it in the same pull request. The records of the brand stay as they are.
2. **Gate g0 holds it.** It fails when a claim has no entry, or when the code that an entry names is gone. The message says which line, and
   where the name probably is now. A film that names code which is not there fails in the pull request that writes the film. Whoever
   moves the code is only told, because the film is not theirs. (Before, a test found this on `main`, after the merge.)
3. **Every pull request is told what it touches further down the line:** one line for each claim, each film,
   and each thing that the motion library shows. That never fails.
4. **The weekly look of A5 also looks at claims:** is the code still what it was when somebody last compared the two? At most one
   issue a month, without a label. Setting `checked` in the record answers it. The same issue names the techniques of the
   motion library (ADR 0098) whose device model, sample data or Mission Control page has changed since they were drawn: the
   fingerprint of a technique covers only the code that draws it.
5. **The monthly report says what hangs together and what hangs loose:** claims in no film, picture or page; scenes that stand on nothing;
   planned things that are already shown; new tests and runs that no claim names. That is the way back: from the films to what
   the product still lacks, and from the product to what could be shown next.

6. **Guides are part of it** (added the same day, asked for by the brand factory). When sign-in over `http://` was closed, no claim
   said "http", so nothing told the guides, and they sent people to an address that refuses them. The same file now names,
   for a guide, the code that its steps stand on, and the day when somebody last compared the two. Points 2 to 5 hold for it.
   `links.py since` does the same for a list of guides that is kept in another repository.
7. **Ideas, proof and lessons go both ways** (the same day).
   - A scenario in `brand/storyboards/` is held like a film scene: whoever writes it names a claim and code that are there,
     and whoever changes that code is told.
   - **From the films back to the product:** the report names the claims with less than a proof on the device, and who waits
     for each. It tells the kernel side which run helps most. It orders nothing.
   - Code that any other page of the brand or a skill names is held the same way, such as a storyboard worked out shot by shot.
   - **No part is an island:** `links.py parts` lists every part and what reads it. A new folder under `brand/` is told in
     the pull request that adds it, and stands in the monthly report until it is connected.
   - **What waits for the operator** in all three factories is one list, `links.py waiting`.
   - The motion skills read the lessons of the software factory before a film and send back a mistake that came twice, as
     a candidate. Promoting a lesson stays a person's decision (D6).

### Who decides
A person, as before. Changed code does not make a sentence wrong, and a film stays until somebody has looked. The operator
alone approves a claim, a film and publishing.

### What this does not do
- It writes no claim, makes no film and publishes nothing.
- It does not prove that the named code is the right one. A person chose it, and a reviewer can correct it.
- It says nothing about the website, which is another repository and takes the claims from here at a pinned commit.
