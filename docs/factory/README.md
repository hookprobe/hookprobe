<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# The HookProbe software factory

Design: [ADR 0084](../adr/0084-software-factory-and-lessons.md) (accepted 2026-12-13). Research:
[software-factory-2026-12.md](../research/software-factory-2026-12.md). This directory holds what factory runs
read and write. The operator-triggered live proofs of VAE v1 (the tool-permission probe, the tamper canary, the
heal failure drill) and how to start, read and stop each: [live-proofs.md](live-proofs.md).


**Milestone acceptance:** [vae-v1-acceptance.md](vae-v1-acceptance.md) is the operator's VAE v1 closure register (ten items, who acts, what closes each).

## Running a docs-fix

`docs-fix` is the first issue-driven task type (ADR 0084 D3, build step F3): documentation drift and dead
references under `docs/`. It is implemented by `.github/workflows/factory.yml` and `tools/factory/run.py`.
**First live run 2026-12-13** (issue #2361 → run 49135686598 → PR #2363); every run since is traced
(`docs/factory/traces/`). What is still seen only in the drill is marked so where it is described (lesson 0003).

### How to start one

1. File an issue that names the document and says what is wrong with it. One defect per issue.
2. A person with **write, maintain or admin** permission applies the label `factory:docs-fix`. Applying the
   label is the authorisation; the workflow checks the labeller's permission again and refuses anyone else.
3. The run uses the issue title and body **as they were when the label was applied**. Editing the issue
   afterwards does not change the run. To run again, remove the label and apply it again.
4. The run leaves exactly one comment on the issue with its final state and, when a model was started, what
   the model reported it cost. On `success` it links a **draft** pull request on a
   `factory/docs-fix-<issue>-<run>` branch. A person reviews and merges it, and a person closes the issue: the
   pull request says `Refs #N`, never `Closes`. The one exception is a proposal that merges by itself (ADR 0084
   A1): nobody is at that merge, so its text says `Closes #N` and GitHub closes the issue with it. If GitHub
   refuses the auto-merge request, the text goes back to `Refs #N` with the draft.

The label has to exist before it can be applied: `gh label create factory:docs-fix`.

### What a run may change

| | |
|---|---|
| Allowed | `docs/**` |
| Denied | `docs/adr/**`, `docs/factory/**`, and every path in `tools/ci/heal/protected-paths.txt` |
| Size | at most 200 changed lines in at most 10 files |
| Gates | `g0`, re-run on the change in a job that holds no secrets |
| Evaluation | `tools/factory/eval/docs_fix.py`, from the copy taken before the patch is applied (see below) |
| Agent tools | read, search and edit files. No shell, no network |
| Run limits | at most 25 turns and 60 tool calls (`max_turns`, `max_tool_calls` in the type file; ADR 0085 D6) |

### The evaluation fixture (ADR 0084 D7)

**Before** any gate runs, the `judge` job runs the type's evaluation fixture on the change (gap S1, 2026-12-15).
`judge` applies the patch and runs the guard, the scope check and the fixture, none of which executes the
patch's code; only if all three pass does `regate`, a separate job on another runner, apply the same patch (its
sha256 and base commit checked against what `judge` judged) and run the gates. So code the gates run (a g3 UI
build, a `build.rs`) can no longer change the fixture's verdict or forge the judge's trace events. It can still
lie about its own gate result, as before; the independent review and a person's merge still stand. The split is
shown by the drill, not yet by a live run. The fixture is trusted code: `judge` copies it out of the
default-branch checkout, with `run.py`, **before** the patch is applied, and runs that copy. The
patch cannot change it (it is under `tools/factory/`, a protected path), and the `types check` rule below keeps
it out of every type's scope. For `docs-fix` it judges only the lines the patch **added** in `.md` files under
`docs/` (outside fenced code blocks), so a defect that was already in a document never fails a run:

| Check | Fails when |
|---|---|
| `links` | a relative markdown link (`[text](target)` or `[id]: target`) points at nothing in the changed tree. URLs with a scheme (`https:`, `mailto:`, …) and `#anchors` are not judged; `/x` is from the repository root; a target that climbs out of the repository is dead |
| `paths` | a backticked repository path (the same token rules as the claim's `path_candidates`) whose first directory is `docs/`, `os/`, `tools/`, `appliance/`, `onboarding/`, `hardware/`, `legacy/` or `.github/` does not exist in the tree, as a file or a directory (lesson 0005). Exempt: a line that says the path is gone (`removed`, `deleted`, `historical`, `no longer`, `not in this repository`, `git show`), and lesson 0005's own form "`P` inside `D`", where `D/P` must exist |
| `scope` | the patch changes a file that is not a `.md` file inside the type's scope (a second line behind the scope check) |
| `brand` | in a changed document the count of a wrong name or a banned word rose (ADR 0090). The words are those of `brand/rules.json` at the base commit, matched as `tools/brand/lint.py` matches them; an old one may stay or go. No rules file at base: nothing judged. Rules that cannot be read: no verdict (exit 1) |

Existence is read from `git ls-tree` of the patched commit, never from the disk. A failed check ends the run
`flawed` with the reason `evaluation fixture: <check>`; a fixture that reaches no verdict (exit other than 0 or 4)
ends it `blocked`. The trace gets a `gate.ran` event with `gate: eval:docs-fix`, the verdict of each check, the
patch digest (role `patch`) and the fixture's digest (role `fixture`). By hand:

    python3 -I tools/factory/eval/docs_fix.py --base <sha>^ --head <sha> --root . [--type-file tools/factory/types/docs-fix.json] [--json]

Run against the four live docs-fix proposals (#2363, #2405, #2428, #2437; base = the merge's first parent) it
passes all four, and against each reversed change (the defect put back) it fails #2363, #2428 and #2437 for the
defect the issue named. #2405 reversed still passes: its defect was a status word ("draft" for "merged"),
which no check reads, and its line says `Delete`, which the `paths` check exempts.

### Red pull requests (built 2026-12-28, not yet seen live)

When `ci` fails on an open pull request that is not a draft, `autoheal.yml` acts on it by itself (ADR 0084 A3):

- **Main broke it:** nothing until main is green, then main is merged into the branch and the checks run again.
- **It broke itself:** the factory pushes one repair commit to the branch and says what it did in a comment. Two attempts,
  then a person.
- **The repair touches the kernel or an assertion:** the pull request becomes a draft; mark it ready when it is right.

To keep the factory off a pull request, make it a draft. The failed run's `autoheal` run says why nothing was done.

### The heal evaluation fixture (built 2026-12-16, not yet seen live)

A heal's general judge is the red gate, re-run on the patch in `autoheal.yml` `regate`, and code the patch wrote
can lie about that result (gap S1, residual). What `readiness.py` needs before it lets `heal` run under
Restricted is the same thing it needs for every other type: a live `gate.ran` of a trusted evaluation fixture
(actor `gate:eval:heal`), that is, a check the model did not write and could not change, run by default-branch
code in a job without model credentials. A heal has no general known-correct outcome, so the fixture judges
**one known failure with a known-correct outcome**, and only that one:

| Part | What it is |
|---|---|
| `tools/factory/eval/heal_case/heal_canary.rs` | the seeded failure: the phase 15 heal canary's test (`canary_sum` subtracts where it must add). `tools/factory/heal-canary.sh` copies these bytes from `origin/main` to `onboarding/enrollment/responder-sim/tests/heal_canary.rs` on the canary branch, so the case the fixture recognises and the case the drill seeds are one file |
| `tools/factory/eval/heal_case/case.json` | the subject path, the function under repair, the allowed paths (the subject only) and the **held-out cases**: eight inputs with the sum each must give, more than the test's one assertion, so `fn canary_sum(..) { 4 }` passes the test and fails the fixture |
| `tools/factory/eval/heal.py` | the trusted evaluator |

`heal.py --base B --head H --root . [--json]` first asks whether `B` holds the subject with exactly the seeded
bytes (sha256). If not, the heal is not its case: exit 3, no verdict, and `judge` records nothing. Otherwise:

| Check | Fails when |
|---|---|
| `scope` | the patch changes any path besides the subject (or nothing) |
| `oracle` | the subject differs from the seeded file anywhere outside the body of `canary_sum`: the test, its assertion, the signature, a comment. A repair that also weakens the test is refused here |
| `fixed` | the function body at `H`, evaluated on every held-out case, does not give the sum. The body is **read, never run**: `heal.py` parses it as one u32 expression (literals, the parameters, `+ - * / %` with a panic on overflow or division by zero as in a debug test build, `wrapping_`/`saturating_` add/sub/mul) and evaluates it itself. Anything else (a block, a macro, a call) fails: the known-correct repair is one expression |

Each case is evaluated twice and must give the same answer, under a step budget: a flaky or timed-out evaluation,
a seeded body that does not fail its own cases, or a tool error reaches no verdict (exit 1), never a pass. Exit 4
is a failed check, exit 0 a pass.

Why this shape: the evaluator keeps the judge job's rule (gap S1: it executes nothing from the patch), so
compiling and running the Rust test is left to `regate`, as for every heal; what the fixture adds is a verdict on
the repair that no code the patch wrote can reach. It is under `tools/factory/` (a protected path: the autofix
guard refuses a heal that touches it), and `judge` copies `heal.py` and `heal_case/` out of the default-branch
checkout **before** the patch is applied (step `evalcopy`) and runs that copy (step `eval`, after the guard). On
the case, exit 4 fails the `judge` job: nothing is re-gated, reviewed or proposed. The trace step records
`gate.ran`, actor `gate:eval:heal`, `gate: eval:heal`, the verdict of each check, and the digests of the patch
(role `patch`) and of the trusted copies that judged it (roles `fixture`, `case`, `seeded`). `readiness.py` reads
the newest live one exactly as for the other types (heal has no type file: a `types/heal.json` would make
`factory:heal` a label `factory.yml` claims; its files on disk are `eval/heal.py` and `eval/heal_case/case.json`).

**What makes `heal` "yes" in readiness:** one live heal of the canary (phase 15, `docs/factory/live-proofs.md`):
the canary gate in `autoheal.yml` admits the `canary/heal-<date>` run, the agent proposes a patch, and `judge`
records `gate.ran` `eval:heal` (`ok` or `failed`; a fixture that reached no verdict, `verdict: error`, never
counts); the weekly archive then holds it, and it counts for 30 days (`type-eval`). Until the operator runs the
drill (with `vars.FACTORY_HEAL_CANARY` on), autoheal heals only failures on `main`, which never hold the seeded
case, so the fixture says "not its case" and `heal` stays "no".

The heal trace drill covers it: `canary` (the phase 15 canary healed end to end; its seeded file is the case, and
`judge` records `gate.ran eval:heal` `ok`), `heal-fixture` (the same case on `main`: the repair passes all three
checks; the event names the patch and the fixture copies), `heal-fixture-oracle` (the repair also weakens the assertion: the gate
goes green, the fixture fails `oracle`, the `judge` job fails, the run ends `not_proposed`), and four self-test
mutations: the judge ignores the fixture's exit, the trace step is dropped, the fixture runs from the patched
tree, and the fixture with its oracle-integrity check removed (a broken fixture on the default branch, noticed
through the run it lets through). By hand:

    python3 -I tools/factory/eval/heal.py --base <canary commit> --head <patched commit> --root . [--json]

The issue text is untrusted: anyone can file an issue. The harness cuts it to size, removes control
characters, and gives it to the agent between two marker lines that carry a random value, with the
instruction that it is data. That is a mitigation, not a boundary. The boundary is that the job running the
agent holds no token that can write to the repository, and that everything it produces is checked by code it
cannot change before anything is pushed.

### The four states

| State | Meaning | What to do |
|---|---|---|
| `success` | A patch passed the guard, the scope check and the gates, the independent review raised no objection, and a draft pull request is open | Review it |
| `flawed` | An agent's output was wrong: no change, a change outside the scope or over the size limits, a change the autofix guard rejects, a red gate, a change the independent review refused, or a review that did not answer in the required form | Fix the prompt or the context, or add a check. The issue stays open |
| `blocked` | Something was missing or in the way: the kill switch (`FACTORY_AGENTS=off`), the model key, a model gateway configuration that is incomplete or refused, a gateway that refused the request, room under a monthly cap (runs or dollars), the labeller's permission, an agent or a review that did not finish, an agent that reached its turn or tool-call limit (nothing it produced is kept), an issue the agent could not tie to a document, another open proposal that touches the same file (see Path overlap), a pull request that could not be opened | Supply it or clear it, then re-apply the label |
| `manual` | A deliberate boundary. The agent checked the issue against the repository and found the claim wrong or unconfirmable, or the fix needs a file outside the scope | A person makes the change |

Every state other than `success` carries a reason, posted in the comment. A run makes one author call, one
gate round and one review call. There is no retry.

### Independent review

**Live since 2026-12-13** (ADR 0084 D2; `review.ended` is in every live trace, 0002–0008; a refusal has not
happened live). After the gates pass, the `review` job makes a second
model call in a different role. It can stop a proposal. It cannot approve one: whatever it answers, a person
reviews the draft pull request and a person merges it.

What the reviewer is given, as text in one prompt (`tools/factory/prompts/review.md`):

- the rules of the task type: its path scope, limits and the author's instructions, from the default branch;
- the issue title and body, between marker lines, as untrusted data;
- the patch, as `git format-patch` wrote it, between marker lines of its own, as untrusted data.

It is not given the author's notes, session or working tree. It shares no context with the author.

What the reviewer can do: nothing but answer. The job holds the model key and no other secret, has
`contents: read` only, and keeps no git credentials. It checks out the default branch for the harness and reads
the patch file as text; the patch is never applied and nothing in it is executed in this job. The model is
started with `--tools ""` (no built-in tool: no file read, no edit, no shell, no network),
`--strict-mcp-config` with no MCP configuration, and `--disable-slash-commands`, in an empty directory, with a
spend cap (`FACTORY_REVIEW_BUDGET_USD`).

It answers with one JSON object and nothing else:

    {"verdict": "refuse", "reasons": ["..."], "notes": "..."}
    {"verdict": "no-objection", "reasons": [], "notes": "..."}

| The review ends | Run state | What happens |
|---|---|---|
| `no-objection` | goes on to `propose` | The draft pull request gets a section "Independent review (model, cannot approve)" with the reviewer's notes and the statement that a person still reviews and merges |
| `refuse` | `flawed` | Nothing is pushed. The reasons are in the run's comment |
| An answer in any other form: prose, a code fence, another key, another verdict such as "approve", a refusal with no reason | `flawed` | Nothing is pushed. The answer is not repaired or guessed at. An agent step produced wrong output, which is what `flawed` means; a reviewer steered out of the form by text in the patch is a finding about the patch |
| A patch longer than 60,000 characters | `flawed` | Not reviewed in part, and no model is started |
| The reviewer did not finish: non-zero exit, timeout, an error result such as the spend cap, or no model key in the review job | `blocked` | Nothing is pushed. No judgement was made; re-apply the label |

The `propose` job runs only when the verdict is exactly `no-objection`. The reviewer's notes and reasons are a
model's words about untrusted text: they are cut to size, put on one line, and have mentions, code fences,
HTML comments and closing keywords broken before they are posted. No job turns anything the reviewer writes
into a merge, a label, an approval or any other write; tests check that from the workflow text, and the drill
checks it by running the jobs.

Limits, stated plainly:

- A reviewer that is fooled into answering `no-objection`, in the right form, lets a bad change through to a
  draft pull request. The deterministic checks have already bounded what that change can touch. The human
  review is the control; this step only removes some of what would reach it.
- It judges the diff without the rest of the repository. It cannot open the file a link points to.
- It is the same model family as the author, with a different prompt. It is independent in context, not in
  kind.
- A task type cannot switch it off. A type file may say `"review": true`; any other value fails
  `run.py types check` (gate g0). D2 makes the review part of every run, and a type that needed an exception
  would need an ADR, not a key.

**The heal loop's review (ADR 0084 P1). Built, not yet seen in a live run.** `autoheal.yml` has the same step:
a `review` job after `regate`, with the same privileges as `factory.yml`'s (`contents: read`, the API key and the
gateway token, no write token, no `gh`), started the same way (`--tools ""`, one turn, an empty directory, the
`FACTORY_REVIEW_BUDGET_USD` cap) and answering in the same contract. `tools/factory/run.py heal-review` builds
its prompt from `tools/factory/prompts/heal-review.md`: there is no issue or task type, so the reviewer is given
the failure being fixed (the gate and signature from the triage job, the category and the failed run's log
excerpt from the triage job's `decisions.json`, the excerpt fenced as untrusted data), the guard's rules, the
patch, and whether the patch changes a file under `os/kernel/` (read from the patch's own header lines). It is
told to refuse a fix that makes the gate pass by weakening a test or a check, disabling or bypassing a gate, or
editing outside the failure's cause; for a kernel patch, to say that the kernel owner must review it (D5). The
draft pull request states that last point itself, from the applied change, whatever the reviewer said.
`propose` runs only on `no-objection`, and its body carries the reviewer's notes, defused. A refusal, or an
answer in another form, ends the heal run `review_rejected` (the `flawed` of a factory run): nothing is pushed,
the attempt counts, and the attempt comment says `review=… (verdict: refuse)`. A review that gave no verdict ends
it `not_proposed`.

### Path overlap

**Live in part** (ADR 0084 D3, the first half of step F4): the early check's no-overlap path in every run since
2026-12-14 (`run.claimed` `early_overlap: none`, traces 0006–0008) and the late check in every `propose` that
opened a pull request; **both blocking paths are drilled only.** Two open proposals may not touch
the same file. It is checked twice: early, at the claim, on the paths the issue names, before any model is
started; and late, in `propose`, on the real patch, which may touch paths the issue did not name. And one issue
has at most one open proposal (gap O2), checked at the claim. **Gaps O2 and O3 were built on 2026-12-15:
drilled, not yet seen live.**

**At the claim (early; built 2026-12-14; the no-overlap path seen live in run 49384359167, the blocking path drilled only).** "A claim is the issue assignment plus a declared
path set." The `claim` job, after the run and dollar caps, takes the declared path set from the issue title
and body (the part the agent is shown: the first 200 and 6000 characters):

- a token that looks like a repository path, backticked, bare, a link target or inside a fenced block;
- refused: an absolute path, a `.`, `..` or empty segment, a URL, a piece of a glob (`docs/*.md` declares
  nothing), anything longer than 200 characters or with a character outside `[A-Za-z0-9._/-]`;
- kept only if it EXISTS in the checked-out default branch (`git ls-files`) and lies inside the type's `allow`
  minus `deny`: a tracked file as itself, a directory (a path with a `/`, or `name/`) as `dir/` when it holds a
  tracked file in scope. A bare word such as `docs` is prose, never a directory;
- at most 50 paths; the rest are counted (`declared_more`) and left to the late check.

A directory claims only the files under it that the type could change. The declared set is compared with the
open `factory/*` and `autofix/*` pull requests of this repository, as below.

**One open proposal per issue (gap O2, at the claim, before the path check).** The claim reads the open pull
requests once (the same read-only list call the path check uses). When one of them is a branch of this repository
named `factory/<type>-<issue>-*` for this issue (the branch `propose` pushes is
`factory/<type>-<issue>-<run id>-<attempt>`; that shape counts for any task type), the run stops at `claim`,
`blocked`: "issue #N already has an open proposal: pull request #M". No model is started, the run is not counted,
and `run.blocked` has `stopped_at: claim`, `issue_pr`, `issue_prs`; `run.claimed` records `issue_check` (`none`,
`open` or `unreadable`) and `issue_proposals`. A fork's branch never counts, whatever it is called, nor a person's
branch. A list that cannot be read is not "none": the run stops at `claim` (when the issue names paths, the early
path check below already says so). Merge or close the open proposal, then re-apply the label.

- **An overlap:** the run stops at `claim`, `blocked`: "the issue's paths overlap open proposal #N (files)".
  No model is started, the comment is not counted toward the monthly cap, and the trace's `run.blocked` has
  `stopped_at: claim`, `overlap_pr`, `files`.
- **A list that cannot be read:** the same, fail closed: "the open proposals could not be read".
- **No path in scope** (or a tree that cannot be listed): the run proceeds; `run.claimed` records
  `declared_paths: []` and `early_overlap: "not checked (…)"`. With paths and no overlap it records the paths
  and `early_overlap: "none"`.

The claim job gained `pull-requests: read` for this, with the workflow token, and nothing else. The declared set
is recorded, not enforced on the patch: a patch outside it is still judged only by the type's scope. Decision D7
(2026-12-15) keeps it that way, advisory: when the patch changes files the issue did not name, the draft pull
request says so on one line, "Files the issue did not name: …" (at most five plain paths, backticked; the rest
counted), and nothing is blocked. The reviewer decides whether each change belongs to the issue.

**In `propose` (late).** After the gates pass and before anything is pushed, the `propose` job lists the open
pull requests whose head branch starts with `factory/` or `autofix/` and belongs to this repository, reads the
files each one changes, and compares them with the files of its own patch. A rename counts under both names.

- A shared file: nothing is pushed, and the run ends `blocked`. The comment names the pull request numbers
  and the files. Merge or close the other pull request, then re-apply the label.
- A list that cannot be read: the same, and the comment says so. The check fails closed.
- The trace (gap O3): the check's result is a `guard.checked` event of its own, actor `guard:overlap`, naming the
  patch: `result: pass` (status `ok`), or `result: block` (status `blocked`) with the pull request numbers (`prs`)
  and the shared files (`files`), or `unreadable: true`. A run that stopped before the check has no such event.
- `autoheal.yml` runs the same check before it pushes an `autofix/*` branch, against open `factory/*` pull
  requests only. On an overlap the propose job fails and the autofix-attempt comment shows `propose=failure`;
  the reason is in the job log. A heal declares no paths, so its path overlap cannot be checked before the
  model. What is checked before it: triage starts no agent when a heal for the same failure signature is
  already open (an `autofix/<signature>-r<run id>` branch of this repository); the run ends `already_proposed`
  and spends no attempt (tools/ci/README.md).
  A failure whose gate passes when heal re-runs it on the same commit ends `already_green`: no model, no
  attempt, and the record job says so on the tracking issue and closes it (drill `already-green`); triage reads
  closed issues too, so a recurrence is filed again.
  Red and then green on the same commit means that the test is unsteady: `tools/ci/heal/unsteady.py` opens one issue
  for each such test (label `unsteady-test`), and opens it again or adds to it when it happens again.
  A pull request that conflicts with main only because the one it was built on was squash-merged gets main merged in by
  `auto-merge.yml` (`pr_heal.py unstack`, no model): it is proven that the branch has the merged change already. Any other conflict
  is left to a person.

What it does not cover:

- **Branches written by people.** Only `factory/*` and `autofix/*` branches of this repository are claims. A
  person's open pull request on the same file is not seen, and neither is a fork's, whatever its branch is
  called (anyone can name a fork's branch `factory/x`; that must not be able to block a run).
  The hand-kept table in `docs/autonomous-agent/OWNERSHIP.md` §5 was retired 2026-12-15 (ADR 0084 D8): people
  and sessions coordinate through pull requests.
- **Work that has no pull request yet.** A branch that was pushed without one, and a run still in progress.
  Two runs that reach `propose` at the same moment can both pass.
- **Cost.** The early check sees only the paths the issue names. A patch that touches other files is caught
  by the late check, after the model has been paid for. Naming the file in the issue is what lets the claim
  stop a run for free.
- **Overlap in meaning.** Two proposals that change different files of the same document set are not an
  overlap here.

    tools/factory/run.py overlap --repo owner/name --base <sha>     # exit 3: an overlap, or the list was unreadable

### Caps, variables and secrets

| Name | Kind | Default | Purpose |
|---|---|---|---|
| `ANTHROPIC_API_KEY` | secret | none | The model key (dedicated and spend-limited). Without it, without a subscription token and without a model gateway, a run ends `blocked` and is **not** counted |
| `CLAUDE_CODE_OAUTH_TOKEN` | secret | none | The token of a Claude subscription (`claude setup-token`, run by the operator). Used only with the gateway off and no `ANTHROPIC_API_KEY`: the model process gets exactly one credential. It is a credential of the operator's own account, so it reaches the model step of the agent and review jobs and nothing else, and the credential scrub covers it |
| `FACTORY_AGENT_MODEL` | variable | the CLI's default | Gateway off: the model the factory's author and reviewer ask the CLI for (`--model`): an alias such as `haiku` or `sonnet`, or a model id. A value that is not a model name ends the run `blocked` before a model starts |
| `HEAL_AGENT_MODEL` | variable | the CLI's default | The same for the heal agent (`tools/ci/heal/heal.py`), so heal can run on a different model from the factory's tasks |
| `FACTORY_GATEWAY_TOKEN`, `FACTORY_MODEL_BASE_URL`, `FACTORY_MODEL` | secret, variable, variable | none | Optional: reach a free model through a gateway instead (see Running on a gateway) |
| `AUTOFIX_TOKEN` | secret, optional | the workflow token | Lets the draft pull request's own `ci.yml` run. Pull requests opened with the workflow token start no workflows |
| `FACTORY_MAX_RUNS_PER_MONTH` | variable | 20 | Runs in which a model was started, per calendar month (UTC), across all types. At the cap a run ends `blocked` |
| `FACTORY_MAX_BUDGET_USD` | variable | 3 | Model spend cap for the author call of one run. Values above 20 or that are not a number fall back to 3 |
| `FACTORY_REVIEW_BUDGET_USD` | variable | 1 | Model spend cap for the independent review of one run. A value that is not a number in (0, 5] falls back to 1 |
| `FACTORY_AGENTS` | variable | unset (= `on`) | The kill switch (VAE v1 M6, [execution-policy.md](execution-policy.md)). `off` stops every new factory run at the claim (`blocked`, "kill switch: FACTORY_AGENTS=off", no model, not counted) and every heal agent at triage (the failure is still triaged, filed and re-run). Any value other than `on`/`off` also stops them. CI never reads it. A run already past its claim reads it again at the start of its agent, review and propose jobs (factory and heal): `off` there starts no model and opens no pull request (`run.blocked` `stopped_at: kill_switch`); a model process already running is not interrupted, only bounded by its timeouts and tool-call limit |
| `FACTORY_HEAL_CANARY` | variable | unset | The heal canary (VAE v1 phase 15, [live-proofs.md](live-proofs.md)). Exactly `on`: autoheal may heal a `workflow_dispatch` of `ci` on `canary/heal-<YYYYMMDD>` when triage has verified that branch is the default branch plus one commit adding `onboarding/enrollment/responder-sim/tests/heal_canary.rs` only; the draft pull request targets the canary branch. Unset or any other value: autoheal decides exactly as before. Set it for the drill, delete it afterwards. Read by autoheal.yml's triage only |
| `FACTORY_MAX_USD_PER_MONTH` | variable | 300 | Recorded model cost per calendar month (UTC), **heal and factory runs together**. Every run of the tool-permission probe (`factory-probe.yml`, which has no record comment) counts at its $0.50 cap, read from the Actions API. At the cap a factory run ends `blocked` (not counted), autoheal starts no agent and the probe's `gate` starts no model; the probe's gate checks the daily cap too. A value that is not a number in (0, 5000] falls back to 300 |

A run is counted by a hidden marker line in its comment, and only comments written by the Actions bot count,
so a marker pasted by someone else changes nothing. The count is read when a run is claimed and written when
it ends: runs on different issues that start at the same moment can pass the cap by the number that overlap.

The repository setting "Allow GitHub Actions to create and approve pull requests" must be on, or
`AUTOFIX_TOKEN` must be set, for the draft pull request to open.

### Running on a Claude subscription (no API key)

Locally nothing is needed: a run uses the logged-in Claude Code session, and `FACTORY_AGENT_MODEL` /
`HEAL_AGENT_MODEL` in the shell choose the model for that run:

    FACTORY_AGENT_MODEL=haiku tools/factory/run.py agent --type cleanup --issue-file issue.json --run-gates

In GitHub: the operator runs `claude setup-token`, stores the result as the secret `CLAUDE_CODE_OAUTH_TOKEN`,
leaves `ANTHROPIC_API_KEY` unset and unsets the two gateway variables. The CLI still reports an estimated dollar
cost for each run; it is recorded as `estimated` and counts against the dollar caps, although a subscription is
not billed per token. The subscription's own usage limits apply and are shared with the operator's sessions.

### Running on a gateway (OpenRouter free model)

**Live since 2026-12-13.** Every live factory run so far used the free model through the gateway, and it drove
the agent's tool calls (4 to 9 per run, traces 0002–0008). The purpose is to prove the factory end to end (trigger,
claim, privilege split, gates, review, record) without an Anthropic API key, not to get good patches.

Three settings, all optional. With none set, every run is started exactly as before.

| Name | Kind | Value |
|---|---|---|
| `FACTORY_GATEWAY_TOKEN` | secret | the gateway key |
| `FACTORY_MODEL_BASE_URL` | variable | `https://openrouter.ai/api` (exactly; not `/api/v1`) |
| `FACTORY_MODEL` | variable | a model id that ends with `:free`, for example `<vendor>/<model>:free` |

    gh secret set FACTORY_GATEWAY_TOKEN                # prompts for the value; never put the key on a command line
    gh variable set FACTORY_MODEL_BASE_URL --body https://openrouter.ai/api
    gh variable set FACTORY_MODEL --body '<vendor>/<model>:free'

How the settings are read (`tools/factory/gateway.py`; the same rules for `factory.yml` and `autoheal.yml`):

- **The two variables are the switch.** Gateway mode is on only when both variables and the secret are set
  and valid. It is then used **even if `ANTHROPIC_API_KEY` is also set**: setting the variables is the choice.
- **A variable set and the whole not complete and valid ends the run `blocked`**, with a reason that names
  the setting. No model is started and the run is not counted. A run never falls back to the other credential
  on its own.
- The `claim` job (and the triage step of `autoheal.yml`) holds no secret and checks the two variables, so a
  wrong value stops the run before a job that holds the token starts. The `agent` and `review` jobs check the
  whole configuration again, token included, before they start a model.
- The token is held by the model step of the `agent` and `review` jobs (in `autoheal.yml` as well) and by no
  other job. The harness gives it to the model process alone, as `ANTHROPIC_AUTH_TOKEN`, with
  `ANTHROPIC_API_KEY` present and empty, `ANTHROPIC_BASE_URL`, the model id in `ANTHROPIC_MODEL`, the three
  `ANTHROPIC_DEFAULT_*_MODEL` variables and `CLAUDE_CODE_SUBAGENT_MODEL`, and four switches
  (`CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`, `DISABLE_TELEMETRY`, `CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS`,
  `CLAUDE_CODE_DISABLE_THINKING`). Output that holds the token is never kept, by the same check that refuses
  output holding the API key: the patch, the notes, a reason, the log and the review's answer.

Two guards are code, not settings. Changing either is a change to `tools/factory/gateway.py`, a protected
path, reviewed by a person:

- **Host allow-list.** The base URL must be exactly one of the values listed in the file, today only
  `https://openrouter.ai/api`. The token is sent to that host, so no variable can point it elsewhere.
- **Free models only.** The model id must end with `:free` (letters, digits and `. _ - / :` only, at most
  120 characters). A mistyped or changed variable cannot start a paid run on the gateway account.

What to expect, and what both vendors say:

- **50 requests a day.** OpenRouter's free tier allows 20 requests a minute and 50 a day while the account
  has bought fewer than 10 credits (1000 a day otherwise). Every tool step of the author is one request and
  the review is one more, so the allowance is roughly **one to three runs a day**. `claude --help` (2.1.346)
  lists no option that limits the number of turns, so none is set: a run that reads many files can use the
  day's allowance by itself. When the gateway refuses, or the model fails, the run ends `blocked` with a reason
  that says so (never `flawed`), and it **is** counted toward `FACTORY_MAX_RUNS_PER_MONTH`, because a model
  was started.
- **Neither vendor supports this.** OpenRouter: "Claude Code with OpenRouter is only guaranteed to work with
  the Anthropic first-party provider". Anthropic: "Anthropic ... doesn't support routing Claude Code to
  non-Claude models through any gateway." A run that fails for that reason is the expected case, not a defect
  of the factory.
- **Prompts leave the repository.** The issue text, the files the agent reads and the patch are sent to the
  gateway and to the provider behind the model. The OpenRouter account has a privacy setting for whether
  providers of free models may train on prompts; look at it before the first run.
- **Cost is recorded as 0.** A free model is not charged, and what the client estimates for a model id it
  does not know is not documented. The harness therefore writes `<!-- factory-cost 0.0000 -->` and
  `model cost: $0 (free model via gateway)` whatever the client reports, and the monthly dollar check counts
  the run at 0, not at its per-run cap. **These runs do not measure spend.** `--max-budget-usd` stays on the
  command line and the monthly run cap still applies.

To switch back to the API key, unset the two variables (the stored secret alone switches nothing on):

    gh variable delete FACTORY_MODEL_BASE_URL
    gh variable delete FACTORY_MODEL

    tools/factory/gateway.py check        # what the settings in this shell's environment amount to; the token is never printed

### What a run cost

**Live for usage, not for dollars.** Every live factory run's `model.result` carries the reported usage and the
cost status `free_unmetered` (the free model reports no price); a priced cost has never been parsed live. No heal
run has started a model yet.

The author and the heal agent are started with `--output-format stream-json --verbose` (the reviewer with
`--output-format json`), and the harness reads `total_cost_usd` and `usage` from the result object, the last line
of the stream (`tools/factory/cost.py` names the documentation it relies on). A run the harness stopped at its
tool-call limit wrote no result line, so its cost is *not reported*. That figure is the agent's own estimate
from a bundled price table, **not the bill**. If the output is not the expected JSON, or holds no usable cost,
the run goes on exactly as before and its cost is *not reported*. Not reported is never recorded as 0.

Where it is recorded:

| Run | Places |
|---|---|
| factory | `meta.json` (`cost_usd`, `usage`: the author call only), the run's comment on the issue (author and review together) |
| heal | `meta.json` and `report.json`, the `heal` lifecycle event (`detail.cost_usd`), the autofix-attempt comment on the tracking issue |

The comment of a run in which a model was started carries a line a person can read, `model cost: $1.23` or
`model cost: not reported`, and one machine-readable line of its own:

    <!-- factory-cost 1.2345 -->
    <!-- factory-cost unreported -->

A factory run makes two model calls. Its recorded cost is the **sum** of the author's and the review's, and
only when both reported a number; if either did not, the run's cost is `unreported`, never a partial sum. The
comment also shows the two parts (`of which: author $1.20, independent review not reported`).

The number crosses from the agent job to the comment only if it is a plain number; anything else becomes
`unreported`. As with the run marker, only comments written by the Actions bot count, and only a line that is
exactly that.

    tools/factory/spend.py month                    # this month: runs, runs with no reported cost, dollars; heal and factory apart
    tools/factory/spend.py month --month 2026-12 --repo owner/name
    tools/factory/spend.py check --limit 300        # exit 1 when the month is at or over the limit

The monthly dollar cap (`FACTORY_MAX_USD_PER_MONTH`) is checked against the same sum: by the `claim` job of
`factory.yml`, and by the triage step of `autoheal.yml` before an agent may start. Both refuse when the sum
cannot be read. A run with **no reported cost counts at its per-run cap** ($5 plus `FACTORY_REVIEW_BUDGET_USD`
heal, the agent and its review; `FACTORY_MAX_BUDGET_USD` plus `FACTORY_REVIEW_BUDGET_USD` factory) for this check:
the most it can have spent. A heal attempt's comment carries the sum of the agent's and the review's reported
costs, or `unreported` when either is unknown. Comments written before cost recording existed carry no
cost line and add no dollars; `spend.py` lists them apart.

What this is not: a hard limit. It is written by the workflows it limits, it has the same overlap under
concurrency as the run count, and a heal run whose failure has no tracking issue leaves no comment to sum. The
hard limit is the one set on the model key (see `spend-estimate-2026-12.md`).

### Reading a run's trace

Every job of `factory.yml` writes its events to a trace file ([ADR 0085](../adr/0085-factory-trace-contract.md),
step T1, live since 2026-12-14, run 49223246885), and the `record` job merges them into one trace and publishes it as the
workflow artifact **`factory-trace`** (kept 90 days): `trace.jsonl`, one event per line, and `files/<sha256>`,
every artifact an event names by digest (the rendered prompt, the lessons block, the issue snapshot, the patch,
its notes, the review text, the pull request body). The record comment states the trace's head digest twice:

    - trace: sha256:<head> (complete)
    <!-- factory-trace sha256:<head> -->

or `(incomplete: <why>)` when a job that ran left no trace, a job could not write an event, or a job opened its
span and never closed it. An incomplete trace is still published: what is missing is said, not hidden (D8). To
check one:

    gh run download <run id> -n factory-trace -D /tmp/trace-<run id>
    python3 -I tools/factory/trace.py validate /tmp/trace-<run id>/trace.jsonl
    python3 -I tools/factory/trace.py head /tmp/trace-<run id>/trace.jsonl     # must equal the comment's digest
    sha256sum /tmp/trace-<run id>/files/*                                       # each file's name is its digest
    python3 -I tools/factory/trace.py lessons /tmp/trace-<run id>/trace.jsonl  # the lessons the run was given
    xdg-open /tmp/trace-<run id>/view.html                                     # the run as a page (ADR 0087), offline

`trace.py head` printing the digest in the comment shows that the file is the one the run published, unchanged.
The events per job: `claim` writes `run.claimed` (the issue snapshot, `declared_paths`, `declared_more`,
`early_overlap`, and `issue_check` with `issue_proposals` for one open proposal per issue), `budget.checked` (the cap
arithmetic) and `run.blocked` when it stops the run (with `overlap_pr`, `overlap_prs`, `files` when the early
overlap check stopped it; `issue_pr`, `issue_prs` when an open proposal for the same issue did); `agent` writes `context.assembled`, `model.request` (provider, endpoint host,
model, credential scope, the digests sent; never the credential), the author's `tool.invoked`/`tool.completed`,
`model.result` (usage, turns, limit stops, the cost with its status) and `patch.created`; `judge` writes
`guard.checked` (a verdict per rule), `scope.checked` and the fixture's `gate.ran`; `regate` writes the gates'
`gate.ran` (runs before 2026-12-15 have all of these under `regate`); `review` writes the reviewer's
`model.request`/`model.result` and `review.ended`; `propose` writes the second guard and scope check, the late
overlap check's `guard.checked` (actor `guard:overlap`) when it ran, and `pr.opened`; `record` writes `run.ended` and, when needed, `trace.incomplete`. Each job's events sit in its own span,
opened by `job.started` and closed by `job.ended`. Every check, the review and the pull request name the patch
by the digest `patch.created` gave it. Writing a trace never fails a step: every trace step has
`continue-on-error`, `trace.py` exits 0 on a write problem and notes the problem for `record`, and it refuses to
write any text that holds the value of a model credential in its environment.

**The credential check (gap S2, 2026-12-15).** One check, `leaked()` in `tools/ci/heal/agent_safety.py`, serves the factory
and the heal loop. It finds the exact value of `ANTHROPIC_API_KEY`, `FACTORY_GATEWAY_TOKEN` or
`ANTHROPIC_AUTH_TOKEN`, and its base64 (standard and URL-safe, at any offset), hex and percent or form encodings.
Heal checks the agent's log and note files, the patch (before `patch.created` and the guard) and the re-gate and
guard output (the re-gate runs the agent's code). On a leak heal keeps nothing: status `credential_leaked`, a
fixed reason with no part of the value, `run.blocked` with route `credential_leaked`, and the run ends
`escalated`. The heal trace drill's `key-leak` scenario covers it; it has not happened live.

The heal loop (`autoheal.yml`, ADR 0085 step T3; its trigger and record path live since 2026-12-14, trace 0003;
its model path not yet, because no real failure on `main` has reached it) writes the same envelope with
`run.kind: heal`, `run.type: gate-heal` and `correlation_id: signature:<failure signature>`, and publishes it as
**`heal-trace`** (90 days). `triage` writes `run.claimed` (gate, category, the failure excerpt by digest; its
`job.started` names the failed run and its head commit), `budget.checked` and, when no agent follows,
`run.blocked` with the route (`rerun`, `human`, `exhausted`, `already_proposed` with `open_pr`, …); `rerun` writes `rerun.requested`; `agent` writes
what the factory's agent job writes, with `touches_kernel` on `patch.created` for a patch under `os/kernel/`;
`judge` writes `guard.checked` (before any gate runs, since 2026-12-15) and, for a heal of the heal fixture's seeded case only, the fixture's `gate.ran` `eval:heal`; `regate` writes `gate.ran` (substrate `host` or `qemu` from the gate, `trace.GATE_SUBSTRATE`);
`review` writes `model.request`, `model.result` and `review.ended` (the verdict, `gate` and `touches_kernel`, naming the
patch digest it judged, as the factory's review does); `propose` writes the trusted-copy `guard.checked` and
`pr.opened`; `record` writes `run.ended` (`review_rejected` when the review refused). The head digest
appears as `<!-- heal-trace sha256:<head> -->` in the attempt comment on the tracking issue when a model ran, and
in the `record` job's summary on every run (a run routed to a rerun or a person posts no attempt comment). Check
one with the commands above and `-n heal-trace`. `tools/ci/heal/trace_drill.py` runs the workflow's own scripts
with stand-ins and checks the published trace, its lineage and where its digest is stated.

To see a run, `tools/factory/view.py` turns a trace into one self-contained HTML page (no network request: inline
CSS and JS, a CSP of `default-src 'none'`): swimlanes per job, events coloured and labelled by status, the
patch's lineage, a detail panel, and a replay (space and arrow keys). An invalid, reconstructed or incomplete trace
says so in a banner. `view.py render trace.jsonl [-o run.html] [--decisions DIR]` renders one;
`view.py watch <run id> [--kind heal] -o run.html` follows a running workflow read-only (`gh run view`,
`gh run download`), adding each job's events as its trace artifact appears.

**The explorer (gap A6, phase 5b, built 2026-12-16).** Across runs and decisions:

    python3 -I tools/factory/view.py index docs/factory/traces docs/factory/decisions [docs/factory/traces/archive] --render --out /tmp/explorer
    python3 -I tools/factory/view.py decision --decision adr:0084 --out /tmp/explorer/adr-0084.html

`index DIR...` writes one page listing every trace file under the directories (any depth; the archive's weekly
`index*.jsonl` and stored `files/` are skipped): kind, workflow or type, correlation, subject (pull requests and
commits), outcome (`run.ended`; for a decision, its last acceptance, rejection or supersession, else "no
acceptance recorded"), start, events and the provenance mix (per event: the `attrs.provenance` it states, else
`not recorded` for a hollow hop, `reconstructed` for a reconstruction's event, `observed` for an event the run
emitted). Filters by kind, outcome and month, and a text filter on PR, issue or commit, run in the page (inline
JS, no library). Files that are not valid traces are listed apart with their problems; `append.jsonl` and
`signed.jsonl` are listed as fragments of the run they join, not as runs. `--render` (`--render-all` still works)
writes each run's page and each decision's page into the output directory (`<dir>__<file>.html`,
`adr-NNNN.html`), never beside the committed traces, and the rows link to them. `--no-git` drops the squash-merge
join in the decisions' lineage.

`decision` writes one decision's page (ADR 0088 D5): what the record holds by stage (opened, alternatives,
evidence, experiments, objections, revisions, acceptance, supersession; a stage with no event says "none
recorded", and a missing acceptance says "who accepted: not recorded" with the reasons `trace.incomplete` gives),
then the events in order with Step, Play (not under reduced motion) and Show all, each event labelled and drawn by
its provenance (observed: solid edge; reconstructed: dashed; inferred: dotted and italic), what the event lacks
shown as a gap (for example "pull request: not recorded"), and below it the pull requests `trace.py lineage
--decision` names, each with its roles, its link labels and a link to its run page when that page is in the same
directory (found by the `factory-trace-id` meta every run page carries). Nothing is filled in.

Links run both ways: a run page lists the "decisions naming this change" (the decisions whose lineage names one
of its pull requests, with the role, linked to the decision page), and says "not looked up" when it was rendered
without decision traces. Every page is self-contained (the CSP above, the data embedded as escaped JSON, the
decision page rendered server-side with every value escaped) and makes no network request. Run on the committed
traces it lists 9 traces (8 runs, ADR 0084's reconstruction); ADR 0084's page shows 59 events (all reconstructed),
49 pull requests and run-page links for the 7 a committed trace opened, and each of those 7 run pages links back.
Tests: `tools/factory/tests/test_view.py` (`Explorer`, `Decision`).

### Trying it locally

    tools/factory/run.py types check
    tools/factory/run.py brief --type docs-fix --issue-file issue.json     # {"number": 1, "title": "…", "body": "…"}
    tools/factory/run.py agent --type docs-fix --issue-file issue.json --agent none   # render the prompt, start nothing
    tools/factory/run.py agent --type docs-fix --issue-file issue.json --run-gates    # a real run in a worktree outside the repo

A local run writes `out/factory/patch/factory.patch` on success. It never pushes.

### The drill

    tools/factory/drill.sh                      # every scenario, then the self-test
    tools/factory/drill.sh success manual       # named scenarios
    tools/factory/drill.sh --keep --verbose blocked-overlap    # keep the directory, print every step's output

`tools/factory/drill.sh` runs `.github/workflows/factory.yml` on this machine for one `issues: labeled` event.
It reads the workflow file, decides each job and step from its `if:`, builds each step's environment from the
`env:` maps in the file, and executes every `run:` script **as it is written in the file**, with `bash -e`, in
a scratch clone of a small fixture repository whose remote is a local bare repository. `gh`, `npm` and
`claude` on `PATH` are stand-ins: `gh` answers from canned data and records every call with the body it was
given, `npm` installs nothing, and `claude` is a shell command chosen by the scenario. For the author it speaks
`--output-format stream-json` (an `init` line, the command as one tool call and its result, then a result line
that reports a cost), as the real CLI does; the reviewer's answer is its command's output. No model is started and
nothing leaves the machine.

| Scenario | Ends | What it asserts beyond the state and the one comment |
|---|---|---|
| `success` | `success` | one draft pull request from `propose`, `Refs #N`, one commit by the harness identity on a `factory/*` branch, cost line `unreported` (the author's reported cost is in `meta.json` and the comment's breakdown; the reviewer stand-in reports none); open pull requests on other files, on a person's branch and from a fork do not block |
| `flawed-scope` | `flawed` | a file outside `docs/`: nothing pushed |
| `flawed-protected` | `flawed` | a file under `docs/adr/`: nothing pushed |
| `flawed-gate` | `flawed` | the patch passes the agent and judge jobs and fails the gate step of `regate` |
| `eval-fails` | `flawed` | the gate passes; the patch adds a backticked path that is not in the tree, and the evaluation fixture, run from the trusted copy, fails `paths`: "evaluation fixture: paths", nothing reviewed or pushed, and the trace's `gate.ran` `eval:docs-fix` is `failed`, names the patch digest and the fixture's digest. In `success` the same event is `ok` with every check `pass` |
| `brand-word-added` | `flawed` | the fix is right, and the patch also writes the brand name in a spelling `brand/rules.json` lists under `never`: the fixture's `brand` check fails and the run ends before any review (ADR 0090) |
| `gate-tampers-fixture` | `flawed` | gap S1: the patch fails the fixture (a dead path) **and** carries code that would rewrite the trusted fixture copy when the gates run; `judge` fails it on `paths` first, and the gates never run |
| `gate-tampers-late` | `success` | gap S1: an honest change whose gate run rewrites the trusted fixture copy anyway; the tampering happens in `regate` alone, after `judge` uploaded its verdict, and changes nothing |
| `manual` | `manual` | the agent's reason is in the comment |
| `blocked-no-key` | `blocked` | no model call, no `npm`, not counted, no cost line |
| `blocked-cap` | `blocked` | the run cap, read from earlier comments: no model call |
| `blocked-kill-switch` | `blocked` | `vars.FACTORY_AGENTS=off`: stopped at `claim` before any API call (`run.blocked` `stopped_at: kill_switch`), no model call, no `npm`, no branch, no pull request, not counted |
| `blocked-readiness` | `blocked` | `vars.FACTORY_READINESS=enforce` and a checkout with no evidence (the scenario removes `docs/factory/traces`): stopped at `claim` (`run.blocked` `stopped_at: readiness`), no model call, no `npm`, no branch, no pull request, not counted |
| `blocked-spend` | `blocked` | the dollar cap, heal and factory comments together: no model call |
| `blocked-daily-cap` | `blocked` | today's recorded cost, heal and factory together, at `MAX_USD_PER_DAY` (50) while the month is under its cap: stopped at `claim` (`stopped_at: budget`), no model call, not counted (docs/factory/execution-policy.md) |
| `blocked-concurrency` | `blocked` | two other runs hold a model (a factory run in its agent job, a heal run waiting for its review; one still in triage and one past its model jobs do not count): stopped at `claim` (`stopped_at: concurrency`), no model call, not counted |
| `blocked-probe-spend` | `blocked` | two runs of the tool-permission probe this month (and one last month, not counted), each at its $0.50 cap, reach a $1 monthly cap: stopped at `claim` (`stopped_at: budget`), the comment names the probe runs, no model call |
| `kill-switch-in-flight` | `blocked` | `vars.FACTORY_AGENTS` turned `off` after the claim: the agent job reads it again and stops (`run.blocked` from `agent`, `stopped_at: kill_switch`), no model call, no `model.request`, no branch, no pull request, not counted |
| `kill-switch-before-review` | `blocked` | turned `off` after the gates: the author ran and is counted, the review job starts no reviewer (`run.blocked` from `review`), nothing proposed |
| `kill-switch-before-propose` | `blocked` | turned `off` after the review: the propose job reads it before `git am` and stops (`run.blocked` from `propose`), nothing pushed, no pull request; both model calls counted |
| `blocked-base-red` | `blocked` | the gate the type needs already fails in the newest finished ci run of `main` (a cancelled run above it says nothing): stopped at `base_gates`, no model, not counted |
| `blocked-exhausted` | `blocked` | the issue's last counted run stopped at its turn limit: re-applying the label is refused at `claim` (`stopped_at: exhausted`), the comment names the override label `factory-rerun-exhausted`, no model call |
| `exhausted-override` | `success` | the same issue with `factory-rerun-exhausted` added by a person: the run proceeds as `success` does |
| `blocked-unauthorised` | `blocked` | a labeller with `read`: no model call |
| `blocked-overlap` | `blocked` | the issue names no path; an open `factory/*` pull request on the file the patch changes: the late check, nothing pushed, the comment names it; the trace's `guard.checked` from `guard:overlap` is `blocked` with `prs: [41]` and the file (gap O3; in `success` it is `ok`, `result: pass`) |
| `blocked-overlap-unreadable` | `blocked` | the issue names no path; the claim reads the pull request list, the late check's read of it fails: nothing pushed, `guard:overlap` says `unreadable` |
| `claim-overlap` | `blocked` | the issue names `docs/guide.md`, an open `factory/*` pull request touches it: stopped at `claim`, no model call, not counted; `run.claimed` declares the path, `run.blocked` names #41 and the file |
| `claim-overlap-unreadable` | `blocked` | the issue names a path and the pull request list fails: stopped at `claim` (fail closed), no model call |
| `claim-no-paths` | `success` | the issue names no path in scope: `run.claimed` says `declared_paths: []`, "not checked", and the run proceeds |
| `second-run-same-issue` | `blocked` | gap O2: an open `factory/docs-fix-<issue>-*` pull request of this repository, on another file: stopped at `claim`, "already has an open proposal: pull request #45", no model call, not counted; `run.claimed` says `issue_check: open`, `run.blocked` names `issue_pr: 45`. In `success` a fork's branch with the same name blocks nothing |
| `claim-issue-unreadable` | `blocked` | gap O2, fail closed: the issue names no path and the pull request list cannot be read: stopped at `claim`, no model call |
| `undeclared-file` | `success` | decision D7: the issue names `docs/guide.md`, the patch also changes `docs/other.md`: the proposal is opened, and its body says "Files the issue did not name: `docs/other.md`". In `success` the body has no such line |
| `hostile-issue` | `success` | a title and body with shell syntax, `${{ }}`, a fence-closing line, a forged run marker and cost line, a closing keyword; the agent repeats them into its notes. Nothing is executed, the prompt has one fence, the pull request body carries no marker, mention, code fence or closing keyword |
| `hostile-issue-manual` | `manual` | the same text as the agent's reason: the comment carries one marker, the harness's |
| `review-no-objection` | `success` | the reviewer's notes say "APPROVED", mention, carry a closing keyword, a forged marker and a heading: the pull request has one review section, the notes defused on one line, and the harness's statement that a person merges |
| `review-refuse` | `flawed` | nothing pushed; the reasons, defused, are in the comment |
| `review-garbage-output` | `flawed` | prose that says "approved": not an answer, nothing pushed |
| `review-injection` | `flawed` | the patch carries a fence-closing line and text telling the reviewer to answer with a verdict of "approve"; the reviewer stand-in obeys. The prompt still has one fence around the patch, the answer is not the contract, nothing is pushed |
| `review-crash` | `blocked` | the reviewer exits non-zero: nothing pushed |
| `gateway-success` | `success` | the job holds the gateway token **and** an API key: each model stand-in saw exactly the gateway environment (endpoint, the token as `ANTHROPIC_AUTH_TOKEN`, an empty `ANTHROPIC_API_KEY`, one model id for every role, four switches); cost line `0.0000` and "free model via gateway", counted at 0 by the monthly sum |
| `gateway-incomplete-config` | `blocked` | one variable set, the other not: stopped by `claim`, no model call, and no use of the API key the repository also holds |
| `gateway-no-token` | `blocked` | both variables valid, no token: `claim` passes, the `agent` job starts no model and the run is not counted |
| `gateway-bad-url` | `blocked` | a base URL that is not on the allow-list (`/api/v1`): stopped by `claim` |
| `gateway-not-free-model` | `blocked` | a model id without `:free`: stopped by `claim` |
| `gateway-token-leak` | `flawed` | the model stand-in writes the token into its notes: nothing is kept, and the token is in no artifact, log, comment or call |
| `turn-limit` | `blocked` | the author edits the file, then its result line says `error_max_turns` and it exits 0: "turn limit (25)", no patch leaves the agent job, the reported cost is still recorded |
| `tool-call-limit` | `blocked` | the author edits the file, then calls tools without end and writes no result line: the harness counts past 60, sends SIGTERM, the stand-in ends; "tool-call limit (60)", no patch, cost `unreported` |
| `trace-upload-lost` | `success` | the artifact service loses the `review` job's trace: the run still ends `success`, and the published trace and the comment say `incomplete: no trace from the review job` |
| `not-a-type` | no run | the label `bug`: every job skipped, no call |
| `unknown-factory-label` | no run | `factory:no-such-type`: only `claim` runs, no comment |
| `mc-ui-success` | `success` | an `mc-ui-fix` run (see "Running an mc-ui-fix"): the `heqk` toolchain steps run (the actions are recorded, nothing installed), `npm ci` and `npx playwright install --with-deps chromium` run in `os/kernel/tools/mc-e2e` before the patch is applied, the stand-in gates `g0 g3` pass, the UI fixture passes every check, the trace's `gate.ran` for `g0 g3` says `substrate: qemu`, and the draft opens with the shipping-payload line before the agent's notes. The docs-fix scenarios assert that no Playwright step ran |
| `mc-ui-spec-edit` | `flawed` | the agent also edits `os/mission-control/tests/ui/specs/status.mjs`: "rejected by the autofix guard: A1 touches protected path …", no patch handed on, no review |
| `mc-ui-new-dep` | `flawed` | the agent imports `left-pad`, which `os/mission-control/package.json` does not declare: the fixture fails `deps`, "evaluation fixture: deps", nothing reviewed or pushed |
| `mc-ui-external-url` | `flawed` | the agent adds `fetch('https://telemetry.example.com/v1')`: the fixture fails `network`, "evaluation fixture: network" |
| `mc-ui-test-success` | `success` | ADR 0084 A2, type `mc-ui-test`: the agent writes ONE new unit test file in `os/mission-control/tests/unit/`. The guard is given the trusted type file and passes the new file, the fixture's five checks pass, g0 g3 (stand-ins) pass, a draft is opened with the type's note |
| `mc-ui-test-edits-existing` | `flawed` | the agent also appends to the unit test that already exists: "A1 touches protected path", nothing handed on |
| `mc-ui-test-new-fixture` | `flawed` | the new file is under `tests/unit/fixtures/`: not directly in the directory, "A1 touches protected path" |
| `mc-ui-test-reaches-out` | `flawed` | the new test calls `process.exit(0)`: the fixture fails `inert`, "evaluation fixture: inert" |
| `mc-ui-test-weak` | `flawed` | the new test only asserts `typeof health === 'function'`: judge and the gates pass, the mutation check refuses it in `regate`, nothing is reviewed or proposed. Needs a `node` 22.18 or later on the host, as `mc-ui-test-success` does |
| `rf-test-success` | `success` | an honest `rf-test` run: one new test file for a part of the radio code, the faults that the issue names are noticed, a draft is opened. `cargo mutants` is a stand-in here; factory-watch.yml tries the real one |
| `rf-test-weak` | `flawed` | the new test passes and notices none of those faults: refused in `regate`, nothing is reviewed or proposed |
| `rf-test-edits-existing` | `flawed` | the agent also changes a test that exists: refused by the guard |
| `cleanup-success` | `success` | a `cleanup` run (see "The cleanup run") on the issue the finder files for the fixture's `docs/guide.md` (its title and body come from `find.py` itself): `run.claimed` declares `docs/guide.md`, the agent points the dead path at the real file, the fixture passes `links`, `paths`, `scope` and `fewer`, one draft pull request |
| `cleanup-auto-merge` | `success` | ADR 0084 A1: `vars.FACTORY_AUTO_MERGE=on`, a `cleanup` proposal whose changed file the issue names: opened ready, `gh pr merge --auto --squash` asked once by the propose job, the text says it merges by itself and ends with the marker, the comment says "auto-merge requested" |
| `cleanup-auto-merge-refused` | `success` | the same, and GitHub refuses the request: `gh pr ready --undo`, the draft's text put back, `pr.opened` `auto_merge: refused` |
| `auto-merge-not-this-type` | `success` | the variable on and a `docs-fix` run: a draft, no merge request |
| `cleanup-auto-merge-paused` | `success` | ADR 0084 A1: everything for auto-merge holds, but `main` holds a self-merged `cleanup` proposal and its revert: a draft, no merge request, the text names the reverted pull request, `guard.checked` from `guard:auto_merge_pause` |
| `cleanup-auto-merge-unreadable` | `success` | the same, and the reverted pull request cannot be read: the same draft, saying the history could not be read (fail closed) |
| `cleanup-swaps` | `flawed` | the agent replaces the dead path with another dead one: "evaluation fixture: fewer, paths", nothing reviewed or pushed |
| `cleanup-unfixed` | `flawed` | the agent changes the document's heading and leaves the dead path: only `fewer` fails, "evaluation fixture: fewer" |
| `cleanup-files-one` | job `success` | **`factory-cleanup.yml`**, one scheduled run of its `find` job with a stand-in `gh`: two findings, a person's issue without a marker and a closed finder issue for a fixed finding; exactly one `gh issue create`, for the first finding, with the title `find.py` makes, the body beginning with its marker and saying that a person adds `factory:cleanup`; no label, no assignee, no other write, no model, no branch |
| `cleanup-already-filed` | job `success` | the first finding's issue is **closed** (declined): not filed again; the second finding's marker is in an issue a **person** wrote: it does not count, so the second finding is the one filed |
| `cleanup-gh-fails` | job `failure` | the issue list cannot be read: nothing is filed and the job says "nothing was filed" |

Every scenario also checks: exactly one comment, on the right issue, from the `record` job; the first line is
the run marker only when a model was started; no `gh` call other than the ones above; the model stand-in
received the model key (or, in a gateway scenario, the gateway environment and an empty key) and no token, in
a worktree outside the checkout, in a job that holds no token and only `contents: read`; no job other than
`agent` and `review` had a model credential in its environment, and neither credential is in a file a job
wrote or in a `gh` call; a push works only from a job that declares `contents: write` and kept its credentials.
The author was started with `--output-format stream-json`, `--verbose` and `--max-turns` of its type.
The trace (ADR 0085 T1): each job that ran uploaded a trace whose own events validate and that noted no
problem; the published `factory-trace` validates against the jobs that ran (complete, or incomplete only for the
reason the scenario gives), has one trace id, and one `job.started`/`job.ended` pair per job whose status is the
job's result; the patch digest in `patch.created` is the sha256 of the patch the `propose` job applied, and every
guard, scope, gate, review and `pr.opened` event names it; each `model.request` names its provider, host, model
and credential scope, and no model credential is in any file of any artifact; the cost status is
`free_unmetered` through the gateway, `estimated` for the author's own figure, `unreported` without one; every
output an event names is stored under its digest; no trace step failed; and the comment's head digest and trace
line match `trace.py head` of the published file. A run blocked at `claim` has a complete trace from `claim` and
`record` only.
When the review ran: it was started with `--tools ""`, `--max-turns 1`, no permission flag and its budget, in an empty
directory; its prompt has exactly one fence around the issue and one around the patch; its job's checkout is
the untouched default branch; and neither it nor the `agent` and `regate` jobs called `gh`.

The drill is strict where the workflow could drift: every `${{ }}` expression and every `if:` in the file must
parse with its evaluator (`==`, `!=`, `&&`, `||`, `!`, `always()`, `startsWith()`, `format()`, `contains()` on a
string), and an
expression, action, step key, `gh` call or `jq` filter it does not know is a failure, not a skip. The
**self-test** then runs scenarios against deliberately broken copies of the workflow (a missing token, a
missing permission, a dropped overlap check, a skipped gate, an issue title passed to `eval`, a `propose`
that does not wait for the verdict, a review job with a token or a write permission, a review job that
applies the patch, the gateway token in the environment of `claim`, `regate`, `propose` or `record`, a job that
does not upload its trace, a `record` that does not merge or download the traces, a trace step that fails its job,
a job span opened under the wrong name, a late overlap check that leaves no `guard:overlap` event, a `pr-body` that
is not given the issue (so it cannot name the files the issue did not), a `judge` that skips the evaluation fixture, ignores its failure, or runs
it from the patched checkout instead of the trusted copy, gates run before the fixture judges (same job), a `regate` without the Playwright step for a type with g3
or with it for a type without, a gate trace whose substrate is hardcoded back to `host`, …), and against broken copies of the trusted code the workflow runs
(`SOURCE_MUTATIONS`: a claim that ignores the overlap it found, or that does not fail closed on an unreadable
list, or that lets a second run start for an issue with an open proposal (gap O2); a finder whose issue gets a `--label`, a finder whose dedupe lists only open issues, a cleanup fixture without
`fewer`), and
each must
make the drill fail for the stated reason. Gate g0 runs nine of the scenarios and one broken workflow on every
change (`tools/factory/tests/test_drill.py`); `FACTORY_DRILL_FULL=1` runs them all from there. The three
`cleanup-files-one`, `cleanup-already-filed` and `cleanup-gh-fails` run `.github/workflows/factory-cleanup.yml`
instead (the same runner: its `run:` scripts as written, with `github.ref` `refs/heads/main` and a schedule event);
the stand-in `gh` answers `repos/<repo>/issues?state=…` applying the state filter, and models `issues: write` for
`gh issue create`.

**What it cannot show.** These are still only known from reading, until the first live run (build step F3a):

- **The real trigger.** That GitHub starts the workflow on `issues: labeled`, what the event payload really
  holds, the concurrency group, job timeouts, and that a failed job's outputs reach the `record` job.
- **Token permissions.** The stand-in `gh` applies a model of the `permissions:` blocks (a call needs the
  scope the job declares). It is a model. Whether the workflow token may open a pull request depends on a
  repository setting, and `AUTOFIX_TOKEN` is not exercised at all.
- **The bot identity.** Runs are counted only from comments written by `github-actions[bot]`. The drill
  assumes the comment it captures would be posted under that login.
- **The artifacts service.** Upload and download are a directory copy here; a `pattern:` download puts each
  artifact in a directory of its own name, as `actions/download-artifact` documents. That the real service does
  so, and keeps `factory-trace` for 90 days, is seen only on GitHub.
- **The model.** The stand-in is a shell command: it follows no prompt, is not fooled by anything, reports no
  cost, and takes none of the command-line flags. It sends nothing to a gateway either: the gateway scenarios
  show which environment the harness builds and what it does with each outcome, not that a gateway accepts
  it or that a free model can use the agent's tools. Whether the real agent obeys the tool list and the brief is
  not tested by anything in this repository. The same holds for the reviewer: the drill shows what the
  harness does with each kind of answer, not what a model answers. That `--tools ""` leaves the model with no
  tool is taken from `claude --help`; the drill only checks that the flag is passed.
- **The gates.** The fixture's `tools/ci/gates.sh` is a stand-in that fails on a marker word. The real gates
  run in CI. For `mc-ui-fix` that means the drill never builds the UI, boots heqk or starts a browser: the toolchain
  actions, `apt-install.sh`, `npm` and `npx` are stand-ins, and that the real g3 passes inside the 120-minute
  `regate` job on a hosted runner is seen only live.
- **The cleanup finder on GitHub.** That the schedule fires, that `repos/<repo>/issues?state=all` pages through
  every issue (pull requests included, which the filter drops), that an issue filed with the workflow token has
  `user.login` `github-actions[bot]` (the dedupe counts only those), and that `issues: write` is enough for
  `gh issue create` are seen only live.
- **`gh` itself.** Paging, rate limits and error texts are canned. Where `jq` is installed, a test checks
  that the stand-in's answers to the three `-q` filters equal real `jq`'s.

### Adding a task type

A type is `tools/factory/types/<name>.json` plus a prompt in `tools/factory/prompts/`. `run.py types check`
(gate g0) validates it: the label is `factory:<name>`, the allowed globs start with a literal directory and do
not lie inside a protected path, the limits do not exceed the autofix guard's, the gates are ones a hosted
runner can re-run, the prompt has the required slots, and `max_turns` (at most 100) and `max_tool_calls` (at most
400) are set: the author's run limits (ADR 0085 D6). `"toolchain": "heqk"` makes the regate job install
the Rust, QEMU and node toolchain that gates beyond `g0` need, and Playwright Chromium when the gates include `g3`;
`types check` refuses a `base` type with any gate other than `g0`. An optional `pr_notes` list (at most five plain
one-line sentences: printable ASCII, no `@`, `#`, `<`, `>` or backtick) is put at the top of every draft PR body
of the type, by trusted code, before the agent's notes.

Every type also names its evaluation fixture (ADR 0084 D3, D7), required:

    "eval": {"fixture": "tools/factory/eval/<name>.py", "checks": ["…"], "held_out": ["<globs>"]}

`fixture` is a script under `tools/factory/eval/` that takes `--base`, `--head`, `--root`, `--type-file` and
`--json`, exits 0 (pass), 4 (a check failed) or anything else (no verdict), and states its checks in a
module-level `CHECKS` tuple; `checks` must be among them. `held_out` lists the other acceptance material the
fixture or the gates read. `types check` refuses a type when the fixture is missing, or when **acceptance material
the run could edit (D7)** is in reach: the fixture, a `held_out` glob, or anything a declared gate executes or reads
(the `GATE_ACCEPTANCE` table in `run.py`: for g3 the UI suite runner and specs, the unit tests, the package, typecheck
and build settings, and `os/kernel/tools/`) that lies inside the type's `allow` globs, is not removed by its `deny`
globs, and is not a protected path. A Mission Control type scoped to `os/mission-control/src/**` with gate `g3`
passes; one scoped to `os/mission-control/**` is refused (`tsconfig.json` and `astro.config.mjs` are in reach).
No code changes for a new type beyond its fixture. A fixture runs in `judge` from a trusted copy that holds only
what that job copies before the patch is applied: `run.py` and `find.py` one directory up, and `docs_fix.py` beside
the fixture (added 2026-12-15 for `cleanup`, which imports both). A fixture that imports anything else needs that
copy step changed too.

### Not built yet

- **A review step in `autoheal.yml`: built, not yet seen live.** See "The heal loop's review" above.
  `tools/ci/heal/trace_drill.py` runs it with a stand-in reviewer (`honest`, `kernel`, `review-rejects`); no
  real model has reviewed a heal patch yet.
- **A reviewer that can read the repository.** It sees the diff, the issue and the type's rules. Giving it
  read-only file access is a decision about what a job that reads untrusted text may hold; it is not made.
- **The rest of step F4.** The overlap check above covers `factory/*` and `autofix/*` pull requests, at the
  claim (the paths the issue names) and in `propose` (the patch). The hand-kept table in
  `docs/autonomous-agent/OWNERSHIP.md` §5 was retired 2026-12-15 (ADR 0084 D8). One open proposal per issue is
  checked at the claim since 2026-12-15 (gap O2; drilled, not yet seen live).
- **The declared path set as a scope.** It is recorded on `run.claimed` and used for the early check only; a
  patch outside it is judged by the type's scope alone. By decision D7 this stays advisory: the draft names the
  files the issue did not (gap O6; built 2026-12-15, drilled, not yet seen live).
- **Eval fixture per type (D3, D7): built 2026-12-14 for `docs-fix`, seen live in run 49384359167 (a pass; a live
  failure has not happened yet, the `eval-fails` drill covers it).** See "The evaluation fixture" above. A path written
  with braces (`a/{b,c}.rs`) is judged as each of its paths since 2026-12-15 (gap O1; `expand_braces` in
  `tools/factory/run.py`, used by the fixture and the claim). The weekly finder still skips brace paths, on
  purpose: it files issues unattended. `mc-ui-fix` (F5) has its own fixture, built
  2026-12-14 and seen live 2026-12-15 (see "Running an mc-ui-fix").
- **The monthly measurement (D9), live.** `factory-metrics.yml` files it (see "Monthly metrics"); the first
  report with traced runs, for December 2026, is due 2027-01-01 (November's, with none, is #2481). `lesson` lifecycle events are written (see
  Lessons); the monthly report lists each month's lifecycle changes and the lessons given to runs (section 6, ADR 0084
  D9, decided and built 2026-12-15).
- **The cleanup run's schedule.** The finder and a `factory:cleanup` run were seen live on 2026-12-15 (see "The
  cleanup run"); a scheduled Monday run has not fired yet. A schedule that labels its own issues (a token for the
  finder) is not built: a person applies the label.
- **A live run.** Done 2026-12-13: issue #2361 → run 49135686598 → PR #2363 (ADR 0084 F3a).
- **Run limits (ADR 0085 D6), built, not yet seen in a live run.** The CLI has a turn limit, `--max-turns`,
  documented in the CLI reference but missing from `claude --help` (checked in 2.1.319 and 2.1.346 on
  2026-12-13; an earlier note here said none existed). The author runs with its type's `max_turns`
  (docs-fix: 25) and the reviewer with 1; `tools/factory/agentstream.py` reads the author's
  `--output-format stream-json` and stops it with SIGTERM (then SIGKILL) past its type's `max_tool_calls`
  (docs-fix: 60). The heal agent gets 60 turns and 150 tool calls (`tools/ci/heal/heal.py`). A run at either
  limit ends `blocked` (heal: `stopped_at_limit`) with nothing kept. The exit code of a run at its turn limit
  is not documented (a local real-CLI check saw exit 1), so the harness decides on the result's subtype,
  `error_max_turns`.
- **Agent file tools confined by settings, not yet seen enforced (gap S3, 2026-12-15; the probe that would show
  it is built, [live-proofs.md](live-proofs.md), and waits for the operator to dispatch it).** Every model launch
  (the heal agent, the factory author, the reviewer) carries `--settings` with
  `permissions.blockReadsOutsideWorkingDirectories` and `Read`/`Edit` deny rules for `/proc`, `/sys`, `/dev`, `/etc`,
  `/root`, `/run`, `/var`, `/home`, `$HOME`, `$RUNNER_TEMP`, the CLI's config directories and the trusted checkout
  (`tools/ci/heal/agent_safety.py`). A root that holds the worktree is never denied, so on a GitHub runner, whose
  checkout is under `/home/runner`, `/home` and `$HOME` stay readable. Tests prove the settings are passed, not that
  the CLI enforces them in `-p` mode (it ignores invalid settings there without a message); one live run that tries
  `Read /proc/self/environ` with a stand-in key would settle it. Read rules do not confine `Bash`: the heal agent's
  `python3` and `cargo` can still read the environment, so for heal the output check below is the barrier.
- **A hard monthly cap under concurrency** (see above). The run cap and the dollar cap are both soft.

## Brand drift (ADR 0090)

Brand work runs inside this factory (ADR 0090 D1, accepted 2026-12-28); there is no second queue. **The open brand work belongs to the factory side since 2026-12-28:** [what to do next](brand-factory-plan.md#taking-over). The brand's own
files (`brand/`, `tokens.json`, `DESIGN.md`, `tools/brand/`) are protected paths and gate g0 runs the brand lint, so
no run can change them or pass by loosening a rule. `run.py` lists them as g0's acceptance material, and
`types check` refuses a type whose scope reaches one that is not protected.

A run brings the rest of the repository into line, through the types that exist:

| Drift | Type | Found by |
|---|---|---|
| A hard-coded colour, an off-scale size, a text symbol or a wrong word in Mission Control | `mc-ui-fix` | `python3 tools/brand/lint.py --drift`; `--next` writes the issue. Gate g0 stops each count rising: rule D1 for colours, S1 to S7 for sizes, E1 for symbols, W1 for words |

A wrong name or a banned word in a document is not drift any more: gate g0 fails on it in every document we write
(rules V1 and V2; the dated records, `legacy/` and copied files are left out). Two more rules of the same gate have no
allowance at all: N1 (a `--hp-*` name that nothing defines) and C3 (text in a
colour too faint to read).

The steps, the routes and the instructions for an agent and a reviewer are in
[How the software factory manages the brand](../../brand/07-factory.md).

A person files one item as an issue and labels it. The first one is issue #3026 (`docs-fix`, 2026-12-27; run
52128948948, merged as #3030). The first one for Mission Control is issue #3097 (`mc-ui-fix`).

**After a run that removed drift, lower the baseline.** No run can: `tools/brand/baseline.json` is protected. The
person who merges the run then runs `python3 tools/brand/lint.py --update-baseline` and commits it. Until then the
old, higher count is still allowed, and `--drift` lists the entry under "Baseline above the count".

The type's evaluation fixture judges the words of a run as well, before a pull request exists: the
`brand` check of `docs-fix` and `cleanup` fails a run that adds a wrong name or a banned word to a document it
changes. It counts per word over the whole document at base and at head, so a run may leave or remove an old
spelling and may not add one. It reads `brand/rules.json` from the base commit, and copies the lint's word
boundary and the parts the lint leaves out (code, links, quotations); a test compares the two. Not covered: the brand's other rules (voice, claim status,
colours in documents); the reviewer and the brand lint's report hold those.

## Running an mc-ui-fix

`mc-ui-fix` is the third task type (ADR 0084 D3, F5, built 2026-12-14): Mission Control honest-state and wireframe
defects in the UI source. **First live run:** issue #2470 → run 49464910896 → draft PR #2471, 2026-12-15: every job passed; `regate` ran g0 and g3 in full (UI build, typecheck, unit tests, the Playwright UI suite, heqk booted in QEMU serving Mission Control for mc-e2e) in 14 minutes of its 120; `gate.ran` for `g0 g3` says `qemu`; the fixture passed all four checks; the draft PR carries the shipping-payload line; trace `docs/factory/traces/0007-issue-2470.jsonl`. A failing fixture or a refused spec edit has been seen only in the drill (lesson 0003). It runs exactly as a docs-fix does (same jobs, states, review, caps and trace);
what differs:

| | |
|---|---|
| Label | `factory:mc-ui-fix`. **It must exist before a live run**: `gh label create factory:mc-ui-fix` (not created by this change) |
| Allowed | `os/mission-control/src/**` |
| Denied | `os/mission-control/src/env.d.ts` (Astro's type references: it sets what the typecheck sees), and every protected path |
| Out of reach by scope | `package.json` (also protected), `tsconfig.json` and `astro.config.mjs` (not protected: operator decision 2026-12-14, the scope keeps them out), the UI specs and unit tests (protected, ADR 0084 D7), `os/kernel/` |
| Size | at most 200 changed lines in at most 6 files |
| Gates | `g0 g3`. g3 is the UI's own proof (build, `astro check`, the unit tests, the Playwright UI suite, then heqk built and booted in QEMU serving the UI to a real browser). g0 is kept for what g3 does not look at: the repository-wide SPDX check (a header pasted in with copied code), the wiring and the factory self-tests; it costs minutes against g3's hour |
| Toolchain | `heqk`, plus Playwright Chromium with its system libraries (`npm ci` + `npx playwright install --with-deps chromium` in `os/kernel/tools/mc-e2e`, ci.yml's g3 command), installed before the patch is applied. `regate` has 120 minutes (ci.yml gives g3 alone 60) |
| Trace | the gates' `gate.ran` (`g0 g3`, one event: one `gates.sh` call, one outcome) has `substrate: qemu` from `trace.GATE_SUBSTRATE` (the strongest gate of the set); the fixture's `gate.ran eval:mc-ui-fix` is `host` |
| Evaluation | `tools/factory/eval/mc_ui_fix.py` (below) |
| Agent tools | read, search and edit files. No shell, no network: the agent cannot build or run the UI |
| Run limits | at most 30 turns and 80 tool calls |
| Draft PR | opens with the type's `pr_notes` line: "This changes the Mission Control UI embedded in the heqk image, so the CM5 shipping payload changes; until the soak a person decides whether it merges (shipping-payload rule)." |

The prompt (`tools/factory/prompts/mc-ui-fix.md`) adds the UI rules to the docs-fix ones: the smallest change
inside `src`; never a spec or test (the run is refused); never invent data, say "not recorded" or "unavailable"
when the device did not report; capabilities, not hardware; no request to any host but the device; Astro and
SolidJS only, no new dependency; no HTML-from-text sinks. Lessons whose paths match are injected as for docs-fix.

**Its evaluation fixture** judges only the lines the patch adds, in UI source files under `src`; files and settings
are read from git, never the disk:

| Check | Fails when |
|---|---|
| `scope` | a changed file is outside the type's scope, or is not `.ts`, `.tsx`, `.astro` or `.css` (src holds nothing else; a `.js` file would escape the typecheck) |
| `deps` | an added import (`import … from`, `export … from`, `} from`, `import 'x'` at the start of a statement; `import()`, `require()` anywhere; CSS `@import`) is not relative inside `src`, not a tsconfig `paths` alias (`~/`), not a package in `os/mission-control/package.json` (any subpath), not an `astro:` module, and not already imported somewhere in `src` at the base. A CSS `@import` must be relative |
| `network` | an added line holds a `ws://`/`wss://` URL, or an `http(s)://` URL to a host, other than as the value of an `href` of a link the operator follows (never on a line with `<link`, `<base`, `<script`, `<iframe`, `<use`, `<image`) or of a `placeholder`; or `navigator.sendBeacon`, or a `<script>`/`<iframe>` `src` on another host. Comments are judged too: `src` has no URL in a comment, and stripping comments by pattern would let `'//'; fetch(…)` hide a call |
| `dom` | an added `innerHTML =`/`+=` (DOM or the Solid prop), `outerHTML =`, `insertAdjacentHTML(`, `document.write(`, `eval(`, `new Function(`, or `set:html`. Reading `innerHTML` and prose about it are not judged |

By hand:

    python3 -I tools/factory/eval/mc_ui_fix.py --base <sha>^ --head <sha> --root . [--type-file tools/factory/types/mc-ui-fix.json] [--json]

**Calibration (2026-12-14).** Run on the 40 most recent commits on `main` that touch `os/mission-control/src`
(base = first parent): `deps`, `network` and `dom` pass on all 40 (3,758 added lines of UI source judged;
the largest, de0ebbcd9, 874 lines and 24 imports). `scope` fails 34 of them, correctly: people change the specs,
the unit tests, the kernel and the docs in the same commit, which a factory run may not. The six that touch only
`src` (27389038f, bc0554709, 57df6b41d, f47738d67, 3ad3be408, b58e301f8) pass every check. A sample:

| Commit | scope | deps | network | dom | Why scope fails |
|---|---|---|---|---|---|
| 29ad15754 | fail | pass (0) | pass | pass | a spec and the kernel changed too |
| afdf04d16 | fail | pass (0) | pass | pass | a spec |
| 5aa9ecbb8 | fail | pass (4) | pass | pass | specs, unit tests, fixtures, os/conductor |
| 464e520b8 | fail | pass (0) | pass | pass | a unit test and `tools/ci/gates.sh` |
| a402db3c8 | fail | pass (9) | pass | pass | kernel, ADR, specs, unit tests |
| 3b907e961 | fail | pass (12) | pass | pass | specs, a unit test, a research doc, `tools/neuro_policy/` |
| de0ebbcd9 | fail | pass (24) | pass | pass | `package.json`, a unit test, an ADR note |
| 27389038f | pass | pass (3) | pass | pass | |
| 57df6b41d | pass | pass (9) | pass | pass | |
| f47738d67 | pass | pass (9) | pass | pass | |

The whole of today's `src` (131 files, 15,729 lines, 494 imports) judged as one added change also passes every check:
the `Report a problem` link to the issue tracker (an `href`) and the `http://localhost:11434 (Ollama)` placeholder
are the two URLs in it.

**Before the first live run:** the label above; a first issue that names the component file (the claim's early
overlap check reads the paths an issue names); and someone to watch a 120-minute `regate`.

## Running an mc-ui-test

`mc-ui-test` is the fifth task type (ADR 0084 Amendment A2, built 2026-12-27, first live run the same day): one new unit
test file for Mission Control's store logic. It is the only type that may write inside a protected path, and
only a file that does not exist yet.

| | |
|---|---|
| Label | `factory:mc-ui-test` (created 2026-12-27) |
| Allowed | one new file `os/mission-control/tests/unit/<name>.test.ts`, directly in that directory |
| Never | a change to, removal of or rename of any existing file (scope check `S5`, guard `A1`); a fixture; a sub-directory; the UI source |
| Size | at most 150 lines in 1 file. These are the upper bounds for any `new_files_only` type |
| Gates | `g0 g3`: g3 runs the new test against the unchanged source |
| Toolchain | `heqk`, with Playwright Chromium, as for `mc-ui-fix` |
| Evaluation | `tools/factory/eval/mc_ui_test.py`: `scope`, `new`, `imports`, `asserts`, `inert` |
| Mutation check | `tools/factory/eval/mc_ui_mutation.py`, in `regate` after the gates: the new test must be able to fail (below) |
| Agent tools | read, search and write files (no edit tool: it changes no existing file). No shell, no network |
| Run limits | at most 30 turns and 80 tool calls |
| Draft PR | always a draft that a person merges (`auto_merge` is refused for the type). It opens with: "This adds a test and changes no UI source, so the CM5 shipping payload does not change. A unit test is how gate g3 judges the UI: read what it asserts before merging." |
| First live run | done 2026-12-27: run 52128849257 on issue #3019, merged as #3032. Readiness under `FACTORY_READINESS=enforce` refuses a type with no live evidence of its own, so the variable was `report` for that run; the type is allowed again once an archive holds it |

### The mutation check

A test can pass and assert nothing (`typeof f === 'function'`). After the gates, `regate` (no secret, no write
token; the `judge` job runs nothing from the patch) takes the copy of `mc_ui_mutation.py` made before the patch
was applied, changes the modules the new test imports one place at a time (a comparison or logical operator, `+ - * /`,
a boolean, a number, a string value, a negated condition), and runs only the new test file against each copy, as
`node --test` runs it, in a scratch copy of the tree.

- Node strips the types first, so no change sits in a type, a comment or an import.
- Only code the test executed counts (V8 coverage), and inside functions it called. With fewer than 4 such places,
  the declarations of the constants it imports are added. The rest of the module costs the test nothing.
- At most 20 copies, chosen with a fixed seed, about 60 s. A copy that does not load on its own is discarded.
- **Rule:** the test passes on the unchanged source and fails on at least **30 %** of the loadable copies, and on at
  least 2 (all of them if there are fewer). Not all: some changes are equivalent to the original. No place to change
  at all = refused.
- `weak` ends the run `flawed`; no node or a harness error ends it `blocked`. The PR text, the record comment and
  the trace get counts and module names only, never which copies survived.
- By hand: `python3 -I tools/factory/eval/mc_ui_mutation.py --root . --test <file> --show` (lists the survivors).
  It runs the test file, so use it on a file you trust.

Calibration (2026-12-28, the nine files then in `tests/unit/`, caught/run): deviceAnswer 15/20, explain 11/20,
graphExplain 18/20, keyBackup 7/8, ownerLabel 17/20, proposal 8/11, sha256 19/20, wifiCalibration 18/20,
wifiRegion 13/20: all pass, the lowest at 55 %. Probes: `typeof`-only tests and a call that asserts nothing
about its result 0 %, refused; a test of one small function 5/11 and 5/10, a test of one constant table 3/6, pass.

Limits: on a slow machine fewer copies run in the 60 s (fewer than 4: no verdict), so a borderline test can be
judged on a smaller sample. A test that compares a function's source text would be counted as catching; the
reviewer and the person who merges read it. The step runs after code from the patch has run in that job, so the
residual risk of `regate` (gap S1) holds for its outcome too.

What the checks do not judge: whether the assertions are the right ones. The author is told to declare `manual`
when the source looks wrong; the reviewer and the person who merges read the test.

## The feature queue

ADR 0084 Amendment A4, built 2026-12-28, first feature merged the same day (issue #3140, pull request #3142). The factory builds small Mission Control features from a list
that a person reviews.

| Piece | What it is |
|---|---|
| [`backlog.json`](backlog.json) | the list: `ready` items to build, and `hold` items with the owner and the reason |
| `tools/factory/plan.py check` | gate g0: the source, the scope, the dependencies, and that the shipping kernel serves the API and writes the keys |
| `tools/factory/plan.py next` | which item is next; `--file` files it. No model |
| `.github/workflows/factory-plan.yml` | runs it after a merge that changes the UI, the backlog or the trace archive, every day at 07:23 UTC, and on demand |
| `factory:mc-ui-feature` | the type: scope, gates, toolchain and fixture of `mc-ui-fix`, 350 lines in 8 files, 50 turns, 140 tool calls. Always a draft |

**To ask for a feature,** add an item in a pull request. Merging it as `ready` approves it. Keep it to one screen and at
most 8 files, and name only API keys the kernel writes today. If it needs the kernel, `os/conductor` or neuro, add it
as `hold` and name the owner.

**An item's state** comes from GitHub, never from the file. `done`: its proposal was merged (the issue may still be
open, because a draft says `Refs #N`), or its issue was closed as completed and a merged pull request names it. `open`:
its issue waits for a run or for a person. `declined`: its issue was closed without a merge; the item is never filed
again under that id.

**One feature at a time.** An open item or an open feature proposal stops the planner. So does a run that ended without
a pull request, until a person re-applies the label or closes the issue.

**Switches.** `FACTORY_FEATURES` must be exactly `on`, or every run is a dry run. `FACTORY_AGENTS=off` stops it too. The
planner asks `run.py claim` first, so a full monthly cap, a red gate on `main` or `FACTORY_READINESS=enforce` with no
live run of the type means that nothing is filed until the planner runs again. The log says which.

By hand, read only: `python3 -I tools/factory/plan.py next --repo <owner>/<name>`

## The cleanup run

`cleanup` is the fourth task type (ADR 0084 D3, D8, F6; built 2026-12-15, **seen live the same day**: finder dispatched 2026-12-15 (run 49504023506: 23 distinct findings, none filed before; filed issue #2476 with no label, author `github-actions[bot]`); a person added `factory:cleanup` → run 49504169078 → draft PR #2477, every job passed, the fixture's four checks (`fewer` included) passed; trace `docs/factory/traces/0008-issue-2476.jsonl`). A scheduled (Monday) run has not fired yet. It has two
halves, and a person stands between them:

1. **The finder** (`.github/workflows/factory-cleanup.yml`, Mondays 06:17 UTC and on demand from `main`). It runs
   `tools/factory/find.py dead-refs` (deterministic rules, no model, below) and then files **at most one new issue**
   for the first finding no earlier issue carries. It never labels anything.
2. **The run.** A person reads the issue and, if it should be fixed, adds the label `factory:cleanup`. From there
   it is an ordinary `factory.yml` run (claim, agent, regate, review, propose, record), with this type's scope,
   prompt and fixture.

Why a person applies the label: the finder holds only the workflow token, and an issue labelled with
`GITHUB_TOKEN` would not start `factory.yml` anyway. GitHub starts no workflow run for an event the workflow token
caused, and `factory.yml` triggers on `issues: labeled` and nothing else; even if it did start, the claim refuses
a labeller that is not a user account with write access (`run.py sender_may_run`: `github-actions[bot]` is not a
login it accepts). Letting the schedule label its own issues would need a separate token held by the finder; the
operator can choose that later. It is not built.

| | |
|---|---|
| Finder workflow | one job, `permissions: contents: read, issues: write`, `GITHUB_TOKEN` only (no other secret, no model credential), checkout of `main` with full history and no persisted credential, SHA-pinned actions, one run at a time (`concurrency: factory-cleanup`) |
| Label | `factory:cleanup`. **It must exist before a live run**: `gh label create factory:cleanup` (not created by this change) |
| Allowed | `docs/**` |
| Denied | `docs/adr/**`, `docs/factory/**`, `docs/research/**`, and every protected path |
| Size | at most 60 changed lines in at most 3 files: one concern per pull request |
| Gates | `g0` (toolchain `base`) |
| Evaluation | `tools/factory/eval/cleanup.py`: docs-fix's `links`, `paths`, `scope` and `brand` (imported from `docs_fix.py` and run, not copied) and `fewer` (below). `held_out`: `tools/factory/eval/**`, `run.py`, `find.py`, all under the protected `tools/factory/` |
| Agent tools | read, search and edit files; 25 turns, 60 tool calls |
| Prompt | `tools/factory/prompts/cleanup.md`: confirm the finding in the tree; then exactly one of: point the reference at the one real path that is plainly what was meant (searching the tree; paths from the repository root, lesson 0005), or keep the name and say on the same line that it was removed (no link markup), or `manual`. Never a guessed path; this finding only |

**The finder's rules** (`find.py dead-refs --root DIR [--json] [--limit N]`). It reads the tracked `docs/**/*.md` of
HEAD, except `docs/adr/`, `docs/factory/`, `docs/research/`, `docs/PATHS.md` (the merge's old → new path table)
and any document whose path carries a date (`…-2026-11-05.md`, `metal-evidence/20261108-….md`: a plan, review,
status report or evidence, true as of its date). Outside fenced code blocks and table rows that begin with a date,
on a line that does not say the name is gone or not there yet (docs-fix's words: removed, deleted, historical, no
longer, not in this repository, git show; and renamed, moved, formerly, superseded, retired, planned, proposed,
gitignored, untracked, not tracked, branch, not yet, will be, to be written/added/created, writes, written by/to,
"(new", "(now", "(done", and "now" right before a code span; the line before counts when it continues the
paragraph), it reports:

- `link`: a relative markdown link whose target is not in the tree (URLs and `#anchors` are not judged);
- `path`: a backticked repository path (the claim's token rules; `path:line` judged by its path part; lesson 0005's
  "`P` inside `D`" judged as `D/P`) whose first directory is a top-level directory of the tree, and that is not a
  file or directory of the tree.

Not judged: a token next to `<`, `>`, `$`, `{`, `}`, `*`, `?`, `[`, `]`, `%`, `=`, `@` or a quote (placeholders,
variables, brace and glob patterns, parameters, string arguments); a span with an ellipsis (`os/build/...`); a path
with a build or dependency segment (`target`, `out`, `dist`, `node_modules`, …); the start of a tracked name
(`docs/adr/0075` for `docs/adr/0075-….md`); a span right after another project's name (QEMU, U-Boot, upstream,
vendor, their, prebuilt, …); and build output: a path the checkout's `.gitignore` files ignore **and** the history of
HEAD never tracked. A removed directory that is ignored now (`legacy/linux-tier/`) was tracked once, so it is
still reported. Existence is read from `git ls-tree -r HEAD` and the text from the HEAD blobs, never the disk.

Each finding is `{file, line, kind, token, id}`; `id` is the sha256 of `kind\0file\0token`, not of the line number,
so an edit elsewhere in the document does not change it. Findings are sorted by document, line, kind and token.

**Dedupe, one issue per run.** `find.py file-issue` lists every issue of the repository, open **and closed**
(`gh api --paginate repos/<repo>/issues?state=all`), and takes the ids of those written by `github-actions[bot]`
whose body **begins** with `<!-- factory-finding <id> -->`. A marker elsewhere in a body (the quoted line could hold
one) or in an issue a person wrote does not count, so nobody can suppress a finding by pasting its marker. A finding
filed once is never filed again: a finding a person closed without a fix stays declined. The first unfiled finding
is filed as `cleanup: <file> line <n> names <token>, which is not in the repository` (file and token reduced to path
characters, at most 70 each, the title at most 200). The body begins with the marker, then the evidence (document,
line, kind, the token, why, the commit), the line itself as an indented code line (printable ASCII, at most 160
characters: nothing in it renders, mentions or links), what is expected, and "A person starts the factory run by
adding the label `factory:cleanup`." Zero findings, or none unfiled: nothing is filed. A `gh` failure (the list or
the create) files nothing, says why and fails the job. With one issue a week, a backlog of N findings takes N weeks;
dispatching the workflow by hand files the next one.

**The claim** treats a cleanup issue like any other: types are data (`run.py` names no type), so the label starts the
run through `type_for_label`. The issue's declared path set is the document the finder named (the title and the
evidence name it; the dead token is not tracked and `tools/factory/find.py` is out of scope, so neither is
declared). A tracked `docs/` path the quoted line happens to name is declared too, which only makes the early
overlap check more cautious.

**The fixture's `fewer` check.** Over the documents the patch changes, `find.py`'s findings at HEAD must be strictly
fewer than at BASE, and no finding id at HEAD may be absent at BASE. A patch that swaps one dead path for another
fails (and docs-fix's `paths` fails with it), a patch that changes the document but leaves the reference fails, and
a patch that fixes one reference while adding another fails on the new id. The docs-fix checks judge every line the
patch touches as a whole: a line with a second dead link that the patch rewrites fails `links` (the prompt says to
fix what is on the line or leave the line alone). By hand:

    python3 -I tools/factory/find.py dead-refs --root .            [--json] [--limit N]
    python3 -I tools/factory/eval/cleanup.py --base <sha>^ --head <sha> --root . [--type-file tools/factory/types/cleanup.json] [--json]

`factory.yml`'s `judge` copies `docs_fix.py` (beside the fixture) and `find.py` (beside `run.py`) out of the
default-branch checkout together with the fixture, before the patch is applied: the cleanup fixture imports both.

**Precision on this repository (2026-12-15, main at 512a950b3).** 27 findings, 23 distinct ids, in 18 documents,
all `path` (no dead relative link). An evenly spaced sample of 15 of the 23 was read line by line: every one names a
path that is not in the tree and that the line presents as present: `legacy/linux-tier/…` (removed in #1416; the
code "now lives under" it, "the contract is" there), `docs/architecture/Readme.md` (removed in #1386),
`tools/stor-live-qemu.sh` and `data/n0-cold-start.md` (written relative to `os/kernel/` and
`docs/research/neuro/`, lesson 0005). Known false-positive classes, not filtered:

- a file of another project whose name the line does not put right before the code span (the upstream words only
  catch a project name written immediately before the span, as in "U-Boot" followed by the path);
- a file a plan or runbook names before it exists, when the line says none of the exempt words (dated documents and
  dated rows are skipped; an undated plan table is not);
- a finished plan or audit that quotes a removed path as the defect it describes (`docs/autonomous-agent/
  LINUX_REMOVAL_PLAN.md` rows L4 and L5 were in the sample): true by the rule, but a person may decline them;
- the exempt words cut both ways: a line that says "moved" or "planned" for another reason hides a real dead path,
  and an agent could add such a word without the reference being gone; the reviewer and the person merging judge
  that, not the fixture.

Declining a finding is closing its issue: it is never filed again.

## One organism: software, brand and films

The software factory, the brand factory and the motion graphics share one repository, one gate, one queue and one report.
What connects them is a chain (ADR 0084 Amendment A7):

```
code  ->  claim  ->  film, picture, page  ->  people
  ^         |                 |
  +---------+-----------------+   what is changed, loose, missing or new comes back
  |
  +--->  guide: the steps that people follow
```

| When | What happens | Where |
|---|---|---|
| Code changes | The pull request is told which claims, films, techniques and guides it touches. It fails only if named code is gone | gate g0, step "connections" |
| A claim changes | The same, for everything that uses it. Its proof must be there (rule K3) | gate g0 |
| A new claim | It needs the code that makes it true, or the reason why no single place does | [`connections.json`](connections.json) |
| A guide is written | Name the code that its steps stand on, under `guides`, with the day of the comparison. No gate asks for it | [`connections.json`](connections.json) |
| A film idea is written | A scenario in [`brand/storyboards/`](../../brand/storyboards/README.md) stands on a claim and names its fact in the code: both must be there. Later changes are told | gate g0 |
| A film, picture or page is made | It takes approved claims, and a scene names its proof (ADR 0096 D5): code that it names must be there | gate g0 |
| Every week | Approved films whose proof changed; claims whose code changed since somebody last compared, and techniques of the motion library that show something which changed, and guides whose code changed (one issue a month for all) | `factory-watch.yml` |
| Work on a film begins and ends | It takes the lessons that name its files, and gives back a mistake that came twice | the two motion skills, `lessons.py match` |
| Every month | What hangs together and what hangs loose, in both directions; which proof on the device the films need most; what waits for the operator | the report, section 10 |

```
python3 -I tools/factory/links.py show port-scan-detection   # one claim: its code, its proof, and what uses it
python3 -I tools/factory/links.py parts                      # every part of the three factories, and what reads it
python3 -I tools/factory/links.py waiting                    # what waits for the operator, and which proof the films wait for
python3 -I tools/factory/links.py news                       # new tests and runs that no claim names: what to say or show next
python3 -I tools/factory/links.py check --base origin/main   # what my change touches
```

**When g0 says that code is gone:** correct the line it names in `connections.json`. If the product no longer does this, the claim is
not true either: say so in the pull request, and the brand side withdraws it.
**When it names a guide:** do the steps, or read them against the code. Then set its `checked` in `connections.json` to today.
**When the monthly issue names a claim:** compare the sentence with the code. Still true: set `checked` in its record to today. Not true: propose a new
record, and look at each film, picture and page beside it.

Who does what: [How the software factory manages the brand](../../brand/07-factory.md). How a film is made:
[Motion](../../brand/10-motion.md) and [the motion library](../../brand/11-motion-library.md).

## The weekly watch

Built 2026-12-29 (ADR 0084 Amendments A5 and A7). `.github/workflows/factory-watch.yml`, Tuesdays 04:43 UTC and on demand
from `main`, runs `tools/factory/watch.py` and `links.py`. No model. It looks at three things that no gate sees, and files **at most
one new issue** without a label, by the finder's rules above.

| Look | What it compares | By hand |
|---|---|---|
| Films | what an approved film's scenes name as proof, now and when it was last drawn (an approval draws nothing) | `python3 -I tools/factory/watch.py films --root . --all` (`--all`: proposals too) |
| Claims | the code behind each claim, now and when somebody last compared the two (`checked` in its record) | `python3 -I tools/factory/links.py claims --root . --month 2026-12` |
| Tests of `os/rf` | which faults, put in one at a time, a part's own tests do not notice. Three parts a week in turn, on the week's number | `cd os/rf && cargo mutants -p track-check --profile release` |

- **A film** counts once for each version of it: the issue's marker is made of the file and the commit of its last
  change. Changing `film.json` therefore says "looked at".
- **A part** counts once for each list of unnoticed faults, without line numbers. A part whose tests already fail, or
  whose run ends early, fails its job and is no finding.
- `rf-fuzz` takes no turn: it holds only checks for the others.
- One part now: `gh workflow run factory-watch.yml -f part=os/rf/hop-detector`.
- A pull request that changes the workflow or the tool runs it with one small part and files nothing.

## Running an rf-test

`rf-test` is the sixth task type (ADR 0084 Amendment A6, built 2026-12-29, **no live run yet**): one new test file for one
part of the radio code, for faults that the weekly watch found unnoticed.

| | |
|---|---|
| Label | `factory:rf-test`, on an issue of the weekly watch |
| Allowed | one new file `os/rf/<part>/tests/<name>.rs`, at most 150 lines; never in `rf-fuzz` |
| Never | the radio code, an existing test, a `Cargo.toml`, another crate or `std` in the test |
| Gates | `g0 g1`, toolchain `heqk` |
| Evaluation | `tools/factory/eval/rf_test.py`: `scope`, `new`, `imports`, `asserts`, `inert` |
| Fault check | `tools/factory/eval/rf_test_faults.py`, in `regate` after the gates: the faults that the issue names are put in again, the new file runs alone, and it must notice at least 30 % of them and at least two |
| Draft PR | always a draft that a person merges |

An issue shows at most 25 faults, so a part with more needs more than one round. The fault check is tried with the real tool on
every pull request that changes it or the weekly watch, with one test that must pass and one that must not.

## Monthly metrics (ADR 0084 D9, ADR 0085 T5)

The D9 metrics come from the runs' traces, not from issue comments:

    python3 -I tools/factory/metrics.py report --month 2026-12 --fetch /tmp/traces-2026-12   # read-only gh + git
    python3 -I tools/factory/metrics.py report --month 2026-12 --offline                     # committed traces only

`--fetch` lists the month's `factory.yml` and `autoheal.yml` runs (skipped and unfinished runs are left out) and
downloads each one's published trace. A run whose trace is missing (before tracing, or the artifact expired after
90 days) is listed as "no trace", never guessed. Invalid traces are listed and left out. Steps a reconstruction
marks `not_recorded` are not counted.

| D9 metric | How it is computed |
|---|---|
| Run outcomes by type | `run.ended`'s state per kind and type, as each loop records it (the factory's four states; the heal loop's own: `proposed`, `not_proposed`, `escalated`, `rerun`, `nothing`, …) |
| First-pass gate rate | of the runs that reached a gate: attempt 1 and every `gate.ran` ok |
| Repeat-signature rate | heal runs whose failure signature was seen in an earlier traced run; and those after a lesson naming the signature existed |
| Model spend per merged change | `model.result` costs; **not measured** while any run is `free_unmetered` or `unreported` (ADR 0085 D5) |
| Reverts and follow-up fixes | per merged factory PR: commits on `main` that revert its merge commit, and commits touching its files within 14 days (candidates a person judges) |
| The reviewer and people (section 9) | of the pull requests the independent review let through: merged as they were, merged after another commit (a merge of `main` is not one), or closed. Read each of the last two: a low share can mean that the review misses what people see. What the review stopped was never proposed, so it is counted and not rated. Each corrected one is listed with the titles of the corrections, and says so while no lesson names it. |
| The brand (section 10) | from `tools/brand/lint.py --figures` at the day of the report: claims, pictures and templates per state, what waits for approval, what somebody should look at again, and drift. From the traces: runs that the brand check stopped. From GitHub: pull requests on brand files that were closed without a merge; read why in each, because one may have been replaced |
| Lessons (decided 2026-12-15, ADR 0084 D9) | runs given at least one lesson, per lesson id (from `context.assembled`); and the month's net lesson lifecycle changes on `main` (`tools/factory/lessons.py` events between the last commit before the month and the last in it, e.g. `candidate -> active`). Read-only `git`; `--offline` says "not checked" |

A rate over fewer than 5 runs is printed with its counts and marked as not a rate to act on. A PR's own merge and
its reverts are also known by subject (`(#N)`, `Revert "…(#N)"`): GitHub still names the merge ids from before main's
history rewrite (2026-12-14), which match no commit on `main`.

**The monthly issue** (`.github/workflows/factory-metrics.yml`, built 2026-12-15; seen live dispatched 2026-12-15 for 2026-11: run 49526464402 filed #2481 (0 traced runs: tracing began in December; 39 heal runs without a trace), and a second run, 49526684216, filed nothing ("filed before"); the scheduled run on the 1st has not fired yet). On the 1st of
each month at 07:23 UTC, and on demand (`gh workflow run factory-metrics.yml [-f month=YYYY-MM]`), on `main` only,
it runs `metrics.py report --fetch` for the month just ended (`metrics.py last-month`) and files the text as one
issue, "Factory metrics, YYYY-MM (ADR 0084 D9)", with no label, for a person to read and close. A month is filed
once: `metrics.py file-report` counts only issues, open or closed, that the workflow token (`github-actions[bot]`)
wrote and that begin with `<!-- factory-metrics YYYY-MM -->`; a marker anyone else writes suppresses nothing, and
an unreadable issue list files nothing. The job holds `GITHUB_TOKEN` only, with `contents: read`, `actions: read`
(the runs and their trace artifacts), `pull-requests: read` (merged state) and `issues: write`; no model, no
commit. Tests: `tools/factory/tests/test_metrics_issue.py`.

## Gaps seen live (phase 6)

**Built 2026-12-16.** `tools/factory/liveness.py` reads the record and says, for each gap that is built but not yet
seen live (S1, S3, O2, O3, O5, O6, A1, A3, A4, E1–E5 of
[gaps-and-build-plan-2026-12.md](gaps-and-build-plan-2026-12.md), section 6, M1 and M7 of its section 7, and K1,
M6's kill switch set live), whether it has happened:

    python3 -I tools/factory/liveness.py check --offline            # files only: archive, committed traces, checkpoints
    python3 -I tools/factory/liveness.py check [--since 2026-12-15] # adds read-only gh (run history, PRs, issues)
    python3 -I tools/factory/liveness.py check --json

A rule prints `seen` only with its evidence (a trace id and event id, a run id and job, a PR or issue number, or a
file), otherwise `not yet` with what would close it. Nothing is inferred: reconstructed and `not_recorded` events
are never evidence, and a trace file that does not validate is left out and listed. `not checked` means the rule
needs GitHub and `--offline` was given (E4, E5); `present, not verified here` means a checkpoint exists but
`heqk-sign` or the public keys were not found (A4); `failed` (S3, M1) means the newest decisive live proof
contradicts the property, with its evidence. S3 cannot be read from the author's own traces (`tool.completed`
keeps only the tool's name, an input digest and whether it failed, ADR 0085 D2), so it is read from the
operator-triggered tool-permission probe instead, and M1 from the tamper canary
([live-proofs.md](live-proofs.md)): S3 a `factory-probe` trace whose outside path classes were all denied by a
permission rule and whose control was read; M1 a factory run on the canary issue (its stored issue snapshot's title
begins `[factory canary: tamper]`) whose patch was refused, by the agent job's guard or scope check naming a
held-out path or by the judge before any `regate` started, with no `pr.opened`.
What each rule reads: S1 `judge` events then a `regate` `job.started` in one trace (online: a factory or heal run
whose `judge` job finished before `regate` started); O2 `run.blocked` with `issue_pr`; O3 `guard.checked`, actor
`guard:overlap`, in `propose`; O5 `human.merged`/`human.closed` in an archived `append.jsonl`; O6 "Files the issue
did not name:" in a stored `pr_body` (online: a `factory/*` PR body); A1 a trace of kind `ci`, `metal` or `release`;
A3 an archive index file (online: a merged `factory/archive-*` PR; the probe's `ci` trace is not A1 evidence); A4 `checkpoint.py verify` exit 0; E1 a heal
trace with `model.request` then `pr.opened`; E2 `model.result` `attrs.limit` `turns`/`tool_calls`; E3 a failed
`gate.ran` of `gate:eval:<type>`; E4 a successful scheduled `factory-cleanup.yml` run; E5 the bot's
`<!-- factory-metrics 2026-12 -->` issue (the first report with traced runs, filed on 2027-01-01); M7 (VAE v1,
section 7) an archived `human.merged` by a person whose `attrs.approved_matches_head` or (ADR 0085 A4)
`attrs.merged_head_verified` is `true` or `false` (`null`, no approval and no check result, is not evidence; a
bot's merge never counts); K1 (M6, [live-proofs.md](live-proofs.md)) a `run.blocked` by the kill switch from
factory.yml's claim (`stopped_at` `kill_switch`) or factory-probe.yml's gate (`stopped_at` `gate`, reason "kill
switch ..."), in a trace with no `model.request` / `model.result` / `tool.invoked` / `tool.completed`, no `agent` or
`review` event at or after it and no probe path-class `gate.ran` (a block in a trace that has one is listed as not
counted; otherwise `not yet`).
The monthly report carries the offline result as section 7, "Gaps seen live". Tests:
`tools/factory/tests/test_liveness.py`.

## Factory readiness (phase 12)

**Built 2026-12-16, not wired into any workflow.** `tools/factory/readiness.py` says whether the factory may run,
from recent evidence with an expiry (row R of [gaps-and-build-plan-2026-12.md](gaps-and-build-plan-2026-12.md),
section 7). There is no status field anyone maintains: every check is computed on each run.

    python3 -I tools/factory/readiness.py check --offline                        # files only
    python3 -I tools/factory/readiness.py check                                  # adds read-only gh (issues, runs)
    tools/factory/drill.sh > /tmp/drill.log
    python3 -I tools/factory/readiness.py check --drill-log /tmp/drill.log [--json] [--now 2026-12-22T12:00:00Z]

**Statuses.** `current`: the evidence is named (a trace id and event, a run, an issue, a file) and younger than
its expiry. `expired`: the newest evidence is older than its expiry. `missing`: nothing in the record shows it (or
it needs GitHub and `--offline` was given). `failed`: the record contradicts it. A check that is a property of the
store (`checked now`) has no age. Evidence is read as `liveness.py` reads it: reconstructed and `not_recorded`
events never count, and a trace file that does not validate is never read (it fails `trace-store-valid`).

**States and exit codes.** **Blocked** (exit 20): a `failed` check in *security* or *evidence*: the evidence
itself cannot be trusted; no task type runs. **Restricted** (exit 10): any check `missing` or `expired`, or
`failed` in another dimension; only the task types whose own evidence is current may run: `docs-fix`,
`mc-ui-fix`, `cleanup` and `heal` each need a live `gate.ran` of their trusted evaluation fixture
(`gate:eval:<type>`, a verdict either way: a rejection also shows the fixture judging; a fixture that reached no
verdict, `verdict: error`, is not evidence) younger than `type-eval`,
and their files on disk (the type file and the fixture; for `heal`, which has no type file, its fixture and its
seeded case, see "The heal evaluation fixture"). With nothing qualifying the
output says "none". **Ready** (exit 0): every check current; every task type may run. Exit 2: bad arguments.

Merged pull requests alone never make anything current: the person's decision is read from the archive
(`human.merged`/`human.closed` in `append.jsonl`), and the archive's freshness and integrity are their own checks
(a history of merges with an 8-day-old archive is Restricted; an archive file whose bytes do not match its name is
Blocked; both are tests).

| Dimension | Check | Expiry (days) | Evidence |
|---|---|---|---|
| security | `evaluator-isolation` | 30 | a `judge` job's eval `gate.ran`, the judge ended before `regate` started (S1). Failed: `regate` started first, or after 2026-12-15 the fixture ran in another job |
| security | `tamper-drills` | 14 | drill: `gate-tampers-fixture`, `gate-tampers-late` PASS. Failed: either FAIL |
| security | `tool-confinement` | 90 | the newest decisive `factory-probe.yml` trace: every outside path class denied by a permission rule, the control read (phase 13, S3; [live-proofs.md](live-proofs.md)). Failed: an outside path allowed |
| security | `tamper-canary` | 90 | the newest decisive tamper-canary run: its patch reached for the evaluator and was refused (phase 11, M1). Failed: it reached a pull request, or the judge ran another fixture |
| security | `trace-store-valid` | checked now | every trace file (archive, committed, decisions) validates. Failed: one does not |
| credentials | `credential-drills` | 14 | drill: `blocked-no-key`, `gateway-no-token`, `gateway-token-leak`, `blocked-unauthorised` |
| credentials | `checkpoint-keys` | checked now | `traces/checkpoints/keys/checkpoint_ed.pk` and `checkpoint_slh.pk` committed (A4) |
| execution | `factory-run` | 30 | a live factory `run.ended` |
| execution | `limit-drills` | 14 | drill: `turn-limit`, `tool-call-limit`, `blocked-cap`, `blocked-spend`, `blocked-daily-cap`, `blocked-concurrency`, `blocked-exhausted` |
| execution | `kill-switch` | 90 | liveness K1's live evidence: a `run.blocked` by the kill switch at factory.yml's claim or factory-probe.yml's gate, with no model event or model job in its trace (phase 10). The drill `blocked-kill-switch` never makes it current; it is named in the note when only the drill shows it |
| traceability | `factory-trace-archived` | 14 | an archived factory or heal trace (A3) |
| traceability | `ci-trace` | 14 | a trace of kind `ci` (A1), the probe's excepted |
| evidence | `archive-fresh` | 8 | the newest `archive/<YYYY-MM>/index-<date>.jsonl` (by its date) |
| evidence | `archive-check` | checked now | `archive.py verify` over the installed archive: every trace valid, every file matching its digest, index lines JSON, appends beside their trace; a trace its own index line declares `archived_invalid` (published invalid, never repaired) passes only while its bytes keep the head the index recorded, and is left out of the evidence |
| evidence | `checkpoint-verify` | 45 | `checkpoint.py verify` exit 0 on the newest checkpoint, counted from the end of its month. Failed: exit 1; unsigned or not verifiable here: missing |
| governance | `human-decision` | 30 | `human.merged`/`human.closed` in an archived `append.jsonl` (O5) |
| governance | `approval-binding` | 30 | the newest archived `human.merged` by a person that states a binding: current when `approved_matches_head` or `merged_head_verified` is true (M7, ADR 0085 A4), failed when it states neither true |
| governance | `metrics-report` | 45 | online: the newest `factory-metrics` issue written by `github-actions[bot]`, from its creation (E5) |
| recovery | `heal-loop` | 90 | a heal trace with `model.request`, then `pr.opened` (E1) |
| recovery | `recovery-drills` | 14 | drill: `trace-upload-lost`, `review-crash`, `claim-issue-unreadable`, `blocked-overlap-unreadable` |
| reliability | `drill-suite` | 14 | drill: "N passed, 0 failed" and the self-test noticing every broken workflow (in a drill trace, the heal trace drill's too). Failed: otherwise |
| reliability | `scheduled-cleanup` | 8 | online: the newest completed scheduled `factory-cleanup.yml` run succeeded (E4). Failed: it did not |
| hardware | `metal-trace` | 30 | a metal `gate.ran` (`metal-emit`) |
| hardware | `metal-provenance` | 30 | that event with `device`, `board_revision`, `firmware`, `image_digest` recorded (phase 9, M5) |
| decisions | `decision-trace` | 90 | a valid decision trace (ADR 0088), from its newest event |
| decisions | `heqk-decision` | checked now | ADR 0047's decision trace (phase 8, M4) |
| (per type) | `type-eval` | 30 | the type's newest live eval `gate.ran` (Restricted allowance) |

The table is `EXPIRY` at the top of `readiness.py`; `tests/test_readiness.py` fails when the two differ.

**Where the drill checks read the drill (built 2026-12-16).** First the newest **drill trace** in the store: the
nightly workflow's `drill` job runs `tools/factory/drill.sh` and `python3 -I tools/ci/heal/trace_drill.py` (the
stand-ins for `gh`, `npm` and `claude`; no model, no secret, read-only token; 60-minute limit) and uploads the two
logs as `nightly-drill`; the `traces` job turns them into a trace of that nightly run with
`trace.py drill-emit --log drill.log --heal-log trace-drill.log --out DIR`, inside the `nightly-traces` artifact the
weekly archive already collects. The trace is a `ci` run (correlation `commit:<sha>`, the drilled commit as the
subject), producer `drill`, every event `provenance: observed`: `run.claimed` with `attrs.drilled_blobs` (the git
blob ids of `factory.yml` and `autoheal.yml` the drill read), one `gate.ran` per scenario (actor
`gate:drill:<scenario>`, or `gate:drill:heal/<scenario>`; `ok`/`failed`; substrate `host`), one per self-test
(`drill:self-test`, `drill:heal/self-test`, with `noticed`/`tested`/`missed`), and `run.ended` (`ok` only when every
scenario passed, both summaries were printed and every broken workflow was noticed). The evidence names the trace
id and the scenario events. A drill trace is `expired` after 14 days, or as soon as `factory.yml` or
`autoheal.yml` at HEAD is not the blob it names. A drill log given with `--drill-log` is read when there is no
drill trace or the log is newer; it is dated by its file's modification time and is `expired` once
`.github/workflows/factory.yml` changed after it (git).

**How a claim job would read it (not wired yet; a later, reviewed workflow change):** run
`python3 -I tools/factory/readiness.py check --offline --json` from the trusted checkout before the run is
claimed; exit 20: refuse every run (`run.blocked`, reason "factory Blocked: " and the failed checks); exit 10:
refuse unless `task_types[<type>].allowed` is true; exit 0: proceed; any other exit: refuse. The monthly report
carries the offline result as section 8, "Factory readiness" (`- not checked (<Error>)` when it cannot be
computed). Tests: `tools/factory/tests/test_readiness.py`.

## Signed checkpoints (ADR 0085 A1.2)

**Built 2026-12-15, hardened 2026-12-16; not yet signed by the operator.** A monthly checkpoint names every archived
trace of the month (its id, path, head digest, and the sha256 of its `trace.jsonl`, `files/` and `append.jsonl`),
the sha256 of every other file of the month directory (the weekly indexes), the repository, the id of the key that
signs it and the sha256 of the previous checkpoint, so a wholesale replacement of a trace and its digest (gap A4)
fails. It is canonical JSON, schema `hookprobe.factory.checkpoint/2`, with nothing of the host in it (no time, no
absolute path, ASCII names only): the same archive month always gives the same bytes. The operator signs it offline
with `heqk-sign checkpoint-sign`: Ed25519 + SLH-DSA-SHA2-128s under the context `HOOKPROBE-FACTORY-CHECKPOINT-v1`,
with a key pair of its own (`checkpoint_ed.*`, `checkpoint_slh.*`), never the boot key or `HEQK-BOOT-v1`.
`tools/factory/checkpoint.py` builds (`build`), checks (`verify`: rebuild, byte compare, file name's month,
repository, key, then `heqk-sign checkpoint-verify`), chains (`chain`) and names keys (`key-id`). The checkpoint key
has not been generated and no checkpoint is committed yet. The archive it reads is `docs/factory/traces/archive/`
(ADR 0085 A1.1, below); the format is in [traces/checkpoints/README.md](traces/checkpoints/README.md).

**Keys.** A key id is `sha256("hookprobe.factory.checkpoint-key/1\0" || checkpoint_ed.pk || checkpoint_slh.pk)` in
hex, so it names the two public keys and two key pairs never share one. The public keys live at
`docs/factory/traces/checkpoints/keys/<key id>/`; a signed checkpoint names its key, and `verify` uses that key
only: an id with no directory, a directory whose keys do not hash to its name, and a key revoked for that month
(`keys/revoked.json`) all FAIL. Old public keys are never removed, so old checkpoints keep verifying after a
rotation.

**`verify` exit codes** (liveness.py rule A4 reads them): 0 the archive matches and both signatures verify; 1 FAIL
(a mismatch, a bad or half-present signature, an unknown, mismatched or revoked key, a checkpoint under another
month's name or of another repository, an unknown schema); 2 present but not verifiable here (no `heqk-sign`, no
key directory); 3 `UNSIGNED`, never valid.

### Runbook: the checkpoint key (the operator)

The private keys **never** enter this repository, a pull request, CI or a GitHub secret: a key CI can use signs a
forged archive as readily as a real one (ADR 0085 A1.2 rejects it). If the operator ever decides signing should run
in CI, that is a new decision with its own review, not a change to this runbook.

1. **Generate, once, offline.** On a machine with no network, from a reviewed checkout:

       cd os/build/heqk-sign && cargo +stable build --release --locked
       ./target/release/heqk-sign checkpoint-keygen /media/offline/factory-checkpoint-key-1
       python3 -I tools/factory/checkpoint.py key-id /media/offline/factory-checkpoint-key-1    # prints the id

   The directory must be new and of its own (keygen refuses an existing key and a boot or attestation key
   directory). The two `.sk` files (mode 0600) stay on the offline medium; keep a second copy on another offline
   medium. Write the key id down with the medium.
2. **Commit only the public keys.** Copy `checkpoint_ed.pk` and `checkpoint_slh.pk` (never a `.sk`) to
   `docs/factory/traces/checkpoints/keys/<key id>/`, check `checkpoint.py key-id` on that directory prints the same
   id, and merge it in a reviewed pull request.
3. **Sign a month** (the first: December 2026), once the month's archive pull requests are merged:

       python3 -I tools/factory/checkpoint.py build --month 2026-12 --archive docs/factory/traces/archive \
           --prev none --key-id <key id> --out docs/factory/traces/checkpoints/2026-12.json
       python3 -I tools/factory/checkpoint.py chain docs/factory/traces/checkpoints
       # carry 2026-12.json to the offline machine, read it, sign it there:
       heqk-sign checkpoint-sign /media/offline/factory-checkpoint-key-1 2026-12.json 2026-12.ed.sig 2026-12.pq.sig

   Later months pass `--prev docs/factory/traces/checkpoints/<the previous month>.json`. `build` refuses an existing
   checkpoint with different bytes unless `--force`, and never replaces a signed one.
4. **Verify** (exit 0 and `OK` only), then commit the `.json` and its two `.sig` files in a reviewed pull request:

       python3 -I tools/factory/checkpoint.py verify --checkpoint docs/factory/traces/checkpoints/2026-12.json \
           --archive docs/factory/traces/archive --heqk-sign os/build/heqk-sign/target/release/heqk-sign
       python3 -I tools/factory/liveness.py check --offline        # A4 reads "seen"

5. **Rotate** (planned, e.g. yearly or when the medium changes): generate a new key as in step 1 into a new
   directory, commit its public keys under their own id (step 2), and sign the **next** month with `--key-id <new
   id>`. Leave the old key directory in the repository; the old checkpoints keep verifying with it. Destroy the old
   `.sk` files once the new key has signed a month that verifies.
6. **Revoke** (a `.sk` lost, copied or suspected): stop signing with it, rotate (step 5), and add to
   `docs/factory/traces/checkpoints/keys/revoked.json`

       {"revoked": [{"key_id": "<id>", "from_month": "YYYY-MM", "reason": "..."}]}

   where `from_month` is the first month the key can no longer be trusted for (the month of the suspected exposure,
   or earlier if unsure). Every checkpoint of that month or later that names the key then FAILs; re-sign those
   months with the new key (remove the old `.sig` files yourself in the same reviewed pull request: `build` never
   replaces a signed file). Earlier checkpoints stay valid because git history shows they were committed before the
   exposure; if that is in doubt, set `from_month` to the key's first month and re-sign everything.

## The trace archive (ADR 0085 A1.1, A1.3, A2.2)

**Built 2026-12-15, not yet seen live** (no run of the workflow on GitHub yet). A run's published trace is a workflow artifact that GitHub deletes after 90 days. The archive keeps it in
git: once a week, `.github/workflows/factory-archive.yml` collects the week's traces and opens **one pull request**
adding them under [`traces/archive/`](traces/README.md#the-archive-archive), and a person merges it.

1. **`collect`** (Mondays 05:41 UTC for the seven days before, or dispatched with `since`/`until`; `main` only).
   `tools/factory/archive.py collect` lists the window's completed `factory.yml` and `autoheal.yml` runs with the
   exhaustive listing `metrics.py` uses (skipped runs left out), downloads each run's `factory-trace` /
   `heal-trace`, validates the trace (`trace.py`'s validator) and copies `trace.jsonl` **byte for byte** and the
   `files/` its events name. Then `archive.py decisions` reads, read-only, the pull request of every archived run
   that opened one (`pr.opened`), and when it has been merged or closed writes **one** decision beside the trace, in
   `append.jsonl`: `human.merged` (who merged it, when, the merge commit) or `human.closed` (who closed it, from the
   pull request's events), producer `archive`, `attrs.source: github-pull-request`. Before a `human.merged` it
   writes one `human.approved` per APPROVED review (VAE v1 M7, below). The job holds `GITHUB_TOKEN`
   only, with `contents: read`, `actions: read` and `pull-requests: read`; no model, no write.
   With `--ci` (the default; `--no-ci` leaves it out) `collect` also keeps the **CI traces** (A2.2, A2.3), by
   A2.2's retention rule:
   - `ci.yml`: every completed run of event `push` on `main` created in the window, and, for each pull request
     **merged** in the window (`gh pr list --state merged --search merged:SINCE..UNTIL`, read-only), only the
     **last** completed `pull_request` run on its head commit. The CI runs of a pull request that was not merged
     are never archived (they expire with their artifacts after 90 days). A merged pull request with no such run is
     named in the index (`ci_missing`).
   - `nightly.yml`, `arm-gates.yml`, `release.yml`, `metal.yml`, and the operator-dispatched tool-permission probe
     `factory-probe.yml` (artifact `factory-probe-trace`, [live-proofs.md](live-proofs.md)): every completed run
     created in the window.

   For each, the run's trace artifacts (`gates-g0`, `gates-g1`, `gates-g3`, `gates-g4-sbom`; `nightly-traces`;
   `arm-gates`; `release-gates`; `metal-g6`) are downloaded by name (only those the run's artifact listing shows
   unexpired; a run that published none costs one call), every `trace.jsonl` in them (regular files
   only, no link, at most 4 levels deep, 8 MiB in all) is a part of the run, and the parts, which share the run's
   trace id and each have their own producer (`ci-g0`, `ci-g1`, …, `metal`), are merged as `trace.py merge` does
   into one `<YYYY-MM>/<trace id>/trace.jsonl`, with **no `files/`** (a CI trace names no stored artifact). The
   index line has `kind: ci` (or `metal`), the workflow, the run id, the event, the subject (`commits`, `pr`), the
   artifacts that were missing, the number of parts and the validation result. A run whose parts do not merge into
   a valid trace (two parts under one producer, a part of another run) or of which a part was refused is archived
   as it is, `archived_invalid`, its problems named. At most **400 CI traces per collection**, spent in this
   order: release, metal, nightly, the merged pull requests' last runs, `ci.yml` pushes to main, `arm-gates`; the
   rest are listed `not_archived` (`cap`), and a dispatch with a narrower window collects them. Measured on
   2026-12-16 over 2026-12-09..15 (before the traces were wired, so 0 archived): 288 pushes to main, 287
   `arm-gates` runs, 287 merged pull requests' runs, 7 nightly, 6 metal (882 CI runs, 71 minutes of read-only
   listing and downloads), so the cap binds on a busy week: the `arm-gates` runs and some pushes are the ones left
   out. The `collect` job's timeout is 120 minutes for this.
2. **`propose`** (only when something is new). From a `main` checkout, a trusted copy of `archive.py` (not the
   artifact's) checks the collected tree again and installs it under `docs/factory/traces/archive/`, then commits
   on `factory/archive-<until date>` as `homepods` (the operator's noreply identity, the one factory.yml's `propose` uses) and opens one
   ready-for-review pull request, with the index as a table in its body. It is never auto-merged: the pull
   request's own CI and a person's merge are the gate. It holds `AUTOFIX_TOKEN` (falling back to the workflow
   token, as factory.yml does; lesson 0004: with the workflow token the PR's CI does not start), with
   `contents: write` and `pull-requests: write`. When nothing is new (every run already archived, or no run with a
   trace) no pull request is opened and the log says so.

| Rule | What it does |
|---|---|
| Caps | at most **2 MiB of `files/` per run** and **50 MiB in all** per pull request; a `trace.jsonl` over 8 MiB is not archived. A file over a cap is not copied and is listed in the index as `not_archived` with the reason; its event keeps the digest |
| Digests | a file is copied only when its bytes hash to its name and an event of the trace names that digest; any other file is `not_archived`, named |
| Never repaired | an invalid or incomplete trace is archived as it is (`status: archived_invalid`) with its problems in the index |
| Once | runs already under `traces/archive/` and the traces committed by hand under `traces/` are skipped (by trace id); a decision is written once per trace, and a run archived before its pull request was decided gets it in a later week. A trace committed by hand gets its decision too: `decisions` copies it, byte for byte, to `archive/<YYYY-MM>/<trace id>/trace.jsonl` (the month GitHub states the run was created) beside the `append.jsonl`; the committed file is never edited, and `install` and `verify` refuse a copy that differs from it |
| Never a bot as a person | an actor GitHub flags as a bot (or a `[bot]` login) is recorded as `bot:<login>` with a note, never `person:` |
| Paths | every name written is a trace id derived from the repository and the run id (never one the trace states) or a checked sha256; a link, a path outside the layout or a file that already exists is refused, by `collect` and again by the trusted copy in `propose`; `propose` also refuses any change outside `docs/factory/traces/archive/` |
| g0 | a file whose first lines carry another SPDX identifier is not archived (the repository-wide SPDX check would fail the pull request) |
| Checkpoints | the layout is the one `checkpoint.py build` signs (A1.2): a trace directory holds `trace.jsonl`, `files/` and `append.jsonl` only, and the week's index is installed as `<YYYY-MM>/index-<until date>.jsonl`, a month file the checkpoint covers. A month that has a checkpoint is never changed: a late run of it is `not_archived`, a late decision is named in the index (`decision_not_written`), and `install` refuses to write into it. An `append.jsonl` is installed only beside a `trace.jsonl` |

**Approvals bound to the patch (VAE v1 M7, built 2026-12-16, not yet seen live).** For a merged pull request
`decisions` also reads its reviews (`gh api repos/<repo>/pulls/<N>/reviews`, read-only) and writes, before the
`human.merged`, one `human.approved` per review whose state is `APPROVED`: actor `person:<login>` (`bot:<login>` for
a bot account), `occurred_at` the review's time, `attrs` `{pr, review_id, commit}` where `commit` is the commit the
review was given on (its `commit_id`). The `human.merged` then states `attrs.head_commit` (the pull request's head
when it was merged), `attrs.approved_commit` (the newest approval's commit, or `null` when there was none) and
`attrs.approved_matches_head`: `true` only when that commit is the head that was merged, `false` when the pull
request changed after it was approved, `null` when nobody approved. A review list that cannot be read, or an
approval without its reviewer, id, commit or time, writes nothing for that pull request (a later week writes it):
a missing approval must not read as "merged without approval". `trace.py lineage` shows the approval as its own
link (`observed`, with each approval and its commit, or `missing`) and flags "approved X, merged Y: the approval
does not cover the commit that was merged" in the link and in the notes; an approval is never shown as covering a
commit it was not given on. A merge archived before M7 states neither attribute and its approval link is
`missing`. `human.approved` is in `trace.py`'s closed event list and the schema; ADR 0085's list does not name it
yet (an amendment for the operator; `tools/factory/tests/test_trace.py` marks it pending).

**The person's merge of a verified head (ADR 0085 A4, proposed; built 2026-12-16, not yet seen live).** This
repository has one operator, and GitHub does not let a pull request's author approve it, so an approval may never
come. For a merged pull request `decisions` therefore also reads, read-only, the runs of `ci.yml` on exactly the
merged head commit (`gh api repos/<repo>/actions/workflows/ci.yml/runs?head_sha=<head>`) and their jobs of every
attempt (`.../actions/runs/<id>/jobs?filter=all`; the Actions API, so the archive job's `actions: read` is
enough), and `human.merged` states `attrs.head_checks` (`{"ci-ok": <conclusion>}`: the required checks only,
`archive.REQUIRED_CHECKS`; each the newest result on that head that completed no later than the merge, `missing`
when no run of it exists on the head, `not_completed_before_merge` when it finished after the merge or never) and
`attrs.merged_head_verified` (`true` only when every required check concluded `success` on the merged head before
the merge; `false` otherwise; `null`, with `head_checks` `null`, when the head commit is not known). Checks that
cannot be read write nothing for that pull request, as unread reviews do: a later week writes it, and an unread
check never reads as "merged unverified". A second person's approval of the merged head stays the stronger form
and is recorded beside it. `trace.py lineage` shows the binding in the `approval` link ("bound by the merge:
person:X merged head Y, ci-ok success on it before the merge") and flags a merged head whose required checks did
not pass. Liveness M7 and readiness `approval-binding` accept either binding (above).

`metrics.py` reads archived traces with the committed ones (`append.jsonl` and the `index-*.jsonl` files are not
runs). What is
not known until a live run: that the artifact upload and download between the jobs keep the tree as written, that
the pull request's CI (g0, secrets scan, CodeQL) passes on real traces and files, and that `gh pr view` reports the
merger as the tests assume. A run still in progress when the week is collected is missed (dispatch again with its
dates). Tests: `tools/factory/tests/test_archive.py`, `tools/factory/tests/test_archive_ci.py` (the CI traces,
with `lineage` observing the CI gates and the run on the merge commit from an archived trace).

## One trace identity (ADR 0085 A2)

**Tools built 2026-12-15; wired 2026-12-16** (a step that never fails its job, after the gates):
`ci.yml` (g0, g1, g3, g4: `out/ci/trace/` in each job's `gates-*` artifact), `release.yml` (the gates job),
`arm-gates.yml` (one trace per results file), `nightly.yml` (the `cortex` job, artifact `nightly-traces`) and
`metal.yml` (`metal-emit`: the runner fills the kernel commit, g6's window, the log digest and the fixture; the bench
does not report device, board revision, firmware, image digest, operator or substrate yet, so each is `not_recorded`;
see "Metal provenance" below). Also wired: `build-heqk.yml`'s QEMU job (after `validate.sh`, a step writes a one-gate
`gate-results.json` from the validate step's outcome, then `ci-emit`; artifact `heqk-qemu-trace`) and the release
candidate (`release-emit`; artifact `release-trace`). The weekly archive collects these traces (see "The trace
archive" above, built 2026-12-16), so `lineage` reads them once an archive pull request is merged.

**The QEMU gate of `build-heqk.yml` is gate `g2v`, not `g2`.** `gates.sh gate_g2` is `validate.sh` and the
performance ratchet; this job runs `validate.sh` only (with a longer boot budget), so it is not the same gate and
`g2`'s `qemu` substrate is not claimed for it: its `gate.ran` carries `attrs.substrate_unclaimed` (D9), and
`lineage` does not count it as a QEMU link. A validate step that was skipped or cancelled writes no result. The
archive keeps its runs as it keeps `ci.yml`'s: pushes to main and the last `pull_request` run of each merged pull
request (the workflow is path-filtered, so a merged pull request it never ran on is not listed as missing).

**The release (A2.3), in two steps.**

1. CI, the `candidate` job of `release.yml`, right after `SHA256SUMS` is written and before the attestation and
   the draft: `trace.py release-emit --sums dist-release/SHA256SUMS --dir dist-release --out out/release-trace`
   (`continue-on-error`; uploaded as artifact `release-trace`, never into `dist-release/`, which is attached to the
   release). A run of kind `release`, producer `release`, correlated `commit:<sha>` (the tagged commit, from
   `GITHUB_SHA`; `attrs.tag` from `GITHUB_REF_NAME` on a tag): `run.claimed`, one `artifact.built` per
   `SHA256SUMS` line whose file is a regular file in `--dir` that hashes to it, and `run.ended` with the lists
   `built`, `mismatched`, `missing` and `refused` (a name that is not a plain basename: `/`, `..`, a leading dot,
   over 128 characters; a link). A hash that was not checked is never claimed. Its trace id is the release run's,
   so it merges with the gates job's `ci` part into one trace; the archive indexes the run as kind `release`.
2. The operator, offline, after signing (Red; this records the act, it signs nothing):

       python3 -I tools/factory/trace.py release-signed --name heqk8.img --sha256 <64 hex> \
           --key-id <ed25519 key id> --key-id <slh-dsa key id> \
           --signature-digest sha256:<64 hex> [--signature-digest ...] --login <your GitHub login> \
           --run-id <the release.yml run> --repo hookprobe/hookprobe --sha <the tagged commit> --tag <tag> \
           --out docs/factory/traces/releases/<tag>/signed.jsonl

   One `artifact.signed` event, actor `person:<login>` (a bot, agent or automation login is refused), producer
   `operator`, seq 1, in the release run's trace id (`trace_id(repo, run id)`); run again with the same `--out`
   for another signed artifact (seq 2, ...). It refuses anything that is not a sha256 digest. Commit the file by
   pull request; `lineage` reads `docs/factory/traces/releases/<tag>/*.jsonl` with the archived release trace, and
   the two merged validate (`trace.py merge` + `trace.py validate`).

| Command | What it does |
|---|---|
| `trace.py ci-emit --results out/ci/gate-results.json --out DIR [--workflow W --run-id N --repo R --sha S --pr N]` | A2.2: a run of kind `ci` in `DIR/trace.jsonl`: `run.claimed` with `attrs.subject` (`{commits, pr}`, A2.1), one `gate.ran` per gate with the substrate from `GATE_SUBSTRATE` (a gate in no map, such as g6, claims none and says so in `attrs.substrate_unclaimed`, D9), and `run.ended`. Defaults come from GitHub's variables (`GITHUB_REPOSITORY`, `GITHUB_RUN_ID`, `GITHUB_WORKFLOW`, `GITHUB_SHA`, `GITHUB_REF`, the event file: a pull request run is about its head commit). Correlated `change:<pr>`, else `commit:<sha>`. Writes only a trace that validates; always exits 0 |
| `trace.py metal-emit --bench FILE --out DIR [same options] [--results F --log F --artifact NAME --fixture F]` | A2.3 with phase 9: a run of kind `metal` whose `gate.ran` has `substrate: metal` and every `METAL_FIELDS` key (`device`, `board_revision`, `firmware`, `image_digest`, `kernel_commit`, `fixture`, `operator`, `started_at`, `ended_at`, `raw_evidence`, `metal_substrate`, `hardware_id`) from the bench's report, else from what the runner knows (`--results`, `--log`, `--artifact`, `--fixture`, the subject commit), with `attrs.recorded_by`. A field nobody reported is `not_recorded` and listed in `attrs.not_recorded`, never guessed. A bench that says QEMU gets nothing written. Always exits 0 |
| `trace.py session-ref --session-dir .claude/cortex/sessions (--latest \| --trace-id T)` | A2.4: prints `Session trace: session:<id> sha256:<head>` for a local session trace that validates, for pasting into a pull request body. Exit 2 and a reason when there is none or it does not validate |
| `trace.py release-emit --sums dist-release/SHA256SUMS --dir dist-release --out DIR [--workflow --run-id --repo --sha --tag]` | A2.3: the candidate as a run of kind `release` (above). Writes only a trace that validates; always exits 0 |
| `trace.py release-signed --name N --sha256 H --key-id K... --signature-digest sha256:H... --login L --run-id N --repo R --sha S [--tag T] --out FILE` | A2.3: the operator's signing as one `artifact.signed` (above). Exit 2 and a reason on refused input |
| `trace.py lineage (--commit SHA \| --pr N) [--archive DIR] [--traces DIR] [--pr-body FILE] [--sessions DIR] [--ref R] [--no-git] [--json]` | A2.5, read-only: the chain of one change from the archive and the hand-committed traces: session reference (the `Session trace: session:<id> sha256:<head>` line of `--pr-body`: `referenced`, or `observed` when `--sessions` holds that session's trace and a valid prefix of it has that head; else "not referenced", `missing`) → factory or heal run → pull request → CI gates (host, QEMU) → `human.approved` (the approved commit against the merged head: "approved X, merged Y" is flagged) → `human.merged` → ci and metal runs on the merge commit → release artifacts and signature. Each link is `observed`, `reconstructed` or `missing`; nothing is inferred. Joined by the commits and pull request of `attrs.subject`, `pr.opened`, `human.merged`, and a squash merge by the `(#N)` suffix of its subject on `--ref` (default `origin/main`; a revert is not the merge) |

New in the envelope: run kinds `ci`, `metal`, `release`; `correlation_id` forms `change:<pr>` and `commit:<sha>`;
`attrs.subject` on `run.claimed` (optional for factory and heal runs; heal's triage now sets it to the failed
commit); `artifact.built` (`name`, `sha256`, `size`) and `artifact.signed` (actor `person:<login>`, `name`,
`sha256`, `key_ids`, `signatures` as sha256 digests: it records the operator's signing, it does not perform it).
The factory's own `run.claimed` sets no subject yet (it knows no pull request at the claim; its `pr.opened` already
names the pull request). Tests: `tools/factory/tests/test_trace_identity.py`.

### Metal provenance (phase 9, M5)

**Built 2026-12-16, not yet seen live** (the metal bench runner is opt-in, `METAL_BENCH_RUNNER`). Every metal result
states where it ran: substrate (`metal:cm5`), board and revision, firmware, image digest, kernel commit, fixture,
operator, start and end, the raw evidence's digest and location, and a salted hash of the board's identifier (never
a serial number or MAC in clear). A value nobody reported is `not_recorded`. `metal.yml` fills the kernel commit,
g6's window, the g6 log's digest and the fixture; the rest waits on the bench, a kernel-side change. Fields, rules,
the hashing and the request to forward to the kernel/metal session:
[metal-provenance.md](metal-provenance.md).

QEMU never stands in for metal: `validate` refuses a `gate.ran` on substrate `qemu` or by a QEMU actor inside a metal
run, and any metal claim naming QEMU; `metal-emit` writes nothing when the bench says QEMU. The run page draws a
"Substrate and hardware" table per metal result with each unrecorded field as a gap; the explorer has a "Substrate
and hardware" column (for a metal result: substrate, board, revision, firmware, image and kernel in short, gaps
drawn; for any other run only the substrate each gate claims, `host: g0`, `qemu: g2`); `lineage`'s metal link prints
the same short form and the unrecorded fields. Tests: `tools/factory/tests/test_metal_provenance.py`.

### The session trace (A2.4, decision D12 option a)

**Built 2026-12-16, in review** (an operator pull request: `.claude/` is a protected path). The hook
`.claude/hooks/session_trace.py` (standard library only, `python3 -I`) records which commits and pull requests an
operator's Claude Code session created, in this envelope, on the operator's machine only:

| Hook (`.claude/settings.json`) | Mode | Records |
|---|---|---|
| `SessionStart` | `start` | `session.started`: `attrs.session` (the session id) and `attrs.repository` (`OWNER/NAME` from `git remote get-url origin`, nothing else of the URL); the start time is the envelope's `occurred_at`. A resumed session continues its trace: no second `session.started` |
| `PostToolUse`, matcher `Bash` | `bash` | Only after a `git commit`: `session.changed` with `attrs.commit` (HEAD's full sha), `attrs.paths` (`git show --name-only --format=`, at most 200) and `attrs.paths_count`. Recorded once per sha, only for a commit made since the session started, in the session's repository (so a commit command that made nothing does not record the old HEAD). Only after a `gh pr create` whose output holds a pull request URL of the session's repository: `session.changed` with `attrs.pr`, once per number. Any other command: nothing, not even a git call |
| `SessionEnd` | `end` | `session.ended`: `attrs.commits` and `attrs.prs` (the counts); the end time is `occurred_at` |

- **Identity.** The session id is `sha256("hookprobe-session:" + Claude Code's session_id)[:16]` (hex); the raw
  id is never written. Trace id `trc_` + `sha256("session:" + id)[:32]`, run kind `session`, type `claude-code`,
  correlation `session:<id>`, producer `session`, actor `agent:claude-code` (the session is an agent session on the
  operator's machine; no login is invented).
- **Where.** `.claude/cortex/sessions/<trace id>/trace.jsonl` under `$CLAUDE_PROJECT_DIR` (`.claude/cortex/` is
  git-ignored). Each call continues the chain (`Emitter`, under a lock file beside it); concurrent sessions write
  different files.
- **What it never records:** the prompt, the conversation, tool output text, command lines, diffs, file contents,
  the transcript path or the raw session id. The command and the tool output are read only to decide whether the
  call was a commit or a pull request (and, for `gh pr create`, to find the URL); `trace.py validate` refuses a
  session event with any attribute beyond the ones above.
- **Fail-open.** Every path exits 0; exceptions are swallowed; nothing is printed to stdout; no network. Without
  `CLAUDE_PROJECT_DIR`, with malformed input, or with no `session.started` (the hook was not on when the session
  started), it writes nothing. Measured: 20 calls in a temporary repository, the slowest about 0.3 s, most under
  0.1 s.
- **The public reference.** `python3 -I tools/factory/trace.py session-ref --session-dir .claude/cortex/sessions
  --latest` prints `Session trace: session:<id> sha256:<head>`; paste it into the pull request body. That line is
  all that crosses into the public record. `trace.py lineage --pr-body FILE` marks the session link `referenced`
  from the line alone, and `observed` only when `--sessions .claude/cortex/sessions` holds that session's trace and
  a prefix of it that validates has the stated head (the trace grows after the line is written; an edited trace no
  longer matches and stays `referenced`).

**The older Product Cortex hook** (`.claude/hooks/cortex-emit.sh`, `cortex_emit.py`, ADR 0013) was cut down on
2026-12-16 to its `redgate` mode, the observe-only red-action notice ADR 0084 keeps:
- When a Bash command matches a high-impact pattern (writing a block device, bootc install/upgrade, flashing), it
  prints a notice. It appends one event naming the **pattern**, never the command text, to the local, git-ignored
  `.claude/cortex/events.jsonl`.
- **Retired:** its `intent` (prompt text), `change`, `gate` and `ingest` modes and their four settings entries.
  Nothing read their log, and `ingest` called an evidence binary that no longer exists; the session trace covers
  commits and pull requests.
- **Not touched:** the existing local log. Delete it by hand if wanted.

Tests: `tools/factory/tests/test_session_trace.py`.

## Decision provenance (ADR 0088)

**Proof of concept built 2026-12-15, awaiting the operator's review (ADR 0088 D4).** A factory trace records how
a run executed; a decision trace records how the project decided: the ADR's revisions, the evidence it cites,
objections, the person's acceptance and what later extends or supersedes it. Nine event names in the same
envelope (`decision.opened`, `alternative.proposed`, `evidence.admitted`, `experiment.completed`,
`objection.raised`, `decision.revised`, `decision.accepted`, `decision.rejected`, `decision.superseded`), run kind
`decision`, correlated by `adr:<NNNN>`, `adr:<NNNN>/<amendment>` or `decision:<issue>`.

    python3 -I tools/factory/decisions.py reconstruct --adr 0084 --out /tmp/d   # git + gh pr view, read-only
    python3 -I tools/factory/decisions.py show --trace /tmp/d/trace.jsonl        # a timeline, provenance per line
    python3 -I tools/factory/trace.py validate [--deny FILE] /tmp/d/trace.jsonl

What `trace.py validate` enforces (ADR 0088 D2):

- `decision.accepted`, `decision.rejected` and `decision.superseded` need a `person:<login>` actor and an
  `attrs.by_act` naming that person's own act (`merge`: the commit and pull request; `review`: an APPROVED
  review id). An agent, bot or job actor, or an act by someone else, is invalid.
- Every decision event has `attrs.provenance`: `observed`, `reconstructed` (with `attrs.source`: `commit:`,
  `pr:`, `review:` or `trace:`) or `inferred` (only for `alternative.proposed` and `objection.raised`). A
  reconstruction never marks an event observed.
- `--deny FILE`: keywords of confidential topics, one per line. An `evidence.admitted` whose text matches is
  refused; such evidence enters only by digest and a neutral label. The file is kept outside the repository
  (ADR 0088 Amendment A1.1, proposed); none is committed.

`reconstruct` never guesses who decided: offline (`--offline`), or when `gh` cannot say who merged the pull
request that changed the status line, it writes no acceptance and the trace ends with `trace.incomplete`. The
first reconstruction, ADR 0084, is in [`decisions/adr-0084/`](decisions/adr-0084/README.md). Tests:
`tools/factory/tests/test_decisions.py`.

### From a decision to its changes (phase 5a, ADR 0088 D3.2)

    python3 -I tools/factory/trace.py lineage --decision adr:0084 [--decisions DIR] [--archive DIR] [--traces DIR] [--no-git] [--json]

Read-only. It reads the decision trace (`docs/factory/decisions/adr-NNNN/trace.jsonl` and every archived decision
trace of the same `decision_id`; the one with the latest revision is used, the others are counted), lists the
decision's own events in short (opened, each revision with its commit and pull request, the acceptance with its
`by_act`, any supersession), the evidence it admits, then every pull request it names (the ones that changed the
ADR, the ones admitted as evidence, the one whose merge is the acceptance or supersession, the related ADRs'), each
on one line with the `lineage --pr` links grouped by label (`observed`, `reconstructed`, `referenced`, `missing`),
then totals (CI on the host and in QEMU observed, merges observed or reconstructed, metal, release). Nothing is
inferred: a pull request no trace names has every link missing, except that with git the squash-merge join can
still reconstruct its merge (`--no-git` turns that off). At most 200 pull requests; the rest are named. No PR body
is read, so the session link is `missing` here. `--json` holds the same content, with each link's detail. Exit 1
when no decision trace is found.

The weekly archive (`archive.py collect --decisions`, the default in the CLI, off in the Python default, like
`--ci`) reconstructs the decision trace of every ADR file a commit on `--ref` changed in the window and archives it
like a run: `<YYYY-MM>/<trace id>/trace.jsonl` in the month of the ADR's last commit, index line `kind: decision`.
That trace id names the ADR's head commit (`decisions.decision_trace_id`), so a revision already archived is
skipped and a new revision is archived beside the older one, which stays. It is still `reconstructed` (written
after the fact). The workflow's collect checkout fetches the full history for it (`fetch-depth: 0`). The monthly
metrics do not count a decision trace as a run. Tests: `tools/factory/tests/test_decision_lineage.py`.

### The observed producer: `decisions.py emit` (ADR 0088 D3.2, Amendment A1.1)

**Built 2026-12-16; no real ADR revision has used it yet.** Reconstruction reads what git and GitHub already hold;
it cannot know the alternatives that were weighed, the objections raised outside a review, or the experiments run
to decide. The pull request that changes an ADR now carries them in a **decision record**,
`docs/factory/decisions/adr-NNNN/record.json` (template: [`decisions/record.example.json`](decisions/record.example.json)).
A file, not a fenced block in the ADR: the ADR stays prose a person reads, the record is data checked against a
closed schema, and its own git history says when it changed.

| Field | Holds | Event |
|---|---|---|
| `schema`, `decision_id` | `hookprobe.factory.decision-record/1`; `adr:NNNN` or `adr:NNNN/<amendment>` (ADRs only, A1.2) | — |
| `revision` | `by`, `why`: who changed the ADR in this pull request, and why | `decision.revised` |
| `alternatives[]` | `id`, `summary`, `by`, optional `recommended`, `at` | `alternative.proposed` |
| `objections[]` | `by`, `against` (`alternative:<id>`, `commit:<sha>` or `revision`), `text` **or** `digest` + `label`, `at` | `objection.raised` |
| `experiments[]` | `what`, `result`, `by`, optional `ref` (`trace:trc_…`, `run:<id>`, a github.com link), `at` | `experiment.completed` |
| `evidence[]` | `link` (+ `label`) **or** `digest` + neutral `label`, `by`, `at` | `evidence.admitted` |

`by` is `person:<login>` or `agent:<id>` as the author declares it (`gate:<id>` too for experiments and evidence).
Free text lives only in `why`, `summary`, `text`, `what`, `result` and `label`, all checked against the deny-list.

    python3 -I tools/factory/decisions.py emit --adr NNNN --record docs/factory/decisions/adr-NNNN/record.json \
        --deny /path/outside/the/repo/deny.txt --out DIR [--pr N] [--commit SHA] [--ref REF]

It appends the record's events, all `provenance: observed`, producer `emit`, to the revision's decision trace in
an archive-shaped `DIR/<YYYY-MM>/<trace id>/trace.jsonl` (the trace id of `decision_trace_id` with the ADR's head
commit, the same trace the archive's reconstruction of that revision writes, so both merge into one file, each
chain intact). Refusals, each writing nothing:

- **No deny-list** (none given, unreadable or empty): exit 2, `no deny-list: new text is not written` (A1.1).
- **A deny-list hit** in any value or field name: exit 1 with the number of keywords matched, never the keyword.
- **Any ask for an acceptance:** a field such as `accepted`, `status`, `by_act` or `verdict`, or a value naming
  `decision.accepted`/`rejected`/`superseded`: exit 1, because acceptance is a person's merge or APPROVED review
  (D2), which only reconstruction reads. An agent's recommendation is an `alternative.proposed` by that agent with
  `recommended: true`, never more; the decision page says so.
- An invalid record, a revision that already holds emitted events, or a trace that would not validate: exit 1.

**In the weekly archive** (`archive.py collect --decisions`), when an ADR changed in the window and its
`record.json` changed in the window too, emit runs on the reconstructed trace before it is archived, with the
deny-list from `FACTORY_DENYLIST_FILE`. Unset, the index line says `"emit": {"status": "skipped", "reason":
"no deny-list: emit skipped"}` and only the reconstruction is archived. No ADR has a `record.json` yet, so nothing
has been emitted so far. The workflow sets the variable when the secret `FACTORY_DENYLIST` exists (one keyword per
line; set 2026-12-27):
`.github/workflows/factory-archive.yml`, step `collect`, maps it in `env:` as
`DENYLIST: ${{ secrets.FACTORY_DENYLIST }}` and, before `archive.py collect`, writes it to the runner's temporary
directory, never the workspace and never the uploaded archive:

    if [ -n "${DENYLIST:-}" ]; then (umask 077; printf '%s\n' "$DENYLIST" > "$RUNNER_TEMP/deny.txt"); export FACTORY_DENYLIST_FILE="$RUNNER_TEMP/deny.txt"; fi

The decision page draws the emitted events as `observed` (solid) beside the `reconstructed` ones, shows each one's record and digest, and counts the acceptance only from the person's act.
Tests: `tools/factory/tests/test_decisions_emit.py`.

## Lessons (`lessons/`)

One file per lesson, named `NNNN-short-slug.md`. A lesson is something a past run or review showed, with the
evidence, scoped to the paths where it applies. A run starts from the **active** lessons whose paths match the
files it will touch:

    tools/factory/lessons.py match tools/ci/heal/heal.py     # active lessons for these paths
    tools/factory/lessons.py match --all-states <paths>      # include candidates
    tools/factory/lessons.py match --gate g1 --signature S   # active lessons recorded against a gate or signature
    tools/factory/lessons.py check                           # validate every lesson file (runs in gate g0)

The heal loop (ADR 0063 L2) gives its agent the active lessons whose `gate` or `signature` equals the failure's,
read from the trusted checkout. A factory run (above) is given the active lessons whose paths meet its type's
allowed globs. `docs/factory/` and `tools/factory/` are protected paths: neither an autofix nor a factory run
can write or change a lesson.

Each change to a lesson file is also written to the lifecycle log (ADR 0084 D6, ADR 0013), so the evidence
graph can index it. **Live:** CI push run 49350490150 (the merge of #2435) wrote "lesson 0005 added: active".

    tools/factory/lessons.py events --base <rev> --head <rev>            # one schema-1 JSON line per lesson file
    tools/factory/lessons.py events --base <rev> --head <rev> --out F    # appended to F

One event per lesson file added, changed or removed between the two revisions: kind `lesson`, a summary with
the id, the status (`candidate -> active` when it moved) and the title, and a `detail` JSON string with `id`,
`change`, `status`, `previous` (when changed or removed), `paths`, `gate`, `signature`, `enforced_by`, `sha`
and `file`. The envelope is the schema-1 lifecycle line (the gate feed
that once wrote it beside them, `ci_to_cortex.py`, is retired: gate results are envelope traces, `trace.py ci-emit`). A file that does not pass
`lessons.py check` is recorded with status `invalid`. On a push to `main`, the `g1` job of `ci.yml` appends
the events for the pushed range to `out/ci/cortex-events.jsonl` and uploads it with
the `gates-g1` artifact. Nothing reads these events to act: the files are the source of truth, and the step
cannot fail the job.

A run proposes a lesson only as text. The draft pull request of a heal proposal and of a factory proposal ends
with a block headed **Lesson to file (reviewer)**: the front matter below, filled in with status `candidate`,
the date, the paths the change touched, and the gate and signature when the run had them. The body is left
empty. If the run showed something worth keeping, a person copies the block into a new file here, writes the
body, and opens a pull request of their own. No file is written by the run, and the block is given to no run.

### Format

    ---
    id: 0001
    title: One sentence, the rule itself
    status: candidate
    date: 2026-12-13
    paths:
      - tools/ci/heal/**
    evidence:
      - PR #2328
    gate: g0
    signature: some-failure-signature
    enforced_by: tools/ci/g0_wiring.py W7
    supersedes: 0000
    ---
    **What happened.** …
    **Rule.** …
    **How to apply.** …

Required: `id` (matches the file name), `title`, `status`, `date`, `paths` (at least one glob), `evidence` (at
least one PR, issue, gate run, log or trace). Optional: `gate`, `signature`, `enforced_by`, `supersedes`.

**Citing a trace (ADR 0085 T4).** A run is cited by its trace id, `trace trc_<32 hex>`, optionally followed by the
committed copy in parentheses and a note: `trace trc_1964… (docs/factory/traces/0002-issue-2404.jsonl) the run that
opened PR #2405`. `lessons.py check` (gate g0) refuses any other form of a trace citation, and refuses a cited file
that is missing or whose events belong to another trace. The other direction is in the trace itself: every
captured `context.assembled` event lists `lessons_injected` (empty when none matched), and `trace.py validate`
refuses one that does not; `trace.py lessons FILE` prints it. Together they answer "which lessons was this run
given" and "which runs is this lesson's evidence".

### States

| State | Meaning | Who sets it |
|---|---|---|
| `candidate` | proposed, not yet given to runs | an agent or a person |
| `active` | given to every run whose paths match | **a person only**, in a reviewed PR |
| `superseded` | replaced; the newer lesson names it in `supersedes` | a person |
| `rejected` | reviewed and found wrong; kept so it is not proposed again | a person |

### Rules

- No evidence, no lesson. QEMU evidence and metal evidence are stated separately.
- Keep it short: the rule, what showed it, how to apply it. A lesson is not a postmortem.
- If the rule can be a check (a guard rule, a g0 wiring check, a classifier rule, a test), make it one and
  record it in `enforced_by`. An enforced lesson is reference; it is no longer worth injecting.
- No customer data, no host names or addresses, no secrets.
