<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# The HookProbe software factory

Design: [ADR 0084](../adr/0084-software-factory-and-lessons.md) (accepted 2026-12-13). Research:
[software-factory-2026-12.md](../research/software-factory-2026-12.md). This directory holds what factory runs
read and write.

## Running a docs-fix

`docs-fix` is the first issue-driven task type (ADR 0084 D3, build step F3): documentation drift and dead
references under `docs/`. It is implemented by `.github/workflows/factory.yml` and `tools/factory/run.py`.
**It has not yet run on GitHub.** Until one live run is observed end to end, treat this section as the design
of the run, not a record of it (lesson 0003).

### How to start one

1. File an issue that names the document and says what is wrong with it. One defect per issue.
2. A person with **write, maintain or admin** permission applies the label `factory:docs-fix`. Applying the
   label is the authorisation; the workflow checks the labeller's permission again and refuses anyone else.
3. The run uses the issue title and body **as they were when the label was applied**. Editing the issue
   afterwards does not change the run. To run again, remove the label and apply it again.
4. The run leaves exactly one comment on the issue with its final state. On `success` it links a **draft**
   pull request on a `factory/docs-fix-<issue>-<run>` branch. A person reviews and merges it, and a person
   closes the issue: the pull request says `Refs #N`, never `Closes`.

The label has to exist before it can be applied: `gh label create factory:docs-fix`.

### What a run may change

| | |
|---|---|
| Allowed | `docs/**` |
| Denied | `docs/adr/**`, `docs/factory/**`, and every path in `tools/ci/heal/protected-paths.txt` |
| Size | at most 200 changed lines in at most 10 files |
| Gates | `g0`, re-run on the change in a job that holds no secrets |
| Agent tools | read, search and edit files. No shell, no network |

The issue text is untrusted: anyone can file an issue. The harness cuts it to size, removes control
characters, and gives it to the agent between two marker lines that carry a random value, with the
instruction that it is data. That is a mitigation, not a boundary. The boundary is that the job running the
agent holds no token that can write to the repository, and that everything it produces is checked by code it
cannot change before anything is pushed.

### The four states

| State | Meaning | What to do |
|---|---|---|
| `success` | A patch passed the guard, the scope check and the gates; a draft pull request is open | Review it |
| `flawed` | The agent's output was wrong: no change, a change outside the scope or over the size limits, a change the autofix guard rejects, or a red gate | Fix the prompt or the context, or add a check. The issue stays open |
| `blocked` | Something was missing: the model key, the monthly cap, the labeller's permission, an agent that did not finish, an issue the agent could not tie to a document, a pull request that could not be opened | Supply it, then re-apply the label |
| `manual` | A deliberate boundary. The agent checked the issue against the repository and found the claim wrong or unconfirmable, or the fix needs a file outside the scope | A person makes the change |

Every state other than `success` carries a reason, posted in the comment. A run makes one agent call and one
gate round. There is no retry.

### Caps, variables and secrets

| Name | Kind | Default | Purpose |
|---|---|---|---|
| `ANTHROPIC_API_KEY` | secret | none | The model key (dedicated and spend-limited). Without it a run ends `blocked` and is **not** counted |
| `AUTOFIX_TOKEN` | secret, optional | the workflow token | Lets the draft pull request's own `ci.yml` run. Pull requests opened with the workflow token start no workflows |
| `FACTORY_MAX_RUNS_PER_MONTH` | variable | 20 | Runs in which a model was started, per calendar month (UTC), across all types. At the cap a run ends `blocked` |
| `FACTORY_MAX_BUDGET_USD` | variable | 3 | Model spend cap for one run. Values above 20 or that are not a number fall back to 3 |

A run is counted by a hidden marker line in its comment, and only comments written by the Actions bot count,
so a marker pasted by someone else changes nothing. The count is read when a run is claimed and written when
it ends: runs on different issues that start at the same moment can pass the cap by the number that overlap.

The repository setting "Allow GitHub Actions to create and approve pull requests" must be on, or
`AUTOFIX_TOKEN` must be set, for the draft pull request to open.

### Trying it locally

    tools/factory/run.py types check
    tools/factory/run.py brief --type docs-fix --issue-file issue.json     # {"number": 1, "title": "…", "body": "…"}
    tools/factory/run.py agent --type docs-fix --issue-file issue.json --agent none   # render the prompt, start nothing
    tools/factory/run.py agent --type docs-fix --issue-file issue.json --run-gates    # a real run in a worktree outside the repo

A local run writes `out/factory/patch/factory.patch` on success. It never pushes.

### Adding a task type

A type is `tools/factory/types/<name>.json` plus a prompt in `tools/factory/prompts/`. `run.py types check`
(gate g0) validates it: the label is `factory:<name>`, the allowed globs start with a literal directory and do
not lie inside a protected path, the limits do not exceed the autofix guard's, the gates are ones a hosted
runner can re-run, and the prompt has the required slots. `"toolchain": "heqk"` makes the regate job install
the Rust, QEMU and node toolchain that gates beyond `g0` need. No code changes for a new type. ADR 0084 D7
still has to be closed before `mc-ui-fix` is enabled.

### Not built yet

- **Independent review (ADR 0084 D2).** The run contract has a review step by a different role with no shared
  context. There is no second model call today. The review role is the person who reviews the draft pull
  request, and nobody else. `factory.yml` carries a TODO where the step belongs.
- **Path-claim overlap check (D3, step F4).** Two runs on different issues can touch the same file. Nothing
  detects that; the second pull request will conflict.
- **Eval fixture per type (D3).** A type has a prompt, a scope and gates, and no eval fixture.
- **`lesson` events and candidate-lesson stubs (step F2b)**, and the monthly measurement (D9).
- **A hard monthly cap under concurrency** (see above), and any spend total: the cap counts runs, not dollars.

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
least one PR, issue, gate run or log). Optional: `gate`, `signature`, `enforced_by`, `supersedes`.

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
