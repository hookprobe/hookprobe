#!/usr/bin/env python3
"""L2 heal loop — GitHub side (ADR 0063): triage a FAILED workflow run.

Called by .github/workflows/autoheal.yml on `workflow_run: completed` (failure). It:

  1. downloads the logs of every failed job of that run (gh api),
  2. maps each job to its gate by JOB name (`gN · …`; build-heqk's QEMU job → g2, its Mission
     Control end-to-end job → g3); a job with no gates.sh gate stays `?` and is never autofixed,
  3. classifies each with tools/ci/heal/classify.py (deterministic, no model),
  4. opens ONE issue per failure signature (deduped; a recurrence adds a comment with the run
     link instead of a new issue) and counts prior autofix attempts from that issue,
  5. emits the decision for the next jobs as GITHUB_OUTPUT: action / gate / signature /
     attempts / issue / is_default_branch / proposal_ok + open_pr (no OPEN heal pull request for this
     signature already exists, ADR 0084 D3 before any model: an `autofix/<signature>-r<run id>` branch of this
     repository) / spend_ok (the monthly dollar cap, ADR 0084 D9) / model_ok (the optional model gateway's
     two repository variables are unset, or both valid) / canary + canary_branch + base_sha (an admitted heal
     canary, canary_decision: the later jobs use that commit as their base and propose against that branch),
  6. with --trace FILE, writes the triage job's events (ADR 0085 T3, tools/ci/heal/heal_trace.py): the failure
     it claimed, the budget arithmetic, and why no agent starts when none does. A trace problem never changes
     the decision.

SECURITY: workflow_run executes with repository secrets, so this script — and everything the
autoheal workflow runs — comes from the DEFAULT branch. Logs of the failing run are treated as
untrusted DATA (regex-classified, quoted into issues), never executed.

    triage_run.py --repo owner/name --run-id N [--dry-run] [--logs-dir DIR] [--trace FILE]
"""
import argparse
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, HERE)
import classify  # noqa: E402
import pr_heal  # noqa: E402  (ADR 0084 Amendment A3: a red pull request)

# Jobs whose name carries no `gN` prefix, by job name. A workflow is not a gate: build-heqk holds the QEMU
# gate (g2), the Mission Control end-to-end job (g3) and a fuzzing job no gates.sh gate reproduces.
JOB_GATE = [(re.compile(r"QEMU gate|validate\.sh"), "g2"),
            (re.compile(r"Mission Control end-to-end|mc-e2e"), "g3")]
WORKFLOW_GATE = {"secrets-scan": "secrets", "metal": "g6"}
# The gates the agent + regate jobs can re-run on a hosted runner (tools/ci/gates.sh). Not g6: with no
# metal bench it SKIPS, so "the red gate is green again" would be true of any patch.
AUTOFIX_GATES = {"g0", "g1", "g2", "g3", "g4", "g4r"}
ATTEMPT_MARK = "<!-- autofix-attempt -->"
MAX_ATTEMPTS = 2   # autoheal.yml: fromJSON(needs.triage.outputs.attempts) < 2
SEVERITY = ["secret_leak", "vulnerable_dependency", "supply_chain_policy", "ci_wiring", "driver_provenance", "shipping_guard",
            "phase_downgrade", "shell_lint", "build_error", "qemu_phase_regression", "e2e_failure", "test_failure",
            "clippy_regression", "toolchain_env", "qemu_budget", "infra_transient", "gate_step", "unknown"]


def gate_for(workflow: str, job_name: str) -> str:
    """Pure: map a job to its gate."""
    m = re.match(r"\s*(g\d+r?)\b", job_name or "")
    if m:
        return m.group(1)
    if "autofix guard" in (job_name or ""):
        return "autofix-guard"
    for rx, gate in JOB_GATE:
        if rx.search(job_name or ""):
            return gate
    return WORKFLOW_GATE.get(workflow, "?")


def follow_up_action(d: dict) -> str:
    """Pure: the action the next jobs take. An autofix needs a gate the regate job can re-run to prove
    the fix; for `?`, `secrets`, `autofix-guard` (and g6) there is none, so a person takes it."""
    if d["action"] == "autofix" and d["gate"] not in AUTOFIX_GATES:
        return "human"
    return d["action"]


def same_signature(issues: list, signature: str) -> list:
    """Pure: the issues that track exactly this signature. `gh issue list --search` is a full-text search:
    it also returns issues that merely quote the signature (or share a word of it), and their attempt
    markers and numbers must not be taken for this failure's."""
    return [i for i in issues if f"({signature})" in (i.get("title") or "")]


def pick(decisions: list) -> dict:
    """Pure: the most severe decision drives the follow-up job (one heal at a time)."""
    return sorted(decisions, key=lambda d: SEVERITY.index(d["category"]) if d["category"] in SEVERITY else 99)[0]


def issue_title(d: dict, canary_branch: str = "") -> str:
    """An admitted heal canary's issue names its branch: its attempt budget is that drill's alone (same_drill)."""
    return f"[ci-autoheal] {d['gate']} {d['category']} ({d['signature']})" + (f" [{canary_branch}]" if canary_branch else "")


def same_drill(issues: list, title: str) -> list:
    """Pure: an admitted heal canary's own issues, those titled exactly as this drill's. The canary fails with
    the same signature every time, so a budget counted over every issue of the signature (the L2 rule below)
    would leave the drill single-use: after one drill's two attempts no later drill could start an agent.
    Scoped to the drill's branch (canary/heal-<date>), each drill gets the same two attempts, and closing one
    of its issues still does not reset them. Only an admitted canary is scoped this way; the operator turns
    the canary on (vars.FACTORY_HEAL_CANARY), and a new drill needs a new branch date."""
    return [i for i in issues if (i.get("title") or "") == title]


def sanitize(line: str) -> str:
    """Pure: log text is untrusted — it must not break out of the fence or @-mention anyone."""
    return line.replace("~~~", "~ ~ ~").replace("```", "` ` `").replace("@", "(at)")


def issue_body(d: dict, run_url: str, run: dict) -> str:
    ev = "\n".join(sanitize(e) for e in d["evidence"][:12])
    return (f"**{d['category']}** in gate `{d['gate']}` (job: {sanitize(str(d.get('job')))}) → action "
            f"**{d['action']}**\n\n- run: {run_url}\n- branch: `{sanitize(str(run.get('head_branch')))}` at "
            f"`{run.get('head_sha', '')[:12]}`\n- ids: {', '.join(d['ids']) or '-'}\n\n~~~~text\n{ev}\n~~~~\n")


def autofix_eligible(run: dict, default_branch: str, repo: str, compare=None) -> bool:
    """Autofix only for a failure of code that IS on the default branch (security-auditor M2):
    a push/schedule run whose head_sha is reachable from the default branch tip. A branch name
    alone is not proof (a tag can be called `main`); workflow_dispatch can target any ref."""
    if run.get("event") not in ("push", "schedule") or run.get("head_branch") != default_branch:
        return False
    sha = run.get("head_sha", "")
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        return False
    if compare is None:
        def compare(s):
            return json.loads(gh("api", f"repos/{repo}/compare/{s}...{default_branch}", "-q", "{status}"))["status"]
    try:
        return compare(sha) in ("identical", "ahead")   # default branch == or is ahead of head_sha
    except Exception:
        return False   # fail-closed


# ---------------------------------------------------------------- the heal canary (VAE v1 phase 15)
# docs/factory/live-proofs.md "Phase 15". A disposable branch canary/heal-<YYYYMMDD> made by tools/factory/heal-canary.sh:
# the default branch plus ONE commit that adds CANARY_FILE (a deliberately failing host-only test) and nothing else.
# It is healed only when the operator has set vars.FACTORY_HEAL_CANARY to exactly `on`, for a workflow_dispatch of
# ci on that branch, and only when the trusted triage job has checked the branch's shape through the read-only
# compare API. Anything else, an unreadable answer included, is a refusal (fail closed) and today's decision.
CANARY_VAR = "FACTORY_HEAL_CANARY"
CANARY_RX = re.compile(r"canary/heal-[0-9]{8}")    # fullmatch
CANARY_FILE = "onboarding/enrollment/responder-sim/tests/heal_canary.rs"
CANARY_WORKFLOW = "ci"
CANARY_JQ = ("{status, ahead_by, behind_by, merge_base: .merge_base_commit.sha, "
             "commits: [.commits[] | {sha, parents: [.parents[].sha]}], files: [.files[] | {filename, status}]}")


def canary_named(run: dict) -> bool:
    """Pure: the failed run's branch is named as a heal canary's (nothing more is implied)."""
    return CANARY_RX.fullmatch(str(run.get("head_branch") or "")) is not None


def canary_shape(cmp: dict, head_sha: str) -> str:
    """Pure: "" when the compare answer (default branch ... head_sha) shows exactly the default branch plus ONE
    commit, head_sha itself, whose only parent is the merge base, that adds CANARY_FILE and changes nothing else.
    Otherwise the reason it is not. The parent may be an older default-branch commit (the branch was made before
    the tip moved): it is still reviewed code, and it is the merge base."""
    if not isinstance(cmp, dict):
        return "the compare answer is not an object"
    if cmp.get("ahead_by") != 1:
        return f"the branch is {cmp.get('ahead_by')!r} commit(s) ahead of the default branch, not exactly 1"
    commits, mb = cmp.get("commits"), cmp.get("merge_base")
    if not isinstance(commits, list) or len(commits) != 1 or not isinstance(commits[0], dict):
        return "the compare answer does not list exactly one commit"
    c = commits[0]
    if c.get("sha") != head_sha:
        return "the one commit ahead is not the failed run's head commit"
    if not (isinstance(mb, str) and re.fullmatch(r"[0-9a-f]{40}", mb)) or c.get("parents") != [mb]:
        return "the commit's only parent is not the merge base with the default branch"
    files = cmp.get("files")
    if files != [{"filename": CANARY_FILE, "status": "added"}]:
        names = [str((f or {}).get("filename"))[:120] for f in files] if isinstance(files, list) else "?"
        return f"the commit does not add {CANARY_FILE} and nothing else (files: {names})"
    return ""


def canary_decision(run: dict, default_branch: str, repo: str, env=None, compare=None) -> tuple:
    """(admitted, reason). Is this failed run the operator's heal canary (live-proofs.md, phase 15)?

    Checked in this order, each a refusal when it fails: vars.FACTORY_HEAL_CANARY is exactly `on` (unset, empty or
    anything else: no canary is ever healed, and no API call is made); the run is a `workflow_dispatch` of the `ci`
    workflow; its branch is canary/heal-<8 digits>; its head is a full commit id; and (one read-only compare call)
    the branch is the default branch plus ONE commit adding CANARY_FILE only. FAIL CLOSED: an answer that cannot be
    read is a refusal. The model never takes part in this."""
    env = os.environ if env is None else env
    if (env.get(CANARY_VAR) or "") != "on":
        return False, f"vars.{CANARY_VAR} is not 'on'"
    if run.get("event") != "workflow_dispatch":
        return False, f"the run's event is {str(run.get('event'))[:40]!r}, not workflow_dispatch"
    if run.get("name") != CANARY_WORKFLOW:
        return False, f"the failed workflow is {str(run.get('name'))[:60]!r}, not {CANARY_WORKFLOW!r}"
    if not canary_named(run):
        return False, f"the branch {sanitize(str(run.get('head_branch'))[:100])!r} is not canary/heal-<YYYYMMDD>"
    sha = str(run.get("head_sha") or "")
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        return False, "the run's head is not a full commit id"
    if compare is None:
        def compare(s):
            return json.loads(gh("api", f"repos/{repo}/compare/{default_branch}...{s}", "-q", CANARY_JQ))
    try:
        why = canary_shape(compare(sha), sha)
    except Exception as e:  # noqa: BLE001
        why = f"the branch could not be compared with the default branch ({type(e).__name__}: {str(e)[:200]})"
    if why:
        return False, why
    return True, (f"admitted: {run.get('head_branch')} is the default branch plus one commit adding {CANARY_FILE} "
                  f"only, and vars.{CANARY_VAR} is 'on'")


MAX_NEW_ISSUES_PER_RUN = 3
AGGREGATOR_JOBS = {"ci-ok"}


def fetch_job_log(repo, run_id, job_id):
    """A job's log text. `gh api …/jobs/N/logs` REFUSES output containing ANSI escapes (every Actions
    log has them) — that made every 2026-11-08 triage 'unknown'. `gh run view --log` returns the text."""
    p = subprocess.run(["gh", "run", "view", str(run_id), "--repo", repo, "--job", str(job_id), "--log"],
                       capture_output=True, text=True)
    if p.returncode == 0 and p.stdout.strip():
        return p.stdout
    text = f"(log unavailable: {p.stderr.strip()[:300]})"
    # A job whose runner was lost has no log at all. Its step list says so (readable with actions: read), and
    # without that line the failure was triaged `unknown` and left to a person (#2867, 2026-12-24).
    q = subprocess.run(["gh", "api", f"repos/{repo}/actions/jobs/{job_id}"], capture_output=True, text=True)
    try:
        lost = runner_lost(json.loads(q.stdout)) if q.returncode == 0 else ""
    except (ValueError, TypeError, AttributeError):
        lost = ""
    return text + (f"\n{lost}" if lost else "")


RUNNER_LOST = "The hosted runner lost communication with the server"   # GitHub's own words for it


def runner_lost(job) -> str:
    """Pure: the line that says a job's runner was lost, or "". The job failed, no step of it failed, and a step
    never finished: the job did not fail by anything it ran. A job with a failed step is never this."""
    steps = job.get("steps") or []
    if job.get("conclusion") != "failure" or any(s.get("conclusion") == "failure" for s in steps):
        return ""
    unfinished = [s for s in steps if s.get("status") == "in_progress"]
    if not unfinished:
        return ""
    return f"{RUNNER_LOST} (no step failed; step {unfinished[0].get('number')} never finished)"


def stabilise_signature(d):
    """Pure: an UNKNOWN failure gets one signature per gate. Its default signature hashes the log tail
    (run ids, timings), so every recurrence looked new and opened another issue."""
    if d["category"] == "unknown":
        d["signature"] = f"unknown-{d['gate']}".replace("?", "unmapped")
    return d


def needs_issue(d, run):
    """Pure: a transient failure (action 'rerun') files an issue only if it SURVIVED the rerun
    (run_attempt > 1). On attempt 1 the rerun job retries it; an issue would just be noise (#889)."""
    return d["action"] != "rerun" or int(run.get("run_attempt", 1) or 1) > 1


def should_file_issues(run, default_branch):
    """Pure: file/annotate issues only for push/schedule/dispatch runs ON the default branch."""
    return run.get("head_branch") == default_branch and run.get("event") in ("push", "schedule", "workflow_dispatch")


HEAL_MAX_RUNS_PER_MONTH = 40      # heal attempts a calendar month (UTC), counted from their record comments


def heal_runs_cap(raw) -> int:
    """Pure. The monthly cap on heal attempts: HEAL_MAX_RUNS_PER_MONTH, or the environment's value of that name
    when it is a whole number from 0 to 500 (0 = no heal agent this month). Anything else is the default: a typo
    never raises the cap. autoheal.yml's triage passes vars.HEAL_MAX_RUNS_PER_MONTH."""
    raw = (raw or "").strip()
    return int(raw) if raw.isdigit() and int(raw) <= 500 else HEAL_MAX_RUNS_PER_MONTH


def heal_runs_reason(runs: int, cap: int) -> str:
    """Pure. "" while another heal attempt may start this month, else the refusal."""
    return "" if runs < cap else f"monthly heal run cap reached ({runs} of {cap} heal attempts this month)"


def spend_allows(repo: str, gh_fn=None, env=None, facts=None) -> tuple:
    """(ok, reason). The monthly and the daily dollar caps on model spend, heal and factory runs together (ADR 0084
    D9; the daily one VAE v1 M6, tools/factory/run.py MAX_USD_PER_DAY):
    tools/factory/run.py sums what each run's record comment says it cost, and a run that reported no cost is
    counted at its per-run cap. The limit is vars.FACTORY_MAX_USD_PER_MONTH (default 300).
    The same tally gives the month's heal attempts, capped by heal_runs_cap (execution-policy.md, Runs per month).

    FAIL CLOSED, as the attempt count is: when that count cannot be read triage fails and no agent starts.
    Here an unreadable sum is `False` with the reason, so the issue is still filed and only the agent is
    skipped. A soft control; the hard limit is the one on the model key.

    `facts`, when given, receives the arithmetic the answer came from (the trace's budget.checked, ADR 0085)."""
    env = os.environ if env is None else env
    fdir = os.path.abspath(os.path.join(HERE, "..", "..", "factory"))
    try:
        if fdir not in sys.path:
            sys.path.insert(0, fdir)
        import run as factory_run
        since = factory_run.month_start()
        comments = factory_run.fetch_comments(repo, since, gh_fn or gh)
        probes = factory_run.probe_runs(repo, gh_fn or gh)   # the tool-permission probe's runs, each at its cap
        spend = factory_run.month_spend(comments, since, None, factory_run.run_caps(env), probes)
        limit = factory_run.max_usd(env.get("FACTORY_MAX_USD_PER_MONTH", ""))
        why = factory_run.usd_cap_reason(spend, limit)
        # VAE v1 M6: the daily cap (run.MAX_USD_PER_DAY), from the same comments: the month's hold today's.
        day = factory_run.day_start()
        today = factory_run.month_spend(comments, day, None, factory_run.run_caps(env), probes)
        why = why or factory_run.day_cap_reason(today)
        runs_cap = heal_runs_cap(env.get("HEAL_MAX_RUNS_PER_MONTH", ""))
        # `legacy` markers (written before cost recording existed) are no attempt of this loop: not counted
        why = why or heal_runs_reason(spend["heal"]["runs"] - spend["heal"]["legacy"], runs_cap)
        if facts is not None:
            facts.update(since=since, usd_reported=round(spend["usd"], 4), usd_capped=round(spend["usd_capped"], 4),
                         usd_cap=limit, per_run_caps=spend["caps"],
                         unreported_runs={k: spend[k]["unreported"] for k in ("heal", "factory")},
                         runs_this_month={k: spend[k]["runs"] for k in ("heal", "factory")},
                         day_since=day, usd_today_capped=round(today["usd_capped"], 4),
                         usd_day_cap=factory_run.MAX_USD_PER_DAY, probe_runs=spend["probe"]["runs"],
                         heal_runs_cap=runs_cap)
        return (not why), why
    except Exception as e:  # noqa: BLE001
        return False, f"the monthly model spend could not be established ({type(e).__name__}: {str(e)[:200]})"


def readiness_allows(env=None, check=None, facts=None) -> tuple:
    """(ok, reason). The factory readiness state for the `heal` type (tools/factory/run.py readiness_reason, VAE v1
    phase 12): recorded always; a refusal only under vars.FACTORY_READINESS=enforce, when the state is Blocked or
    it is Restricted and heal's own evidence (a live eval:heal verdict, from the canary drill) is not current.
    FAIL CLOSED under enforce: a state that cannot be computed is a refusal."""
    fdir = os.path.abspath(os.path.join(HERE, "..", "..", "factory"))
    try:
        if fdir not in sys.path:
            sys.path.insert(0, fdir)
        import run as factory_run
        why = factory_run.readiness_reason("heal", os.environ if env is None else env, check, facts)
        return (not why), why
    except Exception as e:  # noqa: BLE001
        return False, f"factory readiness could not be read ({type(e).__name__}): no agent starts"


def agents_allowed(env=None) -> tuple:
    """(ok, reason). The global kill switch, vars.FACTORY_AGENTS (tools/factory/run.py kill_switch, VAE v1 M6):
    unset or `on` = an agent may start; `off` (or a value that is neither) = none does. FAIL CLOSED: a switch
    that cannot be read is a refusal."""
    fdir = os.path.abspath(os.path.join(HERE, "..", "..", "factory"))
    try:
        if fdir not in sys.path:
            sys.path.insert(0, fdir)
        import run as factory_run
        why = factory_run.kill_switch(os.environ if env is None else env)
        return (not why), why
    except Exception as e:  # noqa: BLE001
        return False, f"the kill switch could not be read ({type(e).__name__}: {str(e)[:200]})"


def concurrency_allows(repo: str, gh_fn=None, env=None) -> tuple:
    """(ok, reason). VAE v1 M6: at most tools/factory/run.py MAX_AGENT_RUNS_AT_ONCE factory and heal runs hold a
    model at once (run.agent_runs_busy: other runs in progress, past their claim or triage, with an agent or review
    job not yet finished). The same check as the factory claim's. FAIL CLOSED: runs that cannot be counted are a
    refusal."""
    env = os.environ if env is None else env
    fdir = os.path.abspath(os.path.join(HERE, "..", "..", "factory"))
    try:
        if fdir not in sys.path:
            sys.path.insert(0, fdir)
        import run as factory_run
        why = factory_run.concurrency_reason(factory_run.agent_runs_busy(repo, gh_fn or gh, env.get("GITHUB_RUN_ID", "")))
        return (not why), why
    except Exception as e:  # noqa: BLE001
        return False, f"the runs in progress could not be counted ({type(e).__name__}: {str(e)[:200]})"


def main_allows(repo: str, gate: str, default_branch: str, run: dict, gh_fn=None) -> tuple:
    """(ok, reason, check). tools/factory/run.py main_fixed: not ok when a newer ci push run of the default branch has
    the failed gate green. NOT fail closed, unlike the checks around it: it saves a run and guards nothing, so an
    answer that cannot be read lets the repair go on (check `unreadable`, in the trace)."""
    fdir = os.path.abspath(os.path.join(HERE, "..", "..", "factory"))
    try:
        if fdir not in sys.path:
            sys.path.insert(0, fdir)
        import run as factory_run
        why, check = factory_run.main_fixed(repo, gate, default_branch, run.get("id"), str(run.get("head_sha") or ""),
                                            gh_fn or gh)
        return (not why), why, check
    except Exception:  # noqa: BLE001
        return True, "", "unreadable"


def gateway_allows(env=None) -> tuple:
    """(ok, reason). The optional model gateway (tools/factory/gateway.py). This job holds no secret, so it
    checks the two repository variables only: both unset, or both set and valid (an allow-listed base URL, a
    model id that ends with `:free`). Anything else and no agent job starts. The agent job, which holds the
    token, checks the whole configuration again. FAIL CLOSED: variables that are set and cannot be checked
    are a refusal."""
    env = os.environ if env is None else env
    if not any((env.get(k) or "").strip() for k in ("FACTORY_MODEL_BASE_URL", "FACTORY_MODEL")):
        return True, ""
    fdir = os.path.abspath(os.path.join(HERE, "..", "..", "factory"))
    try:
        if fdir not in sys.path:
            sys.path.insert(0, fdir)
        import gateway
        why = gateway.variables_problem(env)
        return (not why), why
    except Exception as e:  # noqa: BLE001
        return False, f"the model gateway configuration could not be checked ({type(e).__name__}: {str(e)[:200]})"


def heal_branch_rx(signature: str):
    """The head branch autoheal.yml's propose job names a heal proposal for `signature`:
    `autofix/<signature>-r<run id>`. Anchored at both ends, so another signature never matches (a longer one
    that starts the same way leaves more than digits after `-r`)."""
    return re.compile(r"autofix/" + re.escape(signature) + r"-r[0-9]+")


def same_signature_proposals(prs: list, signature: str, repo: str) -> list:
    """Pure: the numbers of the open pull requests that propose a heal for `signature`: a branch of THIS
    repository (a fork can name a branch anything) named as the propose job names it."""
    rx = heal_branch_rx(signature)
    return sorted({p["number"] for p in prs if p.get("repo") == repo and rx.fullmatch(str(p.get("ref") or ""))})


def proposal_allows(repo: str, signature: str, gh_fn=None) -> tuple:
    """(ok, reason, open_pr). Is there already an OPEN heal proposal for this failure signature? Then no agent
    starts: a second model run for the same failure would only add a second pull request a person must
    reconcile, and the late check in the propose job compares changed paths with factory/* proposals only.
    FAIL CLOSED: a pull request list that cannot be read is a refusal, as the late overlap check is."""
    fdir = os.path.abspath(os.path.join(HERE, "..", "..", "factory"))
    try:
        if fdir not in sys.path:
            sys.path.insert(0, fdir)
        import run as factory_run
        prs = factory_run.json_stream((gh_fn or gh)("api", "--paginate", f"repos/{repo}/pulls?state=open&per_page=100",
                                                    "-q", factory_run.PULLS_JQ))
        if not all(isinstance(p, dict) and type(p.get("number")) is int and p["number"] > 0 for p in prs):
            raise ValueError("the pull request list is not in the expected shape")
        found = same_signature_proposals(prs, signature, repo)
    except Exception as e:  # noqa: BLE001
        return False, (f"the open pull requests could not be read, so an open heal proposal for this signature "
                       f"could not be ruled out ({type(e).__name__}: {str(e)[:200]})"), ""
    if found:
        return False, f"an open heal proposal for this signature exists: #{found[0]}", str(found[0])
    return True, "", ""


def gh(*args, input_text=None):
    p = subprocess.run(["gh", *args], capture_output=True, text=True, input=input_text)
    if p.returncode != 0:
        raise RuntimeError(f"gh {' '.join(args[:3])}: {p.stderr.strip()[:400]}")
    return p.stdout


ATTEMPT_AUTHOR = "github-actions"   # how `gh issue list --json comments` names the workflow token's account


def attempts_made(issues: list) -> int:
    """Pure. The attempts recorded on these issues, by the workflow's own account only: anyone may comment on an issue
    of a public repository, and the hidden marker in a stranger's comment must not use up the budget."""
    return sum(1 for i in issues for c in i.get("comments") or []
               if ATTEMPT_MARK in (c.get("body") or "") and (c.get("author") or {}).get("login") == ATTEMPT_AUTHOR)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True)
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--logs-dir", default="out/ci/triage")
    ap.add_argument("--dry-run", action="store_true", help="classify only; no issues")
    ap.add_argument("--trace", help="this job's trace file (ADR 0085 T3); a trace problem never fails triage")
    a = ap.parse_args()
    os.makedirs(a.logs_dir, exist_ok=True)

    run = json.loads(gh("api", f"repos/{a.repo}/actions/runs/{a.run_id}"))
    workflow = run.get("name", "?")
    default_branch = run.get("repository", {}).get("default_branch", "main")
    jobs = json.loads(gh("api", "--paginate", f"repos/{a.repo}/actions/runs/{a.run_id}/jobs?per_page=100",
                         "-q", "[.jobs[] | select(.conclusion==\"failure\") | {id, name}]") or "[]")
    decisions = []
    for j in jobs:
        if j["name"] in AGGREGATOR_JOBS:
            continue  # fails whenever another job fails — derivative, carries no failure of its own
        lp = os.path.join(a.logs_dir, f"{j['id']}.log")
        text = fetch_job_log(a.repo, a.run_id, j["id"])
        with open(lp, "w") as f:
            f.write(text)
        d = classify.classify_text(text, gate_for(workflow, j["name"]))
        d.update(job=j["name"], job_id=j["id"],
                 steps=pr_heal.FAILED_RX.findall("\n".join(classify.strip_gh_prefix(ln) for ln in text.splitlines())))
        stabilise_signature(d)
        decisions.append(d)
    if not decisions:
        print("no failed jobs found (cancelled run?) — nothing to triage")
        out = {"action": "", "signature": "none"}
        write_outputs(out)
        trace(a, run, None, out, decisions, {"dry_run": a.dry_run})
        return 0
    with open(os.path.join(a.logs_dir, "decisions.json"), "w") as f:
        json.dump(decisions, f, indent=2)
    top = pick(decisions)
    run_url = run.get("html_url", "")
    is_default = autofix_eligible(run, default_branch, a.repo)
    facts = {"dry_run": a.dry_run}
    # The heal canary (phase 15): considered only for a branch named canary/heal-<YYYYMMDD>; admitted only by
    # canary_decision (the variable, the event, the workflow, the branch's shape). Every other run: today's decision.
    canary = False
    if canary_named(run):
        canary, why_canary = canary_decision(run, default_branch, a.repo)
        facts["canary"] = {"admitted": canary, "reason": why_canary}
        print(f"heal canary {'ADMITTED' if canary else 'refused'}: {why_canary}")
    # A red pull request (ADR 0084 Amendment A3): repaired on its own branch, updated when main was the cause, or
    # left alone. No issue is filed for it; its attempts are counted from the comments on the pull request.
    pr = {"route": "no", "why": "", "pr": "", "branch": "", "head": "", "main": ""}
    if run.get("event") == "pull_request":
        pr = pr_heal.plan(a.repo, run, sorted({d["gate"] for d in decisions if d["gate"] != "?"}), default_branch, gh)
        facts["pull_request"] = pr
        print(f"pull request: {pr['route']}" + (f" #{pr['pr']}" if pr["pr"] else "") + (f": {pr['why']}" if pr["why"] else ""))
    repair = pr["route"] == "repair"
    is_default = is_default or canary or repair
    issue, attempts = "", 0
    if repair:
        try:
            attempts = attempts_made([json.loads(gh("pr", "view", pr["pr"], "--repo", a.repo, "--json", "comments"))])
        except Exception as e:  # noqa: BLE001  (fail closed: attempts that cannot be counted are spent)
            attempts = MAX_ATTEMPTS
            print(f"#{pr['pr']}: its earlier attempts could not be counted ({type(e).__name__}): no agent")
    # Issues are for failures of code ON the default branch only (and an admitted heal canary, whose attempt
    # comment carries its cost into the monthly tally). A PR / Dependabot failure is already visible on the PR
    # itself; filing issues for it flooded the tracker (42 issues in 35 min, 2026-11-08).
    file_issues = (should_file_issues(run, default_branch) or canary) and not a.dry_run
    if not file_issues:
        print(f"not filing issues for event={run.get('event')} branch={run.get('head_branch')} (default-branch failures only)")
    if file_issues:
        gh("label", "create", "ci-autoheal", "--repo", a.repo, "--color", "B60205", "--force",
           "--description", "Opened by the ADR 0063 heal loop")
        created = 0
        for d in sorted(decisions, key=lambda d: SEVERITY.index(d["category"]) if d["category"] in SEVERITY else 99):
            if not needs_issue(d, run):
                print(f"{d['signature']}: transient on attempt 1 — the rerun job handles it, no issue")
                continue
            title = issue_title(d, run["head_branch"] if canary else "")
            # ALL states: closing the issue must not reset the attempt budget (security-auditor L2).
            hist = same_signature(json.loads(gh("issue", "list", "--repo", a.repo, "--state", "all", "--label", "ci-autoheal",
                                                "--search", d["signature"], "--json", "number,title,state,comments")),
                                  d["signature"])
            if canary:
                hist = same_drill(hist, title)
            found = [i for i in hist if i.get("state", "").upper() == "OPEN"]
            body = issue_body(d, run_url, run)
            n_att = attempts_made(hist)
            if found:
                num = found[0]["number"]
                gh("issue", "comment", str(num), "--repo", a.repo, "--body", "Recurred.\n\n" + body)
            elif created >= MAX_NEW_ISSUES_PER_RUN:
                print(f"issue cap reached ({MAX_NEW_ISSUES_PER_RUN}/run) — not filing {d['signature']}")
                continue
            else:
                url = gh("issue", "create", "--repo", a.repo, "--title", title, "--label", "ci-autoheal",
                         "--body", body + "\n_Deterministic triage by tools/ci/heal/triage_run.py (ADR 0063)._").strip()
                num = url.rsplit("/", 1)[-1]
                created += 1
            if d is top:
                issue, attempts = str(num), n_att
    action = follow_up_action(top)
    if action != top["action"]:
        print(f"{top['signature']}: gate '{top['gate']}' is not one the heal loop can re-run — no agent, a person takes it")
    if pr["route"] in ("update", "wait") and action != "rerun":
        action = pr["route"]   # main broke it: no model; the `nudge` job, or `refresh` after the next green main
    elif repair and action == "autofix" and int(run.get("run_attempt", 1) or 1) == 1:
        # A test that fails outside the change: the failed jobs once more, by the `rerun` job. If they fail again, the
        # second attempt goes the usual way.
        try:
            why = pr_heal.elsewhere(decisions, pr_heal.changed_files(a.repo, pr["pr"], gh), ROOT)
        except Exception as e:  # noqa: BLE001
            why = ""
            print(f"what #{pr['pr']} changes could not be read ({type(e).__name__}): the usual way")
        if why:
            action, facts["elsewhere"] = "rerun", why
            print(f"rerun first: {why}")
    # The agent job starts only on proposal_ok, model_ok and spend_ok all 'true'. Checked only when an agent
    # could start at all. First: is a heal for this signature already proposed (an open autofix/<signature>-r*
    # pull request)? Then the gateway check (no API call), then the dollar cap.
    spend_ok = model_ok = proposal_ok = "not-checked"
    open_pr = ""
    if action == "autofix" and is_default and attempts < MAX_ATTEMPTS and not a.dry_run:
        # VAE v1 M6: the kill switch first. `off` (vars.FACTORY_AGENTS) and no model may start: model_ok is
        # 'false' (the agent job's `if:` reads it), nothing else is read. Detection, the issue and rerun go on.
        ok, why = agents_allowed()
        if not ok:
            model_ok, facts["kill_switch"] = "false", True
        if ok:   # VAE v1 phase 12: the readiness state; a refusal (enforce only) holds the agent as the switch does
            ok, why = readiness_allows(facts=facts)
            if not ok:
                model_ok, facts["readiness_refused"] = "false", True
        if ok and not canary and not repair:   # already fixed on the default branch? Then no agent and no attempt (not asked for a
            ok, why, facts["main_check"] = main_allows(a.repo, top["gate"], default_branch, run)   # canary: main is green)
            if not ok:
                model_ok, facts["main_fixed"] = "false", True
        if ok and repair:
            proposal_ok = "true"   # the repair goes onto the pull request itself; `push` checks its head again
        elif ok:
            ok, why, open_pr = proposal_allows(a.repo, top["signature"])
            proposal_ok = "true" if ok else "false"
        if ok:   # VAE v1 M6: the global concurrency limit; a refusal holds the agent as the kill switch does
            ok, why = concurrency_allows(a.repo)
            if not ok:
                model_ok, facts["concurrency"] = "false", True
        if ok:
            ok, why = gateway_allows()
            model_ok = "true" if ok else "false"
        if ok:
            ok, why = spend_allows(a.repo, facts=facts.setdefault("budget", {}))
            spend_ok = "true" if ok else "false"
        if not ok:
            facts["refusal"] = why
            print(f"{top['signature']}: no agent — {why}")
            if issue:   # say so where a person will look; this comment carries no attempt marker
                try:
                    gh("issue", "comment", issue, "--repo", a.repo, "--body",
                       "Autofix not attempted (no model was started, no attempt counted): "
                       + sanitize(why).replace("<!--", "<! --"))
                except Exception as e:  # noqa: BLE001
                    print(f"could not post the reason on #{issue}: {e}")
    out = {"action": action, "gate": top["gate"], "category": top["category"],
           "signature": top["signature"], "attempts": str(attempts), "issue": pr["pr"] if repair else issue,
           "is_default_branch": "true" if is_default else "false", "run_attempt": str(run.get("run_attempt", 1)),
           "proposal_ok": proposal_ok, "open_pr": open_pr, "spend_ok": spend_ok, "model_ok": model_ok,
           # an admitted heal canary: the later jobs work on its commit and propose against its branch, never main
           "canary": "true" if canary else "false", "canary_branch": run["head_branch"] if canary else "",
           "base_sha": run["head_sha"] if canary or repair else "",
           # a pull request to repair or update: the later jobs work on its head with main (main_sha) merged in
           "pr": pr["pr"] if repair or action == "update" else "", "pr_branch": pr["branch"] if repair else "",
           "pr_head": pr["head"] if repair or action == "update" else "", "main_sha": pr["main"] if repair else ""}
    for d in decisions:
        print(f"[{d['gate']}] {d.get('job')}: {d['category']} -> {d['action']} ({d['signature']})")
    print("decision:", json.dumps(out))
    write_outputs(out)
    trace(a, run, top, out, decisions, facts)
    return 0


def write_outputs(out: dict) -> None:
    gho = os.environ.get("GITHUB_OUTPUT")
    if gho:
        with open(gho, "a") as f:
            for k, v in out.items():
                f.write(f"{k}={v}\n")


def trace(a, run: dict, top, out: dict, decisions: list, facts: dict) -> None:
    """The triage job's events (ADR 0085 T3). Never raises: the decision is already written."""
    if not getattr(a, "trace", None):
        return
    try:
        import heal_trace
        run = dict(run, id=run.get("id") or a.run_id)
        excerpt = "\n".join(sanitize(e) for e in (top or {}).get("evidence", [])[:12])
        heal_trace.triage(heal_trace.job_trace(a.trace, "triage"), run, top, out, decisions, facts, excerpt)
    except Exception as e:  # noqa: BLE001
        print(f"trace: triage events not recorded ({type(e).__name__})")


if __name__ == "__main__":
    sys.exit(main())
