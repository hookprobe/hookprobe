#!/usr/bin/env python3
"""L2 heal loop driver (ADR 0063): gates → classify → rerun | autofix-in-isolation | escalate.

    tools/ci/heal/heal.py                         run the PR gate set, heal what's red
    tools/ci/heal/heal.py --gates "g1 g4"         specific gates
    tools/ci/heal/heal.py --results out/ci/gate-results.json   heal an existing run
    tools/ci/heal/heal.py --agent claude          Claude Code headless (default if `claude` exists)
    tools/ci/heal/heal.py --agent 'cmd:<shell>'   any agent command (env HEAL_PROMPT_FILE etc.)
    tools/ci/heal/heal.py --agent none            classify + render the prompt only (dry run)
    tools/ci/heal/heal.py --push                  push the autofix/* branch + open a DRAFT PR

Governance (ADR 0011 C9 / CLAUDE.md tiers): the agent works in its OWN git worktree on an
`autofix/*` branch and never touches the operator's checkout. A fix is only *proposed* when
(1) the deterministic autofix guard passes AND (2) the originally-red gate re-runs green in that
worktree. Merging is always a human (Red tier). Every failure signature has an attempt budget
so the loop cannot thrash; everything is reported to out/ci/heal/report.{json,md} and fed to the
Cortex lifecycle log. What each agent run reported it cost (ADR 0084 D9, tools/factory/cost.py) goes to
the same places and to the job output `cost`; a cost that was not reported is null there, never 0.

The model can optionally be reached through a gateway (tools/factory/gateway.py: FACTORY_GATEWAY_TOKEN,
FACTORY_MODEL_BASE_URL, FACTORY_MODEL). All three set and valid: the agent is started on the gateway, and its
cost is recorded as 0 (only a free model is accepted). A variable set and the whole not complete and valid: no
agent is started and no attempt is spent; the loop never falls back to the API key on its own.

Run limits (ADR 0085 D6): the agent is started with `--max-turns HEAL_MAX_TURNS` and `--output-format stream-json
--verbose`; tools/factory/agentstream.py counts its tool calls and stops it past HEAL_MAX_TOOL_CALLS. A run at
either limit ends `stopped_at_limit` and nothing it produced is kept or proposed. A run that was stopped wrote no
result line, so its cost is not reported (null), never 0.
"""
import argparse
import datetime
import hashlib
import json
import tempfile
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))   # tools/ci/heal → repo root
sys.path.insert(0, HERE)
import classify  # noqa: E402  (sibling module)
import autofix_guard  # noqa: E402



def _factory_module(name):
    """A module of tools/factory, or None. Imported HERE, when the loop starts and before any agent runs, from
    this trusted checkout, so neither is first loaded after an agent has had the machine. These modules
    are aids. If one is missing or broken the heal loop runs as it did before it existed."""
    fdir = os.path.join(ROOT, "tools", "factory")
    try:
        sys.path.insert(0, fdir)
        return __import__(name)
    except Exception:  # noqa: BLE001
        return None
    finally:
        if sys.path and sys.path[0] == fdir:
            sys.path.pop(0)


def _cost_module():
    """tools/factory/cost.py (ADR 0084 D9): reads what the agent reports it cost. Without it every cost is
    "not reported" and the agent is started exactly as before."""
    return _factory_module("cost")


COST = _cost_module()
FACTORY_RUN = _factory_module("run")   # tools/factory/run.py, for the reviewer's lesson skeleton (F2b)
GATEWAY = _factory_module("gateway")   # tools/factory/gateway.py, the optional model gateway
STREAM = _factory_module("agentstream")   # tools/factory/agentstream.py: the stream reader and tool-call limit
GATEWAY_VARIABLES = ("FACTORY_MODEL_BASE_URL", "FACTORY_MODEL")   # the gateway's switch (a test keeps them in step)

# The heal agent's run limits (ADR 0085 D6). A heal run reads code, runs cargo and the gates, and edits: more
# room than a docs-fix author (25 turns, 60 tool calls), still far below an unbounded run. The attempt budget
# caps how many runs; --max-budget-usd caps the spend of one; these cap its length.
HEAL_MAX_TURNS = 40
HEAL_MAX_TOOL_CALLS = 150
STOP_GRACE = 10.0                      # seconds between SIGTERM and SIGKILL when the agent is stopped

GATE_DESC = {"g0": "hygiene + CI wiring", "g1": "static + unit", "g2": "QEMU boot gate",
             "g3": "Mission Control e2e", "g4": "supply chain", "g4r": "reproducibility", "g6": "metal"}


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def sh(cmd, cwd=ROOT, env=None, timeout=None, check=False):
    p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"{cmd} failed: {p.stderr[-800:]}")
    return p


# The identity of every autofix commit. It must pass tools/ci/commit_identity.py (GitHub noreply
# addresses only): the propose job applies the patch with `git am`, which keeps THIS author, and the
# draft PR's required `identity` check then reads it. Same identity as autoheal.yml's propose job.
AUTOFIX_NAME = "hookprobe-autofix"
AUTOFIX_EMAIL = "autofix@users.noreply.github.com"

# git with hooks disabled: an agent-planted hook in the shared .git/hooks must never run.
GIT = ["git", "-c", "core.hooksPath=/dev/null"]

# Environment ALLOW-list for anything that executes agent-influenced code (the agent itself and
# the gate re-run, which builds/tests the agent's tree incl. build.rs). Tokens are never passed:
# no GH_TOKEN/GITHUB_TOKEN/AUTOFIX_TOKEN, no cloud creds. (security-auditor C1, 2026-11-08)
SAFE_ENV_KEYS = {"PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TERM", "TMPDIR", "SHELL",
                 "CARGO_HOME", "RUSTUP_HOME", "RUSTUP_TOOLCHAIN", "CARGO_TERM_COLOR", "CI", "CI_STRICT",
                 "HEQK_QEMU_TIMEOUT", "CI_TARGET_ROOT", "PLAYWRIGHT_BROWSERS_PATH", "XDG_CACHE_HOME",
                 "XDG_CONFIG_HOME", "RUNNER_TEMP"}


def safe_env(**extra):
    env = {k: v for k, v in os.environ.items() if k in SAFE_ENV_KEYS}
    env.update(extra)
    return env


def run_gates(gates, cwd, ci_out):
    p = subprocess.run(["tools/ci/gates.sh", *gates.split()], cwd=cwd, env=safe_env(CI_OUT=ci_out),
                       text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return p.returncode, os.path.join(ci_out, "gate-results.json"), p.stdout


def trusted_snapshot():
    """sha256 of everything that judges an autofix (gate machinery + git hooks/config) in the TRUSTED
    tree. Compared before/after the agent and the re-gate: any change = tamper → no proposal."""
    common = sh(["git", "rev-parse", "--git-common-dir"], check=True).stdout.strip()
    common = common if os.path.isabs(common) else os.path.join(ROOT, common)
    roots = [os.path.join(ROOT, "tools", "ci"), os.path.join(ROOT, ".github"),
             os.path.join(common, "hooks"), os.path.join(common, "config")]
    h = hashlib.sha256()
    for r in roots:
        paths = [r] if os.path.isfile(r) else sorted(
            os.path.join(dp, f) for dp, dns, fs in os.walk(r) for f in fs if "__pycache__" not in dp)
        for p in paths:
            h.update(p.encode())
            with open(p, "rb") as f:
                h.update(f.read())
    return h.hexdigest()


def read_agent_file(path, limit=4000):
    """Agent-written note files: regular files only (a symlink to .git/config would leak a token
    into a public PR body), size-capped. Always removed from the tree afterwards."""
    if not os.path.lexists(path):
        return None
    try:
        if os.path.islink(path) or not os.path.isfile(path):
            return "(rejected: not a regular file)"
        with open(path, errors="replace") as f:
            return f.read(limit).strip()
    finally:
        os.remove(path)


def lessons_for(decision):
    """ADR 0084 D6: the reviewed, ACTIVE lessons recorded against this gate or signature, read from THIS trusted
    checkout (never from the agent's worktree). A missing or broken lesson store is no lessons, not a failed heal."""
    try:
        sys.path.insert(0, os.path.join(ROOT, "tools", "factory"))
        import lessons
        return lessons.render(lessons.match_failure(lessons.load(), decision["gate"], decision["signature"]))
    except Exception:  # lessons are an aid; the heal loop must not depend on them
        return ""
    finally:
        if sys.path and sys.path[0].endswith(os.path.join("tools", "factory")):
            sys.path.pop(0)


def render_prompt(decision, log_text):
    with open(os.path.join(HERE, "prompt.md")) as f:
        t = f.read()
    prot = ", ".join(autofix_guard.load_protected())
    tail = "\n".join(log_text.splitlines()[-80:])
    rep = {"GATE": decision["gate"], "GATE_DESC": GATE_DESC.get(decision["gate"], "?"),
           "CATEGORY": decision["category"], "SIGNATURE": decision["signature"],
           "IDS": ", ".join(decision["ids"]) or "-", "EVIDENCE": "\n".join(decision["evidence"]),
           "LOG_TAIL": tail, "PROTECTED": prot, "MAX_LINES": str(autofix_guard.MAX_LINES),
           "MAX_FILES": str(autofix_guard.MAX_FILES),
           "LESSONS": lessons_for(decision) or "(none recorded for this gate or signature)"}
    for k, v in rep.items():
        t = t.replace("{{" + k + "}}", v)
    return t


def gateway_config(env=None):
    """The optional model gateway, as tools/factory/gateway.py resolves it: {"on", "problem", ...}.

    `problem` set = gateway settings are present and the whole is not usable (incomplete, a base URL that is
    not allow-listed, a model that is not free, a malformed token): no agent may be started, and the API key
    is NOT used in its place. If the gateway module itself could not be loaded, settings that are present are
    a problem as well; with none present the loop runs as it did before the module existed."""
    env = os.environ if env is None else env
    if GATEWAY is not None:
        return GATEWAY.resolve(env)
    if any((env.get(k) or "").strip() for k in GATEWAY_VARIABLES):
        return {"on": False, "problem": "model gateway settings are present but tools/factory/gateway.py could not "
                                        "be loaded; no agent is started on another credential in its place"}
    return {"on": False, "problem": ""}


def invoke_agent(agent, wt, prompt_file, decision_file, timeout, trace=None):
    """(exit code, log tail, spend). `spend` is {"cost_usd", "usage"}: what the agent REPORTED it cost, or
    None for each when it reported nothing (a `cmd:` agent, a crash, output that is not the expected JSON, a run
    stopped at its tool-call limit). None is "not reported". It is never 0. In gateway mode `spend` also holds
    "gateway": True. With the stream reader loaded, a `claude` run's `spend` also holds "limit" (None, "turns"
    or "tool_calls"), "limit_reason", "tool_calls" and "turns" (ADR 0085 D6)."""
    env = safe_env(HEAL_PROMPT_FILE=prompt_file, HEAL_DECISION_FILE=decision_file, HEAL_WORKTREE=wt)
    gw = gateway_config() if agent == "claude" else {"on": False, "problem": ""}
    if gw["problem"]:
        raise RuntimeError(gw["problem"])   # autofix() checks first; this is the second line
    if agent == "claude" and gw["on"]:
        # Gateway mode: the token reaches the model process alone, as ANTHROPIC_AUTH_TOKEN, and
        # ANTHROPIC_API_KEY is present and EMPTY even when this job also holds an API key.
        env.update(GATEWAY.model_env(gw))
    streamed = False
    if agent == "claude":
        # The model key is the ONLY secret the agent process gets (use a dedicated, spend-limited key).
        # In CI it is the auth. Locally it is forwarded only on request: a stray key in a dev shell
        # silently outranks the operator's logged-in Claude Code session (drill 2026-11-08 failed
        # with "Credit balance is too low" on an unfunded key while the login was fine).
        if not gw["on"] and os.environ.get("ANTHROPIC_API_KEY") and (os.environ.get("CI") or os.environ.get("HEAL_USE_API_KEY") == "1"):
            env["ANTHROPIC_API_KEY"] = os.environ["ANTHROPIC_API_KEY"]
        for k in ("CLAUDE_CONFIG_DIR",):   # where the local login lives, if relocated
            if os.environ.get(k):
                env[k] = os.environ[k]
        with open(prompt_file) as f:
            prompt = f.read()
        # Hard spend cap per attempt (the attempt budget caps the count; this caps the cost), and the turn
        # limit (a CLI option, so it applies even without the stream reader).
        cmd = ["claude", "-p", prompt, "--permission-mode", "acceptEdits",
               "--max-budget-usd", os.environ.get("HEAL_MAX_BUDGET_USD", "5"),
               "--allowedTools", "Read,Edit,Write,Grep,Glob,Bash(cargo:*),Bash(python3:*),"
               "Bash(tools/ci/gates.sh:*),Bash(./validate.sh),Bash(git diff:*),Bash(git status),Bash(rg:*),Bash(grep:*)",
               "--max-turns", str(HEAL_MAX_TURNS)]
        if STREAM is not None:
            # The stream: tool calls are counted from it, and its last line carries the reported cost.
            cmd += STREAM.FLAGS
            streamed = True
        elif COST is not None:
            # JSON output carries the run's reported cost (tools/factory/cost.py names the documentation).
            cmd += COST.OUTPUT_FLAGS
    elif agent.startswith("cmd:"):
        cmd = ["bash", "-c", agent[4:]]
    else:
        raise ValueError(agent)
    extra = {"gateway": True} if gw["on"] else {}
    if streamed:
        o = STREAM.run_stream(cmd, wt, env, timeout, HEAL_MAX_TOOL_CALLS, trace=trace, grace=STOP_GRACE)
        if o["stopped_for"] == "timeout":
            raise subprocess.TimeoutExpired(cmd[:1], timeout)   # what subprocess.run(timeout=) raised before
        limit, why = STREAM.limit_reason(o, HEAL_MAX_TURNS, HEAL_MAX_TOOL_CALLS)
        if COST is not None:
            log, cost_usd, usage, _ = COST.stream_log(o)
        else:
            log, cost_usd, usage = (o["text_tail"] or "")[-4000:] + (o["stderr_tail"] or "")[-2000:], None, None
        if limit == "tool_calls":
            cost_usd, usage = None, None   # stopped mid-turn: the result line was never written
        return o["exit_code"], log, dict({"cost_usd": cost_usd, "usage": usage, "limit": limit, "limit_reason": why,
                                          "tool_calls": o["tool_calls"], "turns": o["turns"]}, **extra)
    p = subprocess.run(cmd, cwd=wt, env=env, capture_output=True, text=True, timeout=timeout)
    if COST is None:
        return p.returncode, (p.stdout or "")[-4000:] + (p.stderr or "")[-2000:], \
            dict({"cost_usd": None, "usage": None}, **extra)
    log, cost_usd, usage = COST.agent_log(p.stdout, p.stderr, json_output=agent == "claude")
    return p.returncode, log, dict({"cost_usd": cost_usd, "usage": usage}, **extra)


def autofix(decision, log_text, args, state, outdir):
    sig = decision["signature"]
    st = state.setdefault(sig, {"attempts": 0, "history": []})
    if st["attempts"] >= args.max_attempts:
        return {"status": "budget_exhausted", "detail": f"{st['attempts']} attempt(s) already — escalate to a human"}
    n = st["attempts"] + 1
    prompt = render_prompt(decision, log_text)
    pf = os.path.join(outdir, f"{sig}.prompt.md")
    df = os.path.join(outdir, f"{sig}.decision.json")
    with open(pf, "w") as f:
        f.write(prompt)
    with open(df, "w") as f:
        json.dump(decision, f, indent=2)
    if args.agent == "none":
        return {"status": "dry_run", "detail": f"prompt rendered: {pf}"}   # a dry run spends no attempt
    # The optional model gateway, checked before an attempt is spent: a configuration that is incomplete or
    # not valid starts no agent. It is never a reason to use the API key instead.
    gw = gateway_config() if args.agent == "claude" else {"on": False, "problem": ""}
    if gw["problem"]:
        return {"status": "gateway_misconfigured", "detail": gw["problem"] + " (no model was started, no attempt spent)"}
    st["attempts"] = n

    base = sh(["git", "rev-parse", args.base], check=True).stdout.strip()
    branch = f"autofix/{sig}-a{n}"
    # Worktrees live OUTSIDE the repository, so no relative path from the agent's cwd reaches the
    # trusted tree; the tamper snapshot catches absolute-path writes.
    wt = os.path.join(args.wt_root, f"{sig}-a{n}")
    sh(GIT + ["worktree", "prune"])
    if os.path.exists(wt):
        sh(GIT + ["worktree", "remove", "--force", wt])
        # A leftover from a run whose repository is gone is not a registered worktree, so `remove`
        # cannot clear it. Only ever delete inside our own worktree root.
        if os.path.exists(wt) and os.path.realpath(wt).startswith(os.path.realpath(args.wt_root) + os.sep):
            shutil.rmtree(wt)
    sh(["git", "branch", "-D", branch])
    os.makedirs(args.wt_root, exist_ok=True)
    sh(GIT + ["worktree", "add", "-q", "-b", branch, wt, base], check=True)
    before = trusted_snapshot()
    args.agent_invoked = True   # from here on a model may have run (and spent): this is an attempt
    emit_invoked(True)          # now, not at exit: a job timeout mid-agent must still count
    if gw["on"]:
        emit_gateway()          # now as well: a free model is not charged, whatever happens next
    tr = None
    if getattr(args, "trace", None) and STREAM is not None:
        tr = STREAM.trace_config(args.trace, "heal", decision["gate"], f"signature:{sig}")
    rc, agent_out, spend = invoke_agent(args.agent, wt, pf, df, args.agent_timeout, **({"trace": tr} if tr else {}))
    if gw["on"]:
        spend = dict(spend, cost_usd=0.0)   # recorded as 0 whatever the client estimated (gateway.py says why)
    with open(os.path.join(outdir, f"{sig}-a{n}.agent.log"), "w") as f:
        f.write(agent_out)
    args.agent_costs = getattr(args, "agent_costs", []) + [spend["cost_usd"]]
    emit_cost(args.agent_costs)   # now, like `invoked`: whatever happens next, the money is already spent

    res = {"branch": branch, "worktree": wt, "base": base, "agent_rc": rc,
           "cost_usd": spend["cost_usd"], "usage": spend["usage"]}
    for k in ("tool_calls", "turns"):
        if k in spend:
            res[k] = spend[k]
    if spend.get("limit"):
        # ADR 0085 D6: the agent reached its turn or tool-call limit. It did not finish; nothing it produced is
        # committed, guarded, re-gated or proposed, whatever its exit code. The note files are removed with it.
        for fn in ("AUTOFIX-BLOCKED.md", "AUTOFIX-NOTES.md"):
            read_agent_file(os.path.join(wt, fn))
        res.update(status="stopped_at_limit", detail=spend["limit_reason"])
        return res
    if rc != 0:
        # An agent that errored (auth, credit, crash, budget cap) must never read as "no_change".
        res.update(status="agent_failed", detail=agent_out.strip()[-1500:] or f"agent exited {rc}")
        if gw["on"]:   # a rate limit, the day's allowance, an upstream error: say where it stopped
            res["detail"] = GATEWAY.failed_reason(rc, "", res["detail"])
        return res
    if trusted_snapshot() != before:
        res.update(status="tamper_detected",
                   detail="the agent modified the trusted gate machinery / git hooks / git config — aborted, nothing proposed")
        return res
    blocked = read_agent_file(os.path.join(wt, "AUTOFIX-BLOCKED.md"), 2000)
    notes = read_agent_file(os.path.join(wt, "AUTOFIX-NOTES.md")) or "(agent left no notes)"
    if blocked is not None:
        res.update(status="blocked_needs_human", detail=blocked)
        return res
    sh(GIT + ["add", "-A"], cwd=wt, check=True)
    if sh(GIT + ["diff", "--cached", "--quiet"], cwd=wt).returncode == 0:
        res.update(status="no_change", detail="agent made no change")
        return res
    msg = f"autofix({decision['category']}): heal {decision['gate']} [{sig}]\n\n{notes}\n\nGenerated-by: tools/ci/heal (ADR 0063)"
    sh(GIT + ["-c", f"user.name={AUTOFIX_NAME}", "-c", f"user.email={AUTOFIX_EMAIL}",
              "commit", "-q", "--no-verify", "-m", msg], cwd=wt, check=True)
    # The guard and its policy come from the TRUSTED tree running this loop (HERE), never from the
    # worktree the agent just edited — otherwise an agent could rewrite the guard to pass itself.
    g = sh([sys.executable, "-I", os.path.join(HERE, "autofix_guard.py"), "--base", base,
            "--head", "HEAD", "--branch", branch, "--require-branch",
            "--protected", os.path.join(HERE, "protected-paths.txt")], cwd=wt)
    res["guard"] = g.stdout.strip()
    # Edited assertions the guard cannot judge: carried to the reviewer in the PR body.
    flags = [l.strip()[5:] for l in g.stdout.splitlines() if l.startswith("  FLAG ")]
    res["guard_flags"] = flags
    if g.returncode != 0:
        res.update(status="rejected_by_guard", detail=g.stdout.strip()[-1500:])
        return res
    grc, _, gout = run_gates(decision["gate"], wt, os.path.join(wt, "out", "ci"))
    res["regate_tail"] = "\n".join(gout.splitlines()[-15:])
    if trusted_snapshot() != before:  # the re-gate builds/runs the agent's code (build.rs, tests)
        res.update(status="tamper_detected", detail="trusted machinery changed during the gate re-run — aborted")
        return res
    if grc != 0:
        res.update(status="fix_did_not_turn_gate_green", detail=res["regate_tail"])
        return res
    res.update(status="proposed", detail=notes)
    if args.emit_patch:
        # CI job split: this job holds no write token; the propose job applies this patch to a clean
        # checkout, re-runs the trusted guard there, and only then pushes (autoheal.yml).
        os.makedirs(args.emit_patch, exist_ok=True)
        patch = sh(GIT + ["format-patch", "-1", "--stdout", "HEAD"], cwd=wt, check=True).stdout
        with open(os.path.join(args.emit_patch, "autofix.patch"), "w") as f:
            f.write(patch)
        with open(os.path.join(args.emit_patch, "meta.json"), "w") as f:
            json.dump({"branch": branch, "base": base, "signature": sig, "gate": decision["gate"],
                       "category": decision["category"], "notes": notes, "guard_flags": flags,
                       # null = the agent reported no cost. Never 0 for "unknown".
                       "cost_usd": spend["cost_usd"], "usage": spend["usage"]}, f, indent=2)
        res["patch"] = os.path.join(args.emit_patch, "autofix.patch")
    if args.push:
        pr = sh(GIT + ["push", "--no-verify", "-q", "-u", "origin", branch], cwd=wt)
        res["pushed"] = pr.returncode == 0
        if pr.returncode == 0 and shutil.which("gh"):
            body = f"**Autofix proposal (ADR 0063 L2)** — DRAFT, needs human review.\n\n{notes}\n\n" \
                   f"- signature: `{sig}`\n- guard: PASS\n- gate `{decision['gate']}` re-ran green in isolation\n"
            if flags:
                body += "\n**Reviewer: this change edits assertions — check each still tests something.**\n\n" + \
                        "".join("    " + l.replace("@", "(at)") + "\n" for l in flags)
            body += lesson_stub(wt, base, decision["gate"], sig)
            p = sh(["gh", "pr", "create", "--draft", "--base", args.pr_base, "--head", branch,
                    "--title", f"autofix({decision['category']}): heal {decision['gate']}", "--body", body,
                    "--label", "autofix"], cwd=wt)
            res["pr"] = (p.stdout or p.stderr).strip()
    return res


def lesson_stub(wt, base, gate, sig):
    """The "Lesson to file (reviewer)" block for a draft PR body (ADR 0084 F2b), from tools/factory/run.py.
    Text for a person to copy; nothing is written to the lesson store. "" when it cannot be built."""
    try:
        paths = [c["path"] for c in FACTORY_RUN.changed_files(base, "HEAD", cwd=wt)]
        return "\n" + FACTORY_RUN.lesson_stub(paths, gate=gate, signature=sig)
    except Exception:  # noqa: BLE001  (an aid; the proposal does not depend on it)
        return ""


def emit_cost(costs):
    """Tell autoheal.yml what the agent run(s) of this job reported they cost: `cost=<number>`, or `cost=`
    (empty). A total is written only when EVERY agent run reported one: a partial total would read as the
    whole cost. Empty means "not reported": the record job writes `unreported`, never 0, and the monthly
    dollar check (tools/factory/spend.py) then counts the run at its per-run cap."""
    gho = os.environ.get("GITHUB_OUTPUT")
    if not gho or not costs:
        return
    total = "" if COST is None or any(c is None for c in costs) else COST.fmt(sum(costs))
    with open(gho, "a") as f:
        f.write(f"cost={total}\n")   # an empty value replaces an earlier total: the last line wins


def emit_gateway():
    """Tell autoheal.yml that the agent of this job was started through the model gateway, on a free model:
    its `record` job then writes the cost line as 0.0000 and says why, instead of `unreported`."""
    gho = os.environ.get("GITHUB_OUTPUT")
    if gho:
        with open(gho, "a") as f:
            f.write("gateway=true\n")


def emit_invoked(invoked):
    """Tell autoheal.yml whether an agent actually ran. Only then does its `record` job count an
    attempt: a missing model key or a gate that was already green must not spend the budget."""
    gho = os.environ.get("GITHUB_OUTPUT")
    if gho:
        with open(gho, "a") as f:
            f.write(f"invoked={'true' if invoked else 'false'}\n")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--gates", default="pr")
    ap.add_argument("--results")
    ap.add_argument("--agent", default="claude" if shutil.which("claude") else "none")
    ap.add_argument("--max-attempts", type=int, default=2)
    ap.add_argument("--agent-timeout", type=int, default=3600)
    ap.add_argument("--base", default="HEAD")
    ap.add_argument("--pr-base", default="main")
    ap.add_argument("--push", action="store_true", help="LOCAL use only: push + draft PR from this process")
    ap.add_argument("--emit-patch", help="write the proposed fix as a patch + meta.json here (CI job split)")
    ap.add_argument("--wt-root", default=os.path.join(tempfile.gettempdir(), f"hookprobe-heal-{os.getuid()}"),
                    help="where autofix worktrees are created (outside the repository)")
    ap.add_argument("--trace", help="append the agent's tool.invoked / tool.completed events (ADR 0085) to this "
                                    "file; a trace that cannot be written never fails the run")
    ap.add_argument("--out", default=os.path.join(os.environ.get("CI_OUT", os.path.join(ROOT, "out", "ci")), "heal"))
    a = ap.parse_args()
    a.agent_invoked = False
    os.makedirs(a.out, exist_ok=True)
    state_p = os.path.join(a.out, "state.json")
    state = json.load(open(state_p)) if os.path.exists(state_p) else {}

    if a.results:
        results = a.results
    else:
        print(f"[heal] running gates: {a.gates}")
        rc, results, _ = run_gates(a.gates, ROOT, os.path.dirname(a.out))
        if rc == 0:
            print("[heal] all gates green — nothing to heal")
            emit_invoked(False)
            return 0
    decisions = classify.classify_results(results)
    doc = json.load(open(results))
    logs = {g["gate"]: g.get("log", "") for g in doc.get("gates", [])}
    report = []
    for d in decisions:
        log_text = open(logs.get(d["gate"], ""), errors="replace").read() if os.path.exists(logs.get(d["gate"], "")) else ""
        print(f"[heal] {d['gate']}: {d['category']} -> {d['action']} ({d['signature']})")
        if d["action"] == "rerun":
            rc, _, _ = run_gates(d["gate"], ROOT, os.path.join(a.out, "rerun"))
            r = {"status": "transient_cleared" if rc == 0 else "rerun_still_red_escalate"}
        elif d["action"] == "autofix":
            # A harness failure must still produce a report (and count against the budget) —
            # a heal loop that crashes silently is the failure mode it exists to remove.
            try:
                r = autofix(d, log_text, a, state, a.out)
            except Exception as e:  # noqa: BLE001
                r = {"status": "harness_error", "detail": f"{type(e).__name__}: {str(e)[-1200:]}"}
        else:
            r = {"status": "escalated_to_human", "detail": "classified as a decision, not a defect"}
        r.update(decision=d, ts=now())
        state.setdefault(d["signature"], {"attempts": 0, "history": []})["history"].append(
            {"ts": r["ts"], "status": r["status"]})
        report.append(r)
        print(f"[heal]   => {r['status']}")
    emit_invoked(a.agent_invoked)
    with open(state_p, "w") as f:
        json.dump(state, f, indent=2)
    with open(os.path.join(a.out, "report.json"), "w") as f:
        json.dump(report, f, indent=2)
    with open(os.path.join(a.out, "report.md"), "w") as f:
        f.write("# Heal report\n\n| gate | category | action | outcome | branch |\n|---|---|---|---|---|\n")
        for r in report:
            d = r["decision"]
            f.write(f"| {d['gate']} | {d['category']} | {d['action']} | **{r['status']}** | {r.get('branch', '')} |\n")
    with open(os.path.join(a.out, "cortex-events.jsonl"), "a") as f:
        for r in report:
            d = r["decision"]
            f.write(json.dumps({"schema": 1, "kind": "heal", "session": "ci-heal", "ts": r["ts"],
                                "summary": f"{d['gate']} {d['category']} -> {r['status']}"[:200],
                                # cost first: `detail` is cut at 500 characters and the cost must survive.
                                # null = not reported (or no agent ran); it is never written as 0.
                                "detail": json.dumps({"cost_usd": r.get("cost_usd"), "usage": r.get("usage"),
                                                      "sig": d["signature"], "branch": r.get("branch"),
                                                      "ids": d["ids"]})[:500]}) + "\n")
    ok = all(r["status"] in ("proposed", "transient_cleared", "dry_run") for r in report)
    return 0 if ok else 3


if __name__ == "__main__":
    sys.exit(main())
