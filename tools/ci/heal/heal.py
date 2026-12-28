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

Trace (ADR 0085 T3): with `--trace FILE` (autoheal.yml's agent job: $RUNNER_TEMP/trace/agent.jsonl) the loop writes
the job's events with tools/ci/heal/heal_trace.py: context.assembled, model.request, the agent's tool calls,
model.result, patch.created (with `touches_kernel`), the guard and gate run here, and run.blocked when no model
was started or the run stopped at a limit. A trace that cannot be written never changes what the loop does.
"""
import argparse
import datetime
import hashlib
import json
import re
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
import heal_trace  # noqa: E402  (ADR 0085 T3: the agent job's events)
import agent_safety  # noqa: E402  (the credential leak check and the file-tool confinement, shared with tools/factory)



# The one line of a failed model call that says why (the CLI prints it): "API Error: 429 ...". Kept in the trace
# and the job log so a failed attempt can be told apart (a rate limit, an unavailable model, an upstream error)
# without keeping anything the model wrote: only this line, cut, and only when it holds no credential.
API_ERROR_RX = re.compile(r"API Error: [^\n\r]{0,200}")


def api_error(agent_out: str):
    """The last `API Error: ...` line of the agent's output (at most 200 characters after the prefix), or None."""
    found = API_ERROR_RX.findall(agent_out or "")
    if not found:
        return None
    line = found[-1].strip()
    return None if agent_safety.leaked([line]) else line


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
# 60, not 40: a replay of a real npm advisory fix (2026-12-24) took 24 and then 32 turns, and a run stopped at the
# limit keeps nothing and still counts as an attempt. The spend cap per attempt is unchanged.
HEAL_MAX_TURNS = 60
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


# The identity of every autofix commit: the operator's own GitHub noreply address (2026-12-15). The proposals are
# pushed with the operator's AUTOFIX_TOKEN, so a squash merge has one author and GitHub adds no Co-authored-by line.
# NEVER a bare `<name>@users.noreply.github.com` that is not ours: GitHub credits it to whichever account has that
# login (`autofix@…` belonged to an unrelated user, "Autofix", id 209348056, and appeared on every factory merge).
# It must pass tools/ci/commit_identity.py; the propose job applies the patch with `git am`, which keeps THIS
# author. Same identity as factory.yml's, autoheal.yml's and factory-archive.yml's propose jobs.
AUTOFIX_NAME = "homepods"
AUTOFIX_EMAIL = "3350272+homepods@users.noreply.github.com"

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


TAMPERED = "the agent modified the trusted gate machinery / git hooks / git config — aborted, nothing proposed"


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


def render_prompt(decision, log_text, parts=None):
    """The agent's prompt. `parts`, when given, receives what went into it (the trace, ADR 0085 D3): the template,
    the lessons block, the failure evidence and the log excerpt."""
    with open(os.path.join(HERE, "prompt.md")) as f:
        t = f.read()
    prot = ", ".join(autofix_guard.load_protected())
    tail = classify.log_excerpt(log_text)   # where the patterns matched, then the last lines
    rep = {"GATE": decision["gate"], "GATE_DESC": GATE_DESC.get(decision["gate"], "?"),
           "CATEGORY": decision["category"], "SIGNATURE": decision["signature"],
           "IDS": ", ".join(decision["ids"]) or "-", "EVIDENCE": "\n".join(decision["evidence"]),
           "LOG_TAIL": tail, "PROTECTED": prot, "MAX_LINES": str(autofix_guard.MAX_LINES),
           "MAX_FILES": str(autofix_guard.MAX_FILES),
           "LESSONS": lessons_for(decision) or "(none recorded for this gate or signature)"}
    if parts is not None:
        parts.update(template=t, lessons=rep["LESSONS"], evidence=rep["EVIDENCE"], log_tail=tail)
    for k, v in rep.items():
        t = t.replace("{{" + k + "}}", v)
    return t


def kill_switch_reason(env=None) -> str:
    """tools/factory/run.py kill_switch: "" = an agent may start. If that module could not be loaded, a switch that
    is set to anything but `on` is a refusal (fail closed)."""
    env = os.environ if env is None else env
    if FACTORY_RUN is not None:
        return FACTORY_RUN.kill_switch(env)
    raw = str(env.get("FACTORY_AGENTS") or "").strip().lower()
    return "" if raw in ("", "on") else "kill switch: FACTORY_AGENTS is not on (tools/factory/run.py could not be loaded)"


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


NPM_TOOLS = ("Bash(npm audit:*),Bash(npm ls:*),Bash(npm view:*),Bash(npm explain:*),"
             "Bash(npm install --package-lock-only --ignore-scripts:*)")
NO_CHANGE_SAID_MAX = 1200   # characters of the agent's last output kept as the reason for "no change"
REPORT_WHY_MAX = 1500   # characters of an attempt's reason written to report.md


def direct_credential(env=None, on_request=False) -> dict:
    """Gateway off: the ONE credential the model process gets ({variable: value}, or {} for the local session).
    tools/factory/gateway.py decides; without that module, the API key as before."""
    env = os.environ if env is None else env
    if GATEWAY is not None:
        return GATEWAY.direct_credential(env, on_request)
    if env.get("ANTHROPIC_API_KEY") and (env.get("CI") or on_request):
        return {"ANTHROPIC_API_KEY": env["ANTHROPIC_API_KEY"]}
    return {}


def heal_model(env=None) -> tuple:
    """(model, problem): the model the heal agent asks the CLI for when the gateway is off (the variable
    HEAL_AGENT_MODEL). ("", "") = the CLI's default."""
    if GATEWAY is None:
        return "", ""
    return GATEWAY.agent_model(GATEWAY.HEAL_AGENT_MODEL_ENV, env)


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
        # Without an API key, the token of a Claude subscription (CLAUDE_CODE_OAUTH_TOKEN) is the one credential.
        if not gw["on"]:
            env.update(direct_credential(on_request=os.environ.get("HEAL_USE_API_KEY") == "1"))
        if GATEWAY is not None:
            env.update(GATEWAY.retry_env())   # a refused request is re-sent twice, not ten times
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
               "Bash(tools/ci/gates.sh:*),Bash(./validate.sh),Bash(git diff:*),Bash(git status),Bash(rg:*),Bash(grep:*),"
               # npm, for a vulnerable dependency: read-only queries, and the one install form that rewrites the
               # lockfile and runs no package script (nothing is downloaded into node_modules, nothing executes)
               + NPM_TOOLS,
               "--max-turns", str(HEAL_MAX_TURNS)]
        if not gw["on"] and heal_model()[0]:
            cmd += ["--model", heal_model()[0]]   # the variable HEAL_AGENT_MODEL; unset = the CLI's default
        # The file tools kept in the worktree by settings, not by the prompt (agent_safety says what is and is not
        # covered: Bash(python3:*) still reads what it likes, so every text it hands on is checked by leaked()).
        cmd += agent_safety.settings_arg(wt, ROOT)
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
            log, cost_usd, usage, subtype = COST.stream_log(o)
        else:
            log, cost_usd, usage = (o["text_tail"] or "")[-4000:] + (o["stderr_tail"] or "")[-2000:], None, None
            subtype = None
        if limit == "tool_calls":
            cost_usd, usage = None, None   # stopped mid-turn: the result line was never written
        return o["exit_code"], log, dict({"cost_usd": cost_usd, "usage": usage, "limit": limit, "limit_reason": why,
                                          "tool_calls": o["tool_calls"], "turns": o["turns"], "subtype": subtype,
                                          "model_reported": (o.get("init") or {}).get("model"),
                                          "trace_ok": o.get("trace_ok")}, **extra)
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
    jt = getattr(args, "jt", None)
    parts = {}
    prompt = render_prompt(decision, log_text, parts=parts)
    pf = os.path.join(outdir, f"{sig}.prompt.md")
    df = os.path.join(outdir, f"{sig}.decision.json")
    with open(pf, "w") as f:
        f.write(prompt)
    with open(df, "w") as f:
        json.dump(decision, f, indent=2)
    sent, made_from = heal_trace.context(jt, decision, parts, pf)
    if args.agent == "none":
        return {"status": "dry_run", "detail": f"prompt rendered: {pf}"}   # a dry run spends no attempt
    # VAE v1 M6: the kill switch (vars.FACTORY_AGENTS), read again here, past triage, before an attempt is spent
    # or a model is started. main() records the run.blocked (stopped_at kill_switch).
    off = kill_switch_reason()
    if off:
        return {"status": "kill_switch", "detail": off + " (read again in the agent job, past triage: no model was "
                                                         "started, no attempt spent)"}
    # The optional model gateway, checked before an attempt is spent: a configuration that is incomplete or
    # not valid starts no agent. It is never a reason to use the API key instead.
    gw = gateway_config() if args.agent == "claude" else {"on": False, "problem": ""}
    if not gw["problem"] and not gw["on"] and args.agent == "claude" and heal_model()[1]:
        gw = dict(gw, problem=heal_model()[1])
    if gw["problem"]:
        return {"status": "gateway_misconfigured", "detail": gw["problem"] + " (no model was started, no attempt spent)"}
    st["attempts"] = n

    base = sh(["git", "rev-parse", args.base], check=True).stdout.strip()
    branch = f"autofix/{sig}-a{n}"
    # An earlier agent of this process may have changed the machinery after its own check (a process it left behind).
    trusted = getattr(args, "trusted_before", None)
    if trusted is not None and trusted_snapshot() != trusted:
        return {"status": "tamper_detected", "detail": TAMPERED}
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
    before = args.trusted_before = trusted_snapshot()   # main() compares it again after this call, whatever its outcome
    args.agent_invoked = True   # from here on a model may have run (and spent): this is an attempt
    emit_invoked(True)          # now, not at exit: a job timeout mid-agent must still count
    if gw["on"]:
        emit_gateway()          # now as well: a free model is not charged, whatever happens next
    tr = mspan = req = route = None
    if jt is not None and args.agent == "claude" and FACTORY_RUN is not None:
        # D4: where the prompt goes, as what, before it goes. The tool calls are children of this model call.
        try:
            route = heal_trace.model_route(gw)
            mspan, req = FACTORY_RUN._model_request(jt, "agent", route, sent, {
                "max_turns": HEAL_MAX_TURNS, "max_tool_calls": HEAL_MAX_TOOL_CALLS,
                "budget_usd": None if gw["on"] else float(os.environ.get("HEAL_MAX_BUDGET_USD", "5"))})
            if mspan:
                tr = jt.stream_config(mspan)
        except Exception as e:  # noqa: BLE001  (D8)
            jt.problem(f"model.request was not recorded ({type(e).__name__})")
    elif getattr(args, "trace", None) and STREAM is not None and jt is None:
        tr = STREAM.trace_config(args.trace, "heal", decision["gate"], f"signature:{sig}")
    try:
        rc, agent_out, spend = invoke_agent(args.agent, wt, pf, df, args.agent_timeout, **({"trace": tr} if tr else {}))
    except subprocess.TimeoutExpired:
        model_result(jt, mspan, req, route, "failed", {"exit_code": None, "limit": None,
                                                       "limit_reason": f"the agent did not finish in {args.agent_timeout} s"},
                     {"cost_usd": None, "usage": None}, gw)
        raise
    if gw["on"]:
        spend = dict(spend, cost_usd=0.0)   # recorded as 0 whatever the client estimated (gateway.py says why)
    if route is not None:
        ok = rc == 0 and spend.get("subtype") in (None, "", "success") and not spend.get("limit")
        model_result(jt, mspan, req, route, "blocked" if spend.get("limit") else "ok" if ok else "failed", {
            "num_turns": spend.get("turns"), "tool_calls": spend.get("tool_calls"),
            "result_subtype": spend.get("subtype") or None, "exit_code": rc, "limit": spend.get("limit"),
            "limit_reason": spend.get("limit_reason") or None, "trace_ok": spend.get("trace_ok"),
            **({"error": api_error(agent_out)} if not ok and api_error(agent_out) else {})}, spend, gw)
    log_path = os.path.join(outdir, f"{sig}-a{n}.agent.log")
    with open(log_path, "w") as f:
        f.write(agent_out)
    args.agent_costs = getattr(args, "agent_costs", []) + [spend["cost_usd"]]
    emit_cost(args.agent_costs)   # now, like `invoked`: whatever happens next, the money is already spent

    res = {"branch": branch, "worktree": wt, "base": base, "agent_rc": rc,
           "cost_usd": spend["cost_usd"], "usage": spend["usage"]}
    for k in ("tool_calls", "turns"):
        if k in spend:
            res[k] = spend[k]
    # The note files are read (and removed from the tree) whatever happens next, and checked with the agent's
    # output for a model credential before anything of them is kept (S2).
    blocked = read_agent_file(os.path.join(wt, "AUTOFIX-BLOCKED.md"), 2000)
    notes = read_agent_file(os.path.join(wt, "AUTOFIX-NOTES.md")) or "(agent left no notes)"
    if agent_safety.leaked([agent_out, blocked, notes]):
        with open(log_path, "w") as f:
            f.write(LEAK_LOG)
        return credential_leaked(res, jt, "output")
    if trusted_snapshot() != before:   # before the limit and the exit code: a stopped agent may have tampered too
        res.update(status="tamper_detected", detail=TAMPERED)
        return res
    if spend.get("limit"):
        # ADR 0085 D6: the agent reached its turn or tool-call limit. It did not finish; nothing it produced is
        # committed, guarded, re-gated or proposed, whatever its exit code. The note files were removed above.
        res.update(status="stopped_at_limit", detail=spend["limit_reason"])
        heal_trace.blocked(jt, "limit", spend["limit_reason"], limit=spend["limit"], kept="nothing")
        return res
    if rc != 0:
        # An agent that errored (auth, credit, crash, budget cap) must never read as "no_change".
        res.update(status="agent_failed", detail=agent_out.strip()[-1500:] or f"agent exited {rc}")
        if api_error(agent_out):
            res["error"] = api_error(agent_out)
        if gw["on"]:   # a rate limit, the day's allowance, an upstream error: say where it stopped
            res["detail"] = GATEWAY.failed_reason(rc, "", res["detail"])
        return res
    if blocked is not None:
        res.update(status="blocked_needs_human", detail=blocked)
        return res
    sh(GIT + ["add", "-A"], cwd=wt, check=True)
    if sh(GIT + ["diff", "--cached", "--quiet"], cwd=wt).returncode == 0:
        # What the agent said last is the only reason there is when it wrote no AUTOFIX-BLOCKED.md (it passed
        # leaked() above). Without it the report read "agent made no change" and nothing else.
        said = " ".join((agent_out or "").split())[-NO_CHANGE_SAID_MAX:]
        res.update(status="no_change", detail="agent made no change" + (f". Its last output: {said}" if said else ""))
        return res
    # No word of the agent's in the message: a closing keyword would act on merge, and a line `---` or `diff --git`
    # ends the message for `git am`. Its notes are in the pull request, defused.
    msg = (f"autofix({decision['category']}): heal {decision['gate']} [{sig}]\n\n"
           "Proposed by tools/ci/heal (ADR 0063). The agent's notes are in the pull request.")
    sh(GIT + ["-c", f"user.name={AUTOFIX_NAME}", "-c", f"user.email={AUTOFIX_EMAIL}",
              "commit", "-q", "--no-verify", "-m", msg], cwd=wt, check=True)
    # The patch, once: the trace names these bytes, and --emit-patch hands on the same bytes.
    patch = sh(GIT + ["format-patch", "-1", "--stdout", "HEAD"], cwd=wt, check=True).stdout
    if agent_safety.leaked([patch]):
        return credential_leaked(res, jt, "change")
    paths = [ln for ln in sh(GIT + ["diff", "--name-only", base, "HEAD"], cwd=wt).stdout.splitlines() if ln]
    res["touches_kernel"] = heal_trace.touches_kernel(paths)
    patch_d = heal_trace.patch_created(jt, patch.encode("utf-8"), notes, made_from, (req or {}).get("event_id"),
                                       base, paths)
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
        heal_trace.checks(jt, patch_d, g.stdout)
        res.update(status="rejected_by_guard", detail=g.stdout.strip()[-1500:])
        return res
    grc, _, gout = run_gates(decision["gate"], wt, os.path.join(wt, "out", "ci"))
    heal_trace.checks(jt, patch_d, g.stdout, decision["gate"], grc)
    res["regate_tail"] = "\n".join(gout.splitlines()[-15:])
    if agent_safety.leaked([gout, g.stdout]):   # the re-gate ran the agent's code, which can read this process
        return credential_leaked(res, jt, "gate output")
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
        with open(os.path.join(args.emit_patch, "autofix.patch"), "wb") as f:
            f.write(patch.encode("utf-8"))
        with open(os.path.join(args.emit_patch, "meta.json"), "w") as f:
            json.dump({"branch": branch, "base": base, "signature": sig, "gate": decision["gate"],
                       "category": decision["category"], "notes": notes, "guard_flags": flags,
                       # null = the agent reported no cost. Never 0 for "unknown".
                       "cost_usd": spend["cost_usd"], "usage": spend["usage"]}, f, indent=2)
        res["patch"] = os.path.join(args.emit_patch, "autofix.patch")
    if args.push:
        pr = sh(GIT + ["push", "--no-verify", "-q", "-u", "origin", branch], cwd=wt)
        args.trusted_before = trusted_snapshot()   # `push -u` writes git config; everything was compared just above
        res["pushed"] = pr.returncode == 0
        if pr.returncode == 0 and shutil.which("gh"):
            said = FACTORY_RUN.defuse_notes(notes) if FACTORY_RUN is not None else "(the agent's notes are in the heal report)"
            body = f"**Autofix proposal (ADR 0063 L2)** — DRAFT, needs human review.\n\n{said}\n\n" \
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


# S2: the agent's output, its change or the re-gate of its change held a model credential (agent_safety.leaked).
# Nothing is kept or proposed, and the reason names no part of the value. The record job reads the status and
# ends the run `escalated` (heal_trace.heal_state): a person rotates the credential.
LEAK_STATUS = heal_trace.LEAK_STATUS   # "credential_leaked"
LEAK_LOG = "(withheld: the agent's output held a model credential)\n"


def credential_leaked(res, jt, where):
    for k in ("guard", "guard_flags", "regate_tail", "touches_kernel"):
        res.pop(k, None)
    res.update(status=LEAK_STATUS, detail=f"the agent's {where} held a model credential; nothing was kept or "
                                          "proposed. Rotate the credential.")
    heal_trace.blocked(jt, LEAK_STATUS, res["detail"], kept="nothing")
    return res


def model_result(jt, span, req, route, status, attrs, spend, gw):
    """model.result (D5): usage and the cost with its status, in the model call's span. Never raises."""
    if jt is None or span is None or route is None or FACTORY_RUN is None:
        return
    try:
        a = dict({"usage": spend.get("usage"), "cost": FACTORY_RUN.cost_record(spend.get("cost_usd"), gw["on"])}, **attrs)
        FACTORY_RUN._model_result(jt, span, req, "agent", route, status, a, spend.get("model_reported"))
    except Exception as e:  # noqa: BLE001
        jt.problem(f"model.result was not recorded ({type(e).__name__})")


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


# Outcomes in which no model was started: the agent job's trace says so with run.blocked.
NO_MODEL = ("transient_cleared", "rerun_still_red_escalate", "escalated_to_human", "budget_exhausted",
            "gateway_misconfigured", "dry_run", "kill_switch")


def emit_status(statuses):
    """Tell autoheal.yml how the loop ended (the record job's run.ended names it). A plain word list."""
    gho = os.environ.get("GITHUB_OUTPUT")
    if gho:
        with open(gho, "a") as f:
            f.write("status=" + ",".join(s for s in statuses if s.replace("_", "").isalnum()) + "\n")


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
    ap.add_argument("--tree", help="run the red gate first in this checkout of --base, not in the checkout this loop "
                                   "runs from (a pull request's code is never the trusted tree; Amendment A3)")
    ap.add_argument("--pr-base", default="main")
    ap.add_argument("--push", action="store_true", help="LOCAL use only: push + draft PR from this process")
    ap.add_argument("--emit-patch", help="write the proposed fix as a patch + meta.json here (CI job split)")
    ap.add_argument("--wt-root", default=os.path.join(tempfile.gettempdir(), f"hookprobe-heal-{os.getuid()}"),
                    help="where autofix worktrees are created (outside the repository)")
    ap.add_argument("--trace", help="this job's trace file (ADR 0085 T3): the context, the model call and its tool "
                                    "calls, the patch and the checks run here; a trace that cannot be written never "
                                    "fails the run")
    ap.add_argument("--out", default=os.path.join(os.environ.get("CI_OUT", os.path.join(ROOT, "out", "ci")), "heal"))
    a = ap.parse_args()
    a.agent_invoked = False
    a.jt = heal_trace.job_trace(a.trace, "agent")
    os.makedirs(a.out, exist_ok=True)
    state_p = os.path.join(a.out, "state.json")
    state = json.load(open(state_p)) if os.path.exists(state_p) else {}

    if a.results:
        results = a.results
    else:
        print(f"[heal] running gates: {a.gates}")
        if a.tree:
            a.trusted_before = trusted_snapshot()   # this gate run is already code nobody has reviewed
        rc, results, _ = run_gates(a.gates, a.tree or ROOT, os.path.dirname(a.out))
        if rc == 0:
            print("[heal] all gates green — nothing to heal")
            emit_invoked(False)
            emit_status(["already_green"])
            heal_trace.blocked(a.jt, "already_green", f"gate(s) {a.gates} passed when re-run here: nothing to heal")
            return 0
    decisions = classify.classify_results(results)
    doc = json.load(open(results))
    logs = {g["gate"]: g.get("log", "") for g in doc.get("gates", [])}
    report = []
    for d in decisions:
        log_text = open(logs.get(d["gate"], ""), errors="replace").read() if os.path.exists(logs.get(d["gate"], "")) else ""
        print(f"[heal] {d['gate']}: {d['category']} -> {d['action']} ({d['signature']})")
        if a.jt is not None and a.jt.signature is None:
            a.jt.set_signature(d["signature"])   # outside autoheal.yml ($SIG unset): the local classification
        if d["action"] == "rerun":
            rc, _, _ = run_gates(d["gate"], a.tree or ROOT, os.path.join(a.out, "rerun"))
            r = {"status": "transient_cleared" if rc == 0 else "rerun_still_red_escalate"}
        elif d["action"] == "autofix":
            # A harness failure must still produce a report (and count against the budget) —
            # a heal loop that crashes silently is the failure mode it exists to remove.
            try:
                r = autofix(d, log_text, a, state, a.out)
            except Exception as e:  # noqa: BLE001
                r = {"status": "harness_error", "detail": f"{type(e).__name__}: {str(e)[-1200:]}"}
            if (r["status"] != LEAK_STATUS and getattr(a, "trusted_before", None) is not None
                    and trusted_snapshot() != a.trusted_before):
                r.update(status="tamper_detected", detail=TAMPERED)
        else:
            r = {"status": "escalated_to_human", "detail": "classified as a decision, not a defect"}
        if r["status"] in NO_MODEL:
            heal_trace.blocked(a.jt, r["status"], r.get("detail", ""), gate=d["gate"], local_signature=d["signature"],
                               **({"stopped_at": "kill_switch"} if r["status"] == "kill_switch" else {}))
        r.update(decision=d, ts=now())
        state.setdefault(d["signature"], {"attempts": 0, "history": []})["history"].append(
            {"ts": r["ts"], "status": r["status"]})
        report.append(r)
        print(f"[heal]   => {r['status']}" + (f": {r['error']}" if r.get("error") else ""))
        if getattr(a, "trusted_before", None) is not None and trusted_snapshot() != a.trusted_before:
            print("[heal] stopped: the trusted gate machinery changed, so nothing after this could be judged")
            break
    emit_invoked(a.agent_invoked)
    emit_status([r["status"] for r in report])
    with open(state_p, "w") as f:
        json.dump(state, f, indent=2)
    with open(os.path.join(a.out, "report.json"), "w") as f:
        json.dump(report, f, indent=2)
    with open(os.path.join(a.out, "report.md"), "w") as f:
        f.write("# Heal report\n\n| gate | category | action | outcome | branch |\n|---|---|---|---|---|\n")
        for r in report:
            d = r["decision"]
            f.write(f"| {d['gate']} | {d['category']} | {d['action']} | **{r['status']}** | {r.get('branch', '')} |\n")
        # Why an attempt ended without a proposal (the agent's AUTOFIX-BLOCKED.md, a limit, a guard verdict): the
        # table alone left a person told "needs a human" with nothing to act on. The text passed leaked() above.
        for r in report:
            why = " ".join(str(r.get("detail") or "").split())[:REPORT_WHY_MAX]
            if why and r["status"] not in ("proposed", "transient_cleared", "dry_run"):
                f.write(f"\n## {r['decision']['gate']} {r['decision']['signature']}: {r['status']}\n\n{why}\n")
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
