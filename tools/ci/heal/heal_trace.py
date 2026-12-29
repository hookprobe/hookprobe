#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The heal loop's trace (ADR 0085 step T3): the events .github/workflows/autoheal.yml's jobs write, in the same
envelope as a factory run (tools/factory/trace.py, `hookprobe.factory.event/1`), and the record job's merge.

    heal_trace.py record --trace-in DIR --trace-out DIR --out FILE
        the record job: run.ended, then trace.finish merges every job's trace that arrived in DIR, checks it
        against the jobs that ran (R_<JOB>_RESULT), writes it to --trace-out (published as `heal-trace`), and
        writes the trace line and the `<!-- heal-trace sha256:… -->` marker to FILE and to the job summary.
        Always exits 0: a trace problem never fails the step (D8).

One trace per heal run: the trace id comes from GITHUB_REPOSITORY and the autoheal run's own GITHUB_RUN_ID (D1),
`run.kind` is `heal`, `run.type` `gate-heal`, and `correlation_id` is `signature:<failure signature>`. Each job
writes `$RUNNER_TEMP/trace/<job>.jsonl` (trace.py job-start / emit / job-end --kind heal, triage_run.py --trace,
heal.py --trace) and uploads it as `heal-trace-<job>`.

The events per job:
    triage   job.started (the failed run's id and head commit), run.claimed (the failure: gate, category, action,
             signature; the failure excerpt stored by digest), budget.checked (attempts and the monthly dollar
             arithmetic) when an autofix was considered, run.blocked when no agent is to start (rerun, human,
             exhausted, not eligible, already_proposed (an open autofix/<signature>-r* pull request: its number
             is `open_pr`), proposals_unreadable, gateway, spend)
    rerun    rerun.requested (the re-run of the failed jobs of the triaged run)
    agent    context.assembled (prompt template, lessons injected by gate and signature, failure evidence),
             model.request, tool.invoked / tool.completed, model.result (cost with its status), patch.created
             (touches_kernel: a patch under os/kernel/, ADR 0084 D5), guard.checked and gate.ran of the agent
             job's own check; run.blocked when no model was started or the run stopped at a limit
    judge    guard.checked (the trusted copy, before anything from the patch runs: gap S1)
    regate   gate.ran (substrate per gate: trace.GATE_SUBSTRATE), only after the judge passed
    review   model.request, model.result and review.ended of the independent review (tools/factory/run.py
             heal-review, ADR 0084 P1): review.ended names the patch digest it judged, the verdict, `gate` and
             `touches_kernel`
    propose  guard.checked (the trusted copy), pr.opened
    record   run.ended, trace.incomplete when something is missing, job.ended

Nothing here holds a model credential; trace.py refuses any text that holds one.
"""
import argparse
import importlib.util
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FACTORY = os.path.abspath(os.path.join(HERE, "..", "..", "factory"))
JOBS = ("triage", "rerun", "agent", "judge", "regate", "review", "propose")   # the jobs before record, in autoheal.yml order
MAX_ATTEMPTS = 2                                          # autoheal.yml: fromJSON(needs.triage.outputs.attempts) < 2
KERNEL_PREFIX = "os/kernel/"                              # ADR 0084 D5: gate-heal may draft kernel patches
RECORD_FILE = "heal-trace.md"


def tracemod():
    """tools/factory/trace.py, under the name agentstream gives it (`trace` is also a standard-library module)."""
    mod = sys.modules.get("factory_trace")
    if mod is None:
        spec = importlib.util.spec_from_file_location("factory_trace", os.path.join(FACTORY, "trace.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        sys.modules["factory_trace"] = mod
    return mod


def _factory_run():
    """tools/factory/run.py: `public` (text for GitHub) and the model-call helpers, shared with the factory."""
    mod = sys.modules.get("run")
    if mod is not None and hasattr(mod, "public"):
        return mod
    sys.path.insert(0, FACTORY)
    try:
        import run
        return run
    finally:
        if sys.path and sys.path[0] == FACTORY:
            sys.path.pop(0)


def job_trace(path: str, job: str, signature: str = None):
    """The heal JobTrace of `--trace FILE`, or None: no trace asked, or none can be kept (D8)."""
    if not path:
        return None
    try:
        return tracemod().JobTrace(path, job, "heal", signature=signature)
    except Exception:  # noqa: BLE001
        return None


def _one_line(text, cap: int = 300) -> str:
    return " ".join(str(text or "").split())[:cap]


# ---------------------------------------------------------------- triage (tools/ci/heal/triage_run.py)
def route(out: dict, top: dict, facts: dict) -> tuple:
    """(route, reason) when no agent is to start after this triage, else (None, ""). Pure."""
    action = out.get("action", "")
    if top is None:
        return "nothing", "no failed job in the run (cancelled?): nothing to triage"
    if action == "rerun":
        if facts.get("elsewhere"):   # pr_heal.elsewhere, on the first attempt only
            return "rerun", _one_line(facts["elsewhere"] + ": the rerun job re-runs the failed jobs once")
        if str(out.get("run_attempt", "1")) == "1":
            return "rerun", "transient failure: the rerun job re-runs the failed jobs once"
        return "human", "transient failure that survived its re-run: a person takes it"
    if action in ("update", "wait"):   # ADR 0084 Amendment A3: main broke this pull request (pr_heal.blame)
        return "nothing", _one_line((facts.get("pull_request") or {}).get("why") or "main was the cause")
    if action == "human":
        if top.get("action") == "autofix":
            return "human", f"gate {top.get('gate')} is not one the heal loop can re-run: a person takes it"
        return "human", f"classified {top.get('category')}: a decision for a person, not a defect"
    if action != "autofix":
        return "human", f"no follow-up for action {action!r}"
    if facts.get("dry_run"):
        return "dry_run", "dry run: classified only"
    if out.get("is_default_branch") != "true":
        if (facts.get("pull_request") or {}).get("why"):
            return "not_eligible", _one_line(facts["pull_request"]["why"])
        c = facts.get("canary") or {}
        if c and not c.get("admitted"):   # a canary/heal-* branch that was not admitted (triage_run.canary_decision)
            return "not_eligible", _one_line("not admitted as the heal canary (phase 15): " + str(c.get("reason") or ""))
        return "not_eligible", ("autofix only for a push or schedule failure of a commit on the default branch; "
                                "a person owns this one")
    attempts = int(out.get("attempts") or 0)
    if attempts >= MAX_ATTEMPTS:
        return "exhausted", f"the attempt budget is spent ({attempts} of {MAX_ATTEMPTS}): a person takes it"
    if facts.get("kill_switch"):   # triage_run.agents_allowed, the first check (VAE v1 M6)
        return "kill_switch", facts.get("refusal") or "kill switch: FACTORY_AGENTS=off"
    if facts.get("readiness_refused"):   # triage_run.readiness_allows (VAE v1 phase 12, FACTORY_READINESS=enforce)
        return "readiness", facts.get("refusal") or "factory readiness does not allow a heal agent"
    if facts.get("main_fixed"):   # triage_run.main_allows: the gate is green again on the default branch
        return "main_fixed", facts.get("refusal") or "main already fixed"
    if out.get("proposal_ok") == "false":   # triage_run.proposal_allows, checked before the gateway and the spend
        if str(out.get("open_pr") or "").isdigit():
            return "already_proposed", f"an open heal proposal for this signature exists: #{out['open_pr']}"
        return "proposals_unreadable", facts.get("refusal") or "the open pull requests could not be read"
    if facts.get("concurrency"):   # triage_run.concurrency_allows (VAE v1 M6)
        return "concurrency", facts.get("refusal") or "the concurrency limit does not allow an agent"
    if out.get("model_ok") != "true":
        return "gateway", facts.get("refusal") or "the model gateway variables were refused"
    if out.get("spend_ok") != "true":
        return "spend", facts.get("refusal") or "the monthly dollar cap does not allow an agent"
    return None, ""


def triage(jt, run: dict, top, out: dict, decisions: list, facts: dict, excerpt: str = "") -> None:
    """The triage job's events. Never raises (D8). `run` is the failed workflow run as the API gave it, `top`
    the decision that drives the follow-up (None: no failed job), `out` the job outputs, `facts` what the
    budget was decided from ({"budget": {...}, "refusal": "...", "dry_run": bool})."""
    if jt is None:
        return
    try:
        first = {"failed_run_id": str(run.get("id") or ""), "failed_head_sha": str(run.get("head_sha") or "")[:40],
                 "failed_workflow": _one_line(run.get("name"), 60)}
        jt.set_signature(out.get("signature") or "none", attrs=first)
        attrs = dict(first, failed_event=_one_line(run.get("event"), 40),
                     failed_head_branch=_one_line(run.get("head_branch"), 100),
                     failed_run_attempt=str(run.get("run_attempt") or ""), failed_jobs=len(decisions))
        if re.fullmatch(r"[0-9a-f]{40}", first["failed_head_sha"]):
            # ADR 0085 A2.1: the join key, the commit whose run failed (a heal run is not a pull request run)
            attrs["subject"] = {"commits": [first["failed_head_sha"]], "pr": None}
        outputs = []
        if top is not None:
            attrs.update(gate=top.get("gate"), category=top.get("category"), classified_action=top.get("action"),
                         action=out.get("action"), fixable=out.get("action") == "autofix",
                         signature=out.get("signature"), failed_job=_one_line(top.get("job"), 120),
                         attempts=int(out.get("attempts") or 0), issue=out.get("issue", ""),
                         is_default_branch=out.get("is_default_branch") == "true", ids=list(top.get("ids") or [])[:10])
            ev = jt.store(excerpt, "failure_evidence")
            outputs = [ev] if ev else []
        if facts.get("canary"):   # phase 15: a canary/heal-* branch, admitted or not, and why
            attrs.update(canary=bool(facts["canary"].get("admitted")),
                         canary_reason=_one_line(facts["canary"].get("reason"), 300))
            if attrs["canary"]:
                attrs.update(canary_branch=_one_line(out.get("canary_branch"), 100),
                             canary_base_sha=str(out.get("base_sha") or "")[:40])
        if facts.get("pull_request"):   # Amendment A3: which pull request, what was decided, on which merge with main
            p = facts["pull_request"]
            attrs.update(pull_request=p.get("pr") or "", pull_request_route=p.get("route"),
                         pull_request_reason=_one_line(p.get("why"), 300), merged_main_sha=str(p.get("main") or "")[:40])
        claimed = jt.emit("run.claimed", "ok", outputs=outputs, attrs=attrs)
        cause = (claimed or {}).get("event_id")
        why, reason = route(out, top, facts)
        if top is not None and out.get("action") == "autofix" and out.get("is_default_branch") == "true" \
                and not facts.get("dry_run"):
            b = {"attempts": int(out.get("attempts") or 0), "max_attempts": MAX_ATTEMPTS,
                 "default_branch_commit": out.get("is_default_branch") == "true" and out.get("canary") != "true"
                 and not out.get("pr"),
                 "model_ok": out.get("model_ok"), "spend_ok": out.get("spend_ok")}
            if out.get("canary") == "true":
                b["canary"] = True   # the default branch plus the canary commit, admitted by triage (phase 15)
            b.update(facts.get("budget") or {})
            if facts.get("main_check"):
                b["main_check"] = facts["main_check"]   # `unreadable` = the repair went on without the answer
            held = why in ("exhausted", "spend", "gateway", "kill_switch", "concurrency", "readiness",
                           "main_fixed")
            b["reason"] = reason if held else ""
            jt.emit("budget.checked", "blocked" if held else "ok", causation_id=cause, attrs=b)
        if why:
            extra = {"open_pr": int(out["open_pr"])} if why == "already_proposed" else {}
            if facts.get("canary"):
                extra["canary"] = bool(facts["canary"].get("admitted"))
            jt.emit("run.blocked", "blocked", causation_id=cause,
                    attrs=dict({"route": why, "reason": _one_line(reason), "stopped_at": "triage"}, **extra))
    except Exception as e:  # noqa: BLE001
        jt.problem(f"the triage events were not all recorded ({type(e).__name__})")


# ---------------------------------------------------------------- agent (tools/ci/heal/heal.py)
def model_route(gw: dict, env=None) -> dict:
    """What model.request says about where the prompt goes (D4), as run.model_route says it for the factory,
    with the heal loop's own rule for the API key (heal.invoke_agent: in CI, or HEAL_USE_API_KEY=1 locally)."""
    env = os.environ if env is None else env
    r = _factory_run().model_route(gw)
    if not gw.get("on"):
        r.pop("credential_scope", None)
        r.pop("credential_basis", None)
        import gateway   # tools/factory, on the path once _factory_run() has loaded run.py
        scope = gateway.direct_scope(gateway.direct_credential(env, env.get("HEAL_USE_API_KEY") == "1"))
        model, _ = gateway.agent_model(gateway.HEAL_AGENT_MODEL_ENV, env)
        r["model"] = model or env.get("ANTHROPIC_MODEL") or "cli-default"
        r["model_basis"] = ("the variable HEAL_AGENT_MODEL, given to the CLI as --model" if model else
                            "not chosen by the harness: the CLI's default model (model.result names the model "
                            "the CLI reported, when it reported one)")
        if scope:
            r["credential_scope"] = scope
        else:
            r["credential_basis"] = "no API key was handed on: the CLI's own local session"
    return r


def context(jt, decision: dict, parts: dict, prompt_file: str) -> tuple:
    """context.assembled. Returns (sent, made_from): the digests given to the model (D4) and what a patch is made
    from. Lessons are injected by gate and failure signature (lessons.match_failure), so their ids are listed."""
    if jt is None:
        return [], []
    try:
        with open(prompt_file, "rb") as f:
            prompt_d = jt.store(f.read(), "prompt")
        tmpl_d = jt.store(parts.get("template", ""), "prompt_template")
        lessons_d = jt.store(parts.get("lessons", ""), "lessons")
        ev_d = jt.store(parts.get("evidence", ""), "failure_evidence")
        tail_d = jt.store(parts.get("log_tail", ""), "failure_log_tail")
        ids = re.findall(r"^### Lesson (\d{4}):", parts.get("lessons", ""), re.M)
        jt.emit("context.assembled", "ok", inputs=[x for x in (tmpl_d, lessons_d, ev_d, tail_d) if x],
                outputs=[x for x in (prompt_d,) if x],
                attrs={"lessons_injected": ids, "lessons_basis": "matched by gate and failure signature",
                       "gate": decision.get("gate"), "category": decision.get("category"),
                       "local_signature": decision.get("signature"), "prompt_bytes": os.path.getsize(prompt_file)})
        return [x for x in (prompt_d, lessons_d, ev_d, tail_d) if x], [x for x in (prompt_d, ev_d) if x]
    except Exception as e:  # noqa: BLE001
        jt.problem(f"context.assembled was not recorded ({type(e).__name__})")
        return [], []


def touches_kernel(paths) -> bool:
    return any(str(p).startswith(KERNEL_PREFIX) for p in paths)


def patch_created(jt, patch: bytes, notes: str, made_from: list, cause, base: str, paths: list):
    """patch.created naming the exact bytes of the patch; returns its {digest, role} or None. A patch under
    os/kernel/ says so (ADR 0084 D5: gate-heal may draft kernel patches, and a trace shows each one)."""
    if jt is None:
        return None
    try:
        patch_d = jt.store(patch, "patch")
        notes_d = jt.store(notes or "", "notes")
        kernel = [p for p in paths if str(p).startswith(KERNEL_PREFIX)]
        jt.emit("patch.created", "ok", inputs=[x for x in made_from if x], outputs=[x for x in (patch_d, notes_d) if x],
                causation_id=cause, attrs={"base": base, "files": len(paths), "touches_kernel": bool(kernel),
                                           "kernel_files": len(kernel)})
        return patch_d
    except Exception as e:  # noqa: BLE001
        jt.problem(f"patch.created was not recorded ({type(e).__name__})")
        return None


def checks(jt, patch_d, guard_out: str, gate: str = None, gate_rc=None, where: str = "agent job") -> None:
    """guard.checked (each rule's verdict) and, when the gate ran, gate.ran, each naming the patch it judged."""
    if jt is None:
        return
    try:
        tr = tracemod()
        judged = [patch_d] if patch_d else []
        v = tr.guard_verdicts(guard_out)
        jt.emit("guard.checked", tr.VERDICT_STATUS.get(v["verdict"], "unknown"),
                actor={"kind": "guard", "id": "autofix_guard"}, inputs=judged, attrs=dict(v, where=where))
        if gate is not None:
            sub, basis = tr.gate_substrate(gate)
            a = {"gate": gate, "where": where, "exit_code": gate_rc,
                 "runner": os.environ.get("RUNNER_ENVIRONMENT") or "local"}
            if sub is None:
                jt.problem(basis)
            else:
                a.update(substrate=sub, substrate_basis=basis)
            jt.emit("gate.ran", "ok" if gate_rc == 0 else "failed", actor={"kind": "gate", "id": gate},
                    inputs=judged, attrs=a)
    except Exception as e:  # noqa: BLE001
        jt.problem(f"the agent job's checks were not all recorded ({type(e).__name__})")


def blocked(jt, why: str, reason: str, **attrs) -> None:
    """run.blocked from the agent job: no model was started, or the run stopped at a limit."""
    if jt is None:
        return
    try:
        jt.emit("run.blocked", "blocked", attrs=dict({"route": why, "reason": _one_line(reason),
                                                       "stopped_at": "agent"}, **attrs))
    except Exception as e:  # noqa: BLE001
        jt.problem(f"run.blocked was not recorded ({type(e).__name__})")


# ---------------------------------------------------------------- record
LEAK_STATUS = "credential_leaked"   # heal.py's status when the agent's output held a model credential


def heal_state(f: dict) -> tuple:
    """(state, op.status of run.ended, reason) from the record job's R_* values. Pure."""
    action, res = f.get("action", ""), {j: f.get(f"{j}_result", "") for j in JOBS}
    if res["triage"] != "success":
        return "failed", "failed", f"triage did not complete ({res['triage'] or 'no result'})"
    if not action:
        return "nothing", "blocked", "no failed job to triage"
    if action == "rerun":
        if res["rerun"] == "success":
            return "rerun", "ok", "transient failure: the failed jobs were re-run"
        if res["rerun"] == "skipped":
            return "escalated", "blocked", "transient failure that survived its re-run: a person takes it"
        return "failed", "failed", f"the re-run could not be requested ({res['rerun']})"
    if action in ("update", "wait"):
        return "nothing", "blocked", ("main broke this pull request: " + ("main is merged into it" if action == "update" else
                                                                         "it is updated when main is green"))
    if action != "autofix":
        return "escalated", "blocked", "a person takes it (the tracking issue)"
    if res["agent"] == "skipped":
        if f.get("proposal_ok") == "false" and str(f.get("open_pr") or "").isdigit():
            # ADR 0084 D3 before any model: a heal for this signature is already proposed. No attempt is spent.
            return "already_proposed", "blocked", f"an open heal proposal for this signature exists: #{f['open_pr']}"
        if f.get("proposal_ok") == "false":
            return "escalated", "blocked", ("no agent: the open pull requests could not be read, so an open heal "
                                            "proposal for this signature could not be ruled out")
        return "escalated", "blocked", ("no agent: the gate already green on the default branch, "
                                        "the kill switch, the readiness state, the attempt budget, the commit, the concurrency "
                                        "limit, the monthly or daily dollar cap or the gateway variables (the triage "
                                        "events say which)")
    if f.get("key_ok") != "true":
        return "escalated", "blocked", "no model credential: the heal loop stays triage and rerun"
    status = _one_line(f.get("heal_status"), 120) or "not reported"
    if f.get("invoked") != "true":
        return "not_attempted", "blocked", f"no model was started (heal: {status})"
    if LEAK_STATUS in status.split(","):
        # S2: the agent's output, change or re-gate held a model credential (heal.py credential_leaked). Nothing
        # was kept; it is a decision for a person (rotate the credential), as a leaked secret in triage is.
        return "escalated", "blocked", ("the agent's output held a model credential: nothing was kept or proposed; "
                                        "a person rotates the credential")
    if f.get("propose_stopped"):
        # VAE v1 M6: the propose job read the kill switch again before it applied or pushed anything.
        return "not_proposed", "blocked", (_one_line(f.get("propose_stopped"), 300)
                                           if str(f.get("propose_stopped")).startswith(("kill switch",
                                                                                       "main already fixed")) else
                                           "the propose job stopped before it pushed anything; nothing was proposed")
    if res["propose"] == "success":
        if f.get("pr_number"):   # Amendment A3
            return "proposed", "ok", f"repair pushed to pull request #{_one_line(f['pr_number'], 12)}"
        return "proposed", "ok", "draft pull request opened; a person reviews and merges"
    if res["regate"] == "success" and f.get("review_state") == "blocked" and \
            str(f.get("review_reason") or "").startswith("kill switch"):
        # VAE v1 M6: the review job read the kill switch again and started no reviewer.
        return "not_proposed", "blocked", _one_line(f.get("review_reason"), 300)
    if res["regate"] == "success" and (f.get("review_verdict") == "refuse" or f.get("review_state") == "flawed"):
        # ADR 0084 D2: the independent review refused the change, or gave no usable answer (the factory's `flawed`).
        return "review_rejected", "failed", (_one_line(f.get("review_reason"), 300)
                                             or "the independent review refused the change; nothing was proposed")
    if res["regate"] == "success" and f.get("review_verdict") != "no-objection":
        return "not_proposed", "failed", (f"the independent review gave no verdict (review={res['review'] or 'none'} "
                                          f"state={_one_line(f.get('review_state'), 20) or 'none'}): nothing was proposed "
                                          f"(heal: {status})")
    # `regate=` is the whole re-check, as before the S1 split: the judge job's result when it did not pass (a guard
    # refusal reads `failure`), else the regate job's (the gate). The same rule as autoheal.yml's comment.
    regate = res["judge"] if res["judge"] not in ("success", "") else res["regate"]
    return "not_proposed", "failed", (f"agent={res['agent']} proposed={f.get('proposed') or 'false'} "
                                      f"regate={regate} propose={res['propose']} (heal: {status})")


def record(trace_in: str, trace_out: str, out_file: str, env=None) -> dict:
    """The record job: run.ended, the merge and the check (trace.finish), then FILE holds the trace line and the
    marker for the attempt comment, and the job summary states them as well: a run that posts no comment (no
    model was started) still states its head digest on the run's own page. Never raises."""
    env = os.environ if env is None else env
    res = {"head": None, "complete": False, "reasons": ["the trace could not be finished"]}
    try:
        tr = tracemod()
        jt = tr.JobTrace(os.path.join(tr.default_dir(env), "record.jsonl"), "record", "heal", env=env)
        f = {k[2:].lower(): v for k, v in env.items() if k.startswith("R_")}
        results = {j: f.get(f"{j}_result", "") for j in JOBS}
        state, status, reason = heal_state(f)
        pr = f.get("pr", "")
        attrs = {"state": state, "reason": _one_line(reason), "route": f.get("action", ""),
                 "attempt_recorded": bool(f.get("issue")) and f.get("key_ok") == "true" and f.get("invoked") == "true",
                 "pr": pr if _factory_run().PR_RX.fullmatch(pr) else "",
                 "heal_status": _one_line(f.get("heal_status"), 120), "job_results": results,
                 "open_pr": f.get("open_pr") if str(f.get("open_pr") or "").isdigit() else "",
                 "review_verdict": f.get("review_verdict") if f.get("review_verdict") in ("refuse", "no-objection") else None}
        res = tr.finish(trace_in or "", trace_out, jt, results, status, attrs)
    except Exception as e:  # noqa: BLE001
        res = {"head": None, "complete": False, "reasons": [f"the trace could not be finished ({type(e).__name__})"]}
    text = record_text(res)
    for path, body in ((out_file, text), (env.get("GITHUB_STEP_SUMMARY"), "### Heal trace (ADR 0085)\n\n" + text)):
        if not path:
            continue
        try:
            with open(path, "a" if path != out_file else "w", encoding="utf-8") as fh:
                fh.write(body)
        except OSError:
            pass
    return res


def record_text(res: dict) -> str:
    """The trace line (defused: a reason may quote a job's problems file) and the hidden marker."""
    tr = tracemod()
    line = "- " + _factory_run().public(tr.trace_line(res), 900)
    marker = tr.trace_marker(res, "heal")
    return line + "\n" + (f"\n{marker}\n" if marker else "")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    rp = sub.add_parser("record")
    rp.add_argument("--trace-in", default="", help="the downloaded heal-trace-<job> artifacts")
    rp.add_argument("--trace-out", required=True, help="the merged trace and its files (published as heal-trace)")
    rp.add_argument("--out", required=True, help="the trace line and the marker, for the attempt comment")
    a = ap.parse_args(argv)
    res = record(a.trace_in, a.trace_out, a.out)
    print("heal trace: " + tracemod().trace_line(res))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:  # noqa: BLE001  (D8: never a failed step)
        print(f"heal trace: not recorded ({type(e).__name__})")
        sys.exit(0)
