# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Cost recording in the heal loop and the monthly dollar cap in autoheal.yml (ADR 0084 D9, build step F2b).
The parser, the cost line and the monthly sum are tested in tools/factory/tests/test_cost.py; this file tests
that heal.py, triage_run.py and autoheal.yml use them, and that heal.py works without them.

No test here starts a model."""
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import yaml

CI = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ROOT = os.path.abspath(os.path.join(CI, "..", ".."))
FACTORY = os.path.join(ROOT, "tools", "factory")
sys.path[:0] = [CI, os.path.join(CI, "heal"), os.path.join(CI, "cortex")]
import classify  # noqa: E402
import g0_wiring  # noqa: E402
import heal  # noqa: E402
import importlib.util  # noqa: E402

_SF_SPEC = importlib.util.spec_from_file_location("factory_streamfake", os.path.join(FACTORY, "tests", "streamfake.py"))
SF = importlib.util.module_from_spec(_SF_SPEC)
_SF_SPEC.loader.exec_module(SF)   # stand-in process + stream-json builders, shared with tools/factory/tests
import triage_run  # noqa: E402


def factory_modules():
    """tools/factory/{cost,run}.py, loaded the way heal.py and triage_run.py load them."""
    sys.path.insert(0, FACTORY)
    try:
        import cost
        import run
        return cost, run
    finally:
        sys.path.remove(FACTORY)


COST, FRUN = factory_modules()

RESULT = json.dumps({"type": "result", "subtype": "success", "result": "replaced the method call",
                     "total_cost_usd": 1.2345, "usage": {"input_tokens": 10, "output_tokens": 20}})


def autoheal():
    with open(os.path.join(ROOT, ".github", "workflows", "autoheal.yml")) as f:
        text = f.read()
    return text, yaml.safe_load(text)


def decision():
    return classify.classify_text("error[E0599]: no method\nerror: could not compile `x`", "g1")


# ---------------------------------------------------------------- heal.py: the agent call
class Invoke(unittest.TestCase):
    def invoke(self, agent, stdout, rc=0, stderr=""):
        """subprocess.run (a `cmd:` agent, or no stream reader) and the stream reader's process are both stand-ins."""
        seen = {}

        def fake_run(cmd, **kw):
            seen["cmd"] = cmd
            return subprocess.CompletedProcess(cmd, rc, stdout, stderr)
        with tempfile.TemporaryDirectory() as d:
            pf = os.path.join(d, "p.md")
            with open(pf, "w") as f:
                f.write("PROMPT")
            with patch.object(heal.subprocess, "run", fake_run), \
                    (SF.patch_stream(heal.STREAM, stdout if stdout.endswith("\n") else stdout + "\n", rc, stderr, seen)
                     if heal.STREAM is not None else contextlib.nullcontext()):
                return heal.invoke_agent(agent, d, pf, pf, 60), seen["cmd"]

    def test_heal_loaded_the_cost_module_from_the_trusted_tree(self):
        self.assertIsNotNone(heal.COST)
        self.assertEqual(os.path.dirname(os.path.abspath(heal.COST.__file__)), FACTORY)
        self.assertNotIn(FACTORY, sys.path[:1])          # the import left the path as it found it
        with open(os.path.join(CI, "heal", "heal.py")) as f:
            src = f.read()
        # loaded when the loop starts, before any agent can run: never imported after one has
        self.assertLess(src.index("COST = _cost_module()"), src.index("def invoke_agent"))
        self.assertLess(src.index('FACTORY_RUN = _factory_module("run")'), src.index("def invoke_agent"))
        self.assertNotIn("import", src.split("def invoke_agent", 1)[1].split("def main", 1)[0].replace("__import__", ""))

    def test_claude_is_asked_for_a_stream_and_the_reported_cost_is_read_from_its_result_line(self):
        (rc, log, spend), cmd = self.invoke("claude", SF.lines(SF.init(), SF.tool_use(1), SF.tool_result(1)) + RESULT,
                                            stderr="warn")
        self.assertEqual(cmd[:2], ["claude", "-p"])
        self.assertEqual(cmd[cmd.index("--output-format") + 1], "stream-json")
        self.assertIn("--verbose", cmd)
        self.assertEqual(cmd[cmd.index("--max-turns") + 1], str(heal.HEAL_MAX_TURNS))   # ADR 0085 D6
        self.assertEqual(cmd[cmd.index("--max-budget-usd") + 1], "5")       # the per-attempt cap is unchanged
        self.assertEqual(cmd[cmd.index("--permission-mode") + 1], "acceptEdits")
        self.assertEqual((rc, log), (0, "replaced the method callwarn"))     # the readable tail still works
        # subtype, the model the CLI named and whether the tool calls were traced: for model.result (ADR 0085 T3)
        self.assertEqual(spend, {"cost_usd": 1.2345, "usage": {"input_tokens": 10, "output_tokens": 20},
                                 "limit": None, "limit_reason": "", "tool_calls": 1, "turns": None,
                                 "subtype": "success", "model_reported": "test-model", "trace_ok": None})

    def test_output_that_is_not_the_expected_json_changes_nothing_but_the_cost(self):
        for stdout, rc in (("I fixed it", 0), ("Credit balance is too low", 1), ("{broken", 0), ("", 2),
                           (json.dumps({"result": "ok"}), 0), (json.dumps({"result": "ok", "total_cost_usd": "1"}), 0),
                           (json.dumps({"result": "ok", "total_cost_usd": -1}), 0)):
            (got_rc, log, spend), _ = self.invoke("claude", stdout, rc=rc, stderr="E")
            self.assertEqual(got_rc, rc)
            self.assertIsNone(spend["cost_usd"], stdout)
            self.assertIsNone(spend["limit"], stdout)
            self.assertIsNot(spend["cost_usd"], 0)
            self.assertTrue(log.endswith("E"))

    def test_a_command_agent_reports_no_cost(self):
        (rc, log, spend), cmd = self.invoke("cmd:true", RESULT)
        self.assertEqual(cmd, ["bash", "-c", "true"])
        self.assertEqual(spend, {"cost_usd": None, "usage": None})
        self.assertIn("total_cost_usd", log)             # text, not parsed

    def test_heal_works_as_before_when_the_cost_module_is_missing(self):
        with patch.object(heal, "COST", None):
            # the stream reader is still there: limits hold, and a cost is never read without cost.py
            (rc, log, spend), cmd = self.invoke("claude", RESULT, stderr="err")
            self.assertEqual(cmd[cmd.index("--output-format") + 1], "stream-json")
            self.assertEqual((rc, spend["cost_usd"], spend["usage"]), (0, None, None))
            with patch.object(heal, "STREAM", None):
                (rc, log, spend), cmd = self.invoke("claude", "plain answer", stderr="err")
                self.assertNotIn("--output-format", cmd)     # text output: the old command, with its turn limit
                self.assertEqual(cmd[cmd.index("--max-turns") + 1], str(heal.HEAL_MAX_TURNS))
                self.assertEqual((rc, log, spend), (0, "plain answererr", {"cost_usd": None, "usage": None}))
            with tempfile.TemporaryDirectory() as t, patch.dict(os.environ, {"GITHUB_OUTPUT": os.path.join(t, "o")}):
                heal.emit_cost([1.5])
                with open(os.path.join(t, "o")) as f:
                    self.assertEqual(f.read(), "cost=\n")
        # and the loader itself returns None rather than raising
        saved = sys.modules.pop("cost", None)
        clean = [p for p in sys.path if not os.path.abspath(p).endswith(os.path.join("tools", "factory"))]
        try:
            with patch.object(sys, "path", clean), tempfile.TemporaryDirectory() as empty, \
                    tempfile.TemporaryDirectory() as broken:
                with patch.object(heal, "ROOT", empty):
                    self.assertIsNone(heal._cost_module())
                os.makedirs(os.path.join(broken, "tools", "factory"))
                with open(os.path.join(broken, "tools", "factory", "cost.py"), "w") as f:
                    f.write("raise RuntimeError('broken')\n")
                with patch.object(heal, "ROOT", broken):
                    self.assertIsNone(heal._cost_module())
        finally:
            sys.modules.pop("cost", None)
            if saved is not None:
                sys.modules["cost"] = saved


# ---------------------------------------------------------------- heal.py: where the cost goes
class Records(unittest.TestCase):
    def test_job_output(self):
        def out(costs):
            with tempfile.TemporaryDirectory() as t, patch.dict(os.environ, {"GITHUB_OUTPUT": os.path.join(t, "o")}):
                heal.emit_cost(costs)
                if not os.path.exists(os.path.join(t, "o")):
                    return None
                with open(os.path.join(t, "o")) as f:
                    return f.read()
        self.assertEqual(out([1.23456]), "cost=1.2346\n")
        self.assertEqual(out([1.0, 0.5]), "cost=1.5000\n")
        self.assertEqual(out([0.0]), "cost=0.0000\n")          # a reported zero is a number
        # not reported is an empty value, never 0, and a partial total is not a total
        self.assertEqual(out([None]), "cost=\n")
        self.assertEqual(out([1.0, None]), "cost=\n")
        self.assertIsNone(out([]))                             # no agent ran: nothing is written
        for text in (out([1.23456]), out([0.0])):
            self.assertRegex(text, r"^cost=\d+(\.\d+)?\n$")

    def autofix(self, spend, rc=0, changed=True, said="agent log"):
        d, state = decision(), {}

        def fake_sh(cmd, cwd=None, env=None, timeout=None, check=False):
            j = " ".join(cmd)
            if "--cached --quiet" in j:
                return SimpleNamespace(returncode=1 if changed else 0, stdout="", stderr="")   # 1: there is a change
            if "format-patch" in j:
                return SimpleNamespace(returncode=0, stdout="THE PATCH", stderr="")
            if "autofix_guard.py" in j:
                return SimpleNamespace(returncode=0, stdout="  PASS", stderr="")
            return SimpleNamespace(returncode=0, stdout="a" * 40 + "\n", stderr="")

        out = tempfile.TemporaryDirectory()
        self.addCleanup(out.cleanup)
        gho = os.path.join(out.name, "gho")
        args = SimpleNamespace(agent="claude", max_attempts=1, agent_invoked=False, base="HEAD", wt_root=out.name,
                               agent_timeout=5, emit_patch=os.path.join(out.name, "patch"), push=False, pr_base="main")
        with patch.object(heal, "sh", fake_sh), patch.object(heal, "trusted_snapshot", return_value="s"), \
                patch.object(heal, "read_agent_file", side_effect=[None, "the notes"]), \
                patch.object(heal, "run_gates", return_value=(0, "", "green")), \
                patch.object(heal, "invoke_agent", return_value=(rc, said, spend)), \
                patch.dict(os.environ, {"GITHUB_OUTPUT": gho}):
            res = heal.autofix(d, "log", args, state, out.name)
        with open(gho) as f:
            outs = dict(ln.rstrip("\n").split("=", 1) for ln in f)
        meta = None
        if os.path.exists(os.path.join(args.emit_patch, "meta.json")):
            with open(os.path.join(args.emit_patch, "meta.json")) as f:
                meta = json.load(f)
        return res, outs, meta

    def test_no_change_keeps_what_the_agent_said_last(self):
        spend = {"cost_usd": 0.5, "usage": None}
        res, _, meta = self.autofix(spend, changed=False, said="x" * 3000 + "\nthe edit was refused:\n a protected file")
        self.assertEqual((res["status"], meta), ("no_change", None))
        self.assertTrue(res["detail"].startswith("agent made no change. Its last output: x"))
        self.assertTrue(res["detail"].endswith("the edit was refused: a protected file"))
        self.assertLessEqual(len(res["detail"]), heal.NO_CHANGE_SAID_MAX + 40)
        res, _, _ = self.autofix(spend, changed=False, said=" \n")
        self.assertEqual(res["detail"], "agent made no change")

    def test_a_reported_cost_reaches_the_result_and_meta_json(self):
        res, outs, meta = self.autofix({"cost_usd": 1.2345, "usage": {"output_tokens": 20}})
        self.assertEqual(res["status"], "proposed", res)
        self.assertEqual((res["cost_usd"], meta["cost_usd"], meta["usage"]), (1.2345, 1.2345, {"output_tokens": 20}))
        self.assertEqual((outs["invoked"], outs["cost"]), ("true", "1.2345"))
        self.assertEqual(meta["notes"], "the notes")                 # what was there before is still there

    def test_an_unreported_cost_is_null_never_zero(self):
        res, outs, meta = self.autofix({"cost_usd": None, "usage": None})
        self.assertEqual(res["status"], "proposed", res)
        self.assertIn("cost_usd", meta)
        self.assertIsNone(meta["cost_usd"])
        self.assertIsNone(res["cost_usd"])
        self.assertEqual(outs["cost"], "")

    def test_a_failed_agent_still_records_what_it_spent(self):
        res, outs, meta = self.autofix({"cost_usd": 5.01, "usage": None}, rc=1)    # e.g. it hit the spend cap
        self.assertEqual((res["status"], res["cost_usd"], outs["cost"], meta), ("agent_failed", 5.01, "5.0100", None))

    def events(self, results):
        """Run heal.main over one red gate with autofix() replaced, and return its lifecycle events."""
        d = decision()
        with tempfile.TemporaryDirectory() as t:
            gr = os.path.join(t, "gate-results.json")
            with open(gr, "w") as f:
                json.dump({"workflow": "ci", "run_id": 1, "ts": "2026-12-13T00:00:00+00:00", "gates": []}, f)
            with patch.object(heal.classify, "classify_results", return_value=[dict(d) for _ in results]), \
                    patch.object(heal, "autofix", side_effect=[dict(r) for r in results]), \
                    patch.object(sys, "argv", ["heal.py", "--results", gr, "--agent", "cmd:true", "--out", t]), \
                    patch.dict(os.environ), contextlib.redirect_stdout(io.StringIO()):
                os.environ.pop("GITHUB_OUTPUT", None)
                heal.main()
            with open(os.path.join(t, "cortex-events.jsonl")) as f:
                own = [json.loads(ln) for ln in f]
            with open(os.path.join(t, "report.json")) as f:
                report = json.load(f)
            with open(os.path.join(t, "report.md")) as f:
                self.report_md = f.read()
        return own, report

    def test_the_loop_stops_once_the_machinery_changed(self):
        def tampers(d, log, args, state, out):
            args.trusted_before = "before"
            return {"status": "stopped_at_limit", "detail": "turn limit"}
        d = decision()
        with tempfile.TemporaryDirectory() as t:
            gr = os.path.join(t, "gate-results.json")
            with open(gr, "w") as f:
                json.dump({"workflow": "ci", "run_id": 1, "ts": "2026-12-13T00:00:00+00:00", "gates": []}, f)
            with patch.object(heal.classify, "classify_results", return_value=[dict(d), dict(d)]), \
                    patch.object(heal, "autofix", side_effect=tampers) as fix, \
                    patch.object(heal, "trusted_snapshot", return_value="after"), \
                    patch.object(sys, "argv", ["heal.py", "--results", gr, "--agent", "cmd:true", "--out", t]), \
                    patch.dict(os.environ), contextlib.redirect_stdout(io.StringIO()):
                os.environ.pop("GITHUB_OUTPUT", None)
                self.assertEqual(heal.main(), 3)
            self.assertEqual(fix.call_count, 1)
            with open(os.path.join(t, "report.json")) as f:
                self.assertEqual([r["status"] for r in json.load(f)], ["tamper_detected"])

    def test_the_report_says_why_an_attempt_ended_without_a_proposal(self):
        self.events([
            {"status": "blocked_needs_human", "branch": "autofix/x-a1",
             "detail": "the fix is a lockfile override\nand this agent\thas no npm"},
            {"status": "proposed", "branch": "autofix/x-a2", "detail": "not a reason: it was proposed"},
            {"status": "stopped_at_limit", "detail": "w" * 5000}])
        md = self.report_md
        self.assertIn("**blocked_needs_human**", md)                       # the table is as it was
        self.assertIn(": blocked_needs_human\n\nthe fix is a lockfile override and this agent has no npm\n", md)
        self.assertNotIn("not a reason", md)                               # a proposal has its pull request
        self.assertIn("w" * heal.REPORT_WHY_MAX + "\n", md)                # cut, on one line
        self.assertNotIn("w" * (heal.REPORT_WHY_MAX + 1), md)

    def test_the_heal_lifecycle_event_carries_the_cost(self):
        own, report = self.events([
            {"status": "proposed", "branch": "autofix/x-a1", "cost_usd": 1.2345, "usage": {"output_tokens": 20}},
            {"status": "agent_failed", "branch": "autofix/x-a1", "cost_usd": None, "usage": None},
            {"status": "budget_exhausted"}])
        details = [json.loads(e["detail"]) for e in own]
        self.assertEqual([e["kind"] for e in own], ["heal"] * 3)
        self.assertEqual((details[0]["cost_usd"], details[0]["usage"]), (1.2345, {"output_tokens": 20}))
        # not reported, and "no agent ran", are null: never 0
        for d in details[1:]:
            self.assertIn("cost_usd", d)
            self.assertIsNone(d["cost_usd"])
        for d in details:
            self.assertIn("sig", d)
        self.assertEqual(report[0]["cost_usd"], 1.2345)

    def test_the_cost_survives_the_cut_of_a_long_detail(self):
        d = decision()
        d["ids"] = ["RUSTSEC-2026-%04d" % i for i in range(200)]      # far more than 500 characters
        with tempfile.TemporaryDirectory() as t:
            gr = os.path.join(t, "gate-results.json")
            with open(gr, "w") as f:
                json.dump({"gates": []}, f)
            with patch.object(heal.classify, "classify_results", return_value=[d]), \
                    patch.object(heal, "autofix", return_value={"status": "proposed", "cost_usd": 0.4312, "usage": None}), \
                    patch.object(sys, "argv", ["heal.py", "--results", gr, "--agent", "cmd:true", "--out", t]), \
                    patch.dict(os.environ), contextlib.redirect_stdout(io.StringIO()):
                os.environ.pop("GITHUB_OUTPUT", None)
                heal.main()
            with open(os.path.join(t, "cortex-events.jsonl")) as f:
                detail = json.loads(f.readline())["detail"]
        self.assertLessEqual(len(detail), 500)
        self.assertTrue(detail.startswith('{"cost_usd": 0.4312, '))


# ---------------------------------------------------------------- triage: the monthly dollar cap
def bot(body, created=None, login=None, kind="Bot"):
    return {"body": body, "created_at": created or FRUN.month_start().replace("01T00:00:00Z", "02T00:00:00Z"),
            "login": login or FRUN.BOT_LOGIN, "type": kind}


def heal_comment(usd):
    return bot("\n".join([triage_run.ATTEMPT_MARK, COST.cost_line(usd), "**Autofix attempt** (run 1)"]))


class FakeGh:
    def __init__(self, comments=(), fail=False, probes=()):
        self.comments, self.fail, self.calls, self.probes = list(comments), fail, [], list(probes)

    def __call__(self, *args, input_text=None):
        self.calls.append(args)
        if self.fail:
            raise RuntimeError("gh api: HTTP 502")
        if any(f"/actions/workflows/{FRUN.PROBE_WORKFLOW}/runs" in str(a) for a in args):   # the probe's runs (M6)
            return "\n".join(json.dumps(p) for p in self.probes)
        return "\n".join(json.dumps(c) for c in self.comments)


class TriageSpend(unittest.TestCase):
    def test_the_two_tools_agree_on_the_heal_marker_and_the_per_run_cap(self):
        self.assertEqual(FRUN.HEAL_MARK, triage_run.ATTEMPT_MARK)
        text, doc = autoheal()
        self.assertEqual(float(doc["jobs"]["agent"]["env"]["HEAL_MAX_BUDGET_USD"]), FRUN.HEAL_BUDGET_USD)
        with open(os.path.join(CI, "heal", "heal.py")) as f:
            self.assertIn('os.environ.get("HEAL_MAX_BUDGET_USD", "5")', f.read())

    def test_a_month_of_heal_attempts_is_capped(self):
        cap = triage_run.HEAL_MAX_RUNS_PER_MONTH
        self.assertEqual(cap, 40)
        facts = {}
        self.assertTrue(triage_run.spend_allows("o/r", FakeGh([heal_comment(0.1)] * (cap - 1)), env={}, facts=facts)[0])
        self.assertEqual((facts["runs_this_month"]["heal"], facts["heal_runs_cap"]), (cap - 1, cap))
        ok, why = triage_run.spend_allows("o/r", FakeGh([heal_comment(0.1)] * cap), env={})
        self.assertFalse(ok)
        self.assertIn(f"monthly heal run cap reached ({cap} of {cap}", why)
        five = FakeGh([heal_comment(0.1)] * 5)
        self.assertFalse(triage_run.spend_allows("o/r", five, env={"HEAL_MAX_RUNS_PER_MONTH": "5"})[0])
        self.assertFalse(triage_run.spend_allows("o/r", FakeGh(), env={"HEAL_MAX_RUNS_PER_MONTH": "0"})[0])
        for typo in ("", "many", "-1", "9999", "4.5"):               # a typo never raises or removes the cap
            self.assertEqual(triage_run.heal_runs_cap(typo), cap)

    def test_under_the_cap(self):
        ok, why = triage_run.spend_allows("o/r", FakeGh([heal_comment(2.5)] * 4), env={})
        self.assertEqual((ok, why), (True, ""))
        gh = FakeGh()
        self.assertTrue(triage_run.spend_allows("o/r", gh, env={})[0])
        self.assertIn("repos/o/r/issues/comments?since=", gh.calls[0][2])

    def test_at_the_cap_no_agent(self):
        ok, why = triage_run.spend_allows("o/r", FakeGh([heal_comment(150)] * 2), env={})
        self.assertFalse(ok)
        self.assertIn("monthly dollar cap reached: $300.00", why)
        self.assertIn("FACTORY_MAX_USD_PER_MONTH", why)
        ok, _ = triage_run.spend_allows("o/r", FakeGh([heal_comment(2.5)] * 4), env={"FACTORY_MAX_USD_PER_MONTH": "10"})
        self.assertFalse(ok)
        ok, _ = triage_run.spend_allows("o/r", FakeGh([heal_comment(2.5)] * 4), env={"FACTORY_MAX_USD_PER_MONTH": "bogus"})
        self.assertTrue(ok)       # not a number in (0, 5000]: the default cap, 300

    def test_unreported_runs_count_at_the_per_run_cap(self):
        # nothing reported; $12 at the heal cap of $6: the agent's $5 plus the independent review's $1 (ADR 0084 P1)
        cs = [heal_comment(None)] * 2
        self.assertFalse(triage_run.spend_allows("o/r", FakeGh(cs), env={"FACTORY_MAX_USD_PER_MONTH": "12"})[0])
        self.assertTrue(triage_run.spend_allows("o/r", FakeGh(cs), env={"FACTORY_MAX_USD_PER_MONTH": "12.01"})[0])
        env = {"FACTORY_MAX_USD_PER_MONTH": "11", "FACTORY_REVIEW_BUDGET_USD": "0.5"}   # the review's own cap counts
        self.assertFalse(triage_run.spend_allows("o/r", FakeGh(cs), env=env)[0])
        self.assertTrue(triage_run.spend_allows("o/r", FakeGh(cs), env=dict(env, FACTORY_MAX_USD_PER_MONTH="11.01"))[0])

    def test_old_attempt_markers_and_other_authors_add_nothing(self):
        old = [bot(triage_run.ATTEMPT_MARK + "\n**Autofix attempt** (run 1): agent=success")] * 90
        pasted = [dict(heal_comment(299), login="mallory", type="User")] * 3
        self.assertTrue(triage_run.spend_allows("o/r", FakeGh(old + pasted), env={})[0])

    def test_fail_closed_when_the_sum_cannot_be_read(self):
        ok, why = triage_run.spend_allows("o/r", FakeGh(fail=True), env={})
        self.assertFalse(ok)
        self.assertIn("could not be established", why)
        with patch.object(FRUN, "month_spend", side_effect=ValueError("boom")):
            self.assertFalse(triage_run.spend_allows("o/r", FakeGh(), env={})[0])
        self.assertIn("FAIL CLOSED", triage_run.spend_allows.__doc__)

    def main(self, comments=(), attempts_marks=0, event="push", fail_comments=False):
        run = {"name": "ci", "head_branch": "main", "event": event, "head_sha": "a" * 40, "run_attempt": 1,
               "html_url": "https://example.invalid/run", "repository": {"default_branch": "main"}}
        sig, calls = "test_failure-0123456789ab", []
        mark = {"body": triage_run.ATTEMPT_MARK, "author": {"login": "github-actions"}}

        def fake_gh(*args, input_text=None):
            calls.append(args)
            if args[:2] == ("api", "repos/o/r/actions/runs/1"):
                return json.dumps(run)
            if args[0] == "api" and "jobs" in args[2]:
                return json.dumps([{"id": 5, "name": "g1 · clippy ratchet + unit tests"}])
            if args[0] == "api" and "issues/comments" in args[2]:
                if fail_comments:
                    raise RuntimeError("HTTP 502")
                return "\n".join(json.dumps(c) for c in comments)
            if args[:2] == ("issue", "list"):
                return json.dumps([{"number": 10, "state": "OPEN", "title": f"[ci-autoheal] g1 test_failure ({sig})",
                                    "comments": [mark] * attempts_marks}])
            return ""

        d = {"category": "test_failure", "action": "autofix", "gate": "g1", "signature": sig, "ids": [],
             "evidence": ["test result: FAILED"], "hits": 1}
        with tempfile.TemporaryDirectory() as t, contextlib.redirect_stdout(io.StringIO()), \
                patch.object(triage_run, "gh", side_effect=fake_gh), \
                patch.object(triage_run, "fetch_job_log", return_value="x"), \
                patch.object(triage_run.classify, "classify_text", return_value=dict(d)), \
                patch.object(triage_run, "autofix_eligible", return_value=event == "push"), \
                patch.dict(os.environ, {"GITHUB_OUTPUT": os.path.join(t, "gho"), "FACTORY_MAX_USD_PER_MONTH": ""}), \
                patch.object(sys, "argv", ["triage_run.py", "--repo", "o/r", "--run-id", "1", "--logs-dir", t]):
            self.assertEqual(triage_run.main(), 0)
            with open(os.path.join(t, "gho")) as f:
                out = dict(ln.rstrip("\n").split("=", 1) for ln in f)
        return out, [c for c in calls if c[:2] == ("issue", "comment")]

    def test_triage_emits_spend_ok_and_says_why_on_the_issue_when_it_refuses(self):
        out, posted = self.main([heal_comment(2.5)])
        self.assertEqual((out["action"], out["spend_ok"]), ("autofix", "true"))
        self.assertEqual(len(posted), 1)                           # only the usual "Recurred." comment
        out, posted = self.main([heal_comment(150)] * 2)
        self.assertEqual((out["action"], out["spend_ok"], out["issue"]), ("autofix", "false", "10"))
        self.assertEqual(len(posted), 2)
        body = posted[1][posted[1].index("--body") + 1]
        self.assertIn("monthly dollar cap reached", body)
        self.assertIn("no attempt counted", body)
        # the refusal is not an attempt and not a run: no marker, no cost line
        for word in ("autofix-attempt", "factory-run", "factory-cost", "<!--"):
            self.assertNotIn(word, body)
        # unreadable: refused, and triage itself still completes and files the issue
        out, _ = self.main(fail_comments=True)
        self.assertEqual((out["spend_ok"], out["issue"]), ("false", "10"))

    def test_the_sum_is_read_only_when_an_agent_could_start(self):
        out, posted = self.main([heal_comment(400)], attempts_marks=2)     # the attempt budget is already spent
        self.assertEqual((out["attempts"], out["spend_ok"]), ("2", "not-checked"))
        self.assertEqual(len(posted), 1)
        out, _ = self.main([heal_comment(400)], event="pull_request")      # not a default-branch failure
        self.assertEqual(out["spend_ok"], "not-checked")


# ---------------------------------------------------------------- autoheal.yml, as text and as a script
class Workflow(unittest.TestCase):
    def setUp(self):
        self.text, self.doc = autoheal()
        self.jobs = self.doc["jobs"]

    def test_it_still_satisfies_the_g0_wiring_rules(self):
        self.assertEqual(g0_wiring.check_workflow("autoheal.yml", self.text), [])
        for ref in g0_wiring.script_refs(self.text):
            self.assertTrue(os.path.exists(os.path.join(ROOT, ref)), ref)

    def test_the_agent_starts_only_under_the_dollar_cap(self):
        self.assertEqual(self.jobs["triage"]["outputs"]["spend_ok"], "${{ steps.t.outputs.spend_ok }}")
        cond = self.jobs["agent"]["if"]
        self.assertIn("needs.triage.outputs.spend_ok == 'true'", cond)
        # nothing that was required before was dropped
        for kept in ("needs.triage.outputs.action == 'autofix'", "needs.triage.outputs.is_default_branch == 'true'",
                     "fromJSON(needs.triage.outputs.attempts) < 2"):
            self.assertIn(kept, cond)
        self.assertNotIn("||", cond)
        env = next(st for st in self.jobs["triage"]["steps"] if st.get("id") == "t")["env"]
        self.assertEqual(env["FACTORY_MAX_USD_PER_MONTH"], "${{ vars.FACTORY_MAX_USD_PER_MONTH }}")
        # triage holds no model key and no more permission than before
        self.assertEqual(self.jobs["triage"]["permissions"],
                         {"actions": "read", "contents": "read", "issues": "write",   # + phase 15 canary (read only)
                          "pull-requests": "read"})   # + ADR 0084 P1 (read only)
        self.assertNotIn("secrets.", json.dumps(self.jobs["triage"]))

    def test_the_cost_goes_from_the_agent_job_to_the_record_job(self):
        self.assertEqual(self.jobs["agent"]["outputs"]["cost"], "${{ steps.heal.outputs.cost }}")
        step = self.jobs["record"]["steps"][-1]
        self.assertEqual(step["env"]["R_COST"], "${{ needs.agent.outputs.cost }}")
        self.assertNotIn("outputs.cost", step["run"])            # through env: only, never pasted into the script
        # the agent's cost and the review's, each once as a job output and once in the record step's env:
        self.assertEqual(self.text.count("outputs.cost"), 4)
        self.assertEqual(step["env"]["R_REVIEW_COST"], "${{ needs.review.outputs.cost }}")
        # the agent job holds the model credentials (the API key, the optional gateway token) and no other secret
        self.assertEqual(set(re.findall(r"secrets\.(\w+)", json.dumps(self.jobs["agent"]))),
                         {"ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "FACTORY_GATEWAY_TOKEN"})
        self.assertEqual(self.jobs["agent"]["permissions"], {"contents": "read"})
        self.assertEqual(self.jobs["record"]["permissions"], {"issues": "write", "pull-requests": "write"})   # A3: comments on both

    def record(self, cost_raw, **env):
        """Run the record job's script with a stand-in `gh`, and return the comment it would post."""
        script = self.jobs["record"]["steps"][-1]["run"]
        self.assertNotIn("${{", script)                              # every value arrives through env:
        with tempfile.TemporaryDirectory() as t:
            os.makedirs(os.path.join(t, "bin"))
            gh = os.path.join(t, "bin", "gh")
            with open(gh, "w") as f:
                f.write('#!/bin/bash\nwhile [ $# -gt 0 ]; do if [ "$1" = "--body-file" ]; then cp "$2" "$POSTED"; fi; shift; done\n')
            os.chmod(gh, 0o755)
            e = {"PATH": os.path.join(t, "bin") + os.pathsep + os.environ["PATH"], "RUNNER_TEMP": t,
                 "GITHUB_RUN_ID": "77", "GITHUB_REPOSITORY": "o/r", "ISSUE": "10",
                 "POSTED": os.path.join(t, "posted.md"), "R_AGENT": "success", "R_PROPOSED": "true",
                 "R_REGATE": "success", "R_PROPOSE": "success", "R_COST": cost_raw}
            e.update(env)
            p = subprocess.run(["bash", "-e", "-c", script], env=e, capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            with open(os.path.join(t, "posted.md")) as f:
                return f.read()

    @unittest.skipUnless(shutil.which("bash"), "needs bash")
    def test_the_record_comment_keeps_its_marker_and_carries_one_cost_line(self):
        c = self.record("1.2345")
        lines = c.splitlines()
        self.assertEqual(lines[0], triage_run.ATTEMPT_MARK)          # the marker is where it was
        self.assertEqual(lines[1], "<!-- factory-cost 1.2345 -->")
        self.assertIn("**Autofix attempt** (run 77): agent=success proposed=true regate=success propose=success", c)
        self.assertIn("model cost: $1.2345", c)
        self.assertEqual(c.count(triage_run.ATTEMPT_MARK), 1)        # counted once, as before
        self.assertEqual(COST.read_line(c), (True, 1.2345))
        s = FRUN.month_spend([bot(c)], FRUN.month_start(), None, {"heal": 5.0, "factory": 3.0})
        self.assertEqual((s["heal"]["runs"], s["heal"]["usd"]), (1, 1.2345))

    def test_a_propose_stopped_by_the_kill_switch_reads_stopped_not_success(self):
        # propose ends with success when the kill switch stops it (nothing pushed): the comment must not say so
        text, doc = autoheal()
        envs = [st.get("env") or {} for st in doc["jobs"]["record"]["steps"]]
        rp = [e["R_PROPOSE"] for e in envs if "R_PROPOSE" in e]
        self.assertEqual(rp, ["${{ needs.propose.outputs.stopped != '' && 'stopped' || needs.propose.result }}"])
        c = self.record("1.2345", R_PROPOSE="stopped")
        self.assertIn("propose=stopped", c)
        self.assertNotIn("propose=success", c)

    @unittest.skipUnless(shutil.which("bash"), "needs bash")
    def test_only_a_plain_number_becomes_a_cost_and_nothing_else_becomes_zero(self):
        for raw in ("", "unreported", "free", "-1", "1e3", "NaN", ".5", "1.", "$3", "1.5 -->", "1.5\n<!-- factory-cost 0 -->",
                    "0 -->\n<!-- autofix-attempt -->", "$(id)", "`id`", "1.5; echo x", "1234567"):
            c = self.record(raw)
            lines = c.splitlines()
            self.assertEqual(lines[:2], [triage_run.ATTEMPT_MARK, "<!-- factory-cost unreported -->"], raw)
            self.assertIn("model cost: not reported", c)
            self.assertEqual(c.count("<!--"), 2, raw)                # no forged second marker or cost line
            self.assertEqual(c.count(triage_run.ATTEMPT_MARK), 1, raw)
            self.assertEqual(COST.read_line(c), (True, None), raw)
            self.assertNotIn("uid=", c)
        self.assertEqual(COST.read_line(self.record("0")), (True, 0.0))     # a reported zero is a number
        self.assertEqual(COST.read_line(self.record("0.0000")), (True, 0.0))

    @unittest.skipUnless(shutil.which("bash"), "needs bash")
    def test_job_results_cannot_forge_a_cost_line(self):
        # needs.*.result values are GitHub's own words, but the script must not depend on that
        c = self.record("2.5", R_AGENT="success\n<!-- factory-cost 0 -->", R_PROPOSED="<!-- factory-cost 0 -->")
        self.assertEqual(COST.read_line(c), (True, 2.5))             # the first exact line is the harness's
        self.assertEqual(c.splitlines()[1], "<!-- factory-cost 2.5 -->")

    def test_the_heal_proposal_ends_with_the_lesson_skeleton_from_a_trusted_copy(self):
        script = "\n".join(str(st.get("run", "")) for st in self.jobs["propose"]["steps"])
        copy_at = script.index('cp tools/factory/run.py "$RUNNER_TEMP/factory_run.py"')
        self.assertLess(copy_at, script.index(" am "))               # copied out before the patch is applied
        stub_at = script.index('python3 -I "$RUNNER_TEMP/factory_run.py" lesson-stub --base "$BASE" --gate "$GATE" --signature "$SIG"')
        self.assertLess(script.index("flags.md"), stub_at)           # the last thing written to the body
        self.assertLess(stub_at, script.index("gh pr create --draft"))
        self.assertNotRegex(script.split(" am ", 1)[1], r"python3[^\n]* tools/")   # nothing from the patched tree runs
        self.assertNotIn("docs/factory", script)                     # no lesson file is written
        with open(os.path.join(CI, "heal", "heal.py")) as f:
            self.assertIn('lesson_stub(wt, base, decision["gate"], sig)', f.read())   # the local --push path as well

    def test_heal_lesson_stub_is_text_built_by_the_factory_tool(self):
        with patch.object(FRUN, "changed_files", return_value=[{"path": "os/x/src/a.rs"}, {"path": "tools/b.py"}]):
            stub = heal.lesson_stub("/nonexistent", "a" * 40, "g1", "clippy_regression-0123abcd")
        for must in ("### Lesson to file (reviewer)", "    status: candidate", "      - os/x/src/a.rs", "    gate: g1",
                     "    signature: clippy_regression-0123abcd", "      - PR #NNNN (this pull request)"):
            self.assertIn(must, stub)
        with patch.object(FRUN, "changed_files", side_effect=RuntimeError("no git")):
            self.assertEqual(heal.lesson_stub("/nonexistent", "a" * 40, "g1", "s"), "")    # an aid, never a failure


if __name__ == "__main__":
    unittest.main()
