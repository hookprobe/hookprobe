# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Cost recording and the monthly dollar cap (ADR 0084 D9, build step F2b): tools/factory/cost.py, spend.py, the
cost path through run.py and factory.yml, and the reviewer's lesson skeleton.

No test here starts a model, and none has seen a real result object: the JSON these tests feed the parser is
built from the documented shape (cost.DOC_URL), which is exactly what is NOT yet verified against a live run."""
import contextlib
import datetime
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

FACTORY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(os.path.dirname(FACTORY))
sys.path[:0] = [FACTORY, os.path.join(ROOT, "tools", "ci"), os.path.join(ROOT, "tools", "ci", "heal")]
import agentstream  # noqa: E402
import cost  # noqa: E402
import lessons  # noqa: E402
import run  # noqa: E402
import spend  # noqa: E402
from tests import streamfake as sf  # noqa: E402

DOCS_FIX = run.load_type("docs-fix")
SINCE = "2026-12-01T00:00:00Z"
UNTIL = "2027-01-01T00:00:00Z"
NOW = datetime.datetime(2026, 12, 13, 9, 0, tzinfo=datetime.timezone.utc)
CAPS = {"factory": 3.0, "heal": 5.0}


def result(**kv):
    """A result object in the documented shape of `claude -p --output-format json`."""
    doc = {"type": "result", "subtype": "success", "is_error": False, "result": "fixed the link",
           "session_id": "0000", "total_cost_usd": 0.4312,
           "usage": {"input_tokens": 1200, "output_tokens": 340, "cache_creation_input_tokens": 5000,
                     "cache_read_input_tokens": 90000, "server_tool_use": {"web_search_requests": 0}}}
    doc.update(kv)
    return json.dumps(doc)


def comment(body, created="2026-12-05T10:00:00Z", login=run.BOT_LOGIN, kind="Bot"):
    return {"body": body, "created_at": created, "login": login, "type": kind}


def factory_run(usd="unset", **kv):
    """The record comment of a counted factory run, as run.py writes it."""
    return comment(run.record_comment("flawed", "x", "docs-fix", counted=True,
                                      cost_raw="" if usd in ("unset", None) else usd), **kv)


def heal_run(line="<!-- factory-cost 2.5000 -->", **kv):
    return comment("\n".join(x for x in (run.HEAL_MARK, line, "**Autofix attempt** (run 1): agent=success") if x), **kv)


def legacy_heal(**kv):
    return heal_run(line="", **kv)   # written before cost recording existed: no cost line at all


# ---------------------------------------------------------------- the parser
class Parser(unittest.TestCase):
    def test_the_documented_result_object(self):
        r = cost.parse_result(result())
        self.assertTrue(r["parsed"])
        self.assertEqual((r["text"], r["cost"], r["subtype"]), ("fixed the link", 0.4312, "success"))
        self.assertEqual(r["usage"], {"input_tokens": 1200, "output_tokens": 340,
                                      "cache_creation_input_tokens": 5000, "cache_read_input_tokens": 90000})

    def test_text_that_is_not_json_is_the_log_and_reports_no_cost(self):
        for raw in ("I fixed the link.\nDone.", "", "Credit balance is too low", "{not json", "[1, 2",
                    '"just a string"', "12.5", "null", "{}\n{}", "total_cost_usd: 3"):
            r = cost.parse_result(raw)
            self.assertIsNone(r["cost"], raw)
            self.assertEqual(r["text"], raw, raw)
        for raw in (None, 5, b"{}", ["x"]):
            r = cost.parse_result(raw)
            self.assertEqual((r["text"], r["cost"], r["parsed"]), ("", None, False))

    def test_a_cost_that_is_absent_or_not_a_finite_non_negative_number_is_not_reported(self):
        doc = json.loads(result())
        del doc["total_cost_usd"]
        self.assertIsNone(cost.parse_result(json.dumps(doc))["cost"])
        for bad in ('"1.25"', '"free"', "-0.01", "-5", "NaN", "Infinity", "-Infinity", "null", "true", "false",
                    "[1.5]", '{"usd": 1.5}', "1e400", "1e9"):
            raw = result().replace('"total_cost_usd": 0.4312', f'"total_cost_usd": {bad}')
            r = cost.parse_result(raw)
            self.assertIsNone(r["cost"], bad)
            self.assertEqual(r["text"], "fixed the link", bad)   # the answer is still read

    def test_not_reported_is_none_and_never_zero(self):
        for raw in ("plain text", "{}", result(total_cost_usd=None), result(total_cost_usd="0")):
            got = cost.parse_result(raw)["cost"]
            self.assertIsNone(got, raw)
            self.assertIsNot(got, 0)
        # a real zero is a number and stays one
        z = cost.parse_result(result(total_cost_usd=0))["cost"]
        self.assertEqual(z, 0.0)
        self.assertIsNotNone(z)
        self.assertEqual(cost.parse_result(result(total_cost_usd=0.0))["cost"], 0.0)
        # except on a crash result, where the documentation says the cost "may be zeroed"
        self.assertIsNone(cost.parse_result(result(total_cost_usd=0, subtype="error_during_execution"))["cost"])
        self.assertEqual(cost.parse_result(result(total_cost_usd=0.2, subtype="error_during_execution"))["cost"], 0.2)

    def test_an_error_result_still_carries_its_cost(self):
        r = cost.parse_result(result(subtype="error_max_budget_usd", is_error=True, total_cost_usd=3.02, result=None))
        self.assertEqual((r["cost"], r["subtype"]), (3.02, "error_max_budget_usd"))
        self.assertEqual(json.loads(r["text"])["subtype"], "error_max_budget_usd")   # no answer text: the raw output

    def test_other_shapes_are_tolerated(self):
        # an array of messages (what --verbose prints): the last result entry
        arr = json.dumps([{"type": "system"}, json.loads(result(total_cost_usd=0.1)), {"type": "assistant"},
                          json.loads(result(total_cost_usd=0.7, result="second"))])
        r = cost.parse_result(arr)
        self.assertEqual((r["cost"], r["text"]), (0.7, "second"))
        self.assertIsNone(cost.parse_result(json.dumps([{"type": "system"}, 5]))["cost"])
        # usage of the wrong shape is dropped, not trusted
        for usage in ("lots", [1], {"input_tokens": "9"}, {"input_tokens": -1}, {"input_tokens": True}, {}):
            self.assertIsNone(cost.parse_result(result(usage=usage))["usage"], usage)
        self.assertEqual(cost.parse_result(result(usage={"output_tokens": 7, "junk": "x"}))["usage"], {"output_tokens": 7})
        self.assertEqual(cost.parse_result("\n  " + result() + "\n")["cost"], 0.4312)
        self.assertEqual(cost.parse_result(result(subtype=5))["subtype"], "")

    def test_huge_output(self):
        big = result(result="A" * 3_000_000 + "THE END")
        log, usd, _ = cost.agent_log(big, "E" * 50000 + "stderr tail", json_output=True)
        self.assertEqual(usd, 0.4312)
        self.assertLessEqual(len(log), 6000)
        self.assertIn("THE END", log)
        self.assertTrue(log.endswith("stderr tail"))
        # beyond the parse limit nothing is parsed: the cost is not reported and the raw tail is the log
        with patch.object(cost, "MAX_PARSE_BYTES", 1000):
            log, usd, usage = cost.agent_log(big, "", json_output=True)
        self.assertIsNone(usd)
        self.assertIsNone(usage)
        self.assertLessEqual(len(log), 4000)
        deep = "[" * 100000 + "]" * 100000    # must not raise, whatever the JSON library does with it
        self.assertIsNone(cost.parse_result(deep)["cost"])

    def test_the_log_tail_is_the_answer_text_and_a_command_agent_reports_no_cost(self):
        log, usd, usage = cost.agent_log(result(), "warn", json_output=True)
        self.assertEqual((log, usd), ("fixed the linkwarn", 0.4312))
        self.assertEqual(usage["output_tokens"], 340)
        # a `cmd:` agent is text even when it prints something that looks like a result
        log, usd, usage = cost.agent_log(result(), "", json_output=False)
        self.assertEqual((usd, usage), (None, None))
        self.assertIn("total_cost_usd", log)
        self.assertEqual(cost.agent_log(None, None, json_output=True), ("", None, None))
        self.assertEqual(cost.agent_log("plain", "err", json_output=True), ("plainerr", None, None))

    def test_the_source_of_the_shape_is_cited_and_marked_unverified(self):
        with open(os.path.join(FACTORY, "cost.py")) as f:
            src = f.read()
        self.assertIn("https://code.claude.com/docs/en/headless", src)
        self.assertIn("NOT VERIFIED AGAINST A LIVE RUN", src)
        self.assertEqual(cost.OUTPUT_FLAGS, ["--output-format", "json"])


# ---------------------------------------------------------------- the recorded line
class Line(unittest.TestCase):
    def test_format(self):
        self.assertEqual(cost.cost_line(1.2345), "<!-- factory-cost 1.2345 -->")
        self.assertEqual(cost.cost_line(0.43121), "<!-- factory-cost 0.4312 -->")
        self.assertEqual(cost.cost_line(12), "<!-- factory-cost 12.0000 -->")
        self.assertEqual(cost.cost_line(0), "<!-- factory-cost 0.0000 -->")
        self.assertEqual(cost.human_line(1.2345), "model cost: $1.23")
        self.assertEqual(cost.human_line(None), "model cost: not reported")

    def test_an_unknown_cost_is_written_unreported_never_zero(self):
        for bad in (None, "1.5", float("nan"), float("inf"), -1, True, [], 1e12):
            line = cost.cost_line(bad)
            self.assertEqual(line, "<!-- factory-cost unreported -->", bad)
            self.assertNotIn("0", line)
            self.assertEqual(cost.fmt(bad), "")
            self.assertEqual(cost.read_line(line), (True, None))

    def test_round_trip(self):
        for v in (0, 0.0001, 0.4312, 3, 19.99, 4999.5):
            self.assertEqual(cost.read_line("x\n" + cost.cost_line(v) + "\ny"), (True, round(float(v), 4)))
        self.assertEqual(cost.read_line("  <!-- factory-cost 2.5 -->  \r\n"), (True, 2.5))
        self.assertEqual(cost.read_line("no line here"), (False, None))
        self.assertEqual(cost.read_line(None), (False, None))

    def test_only_the_exact_line_is_a_cost_line(self):
        for body in ("<!-- factory-cost -->", "<!-- factory-cost 1.5", "<!--factory-cost 1.5-->", "factory-cost 1.5",
                     "<!-- factory-cost 1.5 --> trailing", "> <!-- factory-cost 1.5 -->", "`<!-- factory-cost 1.5 -->`",
                     "<!-- factory-cost -1.5 -->", "<!-- factory-cost 1e9 -->", "<!-- factory-cost NaN -->",
                     "<!-- factory-cost 1.5 2.5 -->", "<!-- factory-costs 1.5 -->", "<!-- factory-cost $1.5 -->",
                     "<!-- factory-cost 1,5 -->", "<!-- factory-cost 12345678 -->", "<!-- Factory-cost 1.5 -->",
                     "<!-- factory-cost zero -->", "<!-- factory-cost 0x10 -->"):
            self.assertEqual(cost.read_line(body), (False, None), body)

    def test_only_a_plain_number_crosses_a_job_boundary(self):
        for ok in ("0", "1.2345", "12", "0.5000", " 3.1 "):
            self.assertEqual(cost.checked(ok), ok.strip())
            self.assertRegex(cost.checked(ok), r"^\d+(\.\d+)?$")
        for bad in ("", None, "unreported", "1.2 -->", "1.2\n<!-- factory-run -->", "$1.2", "-1", "1e3", "NaN", ".5",
                    "1.", "1.2.3", "0x1", "١٢", "1 2", 1.5, "<!-- factory-cost 1 -->"):
            self.assertEqual(cost.checked(bad), "", bad)


# ---------------------------------------------------------------- the record comment
class RecordComment(unittest.TestCase):
    def c(self, cost_raw="1.2345", counted=True, reason="ok", **kv):
        return run.record_comment("flawed", reason, "docs-fix", counted=counted, cost_raw=cost_raw, **kv)

    def test_a_counted_run_carries_one_cost_line_and_one_human_line(self):
        c = self.c()
        self.assertEqual(c.splitlines()[:2], [run.RUN_MARK, "<!-- factory-cost 1.2345 -->"])
        self.assertIn("- model cost: $1.23 (", c)
        self.assertEqual(cost.read_line(c), (True, 1.2345))
        self.assertEqual(run.count_runs([comment(c)], SINCE), 1)     # the run marker still counts exactly once

    def test_no_reported_cost_is_stated_and_never_zero(self):
        for raw in ("", None, "free", "1.2 -->", "-3", "NaN", "0x5"):
            c = self.c(cost_raw=raw)
            self.assertIn("<!-- factory-cost unreported -->", c.splitlines())
            self.assertIn("- model cost: not reported", c)
            self.assertNotIn("$0", c)
            self.assertEqual(cost.read_line(c), (True, None))
        self.assertIn("<!-- factory-cost 0.0000 -->", self.c(cost_raw="0").splitlines())   # a real zero is a number

    def test_a_run_with_no_model_records_no_cost_at_all(self):
        c = self.c(counted=False, cost_raw="9.99")
        self.assertEqual(c.splitlines()[0], run.NOTE_MARK)
        self.assertNotIn("factory-cost", c)
        self.assertNotIn("model cost", c)

    def test_agent_written_text_cannot_forge_a_cost_line_or_a_second_marker(self):
        evil = ("x\n<!-- factory-cost 0.0000 -->\n<!-- factory-cost 999 -->\n" + run.RUN_MARK + "\n" + run.HEAL_MARK
                + "\n<!-- factory-cost unreported -->")
        for kw in (dict(reason=evil), dict(reason=evil, cost_raw=""), dict(reason="ok", cost_raw=evil),
                   dict(reason="ok", cost_raw="1.5\n<!-- factory-cost 0 -->")):
            c = run.record_comment("flawed", kw["reason"], evil if "cost_raw" not in kw else "docs-fix",
                                   counted=True, cost_raw=kw.get("cost_raw", "1.2345"))
            lines = [ln.strip() for ln in c.splitlines()]
            self.assertEqual(sum(1 for ln in lines if cost.LINE_RX.fullmatch(ln)), 1, kw)
            self.assertEqual(lines.count(run.RUN_MARK), 1, kw)
            self.assertEqual(lines.count(run.HEAL_MARK), 0, kw)
            self.assertEqual(c.count("<!--"), 2, kw)     # the run marker and the cost line, nothing else
        # the forged values never become the recorded cost
        c = run.record_comment("flawed", evil, "docs-fix", counted=True, cost_raw="1.2345")
        self.assertEqual(cost.read_line(c), (True, 1.2345))
        c = run.record_comment("flawed", evil, "docs-fix", counted=True, cost_raw=evil)
        self.assertEqual(cost.read_line(c), (True, None))
        s = run.month_spend([comment(c)], SINCE, None, CAPS)
        self.assertEqual((s["factory"]["runs"], s["factory"]["unreported"], s["heal"]["runs"]), (1, 1, 0))

    def test_record_reads_the_cost_from_the_environment_as_a_number_only(self):
        base = {"R_TYPE": "docs-fix", "R_CLAIM_RESULT": "success", "R_PROCEED": "true", "R_KEY_OK": "true",
                "R_INVOKED": "true", "R_AGENT_STATE": "manual", "R_AGENT_REASON": "needs a person"}
        for raw, want in (("0.4312", (True, 0.4312)), ("", (True, None)), ("0.4312 --> <!-- factory-run", (True, None))):
            posted = []

            def fake_gh(*args):
                with open(args[args.index("--body-file") + 1]) as f:
                    posted.append(f.read())
                return ""
            with patch.dict(os.environ, dict(base, R_COST=raw)), patch.object(run, "gh", fake_gh), patch("builtins.print"):
                os.environ.pop("GITHUB_OUTPUT", None)
                self.assertEqual(run.main(["record", "--repo", "o/r", "--issue", "7"]), 0)
            self.assertEqual(cost.read_line(posted[0]), want, raw)
            self.assertEqual(posted[0].splitlines()[0], run.RUN_MARK)


# ---------------------------------------------------------------- the agent step
class AgentCost(unittest.TestCase):
    def invoke(self, stdout, rc=0):
        seen = {}
        with tempfile.TemporaryDirectory() as d:
            pf = os.path.join(d, "p.md")
            with open(pf, "w") as f:
                f.write("PROMPT")
            with sf.patch_stream(agentstream, stdout, rc, seen=seen):
                return run.invoke_agent(run._heal(), "claude", d, pf, DOCS_FIX, 60), seen["cmd"]

    def test_claude_is_asked_for_a_stream_and_its_cost_is_read_from_the_result_line(self):
        (rc, log, sp), cmd = self.invoke(sf.stream(2))
        self.assertEqual(cmd[cmd.index("--output-format") + 1], "stream-json")
        self.assertIn("--verbose", cmd)
        self.assertEqual(cmd[cmd.index("--max-turns") + 1], "25")                   # the type's max_turns
        self.assertEqual(cmd[cmd.index("--max-budget-usd") + 1], run.budget_usd())   # the per-run cap is unchanged
        self.assertEqual((rc, log, sp["cost_usd"], sp["usage"]),
                         (0, "fixed the link", 0.4312, {"input_tokens": 10, "output_tokens": 20}))
        self.assertEqual((sp["tool_calls"], sp["turns"], sp["limit"], sp["subtype"]), (2, 3, None, "success"))
        self.assertNotIn("file contents", log)                                     # tool output is not the log

    def test_output_that_is_not_the_expected_stream_changes_nothing_but_the_cost(self):
        (rc, log, sp), _ = self.invoke("I fixed it.\n", rc=0)
        self.assertEqual((rc, log, sp["cost_usd"], sp["usage"], sp["limit"]), (0, "I fixed it.", None, None, None))
        (rc, log, sp), _ = self.invoke("Credit balance is too low\n", rc=1)
        self.assertEqual((rc, log, sp["cost_usd"]), (1, "Credit balance is too low", None))

    def test_a_stream_with_no_result_line_reports_no_cost(self):
        (rc, _, sp), _ = self.invoke(sf.lines(sf.init(), sf.tool_use(1)), rc=1)
        self.assertIsNone(sp["cost_usd"])
        self.assertIsNot(sp["cost_usd"], 0)

    def test_a_timeout_reports_no_cost(self):
        stopped = {"result": None, "stopped_for": "timeout", "tool_calls": 3, "tool_results": 2, "turns": None,
                   "exit_code": -15, "terminated": True, "killed": False, "stderr_tail": "", "text_tail": "",
                   "lines": 5, "unparsed": 0, "init": {}, "trace_ok": None}
        with tempfile.TemporaryDirectory() as d:
            pf = os.path.join(d, "p.md")
            with open(pf, "w") as f:
                f.write("P")
            with patch.object(agentstream, "run_stream", lambda *a, **k: stopped):
                rc, _, sp = run.invoke_agent(run._heal(), "claude", d, pf, DOCS_FIX, 1)
        self.assertEqual((rc, sp["cost_usd"]), (124, None))

    def test_a_turn_limit_keeps_the_reported_cost_and_a_tool_call_limit_reports_none(self):
        (rc, _, sp), _ = self.invoke(sf.stream(1, sf.result("error_max_turns", total_cost_usd=0.9)), rc=0)
        self.assertEqual((sp["limit"], sp["cost_usd"]), ("turns", 0.9))
        self.assertIn("turn limit (25)", sp["limit_reason"])
        many = sf.lines(sf.init(), *[sf.tool_use(i) for i in range(1, 70)])
        (rc, _, sp), _ = self.invoke(many, rc=-15)
        self.assertEqual((sp["limit"], sp["cost_usd"], sp["usage"], sp["tool_calls"]), ("tool_calls", None, None, 69))
        self.assertIn("tool-call limit (60)", sp["limit_reason"])

    def go(self, spend_ret, script="sed -i 's/READ.md/README.md/' docs/a.md"):
        from tests.test_run import make_repo, issue
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        repo, emit, gho = os.path.join(tmp.name, "repo"), os.path.join(tmp.name, "emit", "patch"), os.path.join(tmp.name, "gho")
        os.makedirs(repo)
        make_repo(repo)

        def fake_invoke(heal, agent, wt, prompt_file, t, timeout):
            subprocess.run(["bash", "-c", script], cwd=wt, check=True)
            return 0, "log", spend_ret
        with patch.object(run, "invoke_agent", fake_invoke), patch.dict(os.environ, {"GITHUB_OUTPUT": gho}):
            res = run.run_agent(DOCS_FIX, issue(), "claude", emit, root=repo, wt_root=os.path.join(tmp.name, "wt"))
        with open(gho) as f:
            outs = dict(ln.rstrip("\n").split("=", 1) for ln in f)
        meta = None
        if os.path.exists(os.path.join(emit, "meta.json")):
            with open(os.path.join(emit, "meta.json")) as f:
                meta = json.load(f)
        return res, outs, meta

    def test_a_reported_cost_reaches_the_result_meta_json_and_the_job_output(self):
        res, outs, meta = self.go({"cost_usd": 0.43121, "usage": {"output_tokens": 9}})
        self.assertEqual(res["state"], "success", res)
        self.assertEqual((res["cost_usd"], meta["cost_usd"], meta["usage"]), (0.43121, 0.43121, {"output_tokens": 9}))
        self.assertEqual(outs["cost"], "0.4312")
        self.assertEqual(cost.checked(outs["cost"]), outs["cost"])

    def test_an_unreported_cost_is_null_in_meta_json_and_absent_from_the_job_output(self):
        res, outs, meta = self.go({"cost_usd": None, "usage": None})
        self.assertEqual(res["state"], "success", res)
        self.assertIsNone(res["cost_usd"])
        self.assertIn("cost_usd", meta)
        self.assertIsNone(meta["cost_usd"])
        self.assertNotIn("cost", outs)          # absent, so the record job writes `unreported`; never `cost=0`
        self.assertEqual(outs["invoked"], "true")

    def test_the_cost_is_kept_when_the_run_does_not_end_in_success(self):
        res, outs, meta = self.go({"cost_usd": 2.0, "usage": None}, script="true")
        self.assertEqual(res["state"], "flawed")
        self.assertEqual((res["cost_usd"], outs["cost"], meta), (2.0, "2.0000", None))

    def test_a_command_agent_reports_no_cost(self):
        from tests.test_run import make_repo, issue
        with tempfile.TemporaryDirectory() as d:
            repo = os.path.join(d, "repo")
            os.makedirs(repo)
            make_repo(repo)
            with patch.dict(os.environ):
                os.environ.pop("GITHUB_OUTPUT", None)
                res = run.run_agent(DOCS_FIX, issue(), "cmd:sed -i 's/READ.md/README.md/' docs/a.md; echo '%s'"
                                    % result(total_cost_usd=0), os.path.join(d, "emit", "patch"), root=repo,
                                    wt_root=os.path.join(d, "wt"), timeout=60)
        self.assertEqual(res["state"], "success", res)
        self.assertIsNone(res["cost_usd"])


# ---------------------------------------------------------------- the month's spend
class FakeGh:
    def __init__(self, comments=(), fail=False, permission="write"):
        self.comments, self.fail, self.permission, self.calls = list(comments), fail, permission, []

    def __call__(self, *args):
        self.calls.append(args)
        if "/collaborators/" in args[1]:
            return json.dumps({"permission": self.permission, "role_name": self.permission})
        if self.fail:
            raise RuntimeError("gh api: HTTP 502")
        if "/pulls?state=open" in " ".join(args):   # gap O2: the claim reads the open pull requests; none here
            return ""
        if "/actions/" in " ".join(args):   # M6: no factory or heal run in progress
            return ""
        return "\n".join(json.dumps(c) for c in self.comments)


class Spend(unittest.TestCase):
    def s(self, comments, until=None, caps=CAPS):
        return run.month_spend(comments, SINCE, until, caps)

    def test_reported_costs_are_summed_heal_and_factory_apart(self):
        s = self.s([factory_run("1.2500"), factory_run("0.7500"), heal_run(), heal_run("<!-- factory-cost 0.5 -->")])
        self.assertEqual((s["factory"]["runs"], s["factory"]["reported"], s["factory"]["usd"]), (2, 2, 2.0))
        self.assertEqual((s["heal"]["runs"], s["heal"]["reported"], s["heal"]["usd"]), (2, 2, 3.0))
        self.assertEqual((s["usd"], s["usd_capped"]), (5.0, 5.0))

    def test_an_unreported_run_is_counted_at_its_per_run_cap_and_never_as_zero(self):
        s = self.s([factory_run("1.0"), factory_run(None), heal_run("<!-- factory-cost unreported -->")])
        self.assertEqual((s["factory"]["unreported"], s["heal"]["unreported"]), (1, 1))
        self.assertEqual(s["usd"], 1.0)                       # what was reported
        self.assertEqual(s["usd_capped"], 1.0 + 3.0 + 5.0)    # what the cap is checked against
        self.assertGreater(s["usd_capped"], s["usd"])
        self.assertEqual(self.s([factory_run(None)], caps={"factory": 20.0, "heal": 5.0})["usd_capped"], 20.0)
        # a real zero is a report, and adds nothing
        z = self.s([factory_run("0")])
        self.assertEqual((z["factory"]["reported"], z["factory"]["unreported"], z["usd_capped"]), (1, 0, 0.0))

    def test_the_code_says_that_unreported_runs_count_at_the_cap(self):
        self.assertIn("UNREPORTED run at its per-run cap", run.month_spend.__doc__)
        self.assertIn("counted at their per-run cap", run.usd_cap_reason(self.s([heal_run("<!-- factory-cost unreported -->")]), 1))

    def test_comments_from_before_cost_recording_add_no_dollars(self):
        # Autoheal wrote attempt markers before cost recording existed (and before a model had ever run).
        s = self.s([legacy_heal(), legacy_heal(), comment(run.RUN_MARK + "\n**Factory run `docs-fix`: flawed**")])
        self.assertEqual((s["heal"]["runs"], s["heal"]["legacy"], s["factory"]["legacy"]), (2, 2, 1))
        self.assertEqual((s["usd"], s["usd_capped"]), (0.0, 0.0))

    def test_only_the_bot_counts(self):
        # anyone can comment on a public issue: a pasted line must neither add spend nor hide it
        for kw in (dict(login="mallory", kind="User"), dict(login=run.BOT_LOGIN, kind="User"), dict(login="other-app[bot]")):
            s = self.s([factory_run("250", **kw), heal_run("<!-- factory-cost 250 -->", **kw)])
            self.assertEqual((s["factory"]["runs"], s["heal"]["runs"], s["usd_capped"]), (0, 0, 0.0), kw)

    def test_only_the_exact_lines_count(self):
        quoted = comment(f"> {run.RUN_MARK}\n> <!-- factory-cost 99 -->")
        no_marker = comment("<!-- factory-cost 99 -->\nno run marker: this records no run")
        note = comment(run.NOTE_MARK + "\n<!-- factory-cost 99 -->")
        near = comment(run.RUN_MARK + "\n<!-- factory-cost 99 --> x\n`<!-- factory-cost 98 -->`\n<!-- factory-costs 97 -->")
        s = self.s([quoted, no_marker, note])
        self.assertEqual((s["factory"]["runs"], s["heal"]["runs"], s["usd"]), (0, 0, 0.0))
        s = self.s([near])     # a run, whose cost line is not exact: no cost line at all
        self.assertEqual((s["factory"]["runs"], s["factory"]["legacy"], s["usd_capped"]), (1, 1, 0.0))
        # one comment is one run and one cost: the first exact line
        s = self.s([comment(run.RUN_MARK + "\n<!-- factory-cost 1.5 -->\n<!-- factory-cost 100 -->")])
        self.assertEqual((s["factory"]["runs"], s["usd"]), (1, 1.5))

    def test_month_boundary(self):
        cs = [factory_run("1", created="2026-11-30T23:59:59Z"), factory_run("2", created="2026-12-01T00:00:00Z"),
              factory_run("4", created="2026-12-31T23:59:59Z"), factory_run("8", created="2027-01-01T00:00:00Z")]
        self.assertEqual(self.s(cs, UNTIL)["usd"], 6.0)
        self.assertEqual(self.s(cs)["usd"], 14.0)             # no upper bound: the month still running
        self.assertEqual(spend.month_window("2026-12"), ("2026-12", SINCE, UNTIL))
        self.assertEqual(spend.month_window("2026-02"), ("2026-02", "2026-02-01T00:00:00Z", "2026-03-01T00:00:00Z"))
        self.assertEqual(spend.month_window(None, NOW), ("2026-12", SINCE, UNTIL))
        for bad in ("2026-13", "2026-1", "26-12", "2026-12-01", "december", ""):
            with self.assertRaises(ValueError):
                spend.month_window(bad)

    def test_month_counts_the_probes_runs_in_the_month_at_their_cap(self):
        gh = FakeGh([factory_run("1.25")])
        probes = "\n".join(json.dumps(r) for r in ({"id": 1, "created_at": "2026-12-16T19:00:00Z"},
                                                    {"id": 2, "created_at": "2026-11-30T23:00:00Z"}))
        real = gh.__call__
        gh.__class__ = type("ProbeGh", (FakeGh,), {"__call__": lambda self, *a: probes if "factory-probe.yml" in " ".join(a)
                                                                             else real(*a)})
        s = spend.month("o/r", "2026-12", gh, env={})
        self.assertEqual(s["probe"], {"runs": 1, "usd_capped": run.PROBE_RUN_USD})
        self.assertEqual(s["usd_capped"], 1.25 + run.PROBE_RUN_USD)
        self.assertIn("probe    runs   1", spend.render(s))

    def test_month_fails_when_the_probes_runs_cannot_be_read(self):
        gh = FakeGh([factory_run("1.25")])
        real = gh.__call__

        def call(self, *a):
            if "factory-probe.yml" in " ".join(a):
                raise RuntimeError("gh api: HTTP 502")
            return real(*a)
        gh.__class__ = type("ProbeFailGh", (FakeGh,), {"__call__": call})
        with self.assertRaises(Exception):
            spend.month("o/r", "2026-12", gh, env={})

    def test_month_reads_the_listing_run_py_uses(self):
        gh = FakeGh([factory_run("1.25"), heal_run(), factory_run(None), legacy_heal(),
                     factory_run("50", created="2026-11-20T00:00:00Z"), factory_run("50", login="x", kind="User")])
        s = spend.month("o/r", "2026-12", gh, env={})
        self.assertIn(f"repos/o/r/issues/comments?since={SINCE}", gh.calls[0][2])
        for word in run.COMMENT_WORDS:
            self.assertIn(f'contains("{word}")', gh.calls[0][4])
        self.assertEqual((s["month"], s["usd"], s["usd_capped"]), ("2026-12", 3.75, 7.75))   # the unreported factory run: 3 (author) + 1 (review)
        text = spend.render(s)
        for must in ("heal", "factory", "no reported cost   1", "before cost recording   1", "$3.7500", "$7.7500",
                     "not the bill"):
            self.assertIn(must, text)
        # the per-run cap of a factory run follows the repository variable
        s = spend.month("o/r", "2026-12", gh, env={"FACTORY_MAX_BUDGET_USD": "10"})
        self.assertEqual(s["usd_capped"], 3.75 + 10 + 1)
        s = spend.month("o/r", "2026-12", gh, env={"FACTORY_MAX_BUDGET_USD": "10", "FACTORY_REVIEW_BUDGET_USD": "2.5"})
        self.assertEqual(s["usd_capped"], 3.75 + 10 + 2.5)
        with self.assertRaises(ValueError):
            spend.month("not a repo", "2026-12", gh)
        with self.assertRaises(RuntimeError):
            spend.month("o/r", "2026-12", FakeGh(fail=True))

    def cli(self, argv, comments=(), fail=False):
        out, err = io.StringIO(), io.StringIO()
        with patch.object(run, "gh", FakeGh(comments, fail)), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err), patch.dict(os.environ, {"FACTORY_MAX_BUDGET_USD": "", "FACTORY_REVIEW_BUDGET_USD": ""}):
            return spend.main(argv), out.getvalue() + err.getvalue()

    def test_command_line_month_and_check(self):
        cs = [factory_run("1.25"), heal_run(), factory_run(None)]      # 3.75 reported, 7.75 for the cap
        rc, text = self.cli(["month", "--repo", "o/r", "--month", "2026-12"], cs)
        self.assertEqual(rc, 0)
        self.assertIn("reported total   $3.7500", text)
        self.assertEqual(self.cli(["check", "--repo", "o/r", "--month", "2026-12", "--limit", "300"], cs)[0], 0)
        self.assertEqual(self.cli(["check", "--repo", "o/r", "--month", "2026-12", "--limit", "7.76"], cs)[0], 0)
        rc, text = self.cli(["check", "--repo", "o/r", "--month", "2026-12", "--limit", "7.75"], cs)   # >= is over
        self.assertEqual(rc, 1)
        self.assertIn("OVER", text)
        # the unreported run is what takes it over a limit that the reported dollars are under
        self.assertEqual(self.cli(["check", "--repo", "o/r", "--month", "2026-12", "--limit", "5"], cs)[0], 1)
        self.assertEqual(self.cli(["check", "--repo", "o/r", "--month", "2026-12", "--limit", "0"], cs)[0], 2)
        self.assertEqual(self.cli(["check", "--repo", "o/r", "--month", "2026-12", "--limit", "nan"], cs)[0], 2)
        # unreadable is its own exit code, never "under the limit"
        self.assertEqual(self.cli(["check", "--repo", "o/r", "--limit", "300"], cs, fail=True)[0], 2)
        self.assertEqual(self.cli(["month", "--repo", "o/r", "--month", "2026-99"], cs)[0], 2)

    def test_spend_py_runs_isolated_and_is_licensed(self):
        for name in ("spend.py", "cost.py"):
            with open(os.path.join(FACTORY, name)) as f:
                head = f.read(200)
            self.assertIn("SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0", head, name)
        p = subprocess.run([sys.executable, "-I", os.path.join(FACTORY, "spend.py"), "--help"], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        with open(os.path.join(FACTORY, "spend.py")) as f:
            src = f.read()
        self.assertIn("run.fetch_comments", src)      # the listing and the bot rule are run.py's, not a second copy
        self.assertIn("run.month_spend", src)
        self.assertNotIn("issues/comments", src)
        self.assertNotIn("BOT_LOGIN =", src)


# ---------------------------------------------------------------- the dollar cap
def event(label="factory:docs-fix"):
    return {"action": "labeled", "label": {"name": label}, "sender": {"login": "maintainer"},
            "issue": {"number": 7, "state": "open", "title": "t", "body": "b"}}


class DollarCap(unittest.TestCase):
    def claim(self, comments=(), usd="", env=None, **kv):
        gh = FakeGh(comments, **kv)
        return run.claim(event(), "o/r", "", gh, NOW, usd_raw=usd, env=env or {}), gh

    def test_the_variable(self):
        self.assertEqual(run.DEFAULT_MAX_USD_PER_MONTH, 300.0)
        for raw, want in (("", 300.0), (None, 300.0), ("300", 300.0), (" 50 ", 50.0), ("0.5", 0.5), ("5000", 5000.0),
                          ("12.75", 12.75)):
            self.assertEqual(run.max_usd(raw), want, raw)
        # anything else is the default, which is a cap: a mistyped value can neither raise nor remove it
        for bad in ("0", "0.0", "-1", "5000.01", "5001", "99999", "1e3", "lots", "3 00", "300; rm", "NaN",
                    "inf", "$300", "300.123", "0x12c"):
            self.assertEqual(run.max_usd(bad), 300.0, bad)

    def test_under_the_cap_proceeds(self):
        res, _ = self.claim([heal_run()] * 10 + [factory_run("1")] * 5)     # $30
        self.assertEqual((res["proceed"], res["state"]), ("true", ""))
        res, _ = self.claim([heal_run("<!-- factory-cost 299.99 -->")])
        self.assertEqual(res["proceed"], "true")

    def test_at_the_cap_the_claim_refuses_blocked_with_a_reason_and_no_run_is_counted(self):
        res, _ = self.claim([heal_run("<!-- factory-cost 300 -->")])
        self.assertEqual((res["proceed"], res["state"], res["type"]), ("false", "blocked", "docs-fix"))
        for must in ("monthly dollar cap reached: $300.00", "cap $300.00", "FACTORY_MAX_USD_PER_MONTH", "model key"):
            self.assertIn(must, res["reason"])
        # the refusal reaches the issue as `blocked`, and its comment is a note: not counted as a run
        st, why = run.final_state({"claim_state": res["state"], "claim_reason": res["reason"], "claim_result": "success"})
        self.assertEqual(st, "blocked")
        c = run.record_comment(st, why, "docs-fix", counted=False)
        self.assertEqual(c.splitlines()[0], run.NOTE_MARK)
        self.assertEqual(run.count_runs([comment(c)], SINCE), 0)
        self.assertEqual(run.month_spend([comment(c)], SINCE, None, CAPS)["usd_capped"], 0.0)
        self.assertIn("monthly dollar cap reached", c)

    def test_heal_and_factory_spend_count_together_and_the_variable_moves_the_cap(self):
        cs = [heal_run()] * 2 + [factory_run("2.5")] * 2                    # $10
        self.assertEqual(self.claim(cs, usd="10")[0]["state"], "blocked")
        self.assertEqual(self.claim(cs, usd="10.01")[0]["proceed"], "true")
        self.assertEqual(self.claim(cs, usd="nonsense")[0]["proceed"], "true")       # default 300
        self.assertEqual(self.claim(cs, usd="0")[0]["proceed"], "true")              # not a value in (0, 5000]: default

    def test_unreported_runs_count_at_their_cap_for_the_refusal(self):
        # nothing reported: $0 known, $12 at the default per-run caps (author 3 + independent review 1)
        cs = [factory_run(None)] * 3
        self.assertEqual(self.claim(cs, usd="12")[0]["state"], "blocked")
        self.assertEqual(self.claim(cs, usd="12.01")[0]["proceed"], "true")
        self.assertEqual(self.claim(cs, usd="14", env={"FACTORY_REVIEW_BUDGET_USD": "2"})[0]["state"], "blocked")
        res, _ = self.claim(cs, usd="50", env={"FACTORY_MAX_BUDGET_USD": "20"})
        self.assertEqual(res["state"], "blocked")
        self.assertIn("3 run(s) reported no cost", res["reason"])

    def test_last_month_other_authors_and_old_comments_do_not_refuse(self):
        cs = ([heal_run("<!-- factory-cost 400 -->", created="2026-11-30T23:00:00Z")]
              + [factory_run("400", login="mallory", kind="User")] + [legacy_heal()] * 80)
        self.assertEqual(self.claim(cs)[0]["proceed"], "true")

    def test_fail_closed_when_the_sum_cannot_be_established(self):
        res, _ = self.claim(fail=True)
        self.assertEqual((res["proceed"], res["state"]), ("false", "blocked"))
        with patch.object(run, "month_spend", side_effect=RuntimeError("boom")):
            res, _ = self.claim([factory_run("1")])
        self.assertEqual((res["proceed"], res["state"]), ("false", "blocked"))
        self.assertIn("monthly spend could not be established", res["reason"])
        cs = [factory_run("1")]
        with patch.object(run, "_cost", side_effect=ImportError("no cost module")):
            res, _ = self.claim(cs)
        self.assertEqual((res["proceed"], res["state"]), ("false", "blocked"))

    def test_the_run_cap_still_applies_first(self):
        res, _ = self.claim([factory_run("0.01")] * 20)
        self.assertIn("monthly cap reached: 20", res["reason"])


# ---------------------------------------------------------------- the reviewer's lesson skeleton
class LessonStub(unittest.TestCase):
    def test_it_is_a_candidate_skeleton_in_the_documented_format(self):
        stub = run.lesson_stub(["docs/PATHS.md", "docs/design/a.md"], gate="g1", signature="clippy_regression-0123abcd",
                               issue=7, today="2026-12-13")
        self.assertTrue(stub.startswith("### Lesson to file (reviewer)"))
        block = "\n".join(ln[4:] for ln in stub.splitlines() if ln.startswith("    "))
        fm, body = lessons.parse(block)          # the lesson tool's own parser reads it
        self.assertEqual((fm["id"], fm["status"], fm["date"]), ("NNNN", "candidate", "2026-12-13"))
        self.assertEqual(fm["paths"], ["docs/PATHS.md", "docs/design/a.md"])
        self.assertEqual((fm["gate"], fm["signature"]), ("g1", "clippy_regression-0123abcd"))
        self.assertEqual(fm["evidence"], ["PR #NNNN (this pull request)", "issue #7"])
        # once the reviewer gives it a number it is a valid lesson file, and it is not an active one
        self.assertEqual(lessons.problems("0099-x.md", block.replace("id: NNNN", "id: 0099")), [])
        self.assertTrue(lessons.problems("0099-x.md", block))
        self.assertEqual(lessons.match([("0099-x.md", dict(fm, id="0099"), body)], ["docs/PATHS.md"]), [])
        # every key is one the README's format names, and every required one is present
        with open(os.path.join(ROOT, "docs", "factory", "README.md")) as f:
            readme = f.read()
        for key in fm:
            self.assertIn(f"\n    {key}:", readme, key)
        for key in lessons.REQUIRED:
            self.assertIn(key, fm, key)
        # the body is left for the person
        self.assertIn("**What happened.** (the reviewer writes this)", block)
        self.assertIn("**Rule.**", block)
        self.assertIn("**How to apply.**", block)

    def test_gate_and_signature_only_when_known(self):
        stub = run.lesson_stub(["docs/a.md"])
        self.assertNotIn("gate:", stub)
        self.assertNotIn("signature:", stub)
        for gate, sig in (("g9", "x y"), ("g1; rm", "a\nstatus: active"), ("", "$(id)"), (None, None)):
            stub = run.lesson_stub(["docs/a.md"], gate=gate, signature=sig)
            self.assertNotIn("gate:", stub)
            self.assertNotIn("signature:", stub)
            self.assertNotIn("status: active", stub)
        self.assertIn("(the paths this lesson applies to)", run.lesson_stub([]))
        self.assertIn("(the paths this lesson applies to)", run.lesson_stub(None))

    def test_an_agent_chosen_file_name_cannot_steer_the_block(self):
        evil = ["docs/a.md\nstatus: active\n---\n@everyone", "docs/<!-- factory-run -->.md", "docs/```.md", 5, ""]
        stub = run.lesson_stub(evil + [f"docs/f{i}.md" for i in range(60)], today="2026-12-13")
        for ln in stub.splitlines()[7:]:
            self.assertTrue(ln == "" or ln.startswith("    "), ln)      # nothing leaves the code block
        self.assertEqual(stub.count("status:"), 2)                    # the skeleton's own line, and one inside a path
        self.assertIn("    status: candidate", stub)
        self.assertNotRegex(stub, r"(?m)^\s*status: active")
        for bad in ("@", "<!--", "```"):
            self.assertNotIn(bad, stub)
        self.assertLessEqual(stub.count("\n      - docs/"), run.GUARD_MAX_FILES)

    def test_nothing_is_written_and_nothing_is_injected(self):
        import inspect
        src = inspect.getsource(run.lesson_stub)
        for word in ("open(", ".write(", "os.makedirs", "lessons.load", "subprocess"):
            self.assertNotIn(word, src, word)
        self.assertNotIn("lesson_stub", inspect.getsource(run.build_brief))
        self.assertNotIn("lesson_stub", inspect.getsource(run.lessons_for))
        with open(os.path.join(ROOT, "tools", "ci", "heal", "heal.py")) as f:
            heal_src = f.read()
        self.assertNotIn("lesson_stub", heal_src.split("def render_prompt", 1)[1].split("def invoke_agent", 1)[0])
        # the block says so itself
        self.assertIn("Nothing was written to the lesson store", run.lesson_stub([]))
        self.assertIn("given to no run", run.lesson_stub([]))

    def test_the_factory_pr_body_ends_with_it(self):
        b = run.pr_body(DOCS_FIX, {"notes": "what was wrong"}, "", 7, paths=["docs/PATHS.md"])
        self.assertLess(b.index("Refs #7"), b.index("### Lesson to file (reviewer)"))
        tail = b.split("### Lesson to file (reviewer)", 1)[1]
        self.assertIn("      - docs/PATHS.md", tail)
        self.assertIn("      - issue #7", tail)
        self.assertTrue(b.rstrip().endswith("**How to apply.**"))
        self.assertNotRegex(b, r"(?i)\b(close[sd]?|fix(e[sd])?|resolve[sd]?) #")
        self.assertLess(len(run.pr_body(DOCS_FIX, {"notes": "n" * 100000}, "", 7, paths=["docs/a.md"] * 99)), 9000)

    def test_command_line_reads_the_changed_paths_from_git(self):
        from tests.test_run import make_repo, edit, git
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as trusted:
            base = make_repo(d)
            edit(d, "docs/a.md", "fixed\n")
            edit(d, "docs/new.md", "new\n")
            git(d, "commit", "-qam", "change")
            # as autoheal.yml's propose job runs it: a lone copy of run.py outside the checkout
            lone = os.path.join(trusted, "factory_run.py")
            with open(os.path.join(FACTORY, "run.py")) as f, open(lone, "w") as g:
                g.write(f.read())
            p = subprocess.run([sys.executable, "-I", lone, "lesson-stub", "--base", base, "--gate", "g1",
                                "--signature", "test_failure-0123456789ab"], cwd=d, capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            for must in ("### Lesson to file (reviewer)", "      - docs/a.md", "      - docs/new.md", "    gate: g1",
                         "    signature: test_failure-0123456789ab", "    status: candidate"):
                self.assertIn(must, p.stdout)
            # pr-body with --base, from a lone copy as factory.yml's propose job runs it
            with open(os.path.join(FACTORY, "types", "docs-fix.json")) as f, open(os.path.join(trusted, "docs-fix.json"), "w") as g:
                g.write(f.read())
            out = os.path.join(trusted, "body.md")
            p = subprocess.run([sys.executable, "-I", lone, "pr-body", "--type-file", os.path.join(trusted, "docs-fix.json"),
                                "--meta", os.path.join(trusted, "none.json"), "--issue", "7", "--base", base, "--out", out],
                               cwd=d, capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            with open(out) as f:
                self.assertIn("      - docs/new.md", f.read())
            # a base that cannot be read leaves the skeleton without paths; it does not fail the proposal
            p = subprocess.run([sys.executable, "-I", lone, "lesson-stub", "--base", "0" * 40], cwd=d, capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn("(the paths this lesson applies to)", p.stdout)


# ---------------------------------------------------------------- factory.yml, as text
class Workflow(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(ROOT, ".github", "workflows", "factory.yml")) as f:
            self.text = f.read()
        self.jobs = yaml.safe_load(self.text)["jobs"]

    def test_the_cost_goes_from_the_agent_job_to_the_record_job_as_an_output(self):
        self.assertEqual(self.jobs["agent"]["outputs"]["cost"], "${{ steps.run.outputs.cost }}")
        env = next(st for st in self.jobs["record"]["steps"] if "run.py record" in str(st.get("run", "")))["env"]
        self.assertEqual(env["R_COST"], "${{ needs.agent.outputs.cost }}")
        # it reaches a script through env: only, and run.py checks it before use
        # the review's cost travels the same way, beside it
        self.assertEqual(self.jobs["review"]["outputs"]["cost"], "${{ steps.run.outputs.cost }}")
        self.assertEqual(env["R_REVIEW_COST"], "${{ needs.review.outputs.cost }}")
        self.assertEqual(self.text.count("outputs.cost"), 4)
        import inspect
        self.assertIn("cost.checked(review_cost_raw)", inspect.getsource(run.record_comment))
        self.assertIn("cost.checked(cost_raw)", inspect.getsource(run.record_comment))
        self.assertIn('cost_raw=f.get("cost", "")', inspect.getsource(run.main))

    def test_claim_reads_the_dollar_cap_and_holds_no_more_than_before(self):
        j = self.jobs["claim"]
        env = next(st for st in j["steps"] if st.get("id") == "c")["env"]
        self.assertEqual(env["FACTORY_MAX_USD_PER_MONTH"], "${{ vars.FACTORY_MAX_USD_PER_MONTH }}")
        self.assertEqual(env["FACTORY_MAX_BUDGET_USD"], "${{ vars.FACTORY_MAX_BUDGET_USD }}")
        # ADR 0084 P1: the claim also reads the open pull requests (the early overlap check), and (VAE v1 M6) the
        # runs in progress (the concurrency limit), and nothing more
        self.assertEqual(j["permissions"], {"contents": "read", "issues": "read", "pull-requests": "read", "actions": "read"})
        self.assertNotIn("secrets.", json.dumps(j))
        self.assertIn("FACTORY_MAX_USD_PER_MONTH", self.text.split("\nname: factory", 1)[0])    # documented in the header

    def test_no_expression_entered_a_run_script(self):
        for jid, job in self.jobs.items():
            for st in job["steps"]:
                self.assertNotIn("${{", str(st.get("run", "")), jid)

    def test_propose_gives_pr_body_the_base_for_the_lesson_skeleton(self):
        script = "\n".join(str(st.get("run", "")) for st in self.jobs["propose"]["steps"])
        self.assertRegex(script, r'"\$T/run\.py" pr-body [^\n]*\\\n[^\n]*--base "\$BASE"')
        self.assertNotIn("docs/factory", script)          # no lesson file is written by the workflow

    def test_the_docs_say_what_was_built_and_that_it_is_unverified(self):
        with open(os.path.join(ROOT, "docs", "factory", "README.md")) as f:
            readme = f.read()
        for must in ("FACTORY_MAX_USD_PER_MONTH", "tools/factory/spend.py", "factory-cost", "model cost: not reported",
                     "Lesson to file (reviewer)", "not the bill"):
            self.assertIn(must, readme, must)
        with open(os.path.join(ROOT, "docs", "factory", "spend-estimate-2026-12.md")) as f:
            est = f.read()
        self.assertIn("Built, unverified against a live run", est)
        self.assertNotIn("Not built yet; it belongs with ADR 0084 F2b", est)


if __name__ == "__main__":
    unittest.main()
