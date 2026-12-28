# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""ADR 0085 step T1: the jobs of factory.yml write a trace. JobTrace (a job's span kept across steps, stored
artifacts, problems), the `trace.py job-start / emit / job-end` commands, the credential refusal, the record job's
merge (trace.finish), the events run.py writes in the claim, agent, review and record jobs, and the workflow's
trace steps. No model is started: the `claude` here is a shell script, and the refusing stub of tests/__init__.py
stays on PATH behind it."""
import hashlib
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
import gateway  # noqa: E402
import run  # noqa: E402
from tests import streamfake as sf  # noqa: E402

TR = agentstream._trace_module()
TRACE_PY = os.path.join(FACTORY, "trace.py")
FAKE_KEY = "-".join(("sk", "test", "0123456789abcdef"))        # not a credential; assembled so no literal looks like one
FAKE_TOKEN = "-".join(("sk", "or", "test", "fedcba9876543210"))
GH = {"GITHUB_REPOSITORY": "o/r", "GITHUB_RUN_ID": "42", "GITHUB_RUN_ATTEMPT": "1", "TYPE": "docs-fix", "ISSUE": "7"}
OFF_ENV = {k: "" for k in gateway.SETTINGS}
DOCS_FIX = run.load_type("docs-fix")


def sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def events(path):
    return [json.loads(ln) for ln in TR.read_lines(path)]


def names(path):
    return [(e["op"]["name"], e["op"]["status"]) for e in events(path)]


class Scratch(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = os.path.join(self.tmp.name, "trace")

    def jt(self, job="regate", env=None, **kw):
        return TR.JobTrace(os.path.join(self.dir, f"{job}.jsonl"), job, env=dict(GH, **(env or {})), **kw)


# ---------------------------------------------------------------- JobTrace
class JobSpan(Scratch):
    def test_the_span_survives_across_steps_and_closes_under_the_attempt(self):
        self.jt().start()
        # every later step is a new process: a new JobTrace reads the span job-start kept
        a, b = self.jt(), self.jt()
        self.assertEqual(a.span, b.span)
        a.emit("guard.checked", "ok", inputs=[{"digest": sha(b"p"), "role": "patch"}])
        b.end("success")
        evs = events(a.path)
        root = TR.attempt_span_id(TR.trace_id("o/r", "42"), 1)
        self.assertEqual([e["op"]["name"] for e in evs], ["job.started", "guard.checked", "job.ended"])
        self.assertEqual(evs[0]["trace"], {"trace_id": TR.trace_id("o/r", "42"), "span_id": a.span, "parent_span_id": root})
        self.assertEqual(evs[1]["trace"]["parent_span_id"], a.span)                    # a child span of the job
        self.assertEqual((evs[2]["trace"]["span_id"], evs[2]["trace"]["parent_span_id"]), (a.span, root))
        self.assertEqual(evs[2]["causation_id"], evs[0]["event_id"])
        self.assertEqual(evs[0]["run"], {"kind": "factory", "type": "docs-fix", "attempt": 1, "correlation_id": "issue:7"})
        self.assertEqual(TR.validate(TR.read_lines(a.path), ["regate"], across=False), [])
        self.assertFalse(os.path.exists(a.problems_path))

    def test_job_ended_maps_the_job_status(self):
        for outcome, status in (("success", "ok"), ("failure", "failed"), ("cancelled", "unknown"), ("", "skipped"),
                                ("odd", "unknown")):
            with tempfile.TemporaryDirectory() as d:
                jt = TR.JobTrace(os.path.join(d, "claim.jsonl"), "claim", env=GH)
                jt.start()
                self.assertEqual(jt.end(outcome)["op"]["status"], status, outcome)

    def test_an_event_before_job_start_opens_the_span_late_and_says_so(self):
        jt = self.jt()
        jt.emit("gate.ran", "ok", inputs=[{"digest": sha(b"p"), "role": "patch"}], attrs={"substrate": "host"})
        evs = events(jt.path)
        self.assertEqual(evs[0]["op"]["name"], "job.started")
        self.assertIs(evs[0]["attrs"]["late"], True)
        with open(jt.problems_path) as f:
            self.assertIn("job.started was not recorded before gate.ran", f.read())

    def test_an_unclosed_or_unopened_job_span_is_flagged(self):
        jt = self.jt()
        jt.start()
        probs = TR.validate(TR.read_lines(jt.path))
        self.assertTrue(any(p.startswith("incomplete: producer regate opened its job span") for p in probs), probs)
        lines = TR.read_lines(jt.path)
        ended = json.loads(lines[0])
        ended.update(event_id=TR.new_event_id(), seq=2, prev=TR.digest(lines[0]))
        ended["trace"]["span_id"] = TR.new_span_id()
        ended["op"] = {"name": "job.ended", "status": "ok"}
        probs = TR.validate(lines + [TR.encode(ended)])
        self.assertTrue(any("closes a span no job.started opened" in p for p in probs), probs)

    def test_job_events_must_sit_under_the_attempt_and_have_their_statuses(self):
        jt = self.jt()
        ev = jt.start()
        bad = json.loads(json.dumps(ev))
        bad["op"]["status"] = "ok"
        self.assertTrue(any("job.started must have status started" in p for p in TR.event_problems(bad)))
        bad = json.loads(json.dumps(ev))
        bad["trace"]["parent_span_id"] = TR.new_span_id()
        self.assertTrue(any("directly under the attempt span" in p for p in TR.event_problems(bad)))
        end = jt.end("success")
        bad = json.loads(json.dumps(end))
        bad["op"]["status"] = "started"
        self.assertTrue(any("job.ended must have status" in p for p in TR.event_problems(bad)))

    def test_the_type_and_issue_come_from_the_environment_else_the_event_file(self):
        ev = os.path.join(self.tmp.name, "event.json")
        with open(ev, "w") as f:
            json.dump({"label": {"name": "factory:docs-fix"}, "issue": {"number": 12, "title": "x"}}, f)
        jt = self.jt(env={"TYPE": "", "ISSUE": "", "GITHUB_EVENT_PATH": ev})
        self.assertEqual((jt.run["type"], jt.run["correlation_id"]), ("docs-fix", "issue:12"))
        with open(ev, "w") as f:
            json.dump({"label": {"name": "factory:$(touch x)"}, "issue": {"number": "7; rm"}}, f)
        jt = TR.JobTrace(os.path.join(self.dir, "b.jsonl"), "b", env=dict(GH, TYPE="", ISSUE="", GITHUB_EVENT_PATH=ev))
        self.assertEqual((jt.run["type"], jt.run["correlation_id"]), ("unknown", "issue:0"))

    def test_two_emitters_on_one_file_keep_one_chain(self):
        # the harness and the stream reader write the agent's file in turn, from one process
        jt = self.jt("agent")
        jt.start()
        other = TR.Emitter(jt.path, "agent", jt.trace_id, jt.run, {"kind": "agent", "id": "claude"})
        for i in range(3):
            jt.emit("tool.completed", "ok")
            other.emit("tool.invoked", "started", parent_span_id=jt.span)
        jt.end("success")
        self.assertEqual(TR.validate(TR.read_lines(jt.path), across=False), [])
        self.assertEqual([e["seq"] for e in events(jt.path)], list(range(1, 9)))


class Credentials(Scratch):
    def test_an_event_holding_a_credential_is_refused_and_the_value_never_written(self):
        for name in TR.CREDENTIAL_ENV:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as d:
                jt = TR.JobTrace(os.path.join(d, "agent.jsonl"), "agent", env=dict(GH, **{name: FAKE_KEY}))
                jt.start()
                self.assertIsNone(jt.emit("model.result", "ok", attrs={"note": f"key {FAKE_KEY} here"}))
                self.assertTrue(jt.em.ok)                       # refused, not broken: the next event is written
                self.assertIsNotNone(jt.emit("tool.completed", "ok"))
                self.assertIsNone(jt.store(f"notes {FAKE_KEY}", "notes"))
                jt.end("success")
                for dp, _, fns in os.walk(d):
                    for fn in fns:
                        with open(os.path.join(dp, fn), "rb") as f:
                            self.assertNotIn(FAKE_KEY.encode(), f.read(), fn)
                with open(jt.problems_path) as f:
                    said = f.read()
                self.assertIn("refused, the event held the value of a model credential", said)
                self.assertIn("artifact `notes` refused", said)
                self.assertEqual(TR.validate(TR.read_lines(jt.path), across=False), [])

    def test_short_or_absent_values_are_not_credentials(self):
        self.assertEqual(TR.secret_values({"ANTHROPIC_API_KEY": "short", "OTHER": FAKE_KEY}), [])
        self.assertTrue(TR.holds_secret(b"x" + FAKE_TOKEN.encode(), {"FACTORY_GATEWAY_TOKEN": FAKE_TOKEN}))
        self.assertFalse(TR.holds_secret("nothing", {}))

    def test_the_list_is_run_py_s_and_the_gateway_s(self):
        self.assertEqual(TR.CREDENTIAL_ENV, run._safety().CREDENTIAL_ENV)   # one list: tools/ci/heal/agent_safety.py
        self.assertEqual(TR.SECRET_MIN, run._safety().SECRET_MIN)
        self.assertIn(gateway.TOKEN_ENV, TR.CREDENTIAL_ENV)
        self.assertIn("ANTHROPIC_AUTH_TOKEN", gateway.model_env({"on": True, "base_url": "u", "model": "m", "token": "t"}))


class Artifacts(Scratch):
    def test_stored_by_digest_and_named_by_it(self):
        jt = self.jt()
        a = jt.store(b"patch bytes", "patch")
        self.assertEqual(a, {"digest": sha(b"patch bytes"), "role": "patch"})
        with open(os.path.join(self.dir, "files", a["digest"][7:]), "rb") as f:
            self.assertEqual(f.read(), b"patch bytes")
        self.assertIsNone(jt.store_file(os.path.join(self.dir, "missing"), "pr_body"))
        self.assertEqual(TR.issue_snapshot({"number": "7", "title": None, "body": "b", "state": "open"}),
                         b'{"body":"b","number":7,"title":""}')


# ---------------------------------------------------------------- the command line the workflow uses
class Commands(Scratch):
    def cli(self, *args, env=None):
        e = dict(os.environ, RUNNER_TEMP=self.tmp.name, **GH)
        e.update(env or {})
        return subprocess.run([sys.executable, "-I", TRACE_PY, *args], capture_output=True, text=True, env=e)

    def test_job_start_emit_job_end(self):
        patch_file = os.path.join(self.tmp.name, "factory.patch")
        with open(patch_file, "wb") as f:
            f.write(b"the patch")
        guard = os.path.join(self.tmp.name, "guard.out")
        with open(guard, "w") as f:
            f.write("autofix guard: 1 file(s), 2 changed line(s), branch=factory/regate\n"
                    "  FLAG docs/a.md: edits an assertion\n  PASS — may be proposed as a draft PR (a human merges)\n")
        p = self.cli("job-start", "--job", "regate")
        self.assertEqual(p.returncode, 0, p.stderr)
        tool = os.path.join(self.tmp.name, "trace-tool", "trace.py")
        with open(tool, "rb") as a, open(TRACE_PY, "rb") as b:
            self.assertEqual(a.read(), b.read())                 # the copy later steps run, taken at job start
        for args in (("--name", "guard.checked", "--outcome", "success", "--actor", "guard:autofix_guard",
                      "--input", f"patch={patch_file}", "--guard-out", guard, "--at-file", guard),
                     ("--name", "gate.ran", "--outcome", "failure", "--actor", "gate:g0", "--input", f"patch={patch_file}",
                      "--attr", "gate=g0"),
                     ("--name", "pr.opened", "--status", "ok", "--input", f"patch={patch_file}",
                      "--output", f"pr_body={guard}", "--attr", "url=https://github.com/o/r/pull/1")):
            p = subprocess.run([sys.executable, "-I", tool, "emit", "--job", "regate", *args], capture_output=True,
                               text=True, env=dict(os.environ, RUNNER_TEMP=self.tmp.name, **GH))
            self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(self.cli("job-end", "--job", "regate", "--outcome", "failure").returncode, 0)
        path = os.path.join(self.dir, "regate.jsonl")
        evs = events(path)
        self.assertEqual(names(path), [("job.started", "started"), ("guard.checked", "ok"), ("gate.ran", "failed"),
                                       ("pr.opened", "ok"), ("job.ended", "failed")])
        g = evs[1]
        self.assertEqual(g["inputs"], [{"digest": sha(b"the patch"), "role": "patch"}])
        self.assertEqual(g["attrs"]["verdict"], "pass")
        self.assertEqual(g["attrs"]["rules"], {r: "pass" for r in TR.GUARD_RULES})
        self.assertEqual((g["attrs"]["flags"], g["attrs"]["step_outcome"]), (1, "success"))
        self.assertEqual(g["actor"], {"kind": "guard", "id": "autofix_guard"})
        self.assertEqual(evs[2]["attrs"]["substrate"], "host")   # D9: a gate always says where it ran
        with open(guard, "rb") as f:
            stored = os.path.join(self.dir, "files", sha(f.read())[7:])
        self.assertTrue(os.path.isfile(stored))
        self.assertEqual(TR.validate(TR.read_lines(path), ["regate"], across=False), [])

    def test_the_overlap_check_is_a_guard_checked_of_its_own(self):
        # gap O3, as factory.yml's propose job emits it: actor guard:overlap, the patch it judged, pass or block
        patch_file, out = os.path.join(self.tmp.name, "factory.patch"), os.path.join(self.tmp.name, "overlap.out")
        with open(patch_file, "wb") as f:
            f.write(b"the patch")
        self.assertEqual(self.cli("job-start", "--job", "propose").returncode, 0)
        for text in ("factory overlap: BLOCKED: path overlap\n  BLOCK #41 docs/a.md\n  REJECTED\n",
                     "factory overlap: 1 changed file(s), none shared with an open proposal\n  PASS: none shared\n"):
            with open(out, "w") as f:
                f.write(text)
            p = self.cli("emit", "--job", "propose", "--name", "guard.checked", "--actor", "guard:overlap",
                         "--input", f"patch={patch_file}", "--overlap-out", out, "--at-file", out, "--attr", "copy=trusted")
            self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(self.cli("job-end", "--job", "propose", "--outcome", "success").returncode, 0)
        path = os.path.join(self.dir, "propose.jsonl")
        evs = [e for e in events(path) if e["op"]["name"] == "guard.checked"]
        self.assertEqual([(e["op"]["status"], e["attrs"]["result"]) for e in evs], [("blocked", "block"), ("ok", "pass")])
        self.assertEqual((evs[0]["attrs"]["prs"], evs[0]["attrs"]["files"]), ([41], ["docs/a.md"]))
        self.assertEqual({json.dumps(e["actor"]) for e in evs}, {json.dumps({"kind": "guard", "id": "overlap"})})
        self.assertEqual(evs[0]["inputs"], [{"digest": sha(b"the patch"), "role": "patch"}])
        self.assertEqual(TR.validate(TR.read_lines(path), ["propose"], across=False), [])

    def test_a_write_problem_never_fails_the_step(self):
        blocker = os.path.join(self.tmp.name, "not-a-dir")
        with open(blocker, "w") as f:
            f.write("x")
        for args in (("job-start", "--job", "claim"), ("job-end", "--job", "claim", "--outcome", "success"),
                     ("emit", "--job", "claim", "--name", "run.claimed", "--status", "ok")):
            p = self.cli(*args, "--dir", os.path.join(blocker, "trace"))
            self.assertEqual(p.returncode, 0, (args, p.stderr))
        p = self.cli("job-start", "--job", "claim", env={"RUNNER_TEMP": blocker})
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_verdicts_are_read_from_the_checks_output(self):
        self.assertEqual(TR.guard_verdicts("autofix guard: x\n  BLOCK A1 .github/x: protected\n  BLOCK A3 y: z\n  REJECTED\n"),
                         {"verdict": "rejected", "rules": {"A1": "block", "A2": "pass", "A3": "block", "A4": "pass",
                                                           "A5": "pass", "A6": "pass", "A7": "pass",
                                                           "A8": "pass"},
                          "blocks": ["A1 .github/x: protected", "A3 y: z"], "flags": 0})
        self.assertEqual(TR.guard_verdicts("FAIL: empty diff")["verdict"], "error")
        self.assertEqual(TR.guard_verdicts("")["verdict"], "not_run")
        s = TR.scope_verdicts("factory scope (docs-fix): 2 file(s), 9 changed line(s)\n  BLOCK S1 src/x.py is outside\n  REJECTED\n")
        self.assertEqual((s["verdict"], s["rules"]["S1"], s["rules"]["S4"], s["files"], s["lines"]), ("rejected", "block", "pass", 2, 9))
        # gap O3: the late overlap check, from run.py overlap's own lines (overlap_lines), round trip
        token = json.dumps({"prs": [{"n": 41, "files": ["docs/a.md", "docs/b.md"], "more": 0},
                                    {"n": 42, "files": [], "more": 2}], "more": 0})
        o = TR.overlap_verdicts("factory overlap: BLOCKED: x\n" + "\n".join(run.overlap_lines(token)) + "\n")
        self.assertEqual(o, {"verdict": "block", "result": "block", "prs": [41, 42], "files": ["docs/a.md", "docs/b.md"]})
        o = TR.overlap_verdicts("\n".join(run.overlap_lines(run.OVERLAP_UNREADABLE)))
        self.assertEqual((o["result"], o["unreadable"], o["prs"]), ("block", True, []))
        self.assertEqual(TR.overlap_verdicts("factory overlap: 1 changed file(s), none\n  PASS: none shared\n"),
                         {"verdict": "pass", "result": "pass"})
        self.assertEqual(TR.overlap_verdicts("")["result"], "not_run")
        # a name that is not a plain path is never carried into the event
        o = TR.overlap_verdicts("  BLOCK #41 docs/a.md <!--x--> $(id)\n  BLOCK #x docs/b.md\n  REJECTED\n")
        self.assertEqual((o["prs"], o["files"]), ([41], ["docs/a.md"]))
        self.assertEqual(TR.VERDICT_STATUS["block"], "blocked")
        # the rule codes are the guard's and the scope check's own
        with open(os.path.join(ROOT, "tools", "ci", "heal", "autofix_guard.py")) as f:
            self.assertEqual(tuple(sorted(set(re.findall(r"^  (A\d)  ", f.read(), re.M)))), TR.GUARD_RULES)
        import inspect
        self.assertEqual(tuple(sorted(set(re.findall(r'"(S\d) ', inspect.getsource(run.scope_violations))))),
                         TR.SCOPE_RULES)


# ---------------------------------------------------------------- the record job: merge, check, publish
class Finish(Scratch):
    def job(self, job, d, *evs):
        jt = TR.JobTrace(os.path.join(d, f"factory-trace-{job}", f"{job}.jsonl"), job, env=GH)
        jt.start()
        for e in evs:
            e(jt)
        jt.end("success")
        return jt

    def build(self, skip=(), extra=None):
        d = os.path.join(self.tmp.name, "traces")
        holder = {}

        def made(jt):
            holder["patch"] = jt.store(b"P", "patch")
            jt.emit("patch.created", "ok", inputs=[jt.store(b"prompt", "prompt")], outputs=[holder["patch"]])

        def judged(jt):
            jt.emit("guard.checked", "ok", inputs=[{"digest": holder["patch"]["digest"], "role": "patch"}])
            jt.emit("gate.ran", "ok", inputs=[{"digest": holder["patch"]["digest"], "role": "patch"}],
                    attrs={"substrate": "host"})
        for job, fns in (("claim", ()), ("agent", (made,)), ("regate", (judged,))):
            if job not in skip:
                self.job(job, d, *fns)
            else:
                fns and fns[0](TR.JobTrace(os.path.join(self.tmp.name, "lost", f"{job}.jsonl"), job, env=GH))
        rec = TR.JobTrace(os.path.join(self.tmp.name, "trace", "record.jsonl"), "record", env=GH)
        rec.start()
        return d, rec

    def finish(self, d, rec, results=None):
        out = os.path.join(self.tmp.name, "out")
        res = TR.finish(d, out, rec, results or {"claim": "success", "agent": "success", "regate": "success",
                                                  "review": "skipped", "propose": "skipped"},
                        "failed", {"state": "flawed"})
        return res, out

    def test_a_whole_run_is_complete_and_its_head_is_the_published_file_s(self):
        d, rec = self.build()
        res, out = self.finish(d, rec)
        self.assertTrue(res["complete"], res["reasons"])
        lines = TR.read_lines(os.path.join(out, "trace.jsonl"))
        self.assertEqual(res["head"], TR.head_digest(lines))
        self.assertEqual(res["expected"], ["agent", "claim", "record", "regate"])     # a skipped job is not expected
        evs = [json.loads(ln) for ln in lines]
        self.assertEqual([e["op"]["name"] for e in evs if e["producer"] == "record"], ["job.started", "run.ended", "job.ended"])
        self.assertTrue(os.path.isfile(os.path.join(out, "files", sha(b"P")[7:])))
        self.assertEqual(TR.trace_line(res), f"trace: {res['head']} (complete)")
        self.assertEqual(TR.trace_marker(res), f"<!-- factory-trace {res['head']} -->")

    def test_one_damaged_file_costs_only_its_own_job(self):
        d, rec = self.build()
        with open(os.path.join(d, "factory-trace-claim", "claim.jsonl"), "ab") as f:
            f.write(b"\xe2\x82")                                         # killed in the middle of a character
        res, out = self.finish(d, rec)
        self.assertIsNotNone(res["head"])
        self.assertFalse(res["complete"])
        self.assertTrue(any("the claim job could not be read" in r for r in res["reasons"]), res["reasons"])
        self.assertEqual({e["producer"] for e in events(os.path.join(out, "trace.jsonl"))}, {"agent", "record", "regate"})

    def test_a_job_whose_trace_is_missing_makes_it_incomplete(self):
        d, rec = self.build(skip=("regate",))
        res, out = self.finish(d, rec)
        self.assertFalse(res["complete"])
        self.assertTrue(any("no trace from the regate job" in r for r in res["reasons"]), res["reasons"])
        evs = events(os.path.join(out, "trace.jsonl"))
        inc = [e for e in evs if e["op"]["name"] == "trace.incomplete"]
        self.assertEqual(len(inc), 1)
        self.assertEqual(inc[0]["producer"], "record")
        self.assertTrue(TR.trace_line(res).startswith(f"trace: {res['head']} (incomplete: "))

    def test_a_problem_a_job_noted_and_a_stored_file_that_lies_make_it_incomplete(self):
        d, rec = self.build()
        with open(os.path.join(d, "factory-trace-agent", "agent.problems"), "w") as f:
            f.write("agent: model.result ok: could not be written (OSError)\n")
        with open(os.path.join(d, "factory-trace-agent", "files", "0" * 64), "w") as f:
            f.write("not what the name says")
        res, out = self.finish(d, rec)
        self.assertFalse(res["complete"])
        self.assertIn("agent: model.result ok: could not be written (OSError)", res["reasons"])
        self.assertTrue(any("does not match its name" in r for r in res["reasons"]), res["reasons"])
        self.assertFalse(os.path.exists(os.path.join(out, "files", "0" * 64)))

    def test_a_job_that_never_ended_its_span_makes_it_incomplete(self):
        d, rec = self.build()
        lines = TR.read_lines(os.path.join(d, "factory-trace-claim", "claim.jsonl"))
        with open(os.path.join(d, "factory-trace-claim", "claim.jsonl"), "w") as f:
            f.write("".join(ln + "\n" for ln in lines[:-1]))
        res, _ = self.finish(d, rec)
        self.assertFalse(res["complete"])
        self.assertTrue(any("claim: producer claim opened its job span" in r for r in res["reasons"]), res["reasons"])

    def test_nothing_downloaded_still_publishes_what_record_knows(self):
        rec = TR.JobTrace(os.path.join(self.tmp.name, "trace", "record.jsonl"), "record", env=GH)
        rec.start()
        res, out = self.finish(os.path.join(self.tmp.name, "nothing"), rec, {"claim": "success"})
        self.assertFalse(res["complete"])
        self.assertTrue(os.path.isfile(os.path.join(out, "trace.jsonl")))


# ---------------------------------------------------------------- the events run.py writes
class ClaimEvents(Scratch):
    EVENT = {"label": {"name": "factory:docs-fix"}, "sender": {"login": "maintainer"},
             "issue": {"number": 7, "state": "open", "title": "t", "body": "b"}}

    def claim(self, comments=(), cap="20"):
        def gh_fn(*args):
            if "permission" in args[1]:
                return json.dumps({"permission": "write"})
            return "".join(json.dumps(c) + "\n" for c in comments)
        facts = {}
        with patch.dict(os.environ, OFF_ENV):
            res = run.claim(self.EVENT, "o/r", cap, gh_fn=gh_fn, facts=facts, env=dict(OFF_ENV))
        jt = self.jt("claim")
        jt.start()
        run.trace_claim(jt, self.EVENT, res, facts)
        jt.end("success")
        return res, events(jt.path)

    def test_a_claimed_run_records_the_issue_and_the_budget(self):
        res, evs = self.claim()
        self.assertEqual(res["proceed"], "true")
        self.assertEqual([(e["op"]["name"], e["op"]["status"]) for e in evs],
                         [("job.started", "started"), ("run.claimed", "ok"), ("budget.checked", "ok"), ("job.ended", "ok")])
        snap = TR.issue_snapshot(self.EVENT["issue"])
        self.assertEqual(evs[1]["outputs"], [{"digest": sha(snap), "role": "issue_snapshot"}])
        self.assertTrue(os.path.isfile(os.path.join(self.dir, "files", sha(snap)[7:])))
        b = evs[2]["attrs"]
        self.assertEqual((b["runs_used"], b["runs_cap"], b["usd_cap"]), (0, 20, 300.0))
        self.assertIn("per_run_caps", b)

    def test_a_refused_run_records_why_and_the_arithmetic(self):
        bot = {"body": run.RUN_MARK, "created_at": run.month_start(), "login": run.BOT_LOGIN, "type": "Bot"}
        res, evs = self.claim([bot, bot], cap="2")
        self.assertEqual(res["state"], "blocked")
        got = [(e["op"]["name"], e["op"]["status"]) for e in evs]
        self.assertEqual(got, [("job.started", "started"), ("run.claimed", "blocked"), ("budget.checked", "blocked"),
                               ("run.blocked", "blocked"), ("job.ended", "ok")])
        self.assertEqual((evs[2]["attrs"]["runs_used"], evs[2]["attrs"]["runs_cap"]), (2, 2))
        self.assertIn("monthly cap reached", evs[3]["attrs"]["reason"])
        self.assertEqual(evs[3]["attrs"]["stopped_at"], "budget")


class AgentEvents(Scratch):
    """run_agent with a `claude` that is a shell script speaking stream-json."""

    def go(self, environ, stream=None):
        from tests.test_run import make_repo, issue
        t = self.tmp.name
        repo, emit, bindir = (os.path.join(t, x) for x in ("repo", "emit/patch", "bin"))
        os.makedirs(repo)
        os.makedirs(bindir)
        make_repo(repo)
        text = stream or sf.stream(2)
        with open(os.path.join(bindir, "claude"), "w") as f:
            f.write("#!/bin/sh\nsed -i 's/READ.md/README.md/' docs/a.md\necho 'fixed the link' > FACTORY-NOTES.md\n"
                    f"cat <<'STUB_EOF'\n{text}STUB_EOF\n")
        os.chmod(os.path.join(bindir, "claude"), 0o755)
        e = dict(OFF_ENV, ANTHROPIC_API_KEY=FAKE_KEY, CI="true", PATH=bindir + os.pathsep + os.environ["PATH"], **GH)
        e.update(environ)
        with patch.dict(os.environ, e):
            os.environ.pop("GITHUB_OUTPUT", None)
            jt = run.job_trace(os.path.join(self.dir, "agent.jsonl"), "agent", "docs-fix", 7)
            jt.start()
            res = run.run_agent(DOCS_FIX, issue(), "claude", emit, root=repo, wt_root=os.path.join(t, "wt"),
                                timeout=60, jt=jt)
            jt.end("success")
        return res, emit, events(jt.path)

    def test_an_api_key_run_records_what_went_where_and_the_exact_patch(self):
        res, emit, evs = self.go({})
        self.assertEqual(res["state"], "success", res)
        got = [e["op"]["name"] for e in evs]
        self.assertEqual(got, ["job.started", "context.assembled", "model.request", "tool.invoked", "tool.completed",
                               "tool.invoked", "tool.completed", "model.result", "patch.created", "job.ended"])
        by = {e["op"]["name"]: e for e in evs}
        ctx, req, result, made = by["context.assembled"], by["model.request"], by["model.result"], by["patch.created"]
        with open(os.path.join(self.tmp.name, "emit", "log", "prompt.md"), "rb") as f:
            prompt = sha(f.read())
        self.assertEqual({o["role"]: o["digest"] for o in ctx["outputs"]}, {"prompt": prompt})
        self.assertEqual({i["role"] for i in ctx["inputs"]}, {"type_file", "prompt_template", "lessons", "issue_snapshot"})
        self.assertIsInstance(ctx["attrs"]["lessons_injected"], list)
        # D4: provider, host, model, credential scope, and the digests sent
        self.assertEqual((req["attrs"]["provider"], req["attrs"]["endpoint_host"]), ("anthropic", "api.anthropic.com"))
        self.assertEqual((req["actor"]["kind"], req["actor"]["credential_scope"]), ("agent", "api_key"))
        self.assertEqual({i["role"] for i in req["inputs"]}, {"prompt", "lessons", "issue_snapshot"})
        # the tool calls sit inside the model call's span
        for e in evs:
            if e["op"]["name"].startswith("tool."):
                self.assertEqual(e["trace"]["parent_span_id"], req["trace"]["span_id"])
        self.assertEqual(result["trace"]["span_id"], req["trace"]["span_id"])
        self.assertEqual(result["causation_id"], req["event_id"])
        # D5: the CLI's own figure is an estimate
        self.assertEqual(result["attrs"]["cost"], {"provider_reported": None, "client_estimated": 0.4312, "billed": None,
                                                    "status": "estimated"})
        self.assertEqual((result["attrs"]["num_turns"], result["attrs"]["result_subtype"]), (3, "success"))
        self.assertEqual(result["actor"]["model"], "test-model")                 # what the CLI said it ran
        # patch.created names the exact bytes handed on, and what they came from
        with open(os.path.join(emit, "factory.patch"), "rb") as f:
            patch_d = sha(f.read())
        self.assertIn({"digest": patch_d, "role": "patch"}, made["outputs"])
        self.assertEqual({i["role"] for i in made["inputs"]}, {"prompt", "issue_snapshot"})
        for e in evs:
            for o in e["outputs"]:
                self.assertTrue(os.path.isfile(os.path.join(self.dir, "files", o["digest"][7:])), o)
        self.assertEqual(TR.validate(TR.read_lines(os.path.join(self.dir, "agent.jsonl")), ["agent"]), [])
        for dp, _, fns in os.walk(self.dir):
            for fn in fns:
                with open(os.path.join(dp, fn), "rb") as f:
                    self.assertNotIn(FAKE_KEY.encode(), f.read())

    def test_a_gateway_run_is_free_unmetered_and_names_the_gateway(self):
        res, _, evs = self.go({gateway.TOKEN_ENV: FAKE_TOKEN, gateway.URL_ENV: "https://openrouter.ai/api",
                               gateway.MODEL_ENV: "v/m:free"})
        self.assertEqual(res["state"], "success", res)
        req = next(e for e in evs if e["op"]["name"] == "model.request")
        self.assertEqual((req["attrs"]["provider"], req["attrs"]["endpoint_host"], req["actor"]["model"],
                          req["actor"]["credential_scope"]), ("openrouter", "openrouter.ai", "v/m:free", "gateway"))
        result = next(e for e in evs if e["op"]["name"] == "model.result")
        self.assertEqual(result["attrs"]["cost"]["status"], "free_unmetered")
        for dp, _, fns in os.walk(self.dir):
            for fn in fns:
                with open(os.path.join(dp, fn), "rb") as f:
                    data = f.read()
                self.assertNotIn(FAKE_TOKEN.encode(), data)
                self.assertNotIn(FAKE_KEY.encode(), data)

    def test_a_run_stopped_at_its_limit_is_blocked_and_unreported_with_no_patch(self):
        many = sf.lines(sf.init(), *[sf.tool_use(i) for i in range(1, 70)])
        res, emit, evs = self.go({}, stream=many)
        self.assertEqual(res["state"], "blocked")
        result = next(e for e in evs if e["op"]["name"] == "model.result")
        self.assertEqual((result["op"]["status"], result["attrs"]["limit"], result["attrs"]["cost"]["status"]),
                         ("blocked", "tool_calls", "unreported"))
        self.assertNotIn("patch.created", [e["op"]["name"] for e in evs])


class ReviewEvents(Scratch):
    PATCH = ("From 0000000000000000000000000000000000000000 Mon Sep 17 00:00:00 2001\n"
             "Subject: [PATCH] factory(docs-fix): issue #7\n---\n docs/a.md | 2 +-\n\n"
             "diff --git a/docs/a.md b/docs/a.md\n--- a/docs/a.md\n+++ b/docs/a.md\n@@ -1 +1 @@\n-a\n+b\n")

    def review(self, answer):
        patch_file, log = os.path.join(self.tmp.name, "factory.patch"), os.path.join(self.tmp.name, "log")
        with open(patch_file, "w") as f:
            f.write(self.PATCH)

        def fake_run(cmd, **kw):
            return subprocess.CompletedProcess(cmd, 0, json.dumps(
                {"type": "result", "subtype": "success", "result": answer, "total_cost_usd": 0.2,
                 "usage": {"input_tokens": 5, "output_tokens": 6}}), "")
        with patch.dict(os.environ, dict(OFF_ENV, ANTHROPIC_API_KEY=FAKE_KEY, CI="true", **GH)), \
                patch.object(run.subprocess, "run", fake_run):
            os.environ.pop("GITHUB_OUTPUT", None)
            jt = run.job_trace(os.path.join(self.dir, "review.jsonl"), "review", "docs-fix", 7)
            jt.start()
            r = run.run_review(DOCS_FIX, {"number": 7, "title": "t", "body": "b"}, patch_file, "claude", log, jt=jt)
            jt.end("success")
        return r, events(jt.path), sha(self.PATCH.encode())

    def test_the_verdict_names_the_patch_it_judged_and_the_answer(self):
        answer = json.dumps({"verdict": "refuse", "reasons": ["it removes a caveat"], "notes": ""})
        r, evs, patch_d = self.review(answer)
        self.assertEqual(r["state"], "flawed")
        self.assertEqual([e["op"]["name"] for e in evs],
                         ["job.started", "model.request", "model.result", "review.ended", "job.ended"])
        req, result, ended = evs[1], evs[2], evs[3]
        self.assertEqual((req["actor"]["kind"], req["actor"]["credential_scope"]), ("reviewer", "api_key"))
        self.assertIn({"digest": patch_d, "role": "patch"}, req["inputs"])
        self.assertEqual(result["attrs"]["cost"]["status"], "estimated")
        self.assertEqual(result["attrs"]["usage"], {"input_tokens": 5, "output_tokens": 6})
        self.assertEqual(ended["inputs"], [{"digest": patch_d, "role": "patch"}])
        self.assertEqual(ended["outputs"], [{"digest": sha(answer.encode()), "role": "review_text"}])
        self.assertEqual((ended["op"]["status"], ended["attrs"]["verdict"]), ("failed", "refuse"))


class RecordComment(unittest.TestCase):
    HEAD = "sha256:" + "ab" * 32

    def test_the_comment_states_the_head_and_whether_it_is_complete(self):
        c = run.record_comment("success", "ok", "docs-fix", counted=True, cost_raw="0.5",
                               trace={"head": self.HEAD, "complete": True, "reasons": []})
        lines = c.splitlines()
        self.assertIn(f"- trace: {self.HEAD} (complete)", lines)
        self.assertEqual(lines[-1], f"<!-- factory-trace {self.HEAD} -->")
        self.assertEqual(lines[0], run.RUN_MARK)
        self.assertEqual(run.count_runs([{"body": c, "created_at": run.month_start(), "login": run.BOT_LOGIN,
                                          "type": "Bot"}], run.month_start()), 1)
        c = run.record_comment("blocked", "x", "docs-fix", trace={"head": self.HEAD, "complete": False,
                                                                  "reasons": ["no trace from the review job @x <!-- factory-run -->"]})
        line = next(ln for ln in c.splitlines() if ln.startswith("- trace: "))
        self.assertTrue(line.startswith(f"- trace: {self.HEAD} (incomplete: no trace from the review job"))
        self.assertNotIn("@", line)
        self.assertEqual(c.count("<!--"), 2)                       # the note marker and the trace marker, nothing forged
        c = run.record_comment("blocked", "x", "docs-fix", trace={"head": None, "complete": False, "reasons": ["boom"]})
        self.assertIn("- trace: not published (incomplete: boom)", c.splitlines())
        self.assertNotIn("factory-trace", c)
        self.assertNotIn("trace:", run.record_comment("blocked", "x", "docs-fix"))   # no trace asked: as before


# ---------------------------------------------------------------- factory.yml: the trace steps
class WorkflowTrace(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(ROOT, ".github", "workflows", "factory.yml")) as f:
            self.text = f.read()
        self.jobs = yaml.safe_load(self.text)["jobs"]

    def trace_steps(self, job):
        return [st for st in job["steps"] if str(st.get("name", "")).startswith("Trace:")]

    def test_every_job_starts_ends_and_uploads_its_trace_whatever_happened(self):
        for jid, job in self.jobs.items():
            steps = job["steps"]
            ts = self.trace_steps(job)
            self.assertTrue(ts, jid)
            for st in ts:
                self.assertIs(st.get("continue-on-error"), True, f"{jid}: {st['name']}")   # D8: never fails the job
                self.assertNotIn("secrets.", json.dumps(st), jid)
                self.assertNotIn("GH_TOKEN", json.dumps(st), jid)
            start = [st for st in steps if "trace.py job-start" in str(st.get("run", ""))]
            self.assertEqual([st["run"] for st in start], [f"python3 -I tools/factory/trace.py job-start --job {jid}"], jid)
            self.assertNotIn("if", start[0], jid)
            first_checkout = next(i for i, st in enumerate(steps) if str(st.get("uses", "")).startswith("actions/checkout@"))
            self.assertLess(first_checkout, steps.index(start[0]), jid)
            if jid == "record":
                continue
            end = [st for st in steps if "job-end" in str(st.get("run", ""))]
            self.assertEqual(len(end), 1, jid)
            self.assertEqual(end[0]["if"], "always()")
            self.assertEqual(end[0]["env"], {"JOB_STATUS": "${{ job.status }}"})
            self.assertEqual(end[0]["run"], f'python3 -I "$RUNNER_TEMP/trace-tool/trace.py" job-end --job {jid} '
                                            '--outcome "$JOB_STATUS"')
            up = steps[-1]
            self.assertTrue(up["uses"].startswith("actions/upload-artifact@"), jid)
            self.assertEqual((up["if"], up["with"]["name"], up["with"]["path"], up["with"]["if-no-files-found"]),
                             ("always()", f"factory-trace-{jid}", "${{ runner.temp }}/trace", "ignore"), jid)
            self.assertEqual(steps[-2], end[0], jid)

    def test_the_model_jobs_and_the_claim_hand_their_file_to_run_py(self):
        for jid, cmd in (("claim", "run.py claim"), ("agent", "run.py agent"), ("review", "run.py review")):
            st = next(s for s in self.jobs[jid]["steps"] if cmd in str(s.get("run", "")))
            self.assertIn(f'--trace "$RUNNER_TEMP/trace/{jid}.jsonl"', st["run"], jid)

    def test_after_the_patch_is_applied_only_the_trace_tool_copy_runs(self):
        for jid in ("judge", "regate", "propose"):
            steps = self.jobs[jid]["steps"]
            start = next(i for i, st in enumerate(steps) if "job-start" in str(st.get("run", "")))
            applied = next(i for i, st in enumerate(steps) if " am " in str(st.get("run", "")))
            self.assertLess(start, applied, jid)
            for st in steps[applied:]:
                if str(st.get("name", "")).startswith("Trace:") and "run" in st:
                    self.assertNotIn("tools/factory", st["run"], jid)
                    self.assertTrue(re.findall(r"python3 -I (\S+)", st["run"]))

    def test_the_checks_name_the_patch(self):
        # gap S1: the judge job records the guard, the scope check and the evaluation fixture (ADR 0084 D7); the
        # regate job records its gates alone. Each check names the patch.
        judge = "\n".join(st["run"] for st in self.trace_steps(self.jobs["judge"]) if "run" in st)
        regate = "\n".join(st["run"] for st in self.trace_steps(self.jobs["regate"]) if "run" in st)
        for name in ("guard.checked", "scope.checked", "gate.ran"):
            self.assertIn(f"--name {name}", judge)
        self.assertEqual(judge.count('--input "$P"'), 3)
        self.assertEqual(judge.count("--job judge"), 5)          # job-start, three checks, job-end
        self.assertIn('--actor "gate:eval:$TYPE"', judge)
        self.assertIn('--attr gate="eval:$TYPE"', judge)
        self.assertIn('--input "fixture=$RUNNER_TEMP/trusted/eval/fixture.py"', judge)
        self.assertIn('--eval-out "$RUNNER_TEMP/eval.json"', judge)
        self.assertIn('P="patch=$RUNNER_TEMP/patch/factory.patch"', judge)
        self.assertIn('--attr gate="eval:$TYPE" \\\n  --attr substrate=host', judge)
        self.assertNotIn("$GATES", judge)
        self.assertEqual(regate.count("--name "), 1)
        self.assertIn("--name gate.ran", regate)
        self.assertEqual(regate.count('--input "$P"'), 1)
        self.assertIn('P="patch=$RUNNER_TEMP/patch/factory.patch"', regate)
        # D9: the gates' substrate is GATE_SUBSTRATE's for the type's set (g3: qemu); the fixture is a host script
        self.assertIn('--attr gate="$GATES" --substrate-of "$GATES"', regate)
        self.assertNotIn("substrate=host", regate)
        propose = "\n".join(st["run"] for st in self.trace_steps(self.jobs["propose"]) if "run" in st)
        for name in ("guard.checked", "scope.checked", "pr.opened"):
            self.assertIn(f"--name {name}", propose)
        self.assertIn('--output "pr_body=$RUNNER_TEMP/body.md"', propose)

    def test_record_downloads_every_job_s_trace_and_publishes_the_merge(self):
        steps = self.jobs["record"]["steps"]
        dl = [st for st in steps if str(st.get("uses", "")).startswith("actions/download-artifact@")]
        self.assertEqual(len(dl), 1)
        self.assertEqual(dl[0]["with"], {"pattern": "factory-trace-*", "path": "${{ runner.temp }}/traces"})
        rec = next(st for st in steps if "run.py record" in str(st.get("run", "")))
        self.assertIn('--trace "$RUNNER_TEMP/trace/record.jsonl" --trace-in "$RUNNER_TEMP/traces" '
                      '--trace-out "$RUNNER_TEMP/factory-trace"', rec["run"])
        self.assertLess(steps.index(dl[0]), steps.index(rec))
        up = steps[-1]
        self.assertEqual((up["if"], up["with"]["name"], up["with"]["path"], up["with"]["retention-days"]),
                         ("always()", "factory-trace", "${{ runner.temp }}/factory-trace", 90))
        # the results it checks the trace against are the ones final_state already reads
        for jid in run.TRACE_JOBS:
            self.assertEqual(rec["env"][f"R_{jid.upper()}_RESULT"], f"${{{{ needs.{jid}.result }}}}")

    def test_no_job_gained_a_permission_or_a_secret(self):
        perms = {jid: job["permissions"] for jid, job in self.jobs.items()}
        # the one change since T1: the claim reads pull requests for the early overlap check (ADR 0084 P1)
        # and one since M6: the claim reads the runs in progress for the concurrency limit (VAE v1 M6)
        self.assertEqual(perms, {"claim": {"contents": "read", "issues": "read", "pull-requests": "read", "actions": "read"},
                                 "agent": {"contents": "read"}, "judge": {"contents": "read"},
                                 "regate": {"contents": "read"}, "review": {"contents": "read"},
                                 "propose": {"contents": "write", "pull-requests": "write"},
                                 "record": {"contents": "read", "issues": "write"}})
        secrets = {jid: sorted(set(re.findall(r"secrets\.(\w+)", json.dumps(job)))) for jid, job in self.jobs.items()}
        self.assertEqual(secrets, {"claim": [], "agent": ["ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "FACTORY_GATEWAY_TOKEN"], "judge": [], "regate": [],
                                   "review": ["ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "FACTORY_GATEWAY_TOKEN"], "propose": ["AUTOFIX_TOKEN"],
                                   "record": []})

    def test_the_docs_say_how_to_read_a_trace_and_what_is_unverified(self):
        with open(os.path.join(ROOT, "docs", "factory", "README.md")) as f:
            readme = f.read()
        for must in ("### Reading a run's trace", "factory-trace", "trace.py validate", "trace.py head",
                     "<!-- factory-trace sha256:"):
            self.assertIn(must, readme, must)
        with open(os.path.join(ROOT, "docs", "adr", "0085-factory-trace-contract.md")) as f:
            adr = f.read()
        # The T1 row states its status: built and awaiting a live run, or seen live with the run that showed it.
        self.assertRegex(adr, r"\| T1 (🟡 built, not yet seen live|✅ seen live: run \d+ [^|]*) \|")
        with open(os.path.join(ROOT, "docs", "factory", "traces", "README.md")) as f:
            self.assertIn("live trace", f.read())


if __name__ == "__main__":
    unittest.main()
