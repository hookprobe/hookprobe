#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The heal loop does not repair what the default branch already fixed (#3044 repaired a test that #3031 had fixed 80
minutes before): run.main_fixed at triage and, through `run.py kill-switch --job propose --kind heal`, again before a
proposal is pushed. The end-to-end check of triage is trace_drill.py's `already-fixed` scenario."""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "tools", "ci", "heal"))
sys.path.insert(0, os.path.join(ROOT, "tools", "factory"))
import heal_trace  # noqa: E402
import run  # noqa: E402
import triage_run  # noqa: E402

FAILED, FAILED_SHA, NEWER_SHA = 500, "a" * 40, "b" * 40


class Gh:
    def __init__(self, run_id=700, conclusion="success", sha=NEWER_SHA, fail=False):
        self.run_id, self.conclusion, self.sha, self.fail, self.calls = run_id, conclusion, sha, fail, []

    def __call__(self, *args):
        self.calls.append(args)
        if self.fail:
            raise RuntimeError("gh api: HTTP 403")
        path = args[2] if args[1] == "--paginate" else args[1]
        if "/workflows/ci.yml/runs?branch=main&event=push&status=completed" in path:
            return json.dumps({"id": self.run_id, "status": "completed"})
        if path.endswith("/jobs?per_page=100"):
            return json.dumps({"name": "g1 · unit tests", "conclusion": self.conclusion})
        assert path == f"repos/o/r/actions/runs/{self.run_id}" and args[-1] == "{head_sha}", args
        return json.dumps({"head_sha": self.sha})


def ask(gh, gate="g1"):
    return run.main_fixed("o/r", gate, "main", FAILED, FAILED_SHA, gh)


class MainFixed(unittest.TestCase):
    def test_a_newer_green_run_on_another_commit(self):
        why, check = ask(Gh())
        self.assertEqual(check, "fixed")
        self.assertTrue(why.startswith(run.MAIN_FIXED))
        self.assertIn("gate g1 is green on `main`", why)
        self.assertIn("actions/runs/700", why)

    def test_every_other_answer_goes_on(self):
        for gh, gate, want in ((Gh(conclusion="failure"), "g1", "red"), (Gh(run_id=499), "g1", "green_not_newer"),
                               (Gh(run_id=FAILED), "g1", "green_not_newer"),
                               (Gh(sha=FAILED_SHA), "g1", "green_same_commit"), (Gh(), "g2", "none"),
                               (Gh(conclusion="cancelled"), "g1", "none"), (Gh(fail=True), "g1", "unreadable"),
                               (Gh(sha="not a commit"), "g1", "unreadable")):
            self.assertEqual(ask(gh, gate), ("", want))

    def test_triage(self):
        r = {"id": FAILED, "head_sha": FAILED_SHA}
        ok, why, check = triage_run.main_allows("o/r", "g1", "main", r, Gh())
        self.assertEqual((ok, check), (False, "fixed"))
        self.assertEqual(triage_run.main_allows("o/r", "g1", "main", r, Gh(fail=True)), (True, "", "unreadable"))
        out = {"action": "autofix", "is_default_branch": "true", "attempts": "0", "model_ok": "false",
               "proposal_ok": "not-checked", "spend_ok": "not-checked"}
        self.assertEqual(heal_trace.route(out, {"action": "autofix"}, {"main_fixed": True, "refusal": why}),
                         ("main_fixed", why))

    def propose(self, gh, **env):
        """`run.py kill-switch --job propose --kind heal` as autoheal.yml's propose step runs it."""
        with tempfile.TemporaryDirectory() as d:
            ev, out, tr = (os.path.join(d, n) for n in ("event.json", "out", "propose.jsonl"))
            with open(ev, "w") as f:
                json.dump({"repository": {"default_branch": "main"},
                           "workflow_run": {"id": FAILED, "head_sha": FAILED_SHA}}, f)
            e = dict({"GITHUB_EVENT_PATH": ev, "GITHUB_OUTPUT": out, "GITHUB_REPOSITORY": "o/r", "GATE": "g1",
                      "GITHUB_RUN_ID": "9", "GITHUB_RUN_ATTEMPT": "1", "RUNNER_TEMP": d, "SIG": "test_failure-0"}, **env)
            with mock.patch.dict(os.environ, e, clear=True), mock.patch.object(run, "gh", gh), \
                    contextlib.redirect_stdout(io.StringIO()):
                rc = run.main(["kill-switch", "--job", "propose", "--kind", "heal", "--trace", tr])
            read = lambda p: open(p).read() if os.path.exists(p) else ""  # noqa: E731
            return rc, read(out), [json.loads(l) for l in read(tr).splitlines()]

    def events(self, evs):
        return [(e["op"]["name"], e["op"]["status"], e["attrs"].get("main_check", e["attrs"].get("stopped_at")))
                for e in evs if not e["op"]["name"].startswith("job.")]

    def test_propose_stops(self):
        rc, out, evs = self.propose(Gh())
        self.assertEqual(rc, run.KILL_SWITCH_EXIT)
        self.assertIn("stopped=main already fixed: gate g1", out)
        self.assertEqual(self.events(evs), [("scope.checked", "blocked", "fixed"), ("run.blocked", "blocked", "main_fixed")])

    def test_propose_goes_on_and_the_trace_says_what_was_read(self):
        for gh, status, check in ((Gh(conclusion="failure"), "ok", "red"), (Gh(fail=True), "unknown", "unreadable")):
            rc, out, evs = self.propose(gh)
            self.assertEqual((rc, out), (0, ""))
            self.assertEqual(self.events(evs), [("scope.checked", status, check)])

    def test_propose_never_asks_for_a_canary(self):
        gh = Gh()
        self.assertEqual(self.propose(gh, CANARY_BRANCH="canary/heal-20261216")[:2], (0, ""))
        self.assertEqual(gh.calls, [])

    def test_the_record_keeps_the_reason(self):
        f = {"action": "autofix", "triage_result": "success", "agent_result": "success", "key_ok": "true",
             "invoked": "true", "propose_result": "success", "propose_stopped": "main already fixed: gate g1 is green"}
        self.assertEqual(heal_trace.heal_state(f), ("not_proposed", "blocked", f["propose_stopped"]))


if __name__ == "__main__":
    unittest.main()
