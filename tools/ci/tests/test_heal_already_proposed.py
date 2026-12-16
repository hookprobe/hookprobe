# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""ADR 0084 P1 for the heal loop: before any model starts, triage asks whether a heal for the same failure
signature is already proposed, an OPEN pull request from an `autofix/<signature>-r<run id>` branch of this
repository (the name autoheal.yml's propose job gives it). If so, no agent starts, no attempt is spent, and the
run ends `already_proposed`. An unreadable list is a refusal. The end-to-end check is trace_drill.py's
`already-proposed` scenario."""
import json
import os
import sys
import unittest

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "tools", "ci", "heal"))
import heal_trace  # noqa: E402
import triage_run  # noqa: E402

SIG = "test_failure-0123456789ab"
JOBS = ("triage", "rerun", "agent", "judge", "regate", "review", "propose")


def pr(number, ref, repo="o/r"):
    return {"number": number, "ref": ref, "repo": repo}


class Gh:
    def __init__(self, pulls=(), fail=False):
        self.pulls, self.fail, self.calls = list(pulls), fail, []

    def __call__(self, *args):
        self.calls.append(args)
        if self.fail:
            raise RuntimeError("gh api: HTTP 502")
        assert args[:3] == ("api", "--paginate", "repos/o/r/pulls?state=open&per_page=100"), args
        return "\n".join(json.dumps(p) for p in self.pulls)


class Marker(unittest.TestCase):
    def test_the_branch_the_propose_job_names_is_the_marker(self):
        with open(os.path.join(ROOT, ".github", "workflows", "autoheal.yml"), encoding="utf-8") as f:
            text = f.read()
        self.assertEqual(text.count('BR="autofix/${SIG}-r${GITHUB_RUN_ID}"'), 1)
        self.assertTrue(triage_run.heal_branch_rx(SIG).fullmatch(f"autofix/{SIG}-r12345"))

    def test_only_this_signature_on_a_branch_of_this_repository(self):
        prs = [pr(10, f"autofix/{SIG}-r1"), pr(11, f"autofix/{SIG}-r2", "mallory/r"),   # a fork: never
               pr(12, f"autofix/{SIG}-r3x"), pr(13, f"autofix/{SIG}-r"), pr(14, f"autofix/{SIG}x-r4"),
               pr(15, f"autofix/{SIG}-r5-r6"), pr(16, f"xautofix/{SIG}-r7"), pr(17, f"factory/{SIG}-r8"),
               pr(18, "autofix/test_failure-0123456789-r9"), pr(19, None), pr(20, f"autofix/{SIG}-r20")]
        self.assertEqual(triage_run.same_signature_proposals(prs, SIG, "o/r"), [10, 20])
        # a signature with regex characters is matched literally
        self.assertEqual(triage_run.same_signature_proposals([pr(1, "autofix/aXb-r1")], "a.b", "o/r"), [])


class Allows(unittest.TestCase):
    def test_no_open_proposal(self):
        gh = Gh([pr(4, "feature/x"), pr(5, "autofix/other-r1")])
        self.assertEqual(triage_run.proposal_allows("o/r", SIG, gh), (True, "", ""))

    def test_an_open_proposal_refuses_with_its_number(self):
        ok, why, n = triage_run.proposal_allows("o/r", SIG, Gh([pr(9, f"autofix/{SIG}-r7"), pr(8, f"autofix/{SIG}-r6")]))
        self.assertEqual((ok, n), (False, "8"))
        self.assertEqual(why, "an open heal proposal for this signature exists: #8")

    def test_fail_closed(self):
        for gh in (Gh(fail=True), Gh([{"number": "9", "ref": "autofix/x-r1", "repo": "o/r"}]), Gh([["x"]])):
            ok, why, n = triage_run.proposal_allows("o/r", SIG, gh)
            self.assertEqual((ok, n), (False, ""))
            self.assertIn("could not be read", why)


class Routes(unittest.TestCase):
    TOP = {"action": "autofix", "gate": "g1", "category": "test_failure"}
    OUT = {"action": "autofix", "is_default_branch": "true", "attempts": "0", "proposal_ok": "true",
           "model_ok": "true", "spend_ok": "true"}

    def test_route(self):
        self.assertEqual(heal_trace.route(self.OUT, self.TOP, {})[0], None)
        why, reason = heal_trace.route(dict(self.OUT, proposal_ok="false", open_pr="77", model_ok="not-checked",
                                            spend_ok="not-checked"), self.TOP, {})
        self.assertEqual((why, reason), ("already_proposed", "an open heal proposal for this signature exists: #77"))
        why, _ = heal_trace.route(dict(self.OUT, proposal_ok="false", open_pr="", model_ok="not-checked"), self.TOP,
                                  {"refusal": "the open pull requests could not be read"})
        self.assertEqual(why, "proposals_unreadable")
        # the attempt budget is still the first answer
        self.assertEqual(heal_trace.route(dict(self.OUT, attempts="2", proposal_ok="false", open_pr="77"),
                                          self.TOP, {})[0], "exhausted")

    def test_state(self):
        r = {f"{j}_result": "skipped" for j in JOBS}
        base = dict(r, triage_result="success", action="autofix")
        self.assertEqual(heal_trace.heal_state(dict(base, proposal_ok="false", open_pr="77")),
                         ("already_proposed", "blocked", "an open heal proposal for this signature exists: #77"))
        state, status, reason = heal_trace.heal_state(dict(base, proposal_ok="false", open_pr=""))
        self.assertEqual((state, status), ("escalated", "blocked"))
        self.assertIn("could not be read", reason)
        self.assertEqual(heal_trace.heal_state(dict(base, proposal_ok="false", open_pr="7; rm"))[0], "escalated")
        self.assertEqual(heal_trace.heal_state(dict(base, proposal_ok="true"))[0], "escalated")

    def test_run_blocked_names_the_open_pull_request(self):
        class JT:
            events = []

            def set_signature(self, *a, **k):
                pass

            def store(self, *a, **k):
                return None

            def emit(self, name, status, **kw):
                self.events.append((name, kw.get("attrs") or {}))
                return {"event_id": "1"}

            def problem(self, text):
                raise AssertionError(text)
        jt = JT()
        out = dict(self.OUT, proposal_ok="false", open_pr="77", model_ok="not-checked", spend_ok="not-checked",
                   signature=SIG, issue="12")
        heal_trace.triage(jt, {"id": 5}, dict(self.TOP, signature=SIG), out, [self.TOP], {"dry_run": False})
        blocked = [a for n, a in jt.events if n == "run.blocked"]
        self.assertEqual(blocked, [{"route": "already_proposed", "stopped_at": "triage", "open_pr": 77,
                                    "reason": "an open heal proposal for this signature exists: #77"}])
        budget = [a for n, a in jt.events if n == "budget.checked"]
        self.assertEqual(budget[0]["reason"], "")      # not a budget refusal


class Workflow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(ROOT, ".github", "workflows", "autoheal.yml"), encoding="utf-8") as f:
            cls.jobs = yaml.safe_load(f)["jobs"]

    def test_the_agent_needs_no_open_proposal(self):
        self.assertEqual(self.jobs["triage"]["outputs"]["proposal_ok"], "${{ steps.t.outputs.proposal_ok }}")
        self.assertEqual(self.jobs["triage"]["outputs"]["open_pr"], "${{ steps.t.outputs.open_pr }}")
        cond = self.jobs["agent"]["if"]
        self.assertIn("needs.triage.outputs.proposal_ok == 'true'", cond)
        self.assertNotIn("||", cond)

    def test_triage_gains_only_pull_requests_read(self):
        self.assertEqual(self.jobs["triage"]["permissions"],   # contents: read is phase 15's (the canary's compare)
                         {"actions": "read", "contents": "read", "issues": "write", "pull-requests": "read"})
        self.assertNotIn("secrets.", json.dumps(self.jobs["triage"]))
        env = next(st for st in self.jobs["triage"]["steps"] if st.get("id") == "t")["env"]
        self.assertEqual(env["GH_TOKEN"], "${{ github.token }}")

    def test_the_record_job_is_told(self):
        step = next(st for st in self.jobs["record"]["steps"] if "heal_trace.py record" in str(st.get("run", "")))
        self.assertEqual(step["env"]["R_PROPOSAL_OK"], "${{ needs.triage.outputs.proposal_ok }}")
        self.assertEqual(step["env"]["R_OPEN_PR"], "${{ needs.triage.outputs.open_pr }}")

    def test_no_expression_inside_a_run_script(self):
        for jid, job in self.jobs.items():
            for st in job["steps"]:
                self.assertNotIn("${{", str(st.get("run", "")), (jid, st.get("name") or st.get("id")))


class TriageOrder(unittest.TestCase):
    def test_the_open_proposal_check_comes_first_and_its_outputs_are_written(self):
        with open(triage_run.__file__, encoding="utf-8") as f:
            src = f.read()
        i, j, k = (src.index(s) for s in ("proposal_allows(a.repo", "gateway_allows()\n", "spend_allows(a.repo, facts"))
        self.assertLess(i, j)
        self.assertLess(j, k)
        self.assertIn('"proposal_ok": proposal_ok, "open_pr": open_pr', src)


if __name__ == "__main__":
    unittest.main()
