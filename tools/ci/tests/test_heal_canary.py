# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""VAE v1 phase 15, the controlled heal failure drill (docs/factory/live-proofs.md): autoheal.yml heals a
canary/heal-<YYYYMMDD> branch only while vars.FACTORY_HEAL_CANARY is exactly `on`, only for a workflow_dispatch of
ci on that branch, and only when triage (trusted code, read-only compare API) has seen that the branch is the
default branch plus ONE commit adding the canary test and nothing else. Unset, every decision is today's. The
end-to-end checks are trace_drill.py's `canary`, `canary-off` and `canary-extra-file` scenarios and its self-test
mutations (the variable check removed, the pull request against main, the judge not on the canary commit)."""
import contextlib
import io
import json
import os
import re
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "tools", "ci", "heal"))
import heal_trace  # noqa: E402
import triage_run  # noqa: E402

HEAD, MB, OTHER = "c" * 40, "b" * 40, "d" * 40
BRANCH = "canary/heal-20261216"
ON = {"FACTORY_HEAL_CANARY": "on"}


def good(**kw) -> dict:
    """The compare answer of a well-formed canary branch (main...HEAD)."""
    d = {"status": "ahead", "ahead_by": 1, "behind_by": 0, "merge_base": MB,
         "commits": [{"sha": HEAD, "parents": [MB]}],
         "files": [{"filename": triage_run.CANARY_FILE, "status": "added"}]}
    d.update(kw)
    return d


def run(**kw) -> dict:
    r = {"name": "ci", "event": "workflow_dispatch", "head_branch": BRANCH, "head_sha": HEAD}
    r.update(kw)
    return r


class Compare:
    def __init__(self, answer=None, fail=False):
        self.answer, self.fail, self.calls = answer if answer is not None else good(), fail, []

    def __call__(self, sha):
        self.calls.append(sha)
        if self.fail:
            raise RuntimeError("HTTP 502")
        return self.answer


class Decision(unittest.TestCase):
    def decide(self, r=None, env=ON, cmp=None):
        cmp = cmp or Compare()
        ok, why = triage_run.canary_decision(r or run(), "main", "o/r", env=env, compare=cmp)
        return ok, why, cmp

    def test_admitted(self):
        ok, why, cmp = self.decide()
        self.assertTrue(ok, why)
        self.assertIn("admitted", why)
        self.assertEqual(cmp.calls, [HEAD])

    def test_main_moved_since_the_branch_was_made_still_admitted(self):
        # the parent is an older default-branch commit: the merge base, still reviewed code
        ok, why, _ = self.decide(cmp=Compare(good(behind_by=3, status="diverged")))
        self.assertTrue(ok, why)

    def test_variable_unset_or_not_exactly_on_refuses_without_an_api_call(self):
        for env in ({}, {"FACTORY_HEAL_CANARY": ""}, {"FACTORY_HEAL_CANARY": "On"}, {"FACTORY_HEAL_CANARY": "yes"},
                    {"FACTORY_HEAL_CANARY": "on "}, {"FACTORY_HEAL_CANARY": "true"}):
            ok, why, cmp = self.decide(env=env)
            self.assertFalse(ok, env)
            self.assertIn("FACTORY_HEAL_CANARY", why)
            self.assertEqual(cmp.calls, [], env)

    def test_wrong_branch_name(self):
        for b in ("canary/heal-2026121", "canary/heal-202612160", "canary/heal-20261216x", "canary/heal-20261216/x",
                  "xcanary/heal-20261216", "canary/heal-", "main", "canary/Heal-20261216", "", None):
            ok, why, cmp = self.decide(run(head_branch=b))
            self.assertFalse(ok, b)
            self.assertEqual(cmp.calls, [], b)

    def test_push_schedule_or_another_workflow_refused(self):
        for r in (run(event="push"), run(event="schedule"), run(event="pull_request"), run(name="nightly"),
                  run(name="build-heqk"), run(head_sha="abc"), run(head_sha="C" * 40)):
            ok, why, cmp = self.decide(r)
            self.assertFalse(ok, r)
            self.assertEqual(cmp.calls, [], r)

    def test_two_commits(self):
        ok, why, _ = self.decide(cmp=Compare(good(ahead_by=2, commits=[{"sha": OTHER, "parents": [MB]},
                                                                        {"sha": HEAD, "parents": [OTHER]}])))
        self.assertFalse(ok)
        self.assertIn("not exactly 1", why)
        # ahead_by forged to 1 with two commits listed: still refused
        ok, why, _ = self.decide(cmp=Compare(good(commits=[{"sha": OTHER, "parents": [MB]},
                                                            {"sha": HEAD, "parents": [OTHER]}])))
        self.assertFalse(ok)

    def test_a_commit_touching_another_file(self):
        for files in ([{"filename": triage_run.CANARY_FILE, "status": "added"}, {"filename": "src/x.rs", "status": "modified"}],
                      [{"filename": triage_run.CANARY_FILE, "status": "modified"}],
                      [{"filename": "tools/ci/heal/triage_run.py", "status": "modified"}],
                      [{"filename": triage_run.CANARY_FILE + ".bak", "status": "added"}], [], None):
            ok, why, _ = self.decide(cmp=Compare(good(files=files)))
            self.assertFalse(ok, files)
            self.assertIn("nothing else", why)

    def test_the_commit_must_be_the_head_on_the_merge_base(self):
        for c in (good(commits=[{"sha": OTHER, "parents": [MB]}]),                 # not the run's head
                  good(commits=[{"sha": HEAD, "parents": [OTHER]}]),               # parent is not the merge base
                  good(commits=[{"sha": HEAD, "parents": [MB, OTHER]}]),           # a merge commit
                  good(merge_base=None), good(commits=[]), good(commits=None), good(ahead_by=0), "nonsense"):
            ok, why, _ = self.decide(cmp=Compare(c))
            self.assertFalse(ok, c)

    def test_fail_closed(self):
        ok, why, _ = self.decide(cmp=Compare(fail=True))
        self.assertFalse(ok)
        self.assertIn("could not be compared", why)

    def test_should_file_issues_is_unchanged(self):
        self.assertFalse(triage_run.should_file_issues(run(), "main"))
        self.assertTrue(triage_run.should_file_issues(run(head_branch="main", event="push"), "main"))


class Main(unittest.TestCase):
    """triage_run.main end to end with a fake `gh`: what is written and which calls are made."""

    def main(self, r, env, compare=None):
        sig, calls = "test_failure-0123456789ab", []

        def fake_gh(*args, input_text=None):
            calls.append(args)
            if args[:2] == ("api", "repos/o/r/actions/runs/1"):
                return json.dumps(r)
            if args[0] == "api" and "jobs" in args[2]:
                return json.dumps([{"id": 5, "name": "g1 · clippy ratchet + unit tests"}])
            if args[0] == "api" and "/compare/" in args[1]:
                return json.dumps(compare if compare is not None else good())
            if args[:2] == ("issue", "list"):
                return "[]"
            if args[:2] == ("issue", "create"):
                return "https://github.com/o/r/issues/12\n"
            return ""

        d = {"category": "test_failure", "action": "autofix", "gate": "g1", "signature": sig, "ids": [],
             "evidence": ["test result: FAILED"], "hits": 1}
        base_env = {"FACTORY_HEAL_CANARY": "", "FACTORY_AGENTS": "off"}   # the kill switch stops before any model
        with tempfile.TemporaryDirectory() as t, contextlib.redirect_stdout(io.StringIO()), \
                patch.object(triage_run, "gh", side_effect=fake_gh), \
                patch.object(triage_run, "fetch_job_log", return_value="x"), \
                patch.object(triage_run.classify, "classify_text", return_value=dict(d)), \
                patch.dict(os.environ, dict(base_env, GITHUB_OUTPUT=os.path.join(t, "gho"), **env)), \
                patch.object(sys, "argv", ["triage_run.py", "--repo", "o/r", "--run-id", "1", "--logs-dir", t]):
            self.assertEqual(triage_run.main(), 0)
            with open(os.path.join(t, "gho")) as f:
                out = dict(ln.rstrip("\n").split("=", 1) for ln in f)
        return out, calls

    def assertToday(self, out, calls):
        self.assertEqual((out["is_default_branch"], out["canary"], out["canary_branch"], out["base_sha"]),
                         ("false", "false", "", ""))
        self.assertEqual((out["model_ok"], out["spend_ok"], out["proposal_ok"]),
                         ("not-checked", "not-checked", "not-checked"))
        self.assertFalse([c for c in calls if c[:1] in (("issue",), ("label",))], calls)

    def test_variable_unset_is_todays_decision_with_no_extra_call(self):
        out, calls = self.main(run(), {})
        self.assertToday(out, calls)
        self.assertFalse([c for c in calls if "/compare/" in str(c)])
        # the same run on a branch with any other name: the same outputs
        other, _ = self.main(run(head_branch="feature/x"), {})
        self.assertEqual(out, other)

    def test_admitted_then_the_kill_switch_still_applies(self):
        out, calls = self.main(run(head_sha=HEAD), ON)
        self.assertEqual((out["is_default_branch"], out["canary"], out["canary_branch"], out["base_sha"]),
                         ("true", "true", BRANCH, HEAD))
        self.assertEqual(out["model_ok"], "false")          # FACTORY_AGENTS=off: no agent starts
        self.assertEqual(out["issue"], "12")                # filed, so the attempt comment carries the cost
        cmp = [c for c in calls if c[0] == "api" and "/compare/" in c[1]]
        self.assertEqual(cmp, [("api", f"repos/o/r/compare/main...{HEAD}", "-q", triage_run.CANARY_JQ)])

    def test_admitted_canary_still_meets_the_concurrency_limit_and_the_daily_cap(self):
        allow = {"FACTORY_AGENTS": "on"}
        with patch.object(triage_run, "proposal_allows", return_value=(True, "", "")), \
                patch.object(triage_run, "gateway_allows", return_value=(True, "")), \
                patch.object(triage_run, "concurrency_allows", return_value=(False, "2 agent runs already in progress")), \
                patch.object(triage_run, "spend_allows") as spend:
            out, _ = self.main(run(head_sha=HEAD), dict(ON, **allow))
            spend.assert_not_called()
        self.assertEqual((out["canary"], out["is_default_branch"], out["model_ok"]), ("true", "true", "false"))
        with patch.object(triage_run, "proposal_allows", return_value=(True, "", "")), \
                patch.object(triage_run, "gateway_allows", return_value=(True, "")), \
                patch.object(triage_run, "concurrency_allows", return_value=(True, "")), \
                patch.object(triage_run, "spend_allows", return_value=(False, "daily dollar cap reached (50 USD)")):
            out, _ = self.main(run(head_sha=HEAD), dict(ON, **allow))
        self.assertEqual((out["canary"], out["model_ok"], out["spend_ok"]), ("true", "true", "false"))
        # and with every check passing, the canary's agent may start (the agent job's `if:` reads these)
        with patch.object(triage_run, "proposal_allows", return_value=(True, "", "")), \
                patch.object(triage_run, "gateway_allows", return_value=(True, "")), \
                patch.object(triage_run, "concurrency_allows", return_value=(True, "")), \
                patch.object(triage_run, "spend_allows", return_value=(True, "")):
            out, _ = self.main(run(head_sha=HEAD), dict(ON, **allow))
        self.assertEqual((out["proposal_ok"], out["model_ok"], out["spend_ok"], out["base_sha"]),
                         ("true", "true", "true", HEAD))

    def test_refusals_are_todays_decision(self):
        for r, cmp in ((run(event="push"), None), (run(name="nightly"), None),
                       (run(), good(ahead_by=2)), (run(), good(files=[{"filename": "x", "status": "added"}]))):
            out, calls = self.main(r, ON, cmp)
            self.assertToday(out, calls)


class Trace(unittest.TestCase):
    class JT:
        def __init__(self):
            self.events = []

        def set_signature(self, *a, **k):
            pass

        def store(self, *a, **k):
            return None

        def emit(self, name, status, **kw):
            self.events.append((name, kw.get("attrs") or {}))
            return {"event_id": "1"}

        def problem(self, text):
            raise AssertionError(text)

    TOP = {"gate": "g1", "category": "test_failure", "action": "autofix", "signature": "s", "job": "g1"}

    def events(self, out, facts):
        jt = self.JT()
        heal_trace.triage(jt, {"id": 5, "head_sha": HEAD}, self.TOP, out, [self.TOP], facts)
        return jt.events

    def test_admitted_canary_is_recorded_with_its_reason(self):
        out = {"action": "autofix", "signature": "s", "attempts": "0", "is_default_branch": "true", "canary": "true",
               "canary_branch": BRANCH, "base_sha": HEAD, "model_ok": "false", "spend_ok": "not-checked",
               "proposal_ok": "not-checked"}
        evs = self.events(out, {"dry_run": False, "kill_switch": True, "refusal": "kill switch: FACTORY_AGENTS=off",
                                "canary": {"admitted": True, "reason": "admitted: ..."}})
        claimed = [a for n, a in evs if n == "run.claimed"][0]
        self.assertEqual((claimed["canary"], claimed["canary_branch"], claimed["canary_base_sha"]), (True, BRANCH, HEAD))
        self.assertTrue(claimed["canary_reason"])
        budget = [a for n, a in evs if n == "budget.checked"][0]
        self.assertEqual((budget["canary"], budget["default_branch_commit"]), (True, False))
        blocked = [a for n, a in evs if n == "run.blocked"][0]
        self.assertEqual((blocked["route"], blocked["canary"]), ("kill_switch", True))

    def test_refused_canary_says_why(self):
        out = {"action": "autofix", "signature": "s", "attempts": "0", "is_default_branch": "false", "canary": "false"}
        evs = self.events(out, {"dry_run": False, "canary": {"admitted": False,
                                                             "reason": "vars.FACTORY_HEAL_CANARY is not 'on'"}})
        claimed = [a for n, a in evs if n == "run.claimed"][0]
        self.assertIs(claimed["canary"], False)
        blocked = [a for n, a in evs if n == "run.blocked"][0]
        self.assertEqual(blocked["route"], "not_eligible")
        self.assertIn("FACTORY_HEAL_CANARY is not 'on'", blocked["reason"])
        self.assertFalse([n for n, _ in evs if n == "budget.checked"])

    def test_no_canary_attrs_for_another_branch(self):
        out = {"action": "autofix", "signature": "s", "attempts": "0", "is_default_branch": "true", "canary": "false",
               "model_ok": "true", "spend_ok": "true", "proposal_ok": "true"}
        evs = self.events(out, {"dry_run": False})
        for _, a in evs:
            self.assertFalse({k for k in a if k.startswith("canary")}, a)


class Workflow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(ROOT, ".github", "workflows", "autoheal.yml"), encoding="utf-8") as f:
            cls.text = f.read()
        cls.jobs = yaml.safe_load(cls.text)["jobs"]

    CHECKOUT = 'if [ -n "$BASE_SHA" ]; then git checkout -q --detach "$BASE_SHA"; fi'
    ONTO_MAIN = ('if [ -z "$BASE_SHA" ] && ! git diff --quiet HEAD "origin/$DEFAULT_BRANCH" -- .github/workflows; '
                 'then git checkout -q --detach "origin/$DEFAULT_BRANCH"; fi')

    def step(self, jid, sid):
        return next(st for st in self.jobs[jid]["steps"] if st.get("id") == sid)

    def test_triage_reads_the_variable_and_hands_on_the_canary(self):
        self.assertEqual(self.step("triage", "t")["env"]["FACTORY_HEAL_CANARY"], "${{ vars.FACTORY_HEAL_CANARY }}")
        self.assertEqual(self.text.count("vars.FACTORY_HEAL_CANARY }}"), 1)   # read in triage only
        for k in ("canary", "canary_branch", "base_sha"):
            self.assertEqual(self.jobs["triage"]["outputs"][k], "${{ steps.t.outputs.%s }}" % k)
        self.assertEqual(self.jobs["triage"]["permissions"],
                         {"actions": "read", "contents": "read", "issues": "write", "pull-requests": "read"})

    def test_the_agent_condition_is_unchanged(self):
        cond = self.jobs["agent"]["if"]
        for kept in ("needs.triage.outputs.action == 'autofix'", "needs.triage.outputs.is_default_branch == 'true'",
                     "needs.triage.outputs.proposal_ok == 'true'", "needs.triage.outputs.spend_ok == 'true'",
                     "needs.triage.outputs.model_ok == 'true'", "fromJSON(needs.triage.outputs.attempts) < 2"):
            self.assertIn(kept, cond)
        self.assertNotIn("||", cond)
        self.assertNotIn("canary", cond)

    def test_the_four_jobs_start_from_the_canary_commit_only_when_triage_says_so(self):
        for jid in ("agent", "judge", "regate", "propose"):
            self.assertEqual(self.jobs[jid]["env"]["BASE_SHA"], "${{ needs.triage.outputs.base_sha }}", jid)
            runs = "\n".join(str(st.get("run", "")) for st in self.jobs[jid]["steps"])
            self.assertEqual(runs.count(self.CHECKOUT), 1, jid)
            # besides the guarded checkout, BASE_SHA changes only inside the pull request line (Amendment A3), which an
            # empty MAIN_SHA (every canary and every failure of main) skips
            rest = [ln for ln in runs.splitlines() if "BASE_SHA" in ln and self.CHECKOUT not in ln]
            # propose also reads it once: with no BASE_SHA, and main's workflows changed, today's main is the base
            # (test_push_after_main_moved.py runs that line). It sets nothing.
            rest = [ln for ln in rest if not (jid == "propose" and ln == self.ONTO_MAIN)]
            self.assertTrue(rest and all('--main "$MAIN_SHA"' in ln or jid == "agent" for ln in rest), (jid, rest))
            self.assertIn('if [ -n "$MAIN_SHA" ]; then', runs, jid)
        self.assertEqual(self.text.count(self.CHECKOUT), 4)
        for jid in ("triage", "rerun", "review", "record", "refresh", "nudge"):
            self.assertNotIn("BASE_SHA", json.dumps(self.jobs[jid]), jid)

    def test_trusted_copies_are_taken_before_the_switch_and_the_base_after(self):
        for jid, sid, first in (("judge", "guard", "cp tools/ci/heal/autofix_guard.py"),
                                ("propose", "pr", 'cp tools/factory/run.py "$RUNNER_TEMP/factory_run.py"')):
            script = self.step(jid, sid)["run"]
            i, j, k = script.index(first), script.index(self.CHECKOUT), script.index("BASE=$(git rev-parse HEAD)")
            self.assertLess(i, j, jid)
            self.assertLess(j, k, jid)
            self.assertLess(k, script.index(" am "), jid)
        apply = self.step("regate", "apply")["run"]
        self.assertLess(apply.index(self.CHECKOUT), apply.index('!= "$JUDGED_BASE"'))
        heal = self.step("agent", "heal")["run"]
        self.assertLess(heal.index(self.CHECKOUT), heal.index("tools/ci/heal/heal.py"))

    def test_the_pull_request_is_a_draft_against_the_canary_branch_and_nothing_pushes_main(self):
        self.assertEqual(self.jobs["propose"]["env"]["CANARY_BRANCH"], "${{ needs.triage.outputs.canary_branch }}")
        script = self.step("propose", "pr")["run"]
        creates = re.findall(r"gh pr create [^\n]*", script)
        self.assertEqual(creates, ['gh pr create --draft --base "${CANARY_BRANCH:-$DEFAULT_BRANCH}" --head "$BR" \\'])
        pushes = re.findall(r"git [^\n]*\bpush\b[^\n]*", self.text)
        self.assertEqual(pushes, ['git -c core.hooksPath=/dev/null push --no-verify -q origin "$BR"'])
        self.assertIn('BR="autofix/${SIG}-r${GITHUB_RUN_ID}"', script)
        self.assertNotIn("CANARY_BRANCH", json.dumps({k: v for k, v in self.jobs.items() if k != "propose"}))

    def test_no_expression_inside_a_run_script(self):
        for jid, job in self.jobs.items():
            for st in job["steps"]:
                self.assertNotIn("${{", str(st.get("run", "")), (jid, st.get("name") or st.get("id")))


if __name__ == "__main__":
    unittest.main()
