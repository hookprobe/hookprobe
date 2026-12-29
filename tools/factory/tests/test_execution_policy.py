# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""VAE v1 M6: the kill switch (vars.FACTORY_AGENTS) and docs/factory/execution-policy.md.

The switch: read by the claims that could start a model (factory.yml claim, autoheal.yml triage, factory-probe.yml
gate), read AGAIN by each job past the claim that starts a model or opens a pull request (agent, review, propose of
factory.yml and autoheal.yml), by no CI workflow, and `off` stops a factory claim before any API call. The probe's
runs count toward the dollar caps. The policy: every `file:line` it names exists and every drill it names is a drill
scenario. No test here starts a model or opens a connection."""
import glob
import json
import os
import re
import sys
import unittest

FACTORY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(os.path.dirname(FACTORY))
sys.path.insert(0, FACTORY)
import run  # noqa: E402

POLICY = os.path.join(ROOT, "docs", "factory", "execution-policy.md")
WORKFLOWS = os.path.join(ROOT, ".github", "workflows")
# The workflows that start a model, and the one job of each that reads the switch first.
MODEL_WORKFLOWS = {"factory.yml": "claim", "autoheal.yml": "triage", "factory-probe.yml": "gate"}
# ... and the jobs past it that read it again before they start a model or open a pull request (VAE v1 M6).
INFLIGHT_WORKFLOWS = {"factory.yml": ("agent", "review", "propose"), "autoheal.yml": ("agent", "review", "propose")}
KS_ENV = "FACTORY_AGENTS: ${{ vars.FACTORY_AGENTS }}"
CI_WORKFLOWS = ("ci.yml", "build-heqk.yml", "nightly.yml", "arm-gates.yml", "metal.yml", "release.yml")


class GhMustNotBeCalled:
    def __init__(self):
        self.calls = []

    def __call__(self, *args):
        self.calls.append(args)
        raise AssertionError(f"gh was called with the kill switch off: {args}")


def event():
    return {"action": "labeled", "label": {"name": "factory:docs-fix"}, "sender": {"login": "maintainer"},
            "issue": {"number": 7, "state": "open", "title": "t", "body": "b"}}


def jobs_of(text: str) -> dict:
    """job id -> its text, by indentation (stdlib only: no YAML parser)."""
    body = text[text.index("\njobs:\n") + len("\njobs:\n"):]
    out, cur = {}, None
    for line in body.splitlines():
        m = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if m:
            cur = m.group(1)
            out[cur] = ""
        elif cur:
            out[cur] += line + "\n"
    return out


def ready(state, **types):
    return lambda: {"state": state, "task_types": {k: {"allowed": v} for k, v in types.items()}}


class Readiness(unittest.TestCase):
    """VAE v1 phase 12: the readiness state read at the claim (run.readiness_reason, vars.FACTORY_READINESS)."""

    def test_report_records_and_refuses_nothing(self):
        for raw in (None, "", "report", " Report "):
            env, facts = ({} if raw is None else {"FACTORY_READINESS": raw}), {}
            for check in (ready("Blocked"), ready("Restricted", **{"docs-fix": False}), ready("Ready")):
                self.assertEqual(run.readiness_reason("docs-fix", env, check, facts), "")
            self.assertEqual(facts["readiness"], {"mode": "report", "type": "docs-fix", "state": "Ready", "allowed": False})

    def test_enforce(self):
        env, facts = {"FACTORY_READINESS": "enforce"}, {}
        self.assertEqual(run.readiness_reason("docs-fix", env, ready("Ready"), facts), "")
        self.assertEqual(run.readiness_reason("docs-fix", env, ready("Restricted", **{"docs-fix": True}), facts), "")
        self.assertEqual(facts["readiness"], {"mode": "enforce", "type": "docs-fix", "state": "Restricted", "allowed": True})
        why = run.readiness_reason("cleanup", env, ready("Restricted", **{"docs-fix": True}))
        self.assertIn("Restricted and the evidence for task type cleanup is not current", why)
        for types in ({}, {"docs-fix": True}):   # Blocked: no type runs, whatever its own evidence
            self.assertIn("factory readiness is Blocked: no run starts", run.readiness_reason("docs-fix", env, ready("Blocked", **types)))

    def test_fail_closed(self):
        boom = lambda: 1 / 0   # noqa: E731
        facts = {}
        self.assertIn("could not be established (ZeroDivisionError)",
                      run.readiness_reason("docs-fix", {"FACTORY_READINESS": "enforce"}, boom, facts))
        self.assertEqual(facts["readiness"]["state"], "unknown")
        self.assertEqual(run.readiness_reason("docs-fix", {}, boom), "")           # report: recorded, not refused
        for typo in ("on", "enforced", "1", "off"):                                # a typo never turns the check off
            self.assertTrue(run.readiness_reason("docs-fix", {"FACTORY_READINESS": typo}, ready("Blocked")), typo)
        self.assertTrue(run.readiness_reason("docs-fix", {"FACTORY_READINESS": "enforce"}, lambda: {"state": "Restricted"}))

    def test_the_claim_refuses_before_the_caps_and_counts_nothing(self):
        gh, facts = Gh(), {}
        res = run.claim(event(), "o/r", "", gh, env={"FACTORY_READINESS": "enforce"}, facts=facts,
                        readiness_fn=ready("Restricted", cleanup=True))
        self.assertEqual((res["proceed"], res["state"]), ("false", "blocked"))
        self.assertIn("task type docs-fix is not current", res["reason"])
        self.assertIn("(no model was started)", res["reason"])
        self.assertEqual(facts["stopped_at"], "readiness")
        self.assertNotIn("budget", facts)
        self.assertFalse([c for c in gh.calls if "issues/comments" in str(c)])   # the month was not even counted
        facts = {}
        res = run.claim(event(), "o/r", "", Gh(), env={"FACTORY_READINESS": "enforce"}, facts=facts,
                        readiness_fn=ready("Restricted", **{"docs-fix": True}))
        self.assertNotEqual(facts.get("stopped_at"), "readiness")
        self.assertEqual(facts["readiness"]["allowed"], True)

    def test_the_real_check_runs_offline_on_this_checkout(self):
        facts = {}
        self.assertEqual(run.readiness_reason("docs-fix", {}, None, facts), "")
        self.assertIn(facts["readiness"]["state"], ("Ready", "Restricted", "Blocked"))

    def test_both_workflows_pass_the_variable_to_the_job_that_decides(self):
        for wf, job in (("factory.yml", "claim:"), ("autoheal.yml", "triage:")):
            with open(os.path.join(ROOT, ".github", "workflows", wf), encoding="utf-8") as f:
                text = f.read()
            self.assertEqual(text.count("FACTORY_READINESS: ${{ vars.FACTORY_READINESS }}"), 1, wf)
            self.assertLess(text.index("\n  " + job), text.index("FACTORY_READINESS: ${{ vars.FACTORY_READINESS }}"), wf)

    def test_heal_triage(self):
        sys.path.insert(0, os.path.join(ROOT, "tools", "ci", "heal"))
        import triage_run
        import heal_trace
        self.assertEqual(triage_run.readiness_allows({}, ready("Blocked")), (True, ""))
        facts = {}
        ok, why = triage_run.readiness_allows({"FACTORY_READINESS": "enforce"}, ready("Restricted", **{"docs-fix": True}), facts)
        self.assertFalse(ok)
        self.assertIn("task type heal is not current", why)
        self.assertEqual(facts["readiness"]["type"], "heal")
        self.assertEqual(triage_run.readiness_allows({"FACTORY_READINESS": "enforce"}, ready("Restricted", heal=True)), (True, ""))
        self.assertEqual(heal_trace.route({"action": "autofix", "is_default_branch": "true", "attempts": "0"}, {},
                                          {"readiness_refused": True, "refusal": why})[0], "readiness")


class KillSwitch(unittest.TestCase):
    def test_values(self):
        for v in (None, "", "on", " ON ", "On"):
            self.assertEqual(run.kill_switch({} if v is None else {"FACTORY_AGENTS": v}), "", v)
        self.assertEqual(run.kill_switch({"FACTORY_AGENTS": "off"}), "kill switch: FACTORY_AGENTS=off")
        self.assertEqual(run.kill_switch({"FACTORY_AGENTS": " OFF"}), "kill switch: FACTORY_AGENTS=off")
        for v in ("0", "false", "no", "of"):   # fail closed: a mistyped switch is not an open one
            self.assertIn("neither on nor off", run.kill_switch({"FACTORY_AGENTS": v}), v)

    def test_off_stops_the_claim_before_any_api_call(self):
        gh, facts = GhMustNotBeCalled(), {}
        res = run.claim(event(), "o/r", "", gh, env={"FACTORY_AGENTS": "off"}, facts=facts)
        self.assertEqual((res["proceed"], res["state"], res["type"], res["issue"]), ("false", "blocked", "docs-fix", "7"))
        self.assertTrue(res["reason"].startswith("kill switch: FACTORY_AGENTS=off"), res["reason"])
        self.assertEqual(facts["stopped_at"], "kill_switch")
        self.assertNotIn("budget", facts)
        self.assertEqual(gh.calls, [])

    def test_a_label_that_is_not_a_type_still_says_nothing(self):
        ev = dict(event(), label={"name": "bug"})
        self.assertEqual(run.claim(ev, "o/r", "", GhMustNotBeCalled(), env={"FACTORY_AGENTS": "off"})["type"], "")

    def test_the_trace_records_the_stop(self):
        import tempfile
        with tempfile.TemporaryDirectory() as t:
            path = os.path.join(t, "claim.jsonl")
            facts = {}
            res = run.claim(event(), "o/r", "", GhMustNotBeCalled(), env={"FACTORY_AGENTS": "off"}, facts=facts)
            run.trace_claim(run.job_trace(path, "claim", res["type"], res["issue"]), event(), res, facts)
            with open(path) as f:
                evs = [json.loads(ln) for ln in f if ln.strip()]
        names = [e["op"]["name"] for e in evs]
        self.assertIn("run.blocked", names)
        self.assertNotIn("model.request", names)
        self.assertNotIn("budget.checked", names)
        blocked = next(e for e in evs if e["op"]["name"] == "run.blocked")
        self.assertEqual(blocked["attrs"]["stopped_at"], "kill_switch")
        self.assertIn("FACTORY_AGENTS=off", blocked["attrs"]["reason"])


# ---------------------------------------------------------------- M6: the limits closed after #2548
NOW = __import__("datetime").datetime(2026, 12, 16, 12, 0, tzinfo=__import__("datetime").timezone.utc)
TURN_REASON = "turn limit (25): the agent used its 25 turns without finishing; nothing it produced was kept"


def bot(body, at="2026-12-16T09:00:00Z", login=run.BOT_LOGIN, kind="Bot"):
    return {"body": body, "created_at": at, "login": login, "type": kind}


def record(state, reason, at="2026-12-16T09:00:00Z", counted=True):
    return bot(run.record_comment(state, reason, "docs-fix", counted=counted, cost_raw="0.4000"), at)


class Gh:
    """Stands in for `gh`: the permission, the month's comments, the issue's comments, the runs in progress and
    their jobs, the open pull requests. `fail` makes every call whose path holds it fail."""

    def __init__(self, comments=(), issue_comments=(), runs=None, jobs=None, fail=None, probes=()):
        self.comments, self.issue_comments = list(comments), list(issue_comments)
        self.runs, self.jobs, self.fail, self.calls = runs or {}, jobs or {}, fail, []
        self.probes = list(probes)
        self.base = []      # [(ci run id on main, {job name: conclusion})], newest first

    def __call__(self, *args):
        self.calls.append(args)
        path = args[2] if args[1] == "--paginate" else args[1]
        if self.fail and self.fail in path:
            raise RuntimeError("gh api: HTTP 502")
        lines = lambda xs: "\n".join(json.dumps(x) for x in xs)   # noqa: E731
        if "/collaborators/" in path:
            return json.dumps({"permission": "write", "role_name": "write"})
        if "issues/comments?since=" in path:
            return lines(self.comments)
        if re.search(r"/issues/7/comments\?", path):
            return lines(self.issue_comments)
        m = re.search(r"/actions/workflows/([\w.]+)/runs\?status=in_progress", path)
        if m:
            return lines({"id": i, "status": "in_progress"} for i in self.runs.get(m.group(1), []))
        if path.endswith(f"/actions/workflows/{run.PROBE_WORKFLOW}/runs?per_page=100"):
            return lines(self.probes)
        if "/actions/workflows/ci.yml/runs?branch=main&event=push&status=completed" in path:
            return lines({"id": i, "status": "completed"} for i, _ in self.base)
        m = re.search(r"/actions/runs/(\d+)/jobs", path)
        if m and int(m.group(1)) in dict(self.base):
            return lines({"name": n, "conclusion": c} for n, c in dict(self.base)[int(m.group(1))].items())
        if m:
            return lines({"name": n, "status": st} for n, st in self.jobs.get(int(m.group(1)), {}).items())
        if "/pulls?state=open" in path:
            return ""
        raise AssertionError(args)


def claim(gh, labels=(), env=None):
    ev = event()
    ev["issue"]["labels"] = [{"name": "factory:docs-fix"}] + [{"name": n} for n in labels]
    facts = {}
    res = run.claim(ev, "o/r", "", gh, now=NOW, env=dict(env or {}), facts=facts, tracked=[])
    return res, facts


class DailyCap(unittest.TestCase):
    def test_the_value_is_one_constant(self):
        self.assertEqual(run.MAX_USD_PER_DAY, 50.0)
        self.assertEqual(run.day_start(NOW), "2026-12-16T00:00:00Z")

    def test_today_at_the_cap_stops_the_claim_before_any_model(self):
        cs = [bot(run.RUN_MARK + "\n<!-- factory-cost 30.0000 -->"), bot(run.HEAL_MARK + "\n<!-- factory-cost 20.0000 -->")]
        res, facts = claim(Gh(cs))
        self.assertEqual((res["proceed"], res["state"], facts["stopped_at"]), ("false", "blocked", "budget"))
        self.assertIn("daily dollar cap reached: $50.00", res["reason"])
        self.assertEqual(facts["budget"]["usd_day_cap"], 50.0)

    def test_earlier_days_of_the_month_count_for_the_month_only(self):
        cs = [bot(run.RUN_MARK + "\n<!-- factory-cost 30.0000 -->", "2026-12-15T23:59:59Z"),
              bot(run.HEAL_MARK + "\n<!-- factory-cost 19.9900 -->")]
        res, facts = claim(Gh(cs))
        self.assertEqual(res["proceed"], "true", res["reason"])
        self.assertEqual(facts["budget"]["usd_today_capped"], 19.99)

    def test_an_unreported_run_today_counts_at_its_per_run_cap(self):
        cs = [bot(run.RUN_MARK + "\n<!-- factory-cost unreported -->")] * 13   # 13 x (3 + 1) = 52
        res, _ = claim(Gh(cs))
        self.assertIn("daily dollar cap reached", res["reason"])
        self.assertIn("13 run(s) reported no cost", res["reason"])


class Concurrency(unittest.TestCase):
    RUNS = {"factory.yml": [501, 503, 777], "autoheal.yml": [601, 602]}
    JOBS = {501: {"claim": "completed", "agent": "in_progress"},
            503: {"claim": "completed", "agent": "completed", "review": "completed", "propose": "in_progress"},
            601: {"triage": "completed", "agent": "completed", "review": "queued"},
            602: {"triage": "in_progress", "agent": "queued"},
            777: {"claim": "completed", "agent": "queued"}}

    def test_only_runs_past_their_claim_with_a_model_job_left_count_and_never_this_run(self):
        busy = run.agent_runs_busy("o/r", Gh(runs=self.RUNS, jobs=self.JOBS), own_run_id="777")
        self.assertEqual(busy, ["factory.yml#501", "autoheal.yml#601"])
        self.assertEqual(len(run.agent_runs_busy("o/r", Gh(runs=self.RUNS, jobs=self.JOBS))), 3)

    def test_claims_that_decide_together_let_only_the_limit_through(self):
        jobs = {n: {"claim": "in_progress"} for n in (901, 902, 903, 904)}
        runs = {"factory.yml": list(jobs)}
        busy = {n: len(run.agent_runs_busy("o/r", Gh(runs=runs, jobs=jobs), own_run_id=str(n))) for n in jobs}
        self.assertEqual(busy, {901: 0, 902: 1, 903: 2, 904: 3})     # with a limit of 2, the first two start

    def test_a_model_job_not_listed_yet_has_not_finished(self):
        gh = Gh(runs={"factory.yml": [5]}, jobs={5: {"claim": "completed"}})
        self.assertEqual(run.agent_runs_busy("o/r", gh, own_run_id="9"), ["factory.yml#5"])

    def test_at_the_limit_the_claim_stops(self):
        self.assertEqual(run.MAX_AGENT_RUNS_AT_ONCE, 2)
        res, facts = claim(Gh(runs=self.RUNS, jobs=self.JOBS), env={"GITHUB_RUN_ID": "777"})
        self.assertEqual((res["proceed"], facts["stopped_at"]), ("false", "concurrency"))
        self.assertIn("concurrency limit reached: 2", res["reason"])
        self.assertEqual(facts["agent_runs_busy"], ["factory.yml#501", "autoheal.yml#601"])

    def test_under_the_limit_it_proceeds(self):
        jobs = {**self.JOBS, 601: {"triage": "completed", "agent": "completed", "review": "completed"}}
        res, facts = claim(Gh(runs=self.RUNS, jobs=jobs), env={"GITHUB_RUN_ID": "777"})
        self.assertEqual(res["proceed"], "true", res["reason"])
        self.assertEqual(facts["agent_runs_busy"], ["factory.yml#501"])

    def test_runs_that_cannot_be_counted_are_a_refusal(self):
        for fail in ("/runs?status=in_progress", "/actions/runs/"):
            res, facts = claim(Gh(runs=self.RUNS, jobs=self.JOBS, fail=fail))
            self.assertEqual((res["proceed"], facts["stopped_at"]), ("false", "concurrency"), fail)
            self.assertIn("could not be counted", res["reason"])
        class BadShape(Gh):
            def __call__(self, *args):
                return '{"id": "x"}' if "/runs?status=" in " ".join(args) else super().__call__(*args)
        res, facts = claim(BadShape(runs=self.RUNS, jobs=self.JOBS))
        self.assertEqual((res["proceed"], facts["stopped_at"]), ("false", "concurrency"))
        self.assertIn("not in the expected shape", res["reason"])


class BaseGates(unittest.TestCase):
    """A gate that is red on the default branch fails with any patch: the claim starts no model for it."""
    G0, G1 = "g0 · hygiene + CI wiring", "g1 · clippy ratchet"

    def go(self, base, **kv):
        gh = Gh(**kv)
        gh.base = base
        return claim(gh)

    def test_a_red_gate_of_the_type_stops_the_claim_uncounted(self):
        res, facts = self.go([(9, {self.G0: "failure", self.G1: "success"}), (8, {self.G0: "success"})])
        self.assertEqual((res["proceed"], res["state"], facts["stopped_at"]), ("false", "blocked", "base_gates"))
        self.assertEqual((facts["base_check"], facts["base_red"], facts["base_ci_run"]), ("red", ["g0"], 9))
        for word in ("g0 fail on `main` itself", "https://github.com/o/r/actions/runs/9", "No model was started"):
            self.assertIn(word, res["reason"])

    def test_the_newest_run_with_a_verdict_decides(self):
        for base, want in (([(9, {self.G0: "success"}), (8, {self.G0: "failure"})], "green"),    # fixed since
                           ([(9, {self.G0: "cancelled"}), (8, {self.G0: "failure"})], "red"),     # 9 says nothing
                           ([(9, {self.G0: None}), (8, {self.G0: "success"})], "green"),
                           ([(9, {self.G1: "failure", self.G0: "success"})], "green"),            # not this type's gate
                           ([], "none")):
            res, facts = self.go(base)
            self.assertEqual((facts["base_check"], res["proceed"]), (want, "false" if want == "red" else "true"), base)

    def test_an_answer_that_cannot_be_read_does_not_refuse_and_says_so(self):
        res, facts = self.go([], fail="ci.yml")
        self.assertEqual((res["proceed"], facts["base_check"]), ("true", "unreadable"))

    def test_the_jobs_of_ci_are_named_after_their_gates(self):
        with open(os.path.join(ROOT, ".github", "workflows", run.BASE_WORKFLOW), encoding="utf-8") as f:
            names = re.findall(r'^    name: "(g\d) ·', f.read(), re.M)
        for t in [run.load_type(n) for n in ("docs-fix", "mc-ui-fix", "cleanup", "mc-ui-test", "mc-ui-feature", "rf-test")]:
            self.assertLessEqual(set(t["gates"]), set(names), t["name"])


class Exhausted(unittest.TestCase):
    def test_the_last_counted_run_decides(self):
        self.assertIn("turn limit (25)", run.exhausted_line([record("blocked", TURN_REASON)]))
        tool = "tool-call limit (60): the agent made more than 60 tool calls and was stopped; nothing it produced was kept"
        self.assertIn("tool-call limit (60)", run.exhausted_line([record("blocked", tool)]))
        later = record("flawed", "gate(s) g0 did not pass", "2026-12-16T10:00:00Z")
        self.assertEqual(run.exhausted_line([record("blocked", TURN_REASON), later]), "")
        self.assertEqual(run.exhausted_line([later, record("blocked", TURN_REASON, "2026-12-16T11:00:00Z")])[:10], "turn limit")
        # an uncounted note, a person's paste and another bot are not a run
        self.assertEqual(run.exhausted_line([record("blocked", TURN_REASON, counted=False)]), "")
        pasted = dict(record("blocked", TURN_REASON), login="mallory", type="User")
        self.assertEqual(run.exhausted_line([pasted]), "")
        self.assertEqual(run.exhausted_line([]), "")
        # a limit named in another state's reason is not an exhausted run
        self.assertEqual(run.exhausted_line([record("manual", TURN_REASON)]), "")

    def test_re_applying_the_label_does_not_restart_it(self):
        gh = Gh(issue_comments=[record("blocked", TURN_REASON)])
        res, facts = claim(gh)
        self.assertEqual((res["proceed"], res["state"], facts["stopped_at"]), ("false", "blocked", "exhausted"))
        self.assertIn(run.EXHAUSTED_OVERRIDE_LABEL, res["reason"])
        self.assertIn("turn limit (25)", res["reason"])
        self.assertIn(("api", "--paginate", "repos/o/r/issues/7/comments?per_page=100", "-q", run.COMMENTS_JQ), gh.calls)

    def test_the_override_label_lets_a_person_run_it_again(self):
        res, facts = claim(Gh(issue_comments=[record("blocked", TURN_REASON)]), labels=[run.EXHAUSTED_OVERRIDE_LABEL])
        self.assertEqual(res["proceed"], "true", res["reason"])
        self.assertTrue(facts["exhausted_override"])

    def test_unreadable_comments_are_a_refusal(self):
        res, facts = claim(Gh(fail="/issues/7/comments"))
        self.assertEqual((res["proceed"], facts["stopped_at"]), ("false", "exhausted"))

    def test_the_trace_names_the_stop(self):
        import tempfile
        with tempfile.TemporaryDirectory() as t:
            path = os.path.join(t, "claim.jsonl")
            ev = event()
            facts = {}
            res = run.claim(ev, "o/r", "", Gh(issue_comments=[record("blocked", TURN_REASON)]), now=NOW, env={},
                            facts=facts, tracked=[])
            run.trace_claim(run.job_trace(path, "claim", res["type"], res["issue"]), ev, res, facts)
            with open(path) as f:
                evs = [json.loads(ln) for ln in f if ln.strip()]
        blocked = next(e for e in evs if e["op"]["name"] == "run.blocked")
        self.assertEqual(blocked["attrs"]["stopped_at"], "exhausted")
        self.assertFalse(blocked["attrs"]["exhausted_override"])


class HealTriage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, os.path.join(ROOT, "tools", "ci", "heal"))
        import triage_run
        import heal_trace
        cls.triage, cls.heal_trace = triage_run, heal_trace

    def test_the_daily_cap_holds_the_heal_agent(self):
        today = run.day_start() .replace("T00:00:00Z", "T00:00:01Z")
        cs = [bot(run.HEAL_MARK + "\n<!-- factory-cost 50.0000 -->", today)]
        ok, why = self.triage.spend_allows("o/r", Gh(cs), env={})
        self.assertFalse(ok)
        self.assertIn("daily dollar cap reached", why)
        facts = {}
        self.assertTrue(self.triage.spend_allows("o/r", Gh([bot(run.HEAL_MARK + "\n<!-- factory-cost 1.0000 -->", today)]),
                                                 env={}, facts=facts)[0])
        self.assertEqual(facts["usd_day_cap"], run.MAX_USD_PER_DAY)

    def test_the_concurrency_limit_holds_the_heal_agent(self):
        gh = Gh(runs=Concurrency.RUNS, jobs=Concurrency.JOBS)
        ok, why = self.triage.concurrency_allows("o/r", gh, env={"GITHUB_RUN_ID": "602"})
        self.assertFalse(ok)
        self.assertIn("concurrency limit reached", why)
        ok, why = self.triage.concurrency_allows("o/r", Gh(fail="/actions/"), env={})
        self.assertFalse(ok)
        self.assertIn("could not be counted", why)
        self.assertEqual(self.triage.concurrency_allows("o/r", Gh(), env={}), (True, ""))

    def test_the_route_says_concurrency(self):
        out = {"action": "autofix", "is_default_branch": "true", "attempts": "0", "proposal_ok": "true",
               "model_ok": "false", "spend_ok": "not-checked"}
        why, reason = self.heal_trace.route(out, {"action": "autofix"}, {"concurrency": True, "refusal": "concurrency limit reached: 2"})
        self.assertEqual((why, reason), ("concurrency", "concurrency limit reached: 2"))


class Workflows(unittest.TestCase):
    def test_only_the_model_jobs_read_the_switch(self):
        for path in sorted(glob.glob(os.path.join(WORKFLOWS, "*.yml"))):
            name = os.path.basename(path)
            with open(path, encoding="utf-8") as f:
                text = f.read()
            readers = {j for j, body in jobs_of(text).items() if "FACTORY_AGENTS" in body}
            want = ({MODEL_WORKFLOWS[name]} | set(INFLIGHT_WORKFLOWS.get(name, ()))) if name in MODEL_WORKFLOWS else set()
            if name == "factory-plan.yml":      # starts no model itself: it files the issue that starts a run (ADR 0084 A4)
                want = {"plan"}
            self.assertEqual(readers, want, name)
            if name in MODEL_WORKFLOWS:
                self.assertEqual(text.count(KS_ENV), len(want), name)
        for name in CI_WORKFLOWS:
            self.assertTrue(os.path.exists(os.path.join(WORKFLOWS, name)), name)

    def test_every_job_of_the_model_workflows_has_a_timeout(self):
        for name in MODEL_WORKFLOWS:
            with open(os.path.join(WORKFLOWS, name), encoding="utf-8") as f:
                jobs = jobs_of(f.read())
            for job, body in jobs.items():
                self.assertRegex(body, r"\n    timeout-minutes: [1-9][0-9]*", f"{name}: job {job}")

    def test_the_claims_may_read_the_runs_in_progress(self):
        # The concurrency limit (factory.yml claim, autoheal.yml triage) and the probe's runs (all three, for the
        # dollar caps) are read through the Actions API, read only.
        for name, job in MODEL_WORKFLOWS.items():
            with open(os.path.join(WORKFLOWS, name), encoding="utf-8") as f:
                body = jobs_of(f.read())[job]
            self.assertRegex(body, r"\n      actions: read\b", name)
            self.assertRegex(body, r"\n      issues: (read|write)\b", name)
            self.assertNotIn("actions: write", body, name)

    def test_every_workflow_that_holds_a_model_credential_reads_the_switch(self):
        for path in sorted(glob.glob(os.path.join(WORKFLOWS, "*.yml"))):
            with open(path, encoding="utf-8") as f:
                text = f.read()
            if "secrets.ANTHROPIC_API_KEY" in text or "secrets.FACTORY_GATEWAY_TOKEN" in text:
                self.assertIn(os.path.basename(path), MODEL_WORKFLOWS)


def _steps(name: str, job: str) -> list:
    import yaml  # noqa: PLC0415  (g0 needs PyYAML anyway)
    with open(os.path.join(WORKFLOWS, name), encoding="utf-8") as f:
        return yaml.safe_load(f)["jobs"][job]["steps"]


# What starts a model or opens a pull request in a step's script (the first such step of a job is where the switch
# must have been read again).
MODEL_OR_PR = ("run.py agent", "run.py review", "run.py heal-review", "heal/heal.py", " am --no-verify", "git push",
               "-c core.hooksPath=/dev/null push", "gh pr create")


class InFlightWiring(unittest.TestCase):
    """VAE v1 M6: every job past the claim that starts a model or opens a pull request reads FACTORY_AGENTS in the
    first step that would, and that step's script checks it before it does anything else that counts."""

    def test_every_such_job_reads_the_switch_before_its_first_model_or_pr_step(self):
        for name, jobs in INFLIGHT_WORKFLOWS.items():
            for job in jobs:
                steps = _steps(name, job)
                first = next(i for i, st in enumerate(steps) if any(w in str(st.get("run", "")) for w in MODEL_OR_PR))
                env = steps[first].get("env") or {}
                self.assertEqual(env.get("FACTORY_AGENTS"), "${{ vars.FACTORY_AGENTS }}", f"{name} {job}")
                self.assertFalse([i for i, st in enumerate(steps[:first]) if "FACTORY_AGENTS" in json.dumps(st)],
                                 f"{name} {job}: the switch is read in a step other than the first model/PR step")
                script = steps[first]["run"]
                if job == "propose":
                    # the trusted run.py, before the patch is applied, pushed or proposed; off = exit 0, nothing more
                    ks = script.index("run.py kill-switch --job propose")
                    for later in (" am --no-verify", "core.hooksPath=/dev/null push", "gh pr create"):
                        self.assertLess(ks, script.index(later), f"{name} propose: {later}")
                    self.assertIn('if [ "$KS" -eq 5 ]; then exit 0; fi', script)
                    self.assertIn("python3 -I tools/factory/run.py kill-switch", script)   # the checkout, not the patch
                    self.assertEqual(run.KILL_SWITCH_EXIT, 5)
                else:
                    # run.py agent / review / heal-review and heal.py read it themselves before any model (below)
                    self.assertTrue(any(w in script for w in MODEL_OR_PR[:4]), f"{name} {job}")

    def test_propose_hands_the_stop_to_record(self):
        for name in INFLIGHT_WORKFLOWS:
            with open(os.path.join(WORKFLOWS, name), encoding="utf-8") as f:
                text = f.read()
            jobs = jobs_of(text)
            self.assertIn("stopped: ${{ steps.pr.outputs.stopped }}", jobs["propose"], name)
            self.assertIn("R_PROPOSE_STOPPED: ${{ needs.propose.outputs.stopped }}", jobs["record"], name)
            self.assertNotIn("actions: write", jobs["propose"] + jobs["agent"] + jobs["review"], name)


class InFlight(unittest.TestCase):
    OFF = {"FACTORY_AGENTS": "off"}

    def trace(self, t, job="agent"):
        return run.job_trace(os.path.join(t, f"{job}.jsonl"), job, "docs-fix", 7)

    def events(self, t, job="agent"):
        with open(os.path.join(t, f"{job}.jsonl")) as f:
            return [json.loads(ln) for ln in f if ln.strip()]

    def test_inflight_stop(self):
        import tempfile
        self.assertEqual(run.inflight_stop(None, "agent", {}), "")
        self.assertEqual(run.inflight_stop(None, "agent", {"FACTORY_AGENTS": "on"}), "")
        with tempfile.TemporaryDirectory() as t:
            why = run.inflight_stop(self.trace(t), "agent", self.OFF)
            self.assertTrue(why.startswith(run.KILL_SWITCH_OFF), why)
            self.assertIn("read again in the agent job", why)
            blocked = [e for e in self.events(t) if e["op"]["name"] == "run.blocked"]
        self.assertEqual(len(blocked), 1)
        self.assertEqual((blocked[0]["attrs"]["stopped_at"], blocked[0]["attrs"]["job"]), ("kill_switch", "agent"))
        self.assertIn("no pull request was opened", run.inflight_stop(None, "propose", self.OFF))
        self.assertIn("neither on nor off", run.inflight_stop(None, "review", {"FACTORY_AGENTS": "of"}))

    def test_the_agent_starts_no_model(self):
        import tempfile
        from unittest import mock
        issue = {"number": 7, "title": "docs/guide.md has a dead link", "body": "b"}
        with tempfile.TemporaryDirectory() as t, mock.patch.dict(os.environ, self.OFF), \
                mock.patch.object(run, "invoke_agent", side_effect=AssertionError("a model was started")):
            res = run.run_agent(run.load_type("docs-fix"), issue, "claude", os.path.join(t, "emit"),
                                log_dir=os.path.join(t, "log"), jt=self.trace(t))
            names = [e["op"]["name"] for e in self.events(t)]
        self.assertEqual((res["state"], res["invoked"]), ("blocked", False))
        self.assertTrue(res["reason"].startswith(run.KILL_SWITCH_OFF))
        self.assertIn("run.blocked", names)
        self.assertNotIn("model.request", names)

    def test_the_review_starts_no_reviewer(self):
        import tempfile
        from unittest import mock
        with tempfile.TemporaryDirectory() as t, mock.patch.dict(os.environ, self.OFF), \
                mock.patch.object(run, "invoke_reviewer", side_effect=AssertionError("a reviewer was started")):
            res = run.review_patch(os.path.join(t, "none.patch"), "claude", t, lambda p: "", jt=self.trace(t, "review"))
            names = [e["op"]["name"] for e in self.events(t, "review")]
        self.assertEqual((res["state"], res["invoked"], res["verdict"]), ("blocked", False, ""))
        self.assertIn("read again in the review job", res["reason"])
        self.assertEqual(names.count("run.blocked"), 1)
        self.assertNotIn("model.request", names)

    def test_the_heal_agent_starts_no_model(self):
        sys.path.insert(0, os.path.join(ROOT, "tools", "ci", "heal"))
        import heal
        from unittest import mock
        self.assertEqual(heal.kill_switch_reason({}), "")
        self.assertEqual(heal.kill_switch_reason(self.OFF), run.KILL_SWITCH_OFF)
        with mock.patch.object(heal, "FACTORY_RUN", None):   # the module could not be loaded: fail closed
            self.assertIn("kill switch", heal.kill_switch_reason(self.OFF))
            self.assertEqual(heal.kill_switch_reason({"FACTORY_AGENTS": "on"}), "")
        self.assertIn("kill_switch", heal.NO_MODEL)
        with open(heal.__file__, encoding="utf-8") as fh:
            src = fh.read()
        body = src[src.index("def autofix("):]
        self.assertLess(body.index("kill_switch_reason()"), body.index('st["attempts"] = n'))
        self.assertLess(body.index("kill_switch_reason()"), body.index("emit_invoked(True)"))

    def test_the_command_for_propose(self):
        import contextlib
        import io
        import tempfile
        from unittest import mock
        with tempfile.TemporaryDirectory() as t:
            out, tr = os.path.join(t, "out"), os.path.join(t, "propose.jsonl")
            env = {"GITHUB_OUTPUT": out, "TYPE": "docs-fix", "ISSUE": "7"}
            with contextlib.redirect_stdout(io.StringIO()):
                with mock.patch.dict(os.environ, env):
                    self.assertEqual(run.main(["kill-switch", "--job", "propose", "--trace", tr]), 0)
                self.assertFalse(os.path.exists(out))
                with mock.patch.dict(os.environ, dict(env, **self.OFF)):
                    self.assertEqual(run.main(["kill-switch", "--job", "propose", "--trace", tr]), run.KILL_SWITCH_EXIT)
            with open(out) as f:
                self.assertTrue(f.read().startswith("stopped=" + run.KILL_SWITCH_OFF))
            with open(tr) as f:
                evs = [json.loads(ln) for ln in f if ln.strip()]
        self.assertEqual([e["attrs"]["stopped_at"] for e in evs if e["op"]["name"] == "run.blocked"], ["kill_switch"])

    def test_record_states_the_stop(self):
        f = {"proceed": "true", "claim_result": "success", "key_ok": "true", "agent_state": "success",
             "proposed": "true", "judge_result": "success", "regate_result": "success", "review_key_ok": "true",
             "review_state": "success", "review_result": "success", "review_verdict": "no-objection",
             "propose_result": "success", "propose_stopped": run.KILL_SWITCH_OFF + " (read again in the propose job)"}
        st, why = run.final_state(f)
        self.assertEqual(st, "blocked")
        self.assertTrue(why.startswith(run.KILL_SWITCH_OFF))
        sys.path.insert(0, os.path.join(ROOT, "tools", "ci", "heal"))
        import heal_trace
        h = {"action": "autofix", "triage_result": "success", "agent_result": "success", "regate_result": "success",
             "propose_result": "success", "key_ok": "true", "invoked": "true", "review_verdict": "no-objection",
             "propose_stopped": run.KILL_SWITCH_OFF}
        self.assertEqual(heal_trace.heal_state(h)[:2], ("not_proposed", "blocked"))
        h = dict(h, propose_stopped="", propose_result="skipped", review_state="blocked", review_verdict="",
                 review_reason=run.KILL_SWITCH_OFF + " (read again in the review job)")
        self.assertEqual(heal_trace.heal_state(h)[:2], ("not_proposed", "blocked"))


class ProbeSpend(unittest.TestCase):
    """VAE v1 M6: the tool-permission probe has no record comment; every run of factory-probe.yml counts toward the
    monthly and daily dollar caps at its spend cap, and its gate refuses when a cap is reached."""

    PROBES = [{"id": 901, "created_at": "2026-12-16T08:00:00Z"}, {"id": 902, "created_at": "2026-12-03T08:00:00Z"},
              {"id": 900, "created_at": "2026-11-30T23:00:00Z"}]

    def test_one_value(self):
        sys.path.insert(0, FACTORY)
        import probe
        self.assertEqual(float(probe.PROBE_BUDGET_USD), run.PROBE_RUN_USD)
        self.assertEqual(run.PROBE_WORKFLOW, "factory-probe.yml")

    def test_month_spend_counts_each_probe_run_at_its_cap(self):
        m = run.month_spend([], run.month_start(NOW), None, {"heal": 6.0, "factory": 4.0}, self.PROBES)
        self.assertEqual((m["probe"]["runs"], m["usd"], m["usd_capped"]), (2, 0.0, 2 * run.PROBE_RUN_USD))
        d = run.month_spend([], run.day_start(NOW), None, {"heal": 6.0, "factory": 4.0}, self.PROBES)
        self.assertEqual(d["probe"]["runs"], 1)
        self.assertEqual(run.month_spend([], run.month_start(NOW), None, {"heal": 6.0, "factory": 4.0})["probe"]["runs"], 0)

    def test_probe_runs_reads_the_actions_api_and_fails_closed(self):
        gh = Gh(probes=self.PROBES)
        self.assertEqual([r["id"] for r in run.probe_runs("o/r", gh, own_run_id="901")], [902, 900])
        self.assertEqual(gh.calls[0], ("api", "--paginate", "repos/o/r/actions/workflows/factory-probe.yml/runs?per_page=100",
                                       "-q", run.PROBE_RUNS_JQ))
        with self.assertRaises(ValueError):
            run.probe_runs("o/r", Gh(probes=[{"id": "x"}]))

    def test_the_claim_counts_the_probes(self):
        facts = {}
        res = run.claim(event(), "o/r", "", Gh(probes=self.PROBES), now=NOW, usd_raw="1", env={}, facts=facts, tracked=[])
        self.assertEqual((res["proceed"], facts["stopped_at"]), ("false", "budget"))
        self.assertIn("2 tool-permission probe run(s) counted at $0.50 each", res["reason"])
        self.assertEqual(facts["budget"]["probe_runs"], 2)
        res = run.claim(event(), "o/r", "", Gh(fail=run.PROBE_WORKFLOW), now=NOW, env={}, facts={}, tracked=[])
        self.assertEqual(res["proceed"], "false")
        self.assertIn("monthly spend could not be established", res["reason"])

    def test_the_probe_gate_uses_the_same_tally(self):
        cs = [bot(run.HEAL_MARK + "\n<!-- factory-cost 49.7500 -->")]
        self.assertEqual(run.spend_cap_reason("o/r", Gh(cs), env={}, now=NOW), "")
        why = run.spend_cap_reason("o/r", Gh(cs, probes=self.PROBES), env={}, now=NOW)
        self.assertIn("daily dollar cap reached: $50.25", why)
        # its own run is not counted: it has spent nothing yet
        self.assertEqual(run.spend_cap_reason("o/r", Gh(cs, probes=self.PROBES[:1]), env={"GITHUB_RUN_ID": "901"}, now=NOW), "")
        self.assertIn("monthly dollar cap", run.spend_cap_reason("o/r", Gh(probes=self.PROBES),
                                                                 env={"FACTORY_MAX_USD_PER_MONTH": "1"}, now=NOW))
        self.assertIn("could not be established", run.spend_cap_reason("o/r", Gh(fail="/issues/comments"), env={}, now=NOW))
        self.assertIn("repository name", run.spend_cap_reason("", Gh(), env={}, now=NOW))

    def test_the_probe_gate_refuses_at_a_cap(self):
        import contextlib
        import io
        import tempfile
        from unittest import mock
        import probe
        with tempfile.TemporaryDirectory() as t, contextlib.redirect_stdout(io.StringIO()):
            out = os.path.join(t, "o")
            with mock.patch.dict(os.environ, {"FACTORY_AGENTS": "on"}), \
                    mock.patch.object(run, "spend_cap_reason", return_value="monthly dollar cap reached: $300.00"):
                probe.main(["gate", "--out", out])
            with mock.patch.dict(os.environ, {"FACTORY_AGENTS": "off"}), \
                    mock.patch.object(run, "spend_cap_reason", side_effect=AssertionError("no API call when off")):
                probe.main(["gate", "--out", out])
            with open(out) as f:
                lines = f.read().splitlines()
        self.assertEqual(lines[:2], ["proceed=false", "reason=monthly dollar cap reached: $300.00"])
        self.assertEqual(lines[2], "proceed=false")

    def test_heal_triage_counts_the_probes(self):
        sys.path.insert(0, os.path.join(ROOT, "tools", "ci", "heal"))
        import triage_run
        today = run.day_start().replace("T00:00:00Z", "T00:00:01Z")
        cs = [bot(run.HEAL_MARK + "\n<!-- factory-cost 49.7500 -->", today)]
        facts = {}
        self.assertTrue(triage_run.spend_allows("o/r", Gh(cs), env={}, facts=facts)[0])
        ok, why = triage_run.spend_allows("o/r", Gh(cs, probes=[{"id": 1, "created_at": today}]), env={})
        self.assertFalse(ok)
        self.assertIn("1 tool-permission probe run(s)", why)


class Policy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(POLICY, encoding="utf-8") as f:
            cls.text = f.read()
        cls.rows = [ln for ln in cls.text.splitlines() if ln.startswith("| ") and not ln.startswith("| Limit")
                    and not ln.startswith("|---")]

    def test_every_row_has_its_columns(self):
        self.assertGreaterEqual(len(self.rows), 14)
        for ln in self.rows:
            cells = [c.strip() for c in ln.strip("|").split(" | ")]
            self.assertEqual(len(cells), 5, ln[:80])
            self.assertTrue(cells[1], ln[:80])
        limits = " ".join(ln.split(" | ")[0] for ln in self.rows).lower()
        for must in ("kill switch", "wall time", "model turns", "tool calls", "spend per run", "spend per day",
                     "spend per month", "retries", "concurrency", "patch files and size", "permitted paths",
                     "cancellation", "no silent restart"):
            self.assertIn(must, limits)

    def test_every_enforced_in_path_exists(self):
        refs = 0
        for ln in self.rows:
            enforced = ln.strip("|").split(" | ")[2]
            last = None
            for tok in re.findall(r"`([^`]+)`", enforced):
                m = re.fullmatch(r"((?:\.github|tools|docs)/[\w./-]+)(?::(\d+))?", tok)
                if m:
                    last, line = m.group(1), m.group(2)
                    self.assertTrue(os.path.isfile(os.path.join(ROOT, last)), last)
                elif re.fullmatch(r":\d+", tok):   # `:N` shorthand: another line of the file named just before it
                    self.assertIsNotNone(last, ln[:80])
                    line = tok[1:]
                else:
                    continue
                if line:
                    refs += 1
                    with open(os.path.join(ROOT, last), encoding="utf-8") as f:
                        self.assertLessEqual(int(line), len(f.read().splitlines()), f"{last}:{line}")
            # a row with no path is a gap and says so
            if "`" not in enforced:
                self.assertIn("**Gap**", ln)
        self.assertGreaterEqual(refs, 20)

    def test_the_named_symbols_exist_where_they_are_named(self):
        for path, line, sym in re.findall(r"`((?:\.github|tools)/[\w./-]+):(\d+)` \(`([\w.-]+)`", self.text):
            with open(os.path.join(ROOT, path), encoding="utf-8") as f:
                self.assertIn(sym, f.read(), f"{path}: {sym}")

    def test_every_named_drill_exists(self):
        import drill
        sys.path.insert(0, os.path.join(ROOT, "tools", "ci", "heal"))
        import trace_drill
        named = re.findall(r"`drill: ([\w-]+)`", self.text)
        self.assertIn("blocked-kill-switch", named)
        for n in named:
            self.assertIn(n, drill.SCENARIOS, n)
        for n in re.findall(r"`heal drill: ([\w-]+)`", self.text):
            self.assertIn(n, trace_drill.SCENARIOS, n)
        self.assertIn("the claim is not given the kill switch", drill.MUTATIONS)
        for n in ("blocked-daily-cap", "blocked-concurrency", "blocked-exhausted", "exhausted-override"):
            self.assertIn(n, named)
        self.assertIn("concurrency", re.findall(r"`heal drill: ([\w-]+)`", self.text))
        for m in ("the claim ignores the daily cap", "the claim ignores the runs in progress",
                  "the claim restarts an exhausted task"):
            self.assertIn(m, drill.SOURCE_MUTATIONS)
            self.assertIn(f'"{m}"', self.text)
        self.assertIn("the claim may not read the runs in progress", drill.MUTATIONS)
        # past the claim, and the probe's runs in the caps
        for n in ("kill-switch-in-flight", "kill-switch-before-review", "kill-switch-before-propose",
                  "blocked-probe-spend"):
            self.assertIn(n, named)
        heal = re.findall(r"`heal drill: ([\w-]+)`", self.text)
        for n in ("kill-switch-in-flight", "kill-switch-before-propose"):
            self.assertIn(n, heal)
        for m in ("the agent job is not given the kill switch", "the review job is not given the kill switch",
                  "propose does not read the kill switch again"):
            self.assertIn(m, drill.MUTATIONS)
            self.assertIn(f'"{m}"', self.text)
        for m in ("the tally ignores the probe's runs", "the agent job does not read the kill switch again"):
            self.assertIn(m, drill.SOURCE_MUTATIONS)
            self.assertIn(f'"{m}"', self.text)
        for m in ("the heal agent is not given the kill switch", "heal propose does not read the kill switch again"):
            self.assertIn(m, trace_drill.MUTATIONS)
            self.assertIn(f'"{m}"', self.text)

    def test_the_values_are_the_codes(self):
        t = self.text
        self.assertIn(f"default {run.DEFAULT_MAX_RUNS})", t)
        self.assertIn(f"default {run.DEFAULT_BUDGET_USD}, at most {int(run.MAX_BUDGET_USD)}", t)
        self.assertIn(f"default {run.DEFAULT_REVIEW_BUDGET_USD}, at most {int(run.MAX_REVIEW_BUDGET_USD)}", t)
        self.assertIn(f"default {int(run.DEFAULT_MAX_USD_PER_MONTH)}, at most {int(run.MAX_USD_PER_MONTH)}", t)
        self.assertIn(f"(the reviewer {run.REVIEW_TIMEOUT} s)", t)
        self.assertIn(f"at most {run.REVIEW_DIFF_CAP} characters", t)
        self.assertIn(f"`MAX_USD_PER_DAY` = {int(run.MAX_USD_PER_DAY)} dollars", t)
        self.assertIn(f"`MAX_AGENT_RUNS_AT_ONCE` = {run.MAX_AGENT_RUNS_AT_ONCE} runs", t)
        self.assertIn(f"`{run.EXHAUSTED_OVERRIDE_LABEL}` (`EXHAUSTED_OVERRIDE_LABEL`)", t)
        self.assertNotIn("| Spend per day | none", t)
        for name in ("docs-fix", "cleanup", "mc-ui-fix", "mc-ui-feature"):
            ty = run.load_type(name)
            self.assertIn(f"{name} {ty['max_turns']}", t)
            self.assertIn(f"{name} {ty['max_tool_calls']}", t)


if __name__ == "__main__":
    unittest.main()
