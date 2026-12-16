# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""VAE v1 M6: the kill switch (vars.FACTORY_AGENTS) and docs/factory/execution-policy.md.

The switch: read by the claims that could start a model (factory.yml claim, autoheal.yml triage), by no CI
workflow, and `off` stops a factory claim before any API call. The policy: every `file:line` it names exists and
every drill it names is a drill scenario. No test here starts a model or opens a connection."""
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
# The workflows that start a model, and the one job of each that reads the switch.
MODEL_WORKFLOWS = {"factory.yml": "claim", "autoheal.yml": "triage", "factory-probe.yml": "gate"}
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

    def __init__(self, comments=(), issue_comments=(), runs=None, jobs=None, fail=None):
        self.comments, self.issue_comments = list(comments), list(issue_comments)
        self.runs, self.jobs, self.fail, self.calls = runs or {}, jobs or {}, fail, []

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
        m = re.search(r"/actions/runs/(\d+)/jobs", path)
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
        for fail in ("/actions/workflows/", "/actions/runs/"):
            res, facts = claim(Gh(runs=self.RUNS, jobs=self.JOBS, fail=fail))
            self.assertEqual((res["proceed"], facts["stopped_at"]), ("false", "concurrency"), fail)
            self.assertIn("could not be counted", res["reason"])
        class BadShape(Gh):
            def __call__(self, *args):
                return '{"id": "x"}' if "/runs?status=" in " ".join(args) else super().__call__(*args)
        res, facts = claim(BadShape(runs=self.RUNS, jobs=self.JOBS))
        self.assertEqual((res["proceed"], facts["stopped_at"]), ("false", "concurrency"))
        self.assertIn("not in the expected shape", res["reason"])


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
    def test_only_the_model_claims_read_the_switch(self):
        for path in sorted(glob.glob(os.path.join(WORKFLOWS, "*.yml"))):
            name = os.path.basename(path)
            with open(path, encoding="utf-8") as f:
                text = f.read()
            readers = {j for j, body in jobs_of(text).items() if "FACTORY_AGENTS" in body}
            self.assertEqual(readers, {MODEL_WORKFLOWS[name]} if name in MODEL_WORKFLOWS else set(), name)
            if name in MODEL_WORKFLOWS:
                self.assertEqual(text.count("FACTORY_AGENTS: ${{ vars.FACTORY_AGENTS }}"), 1, name)
        for name in CI_WORKFLOWS:
            self.assertTrue(os.path.exists(os.path.join(WORKFLOWS, name)), name)

    def test_every_job_of_the_model_workflows_has_a_timeout(self):
        for name in MODEL_WORKFLOWS:
            with open(os.path.join(WORKFLOWS, name), encoding="utf-8") as f:
                jobs = jobs_of(f.read())
            for job, body in jobs.items():
                self.assertRegex(body, r"\n    timeout-minutes: [1-9][0-9]*", f"{name}: job {job}")

    def test_the_claims_may_read_the_runs_in_progress(self):
        # The operator-dispatched probe (factory-probe.yml) is not counted against the limit: a person starts it,
        # one at a time, with its own small caps (live-proofs.md); its gate reads only the kill switch.
        for name, job in MODEL_WORKFLOWS.items():
            if name == "factory-probe.yml":
                continue
            with open(os.path.join(WORKFLOWS, name), encoding="utf-8") as f:
                self.assertRegex(jobs_of(f.read())[job], r"\n      actions: read\b", name)

    def test_every_workflow_that_holds_a_model_credential_reads_the_switch(self):
        for path in sorted(glob.glob(os.path.join(WORKFLOWS, "*.yml"))):
            with open(path, encoding="utf-8") as f:
                text = f.read()
            if "secrets.ANTHROPIC_API_KEY" in text or "secrets.FACTORY_GATEWAY_TOKEN" in text:
                self.assertIn(os.path.basename(path), MODEL_WORKFLOWS)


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
        for name in ("docs-fix", "cleanup", "mc-ui-fix"):
            ty = run.load_type(name)
            self.assertIn(f"{name} {ty['max_turns']}", t)
            self.assertIn(f"{name} {ty['max_tool_calls']}", t)


if __name__ == "__main__":
    unittest.main()
