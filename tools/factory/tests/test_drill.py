# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""tools/factory/drill.py: the expression evaluator, the stand-ins, and drill scenarios run against the real
.github/workflows/factory.yml. A scenario executes the workflow's own `run:` scripts in scratch clones; no
model is started and nothing leaves the machine.

Gate g0 runs this file, so only a few scenarios run here (SMOKE: a few seconds of processor time each, side
by side). `tools/factory/drill.sh` runs every scenario and the self-test, in which broken copies of the
workflow must each make the drill fail. FACTORY_DRILL_FULL=1 runs that whole set from here as well."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

FACTORY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(os.path.dirname(FACTORY))
sys.path.insert(0, FACTORY)
import drill  # noqa: E402
import run  # noqa: E402

with open(drill.WORKFLOW, encoding="utf-8") as _f:
    WORKFLOW_TEXT = _f.read()

FULL = os.environ.get("FACTORY_DRILL_FULL") == "1"
# One run that proposes, one that stops before a model, and two that the independent review stops (a refusal;
# an answer bent out of shape by text in the patch), one run through the model gateway, and one the harness
# stops at its tool-call limit (ADR 0085 D6). The overlap, the hostile-issue, the turn-limit and the other
# gateway scenarios are in the full set. And the honest mc-ui-fix run: the heqk toolchain path of regate, the
# Playwright install for g3, the qemu substrate of its gates and the shipping-payload line of its draft. And the
# cleanup run (ADR 0084 D8): the honest run of a finder's issue, and one week of the finder filing one issue.
SMOKE = ("success", "blocked-no-key", "review-refuse", "review-injection", "gateway-success", "tool-call-limit",
         "mc-ui-success", "cleanup-success", "cleanup-files-one")
EXPECTED = {"success": "success", "flawed-scope": "flawed", "flawed-protected": "flawed", "flawed-gate": "flawed",
            "eval-fails": "flawed", "brand-word-added": "flawed", "gate-tampers-fixture": "flawed", "gate-tampers-late": "success",
            "manual": "manual", "blocked-no-key": "blocked", "blocked-cap": "blocked", "blocked-kill-switch": "blocked", "blocked-readiness": "blocked", "cleanup-auto-merge": "success",
            "cleanup-auto-merge-refused": "success", "auto-merge-not-this-type": "success", "blocked-spend": "blocked",
            "cleanup-auto-merge-paused": "success", "cleanup-auto-merge-unreadable": "success",
            "blocked-daily-cap": "blocked", "blocked-concurrency": "blocked", "blocked-base-red": "blocked", "blocked-exhausted": "blocked",
            "exhausted-override": "success", "kill-switch-in-flight": "blocked", "kill-switch-before-review": "blocked",
            "kill-switch-before-propose": "blocked", "blocked-probe-spend": "blocked",
            "blocked-unauthorised": "blocked", "blocked-overlap": "blocked", "blocked-overlap-unreadable": "blocked",
            "claim-overlap": "blocked", "claim-overlap-unreadable": "blocked", "claim-no-paths": "success",
            "second-run-same-issue": "blocked", "claim-issue-unreadable": "blocked", "undeclared-file": "success",
            "hostile-issue": "success", "hostile-issue-manual": "manual", "review-no-objection": "success",
            "review-refuse": "flawed", "review-garbage-output": "flawed", "review-injection": "flawed",
            "review-crash": "blocked", "gateway-success": "success", "gateway-incomplete-config": "blocked",
            "gateway-no-token": "blocked", "gateway-bad-url": "blocked", "gateway-not-free-model": "blocked",
            "gateway-token-leak": "flawed", "turn-limit": "blocked", "tool-call-limit": "blocked",
            "trace-upload-lost": "success", "not-a-type": "(none)",
            "unknown-factory-label": "(none)", "mc-ui-success": "success", "mc-ui-spec-edit": "flawed",
            "mc-ui-new-dep": "flawed", "mc-ui-external-url": "flawed",
            "mc-ui-test-success": "success", "mc-ui-test-edits-existing": "flawed", "mc-ui-test-new-fixture": "flawed",
            "mc-ui-test-reaches-out": "flawed", "mc-ui-test-weak": "flawed",
            "rf-test-success": "success", "rf-test-weak": "flawed", "rf-test-edits-existing": "flawed",
            "cleanup-success": "success", "cleanup-swaps": "flawed", "cleanup-unfixed": "flawed",
            # the cleanup finder's own workflow: the state is its one job's result
            "cleanup-files-one": "success", "cleanup-already-filed": "success", "cleanup-gh-fails": "failure"}


@unittest.skipUnless(shutil.which("bash") and shutil.which("git"), "needs bash and git")
class Scenarios(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        names = drill.SCENARIOS if FULL else SMOKE
        cls.results = drill.run_many({n: (n, drill.WORKFLOW) for n in names})

    def test_every_scenario_has_an_expected_end_and_the_named_ones_exist(self):
        self.assertEqual(set(EXPECTED), set(drill.SCENARIOS))
        for must in ("success", "flawed-scope", "flawed-protected", "eval-fails", "gate-tampers-fixture",
                     "gate-tampers-late", "manual", "blocked-no-key", "blocked-cap", "blocked-kill-switch",
                     "blocked-spend", "blocked-unauthorised", "blocked-overlap", "claim-overlap", "claim-no-paths",
                     "second-run-same-issue", "claim-issue-unreadable", "undeclared-file",
                     "hostile-issue", "review-refuse",
                     "review-garbage-output", "review-no-objection", "review-injection", "gateway-success",
                     "gateway-incomplete-config", "gateway-bad-url", "gateway-not-free-model", "gateway-token-leak",
                     "turn-limit", "tool-call-limit", "mc-ui-success", "mc-ui-spec-edit", "mc-ui-new-dep",
                     "mc-ui-external-url", "cleanup-success", "cleanup-swaps", "cleanup-unfixed", "cleanup-files-one",
                     "cleanup-already-filed", "cleanup-gh-fails"):
            self.assertIn(must, drill.SCENARIOS)
        self.assertLessEqual(set(SMOKE), set(drill.SCENARIOS))

    def test_each_scenario_ends_in_its_state_with_its_one_comment(self):
        self.assertGreaterEqual(len(self.results), len(SMOKE))
        for name, r in self.results.items():
            with self.subTest(scenario=name):
                self.assertEqual(r["problems"], [], "; ".join(r["log"]))
                self.assertEqual(r["state"], EXPECTED[name])

    def test_a_scenario_that_does_not_exist_is_an_error(self):
        r = drill.run_scenario("no-such-scenario")
        self.assertTrue(r["problems"] and "DRILL ERROR" in r["problems"][0])

    def test_one_broken_workflow_makes_the_drill_fail(self):
        # the cheapest mutation (it fails while the file is read); drill.sh runs them all
        with tempfile.TemporaryDirectory() as d:
            scen, path, words = drill.mutated_workflows(d)["an expression the drill cannot evaluate"]
            r = drill.run_scenario(scen, workflow=path)
        self.assertIn(words, " | ".join(r["problems"]))

    def test_every_mutation_still_changes_the_workflow(self):
        # a mutation that changes nothing would make the self-test pass for no reason: it is an error instead
        with tempfile.TemporaryDirectory() as d:
            muts = drill.mutated_workflows(d)
            self.assertEqual(set(muts), set(drill.MUTATIONS))
            self.assertGreaterEqual(len(muts), 38)
            # gap S1: the gates moved back before the fixture, in the judge job, is a broken workflow
            self.assertEqual(muts["gates run before the fixture judges (same job)"][0], "gate-tampers-fixture")
            # gap O3: a late overlap check that leaves no event; D7: a PR body that is not given the issue
            self.assertEqual(muts["the late overlap check leaves no trace event"][0], "blocked-overlap")
            self.assertEqual(muts["the PR body is not given the issue"][0], "undeclared-file")
            # a model credential in a job that must not hold one: each of the four is a broken workflow
            for jid in ("claim", "regate", "propose", "record"):
                self.assertEqual(muts[f"the {jid} job holds the gateway token"][0], "gateway-success")
            for name, (scen, path, words) in muts.items():
                self.assertIn(scen, drill.SCENARIOS, name)
                with open(path, encoding="utf-8") as f:
                    self.assertNotEqual(f.read(), WORKFLOW_TEXT, name)
        with tempfile.TemporaryDirectory() as d:
            other = os.path.join(d, "w.yml")
            with open(other, "w", encoding="utf-8") as f:
                f.write(WORKFLOW_TEXT.replace("DRAFT=(--draft); if", "DRAFT=(--draft);  if"))
            with self.assertRaises(drill.DrillError):
                drill.mutated_workflows(d, other)

    def test_every_source_mutation_still_changes_the_trusted_code(self):
        # gap O2: the per-issue check removed from the claim is one of them, drilled on second-run-same-issue
        self.assertEqual(drill.SOURCE_MUTATIONS["claim allows a second proposal per issue"][0], "second-run-same-issue")
        self.assertEqual(drill.SOURCE_MUTATIONS["claim does not fail closed for the issue's proposals"][0],
                         "claim-issue-unreadable")
        with tempfile.TemporaryDirectory() as d:
            got = drill.mutated_sources(d)
        self.assertEqual(set(got), set(drill.SOURCE_MUTATIONS))
        for name, (scen, _, _) in got.items():
            self.assertIn(scen, drill.SCENARIOS, name)

    def test_playwright_installed_after_the_patch_is_noticed(self):
        wf = drill.Workflow.__new__(drill.Workflow)
        jobs = drill.load_workflow()["jobs"]
        steps = list(jobs["regate"]["steps"])
        pw = next(st for st in steps if "playwright install" in str(st.get("run", "")))
        self.assertTrue(pw["if"].startswith("needs.claim.outputs.toolchain == 'heqk' && contains("))
        wf.jobs, wf.results = dict(jobs), {}
        self.assertEqual(drill.toolchain_problems(wf, {"playwright": False}), [])
        steps.remove(pw)
        steps.insert(next(i for i, st in enumerate(steps) if " am " in str(st.get("run", ""))) + 1, pw)
        wf.jobs = dict(jobs, regate=dict(jobs["regate"], steps=steps))
        self.assertEqual(drill.toolchain_problems(wf, {"playwright": False}),
                         ["regate installs Playwright after it applies the patch"])

    def test_the_judge_first_shape_holds_and_its_breakages_are_noticed(self):
        # gap S1, by shape: no gate in the judge job, regate waits for it and checks the hand-over
        jobs = drill.load_workflow()["jobs"]
        self.assertEqual(drill.judge_first_problems(jobs), [])
        judge = dict(jobs["judge"], steps=list(jobs["judge"]["steps"]))
        at = next(i for i, st in enumerate(judge["steps"]) if st.get("id") == "eval")
        judge["steps"].insert(at, {"name": "gates", "run": "tools/ci/gates.sh g0"})
        self.assertTrue(any("the judge job executes code from the patch" in p
                            for p in drill.judge_first_problems(dict(jobs, judge=judge))))
        regate = dict(jobs["regate"], **{"if": "needs.agent.outputs.proposed == 'true'"})
        self.assertIn("the regate job does not wait for the judge job to pass",
                      drill.judge_first_problems(dict(jobs, regate=regate)))
        regate = dict(jobs["regate"], env=dict(jobs["regate"]["env"], JUDGED_PATCH=""))
        self.assertTrue(any("without checking" in p for p in drill.judge_first_problems(dict(jobs, regate=regate))))
        self.assertTrue(drill.judge_first_problems({k: v for k, v in jobs.items() if k != "judge"}))

    @unittest.skipUnless(FULL, "set FACTORY_DRILL_FULL=1, or run tools/factory/drill.sh")
    def test_every_broken_workflow_makes_the_drill_fail_for_the_stated_reason(self):
        for name, caught, said in drill.self_test():
            self.assertTrue(caught, f"{name}: {said or 'the drill passed'}")


class Expressions(unittest.TestCase):
    CTX = {("github", "event", "label", "name"): "factory:docs-fix", ("github", "event", "issue", "number"): 7,
           ("github", "run_id"): "777", ("needs", "a", "result"): "success", ("needs", "a", "outputs", "x"): "true",
           ("vars", "UNSET"): "", ("secrets", "T"): "", ("github", "token"): "tok", ("github", "event", "nope"): None}

    def ev(self, src):
        return drill.evaluate(drill.parse_expr(src), lambda path: self.CTX[tuple(path)])

    def test_the_operators_the_workflow_uses(self):
        for src, want in (
                ("needs.a.result == 'success'", True), ("needs.a.result != 'success'", False),
                ("needs.a.outputs.x == 'true' && needs.a.result == 'failure'", False),
                ("needs.a.outputs.x == 'false' || needs.a.result == 'success'", True),
                ("always() && (needs.a.outputs.x != '' || needs.a.result == 'failure')", True),
                ("startsWith(github.event.label.name, 'factory:')", True),
                ("startsWith(github.event.label.name, 'bug')", False),
                ("!startsWith(github.event.label.name, 'bug')", True),
                ("vars.UNSET || '3'", "3"), ("secrets.T || github.token", "tok"),
                ("format('factory-{0}', github.event.issue.number)", "factory-7"),
                ("startsWith(github.event.label.name, 'factory:') && format('factory-{0}', github.event.issue.number) "
                 "|| format('factory-skip-{0}', github.run_id)", "factory-7"),
                ("github.event.nope == ''", True),                   # null and '' are equal, as on GitHub
                ("'Success' == needs.a.result", True),               # string comparison ignores case
                ("'it''s'", "it's"), ("true && 1", 1.0), ("null || false", False),
                # contains() on a string, as regate's Playwright step uses it: a substring, case ignored
                ("contains(format(' {0} ', 'g0 g3'), ' g3 ')", True), ("contains(format(' {0} ', 'g0'), ' g3 ')", False),
                ("contains(format(' {0} ', 'g0 g33'), ' g3 ')", False), ("contains('FACTORY:x', 'factory:')", True)):
            self.assertEqual(self.ev(src), want, src)

    def test_contains_on_an_array_is_an_error(self):
        with self.assertRaises(drill.DrillError):
            drill.evaluate(drill.parse_expr("contains(needs.a.outputs.x, 'y')"), lambda path: ["y"])

    def test_precedence(self):
        self.assertIs(self.ev("needs.a.result == 'x' || needs.a.result == 'success' && needs.a.outputs.x == 'true'"), True)
        self.assertIs(self.ev("(needs.a.result == 'x' || needs.a.result == 'success') && needs.a.outputs.x == 'no'"), False)

    def test_anything_else_is_an_error_not_a_guess(self):
        for src in ("fromJSON(needs.a.outputs.x) < 2", "needs.a.outputs.x < 2", "contains(fromJSON('[1]'), 1)",
                    "success()", "failure()", "cancelled()", "hashFiles('x')", "github.event.labels[0]", "env.X == '1'",
                    "matrix.os", "needs.a.result == 'success' &&", "needs.a.result = 'x'", "github.event.*.name",
                    "'unterminated", "1 + 1", ""):
            with self.assertRaises(drill.DrillError, msg=src):
                self.ev(src)

    def test_every_expression_in_the_real_workflow_parses(self):
        import yaml
        doc = yaml.safe_load(WORKFLOW_TEXT)
        self.assertGreater(drill.check_every_expression(doc), 60)
        self.assertEqual(sorted(drill.load_workflow()["jobs"]), sorted(doc["jobs"]))

    def test_an_if_without_a_status_function_needs_every_earlier_job_to_have_succeeded(self):
        wf = drill.Workflow.__new__(drill.Workflow)
        ctx = lambda path: self.CTX[tuple(path)]   # noqa: E731
        self.assertIs(wf.decide("needs.a.result == 'success'", ctx, True), True)
        self.assertIs(wf.decide("needs.a.result == 'success'", ctx, False), False)
        self.assertIs(wf.decide("always() && needs.a.result == 'success'", ctx, False), True)
        self.assertIs(wf.decide("${{ always() }}", ctx, False), True)
        self.assertIs(wf.decide(None, ctx, False), False)

    def test_rendering_keeps_text_around_an_expression(self):
        ctx = lambda path: self.CTX[tuple(path)]   # noqa: E731
        self.assertEqual(drill.render("${{ github.token }}/x/${{ github.run_id }}", ctx), "tok/x/777")
        self.assertEqual(drill.render({"a": ["${{ needs.a.outputs.x }}", 5]}, ctx), {"a": ["true", 5]})
        self.assertEqual(drill.to_text(drill.render("${{ github.event.nope }}", ctx)), "")


class StandIns(unittest.TestCase):
    RAW_COMMENTS = [
        {"id": 1, "body": run.RUN_MARK + "\n<!-- factory-cost 1.5000 -->\nx", "created_at": "2026-12-05T10:00:00Z",
         "user": {"login": run.BOT_LOGIN, "type": "Bot"}},
        {"id": 2, "body": "an ordinary comment", "created_at": "2026-12-05T10:00:00Z", "user": {"login": "a", "type": "User"}},
        {"id": 3, "body": None, "created_at": "2026-12-05T10:00:00Z", "user": {"login": "a", "type": "User"}},
        {"id": 4, "body": "<!-- autofix-attempt -->", "created_at": "2026-12-06T10:00:00Z", "user": {"login": "b", "type": "User"}}]
    RAW_PULLS = [{"number": 41, "head": {"ref": "factory/a", "repo": {"full_name": "o/r"}}, "title": "t"},
                 {"number": 42, "head": {"ref": "x", "repo": None}}]
    RAW_ISSUES = [{"number": 1, "state": "closed", "body": "<!-- factory-finding " + "a" * 64 + " -->\n" + "x" * 300,
                   "user": {"login": run.BOT_LOGIN}},
                  {"number": 2, "state": "open", "body": None, "user": {"login": "p"}},
                  {"number": 3, "state": "open", "body": "text <!-- factory-finding " + "b" * 64 + " -->", "user": {"login": "p"}},
                  {"number": 4, "state": "open", "body": "<!-- factory-finding " + "c" * 64 + " -->", "user": None}]
    RAW_FILES = [{"filename": "docs/a.md", "status": "modified"},
                 {"filename": "docs/new.md", "previous_filename": "docs/old.md", "status": "renamed"}]

    RAW_RUNS = {"total_count": 1, "workflow_runs": [{"id": 5, "status": "in_progress", "name": "factory", "head_sha": "a"}]}
    RAW_JOBS = {"total_count": 1, "jobs": [{"id": 9, "name": "agent", "status": "queued", "conclusion": None}]}

    def test_the_stand_in_answers_exactly_the_filters_run_py_asks(self):
        self.assertEqual(set(drill.JQ), {run.COMMENTS_JQ, run.PULLS_JQ, run.PULL_FILES_JQ, drill.find.ISSUES_JQ,
                                         run.RUNS_JQ, run.JOBS_JQ, run.PROBE_RUNS_JQ, run.BASE_JOBS_JQ,
                                         run.PULL_BODY_JQ})
        self.assertEqual(drill.runs_filter(self.RAW_RUNS), [{"id": 5, "status": "in_progress"}])
        self.assertEqual(drill.probe_runs_filter(self.RAW_RUNS), [{"id": 5, "created_at": None}])
        self.assertEqual(drill.jobs_filter(self.RAW_JOBS), [{"name": "agent", "status": "queued"}])
        self.assertEqual([(i["number"], i["login"]) for i in drill.issues_filter(self.RAW_ISSUES)],
                         [(1, run.BOT_LOGIN), (4, "")])
        self.assertEqual([c["login"] for c in drill.comments_filter(self.RAW_COMMENTS)], [run.BOT_LOGIN, "b"])
        self.assertEqual(drill.pulls_filter(self.RAW_PULLS), [{"number": 41, "ref": "factory/a", "repo": "o/r"},
                                                             {"number": 42, "ref": "x", "repo": ""}])
        self.assertEqual(drill.files_filter(self.RAW_FILES)[1], {"filename": "docs/new.md", "previous_filename": "docs/old.md"})

    @unittest.skipUnless(shutil.which("jq"), "needs jq to compare the stand-in's filters with the real thing")
    def test_real_jq_gives_what_the_stand_in_gives(self):
        # `gh api -q` runs a jq program. The drill answers with Python; this checks the two agree.
        for prog, raw in ((run.COMMENTS_JQ, self.RAW_COMMENTS), (run.PULLS_JQ, self.RAW_PULLS),
                          (run.PULL_FILES_JQ, self.RAW_FILES), (drill.find.ISSUES_JQ, self.RAW_ISSUES),
                          (run.RUNS_JQ, self.RAW_RUNS), (run.JOBS_JQ, self.RAW_JOBS), (run.PROBE_RUNS_JQ, self.RAW_RUNS),
                          (run.PULL_BODY_JQ, {"number": 5, "body": None, "title": "t"})):
            p = subprocess.run(["jq", "-c", prog], input=json.dumps(raw), capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(run.json_stream(p.stdout), drill.JQ[prog](raw), prog)

    def test_no_literal_in_the_drill_has_the_shape_of_a_key(self):
        for fn in ("drill.py", "drill.sh", os.path.join("tests", "test_drill.py")):
            with open(os.path.join(FACTORY, fn), encoding="utf-8") as f:
                text = f.read()
            self.assertNotRegex(text, r"sk-[A-Za-z0-9-]{8,}", fn)
            self.assertNotRegex(text, r"gh[pousr]_[A-Za-z0-9]{8,}", fn)

    def test_the_drill_never_reaches_a_real_model_or_the_operator_s_repository(self):
        with open(os.path.join(FACTORY, "drill.py"), encoding="utf-8") as f:
            src = f.read()
        self.assertIn("is not the stand-in; refusing to run", src)
        self.assertIn("GIT_CEILING_DIRECTORIES", src)
        # the fixture is built from copied files; the only clones are of the drill's own bare repository
        self.assertEqual(src.count('"clone"'), 2)
        self.assertIn('git(work, "clone", "-q", "--bare", seed, bare, env=env)', src)
        self.assertIn('git(self.work, "clone", "-q", *depth, "file://" + self.bare, workspace, env=env)', src)

    @unittest.skipUnless(shutil.which("shellcheck"), "needs shellcheck")
    def test_drill_sh_is_shellcheck_clean_and_runs_the_helper(self):
        sh = os.path.join(FACTORY, "drill.sh")
        self.assertTrue(os.access(sh, os.X_OK))
        p = subprocess.run(["shellcheck", sh], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout)
        p = subprocess.run([sh, "--list"], capture_output=True, text=True)
        self.assertEqual(p.stdout.split(), list(drill.SCENARIOS))

    def test_the_readme_says_what_the_drill_shows_and_what_it_cannot(self):
        with open(os.path.join(ROOT, "docs", "factory", "README.md"), encoding="utf-8") as f:
            readme = f.read()
        for must in ("tools/factory/drill.sh", "### The drill", "What it cannot show", "The real trigger",
                     "Token permissions", "bot identity", "artifacts service", "The model", "stand-in"):
            self.assertIn(must, readme, must)
        for name in drill.SCENARIOS:
            self.assertIn(f"`{name}`", readme, name)


if __name__ == "__main__":
    unittest.main()
