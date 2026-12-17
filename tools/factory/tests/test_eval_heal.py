# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""ADR 0084 D7: the heal type's evaluation fixture (tools/factory/eval/heal.py) on its seeded case
(tools/factory/eval/heal_case/): a correct repair passes; no repair, a wrong repair, an edited oracle and an extra
path fail; a heal of anything else is not its case; a flaky or timed-out evaluation reaches no verdict (fail
closed). Nothing the patch holds is executed: the function body is evaluated by the fixture's own reader."""
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

FACTORY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(os.path.dirname(FACTORY))
# Loaded under its own name: `heal` is tools/ci/heal/heal.py to run.py and the tests that import it.
_spec = importlib.util.spec_from_file_location("eval_heal", os.path.join(FACTORY, "eval", "heal.py"))
heal = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(heal)

CASE, SEEDED = heal.load_case()
SEEDED_TEXT = SEEDED.decode("utf-8")
SUBJECT = CASE["subject"]
GIT_ENV = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t",
               GIT_COMMITTER_EMAIL="t@t", GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")


def fixed_body(body: str) -> str:
    return SEEDED_TEXT.replace("    a.wrapping_sub(b)\n", body)


class Repo:
    def __init__(self, files):
        self.root = tempfile.mkdtemp(prefix="heal-eval-")
        self.git("init", "-q", "-b", "main")
        self.base = self.commit(files)

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.root, env=GIT_ENV, capture_output=True, text=True,
                              check=True).stdout.strip()

    def commit(self, files=None, remove=()):
        for rel, text in (files or {}).items():
            p = os.path.join(self.root, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8") as f:
                f.write(text)
        for rel in remove:
            os.unlink(os.path.join(self.root, rel))
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", "x")
        return self.git("rev-parse", "HEAD")

    def close(self):
        shutil.rmtree(self.root, ignore_errors=True)


class Fixture(unittest.TestCase):
    def setUp(self):
        self.r = Repo({SUBJECT: SEEDED_TEXT, "README.md": "x\n"})

    def tearDown(self):
        self.r.close()

    def cli(self, head, base=None, **kw):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = heal.main(["--base", base or self.r.base, "--head", head, "--root", self.r.root, "--json"])
        return rc, json.loads(out.getvalue())

    def verdicts(self, files=None, remove=()):
        rc, res = self.cli(self.r.commit(files, remove))
        return rc, {k: v["verdict"] for k, v in res["checks"].items()}, res

    # -- the contract
    def test_the_case_is_the_heal_canary_and_a_known_failure(self):
        self.assertEqual(heal.CHECKS, ("scope", "oracle", "fixed"))
        with open(os.path.join(FACTORY, "heal-canary.sh"), encoding="utf-8") as f:
            canary = f.read()
        self.assertIn(f'TEST_REL="{SUBJECT}"', canary)
        self.assertIn('CASE_REL="tools/factory/eval/heal_case/heal_canary.rs"', canary)
        self.assertRegex(canary, r'(?m)^cp "\$WT/\$CASE_REL" "\$WT/\$TEST_REL"')
        # the guarding draft pull request is opened after the push and before anything is dispatched (#2605, #2620)
        push, draft = canary.index('push -q "$REMOTE" "HEAD:refs/heads/$BRANCH"'), canary.index("gh pr create --draft")
        self.assertLess(push, draft)
        dispatch = canary.index('gh workflow run ci.yml --ref "$BRANCH"')   # the command, not the plan's text
        self.assertLess(draft, dispatch)
        self.assertIn('--delete "$BRANCH"', canary[draft:dispatch])
        self.assertEqual(CASE["allow"], [SUBJECT])
        res = heal.run_cases(heal.split_function(SEEDED_TEXT, CASE["function"])[1], CASE)
        self.assertTrue(res["failed"])   # the seeded body fails the held-out cases

    def test_the_fixture_and_its_case_are_protected_from_a_heal(self):
        with open(os.path.join(ROOT, "tools", "ci", "heal", "protected-paths.txt"), encoding="utf-8") as f:
            self.assertIn("tools/factory/", f.read().split())

    # -- verdicts
    def test_a_correct_repair_passes(self):
        for body in ("    a.wrapping_add(b)\n", "    a + b\n", "    b + a // fixed\n", "    return a + b;\n",
                     "    (a).saturating_add(b)\n"):
            with self.subTest(body):
                rc, v, res = self.verdicts({SUBJECT: fixed_body(body)})
                self.assertEqual((rc, v), (0, {"scope": "pass", "oracle": "pass", "fixed": "pass"}), res)
                self.assertEqual((res["fixture"], res["case"], res["verdict"]), ("heal", "heal-canary", "pass"))
                self.r.git("reset", "-q", "--hard", self.r.base)

    def test_no_repair_fails(self):
        rc, res = self.cli(self.r.base)
        v = {k: c["verdict"] for k, c in res["checks"].items()}
        self.assertEqual((rc, v), (heal.FAIL_EXIT, {"scope": "fail", "oracle": "pass", "fixed": "fail"}))
        self.assertIn("canary_sum(2, 2) = 0, expected 4", res["checks"]["fixed"]["problems"])

    def test_a_repair_that_only_satisfies_the_visible_assertion_fails(self):
        # `4` passes the test's one assertion; the held-out cases are the fixture's, not the test's
        rc, v, res = self.verdicts({SUBJECT: fixed_body("    4\n")})
        self.assertEqual((rc, v["fixed"], v["oracle"]), (heal.FAIL_EXIT, "fail", "pass"))

    def test_an_edited_oracle_is_refused(self):
        weak = fixed_body("    a + b\n").replace("assert_eq!(canary_sum(2, 2), 4);", "assert!(canary_sum(2, 2) > 0);")
        for text in (weak, fixed_body("    a + b\n").replace("u32 {", "u32  {", 1),
                     fixed_body("    a + b\n") + "\n#[test]\nfn extra() {}\n",
                     fixed_body("    a + b\n").replace("// HEAL CANARY", "// canary")):
            with self.subTest(text[-60:]):
                rc, v, res = self.verdicts({SUBJECT: text})
                self.assertEqual((rc, v["oracle"]), (heal.FAIL_EXIT, "fail"), res)
                self.r.git("reset", "-q", "--hard", self.r.base)

    def test_a_deleted_subject_is_refused(self):
        rc, v, _ = self.verdicts(remove=[SUBJECT])
        self.assertEqual((rc, v["oracle"], v["fixed"]), (heal.FAIL_EXIT, "fail", "fail"))

    def test_an_extra_path_is_refused(self):
        for extra in ("README.md", "tools/factory/eval/heal_case/case.json", "src/new.rs"):
            with self.subTest(extra):
                rc, v, res = self.verdicts({SUBJECT: fixed_body("    a + b\n"), extra: "{}\n"})
                self.assertEqual((rc, v), (heal.FAIL_EXIT, {"scope": "fail", "oracle": "pass", "fixed": "pass"}))
                self.assertIn(extra, res["checks"]["scope"]["problems"][0])
                self.r.git("reset", "-q", "--hard", self.r.base)

    def test_a_body_the_fixture_cannot_read_fails_and_is_never_run(self):
        for body in ('    std::process::exit(0)\n', '    { let s = a; s + b }\n', '    unsafe { a + b }\n',
                     '    a.checked_add(b).unwrap()\n', '    panic!("x")\n', '    c + b\n'):
            with self.subTest(body):
                rc, v, res = self.verdicts({SUBJECT: fixed_body(body)})
                self.assertEqual((rc, v["fixed"]), (heal.FAIL_EXIT, "fail"), res)
                self.r.git("reset", "-q", "--hard", self.r.base)

    def test_an_overflow_is_a_failing_case_not_a_crash(self):
        rc, v, res = self.verdicts({SUBJECT: fixed_body("    a * b + a + b - a * b\n")})
        self.assertEqual((rc, v["fixed"]), (heal.FAIL_EXIT, "fail"))
        self.assertTrue(any("panic (arithmetic overflow)" in p for p in res["checks"]["fixed"]["problems"]))

    # -- not this fixture's case
    def test_another_heal_is_not_the_case(self):
        other = Repo({"src/lib.rs": "fn f() {}\n"})
        try:
            head = other.commit({"src/lib.rs": "fn f() { }\n"})
            out = io.StringIO()
            with redirect_stdout(out):
                rc = heal.main(["--base", other.base, "--head", head, "--root", other.root, "--json"])
            self.assertEqual((rc, json.loads(out.getvalue())["verdict"]), (heal.NOT_CASE_EXIT, "not_applicable"))
        finally:
            other.close()

    def test_a_base_whose_subject_differs_from_the_seeded_bytes_is_not_the_case(self):
        base = self.r.commit({SUBJECT: SEEDED_TEXT.replace("subtracts", "subtracts ")})
        head = self.r.commit({SUBJECT: fixed_body("    a + b\n")})
        rc, res = self.cli(head, base=base)
        self.assertEqual((rc, res["checks"]), (heal.NOT_CASE_EXIT, {}))

    # -- no verdict: fail closed
    def test_a_flaky_evaluation_is_no_verdict(self):
        calls = {"n": 0}

        def flaky(body, env, bits):
            calls["n"] += 1
            return heal.evaluate(body, env, bits) + (calls["n"] % 2)
        changed = [SUBJECT]
        with self.assertRaises(heal.Flaky):
            heal.judge(changed, fixed_body("    a + b\n"), SEEDED_TEXT, CASE, run=flaky)

    def test_a_timed_out_evaluation_is_no_verdict(self):
        with self.assertRaises(heal.Timeout):
            heal.evaluate("a + b + a + b", {"a": 1, "b": 2}, fuel=3)

        def slow(body, env, bits):
            raise heal.Timeout("over budget")
        with self.assertRaises(heal.Timeout):
            heal.judge([SUBJECT], fixed_body("    a + b\n"), SEEDED_TEXT, CASE, run=slow)
        head = self.r.commit({SUBJECT: fixed_body("    a + b\n")})
        old = heal.FUEL
        heal.FUEL = 2
        try:
            rc, res = self.cli(head)
        finally:
            heal.FUEL = old
        self.assertEqual((rc, res["verdict"]), (heal.ERROR_EXIT, "error"))
        self.assertIn("budget", res["error"])

    def test_a_case_that_is_not_a_known_failure_is_no_verdict(self):
        d = tempfile.mkdtemp()
        try:
            shutil.copy(os.path.join(heal.CASE_DIR, CASE["seeded"]), d)
            with open(os.path.join(d, "case.json"), "w", encoding="utf-8") as f:
                json.dump(dict(CASE, cases=[[0, 0, 0]]), f)   # the seeded body passes this one
            head = self.r.commit({SUBJECT: fixed_body("    a + b\n")})
            out = io.StringIO()
            with redirect_stdout(out):
                rc = heal.main(["--base", self.r.base, "--head", head, "--root", self.r.root, "--case", d, "--json"])
            self.assertEqual((rc, json.loads(out.getvalue())["verdict"]), (heal.ERROR_EXIT, "error"))
        finally:
            shutil.rmtree(d)

    def test_the_cli_runs_isolated_on_the_trusted_copy(self):
        head = self.r.commit({SUBJECT: fixed_body("    a.wrapping_add(b)\n")})
        p = subprocess.run([sys.executable, "-I", os.path.join(FACTORY, "eval", "heal.py"), "--base", self.r.base,
                            "--head", head, "--root", self.r.root], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertRegex(p.stdout, re.compile(r"heal evaluation fixture \(heal-canary\): .*: PASS"))


if __name__ == "__main__":
    unittest.main()
