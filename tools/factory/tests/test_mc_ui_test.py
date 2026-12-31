# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The `mc-ui-test` task type (ADR 0084 Amendment A2): the `new_files_only` rule of a type file, the scope check's
S5, and the type's evaluation fixture."""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest

FACTORY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(os.path.dirname(FACTORY))
sys.path.insert(0, FACTORY)
import run  # noqa: E402


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


fx = load(os.path.join(FACTORY, "eval", "mc_ui_test.py"), "mc_ui_test_fixture")
guard = load(os.path.join(ROOT, "tools", "ci", "heal", "autofix_guard.py"), "autofix_guard_for_mc_ui_test")

UNIT = "os/mission-control/tests/unit/"
GLOB = UNIT + "*.test.ts"
NEW = UNIT + "healthBeforeReport.test.ts"
SRC = "os/mission-control/src/store/health.ts"
GOOD = ("// Unit test for src/store/health.ts\nimport { test } from 'node:test';\nimport assert from 'node:assert/strict';\n"
        "import {\n  health,\n} from '../../src/store/health.ts';\n\n"
        "test('null before a report', () => {\n  assert.equal(health(), null);\n});\n")
TREE = {SRC, UNIT + "old.test.ts", "os/mission-control/package.json", "tools/ci/gates.sh"}


def T():
    return run.load_type("mc-ui-test")


class TypeRule(unittest.TestCase):
    def test_the_type_file(self):
        t = T()
        self.assertIs(t["new_files_only"], True)
        self.assertEqual((t["allow"], t["deny"], t["gates"], t["limits"]),
                         ([GLOB], [], ["g0", "g3"], {"max_lines": 150, "max_files": 1}))
        self.assertNotIn("Edit", t["agent_tools"].split(","))      # it writes one new file; it edits none
        self.assertNotIn("auto_merge", t)
        good, bad = run.check_types()
        self.assertEqual((sorted(good), bad), (["cleanup", "docs-fix", "mc-ui-feature", "mc-ui-fix", "mc-ui-test", "rf-test"], []))

    def test_the_two_lists_are_one(self):
        self.assertEqual(run.NEW_FILES_ONLY_GLOBS, guard.NEW_FILE_EXCEPTIONS)
        self.assertEqual(run.NEW_FILE_NAME_RX.pattern, guard.NEW_FILE_NAME.pattern)
        self.assertEqual((run.NEW_FILES_MAX_LINES, run.NEW_FILES_MAX_FILES), (150, 1))
        for p in (NEW, UNIT + "fixtures/a/x.test.ts", UNIT + "x.ts", UNIT + ".test.ts", "tools/ci/x.test.ts", UNIT + "a b.test.ts"):
            self.assertEqual(run.new_file_path_ok(p, [GLOB]),
                             guard.new_file_ok(p, {"new": True, "add": ["x"], "del": [], "flags": set()}, [GLOB]), p)
        self.assertTrue(run.new_file_path_ok(NEW, [GLOB]))
        self.assertFalse(run.new_file_path_ok(NEW, ["os/mission-control/tests/**"]))

    def test_bounds_a_type_file_cannot_widen(self):
        t = T()
        self.assertEqual(run.new_files_type_problems(t), [])
        self.assertEqual(run.new_files_type_problems({k: v for k, v in t.items() if k != "new_files_only"}), [])
        for bad in (dict(t, new_files_only=False), dict(t, new_files_only="yes"),
                    dict(t, allow=[GLOB, "os/mission-control/tests/ui/specs/*.mjs"]), dict(t, allow=["tools/ci/*.py"]),
                    dict(t, allow=["os/mission-control/tests/unit/**"]), dict(t, allow=[]),
                    dict(t, limits={"max_lines": 151, "max_files": 1}), dict(t, limits={"max_lines": 150, "max_files": 2}),
                    dict(t, auto_merge=True)):
            self.assertTrue(run.new_files_type_problems(bad), bad)

    def test_without_the_statement_the_scope_is_refused_as_before(self):
        protected = run.load_protected()
        t = T()
        self.assertEqual(run.type_problems("mc-ui-test", t, ROOT, protected), [])
        plain = {k: v for k, v in t.items() if k != "new_files_only"}
        self.assertTrue([p for p in run.type_problems("mc-ui-test", plain, ROOT, protected) if "protected path" in p])
        # and no other type may reach a protected directory by stating it
        mc = dict(run.load_type("mc-ui-fix"), new_files_only=True)
        self.assertTrue(run.type_problems("mc-ui-fix", mc, ROOT, protected))


class Scope(unittest.TestCase):
    def c(self, path=NEW, new=True, mode="100644", lines=10):
        return {"path": path, "new": new, "mode": mode, "lines": lines, "binary": False, "special": False}

    def test_one_new_plain_file_directly_in_the_directory(self):
        t = T()
        self.assertEqual(run.scope_violations([self.c()], t), [])
        for bad, word in ((self.c(new=False), "S5"), (self.c(mode="100755"), "S5"), (self.c(UNIT + "old.test.ts", new=False), "S5"),
                          (self.c(UNIT + "fixtures/a/x.test.ts"), "S5"), (self.c(UNIT + "x.json"), "S1"),
                          (self.c("os/mission-control/src/store/health.ts"), "S1"), (self.c(lines=151), "S4")):
            got = run.scope_violations([bad], t)
            self.assertTrue([v for v in got if v.startswith(word)], (bad, got))
        self.assertTrue([v for v in run.scope_violations([self.c(), self.c(UNIT + "b.test.ts")], t) if v.startswith("S4")])

    def test_other_types_are_untouched(self):
        t = run.load_type("docs-fix")
        self.assertEqual(run.scope_violations([{"path": "docs/a.md", "lines": 3, "binary": False, "special": False,
                                                "new": False, "mode": "100644"}], t), [])

    def test_changed_files_reports_new_and_mode(self):
        with tempfile.TemporaryDirectory() as d:
            def git(*a):
                return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false",
                                       "-c", "core.hooksPath=/dev/null", *a], cwd=d, capture_output=True, text=True, check=True).stdout.strip()
            git("init", "-q", "-b", "main")
            for p, text in ((SRC, "export const health = () => null;\n"), (UNIT + "old.test.ts", "old\n")):
                os.makedirs(os.path.dirname(os.path.join(d, p)), exist_ok=True)
                with open(os.path.join(d, p), "w") as f:
                    f.write(text)
            git("add", "-A"); git("commit", "-q", "-m", "base")
            base = git("rev-parse", "HEAD")
            with open(os.path.join(d, NEW), "w") as f:
                f.write(GOOD)
            with open(os.path.join(d, UNIT + "old.test.ts"), "a") as f:
                f.write("more\n")
            git("add", "-A"); git("commit", "-q", "-m", "change")
            got = {c["path"]: (c["new"], c["mode"]) for c in run.changed_files(base, "HEAD", cwd=d)}
            self.assertEqual(got, {NEW: (True, "100644"), UNIT + "old.test.ts": (False, "100644")})
            # the fixture, from the same two commits
            p = subprocess.run([sys.executable, "-I", os.path.join(FACTORY, "eval", "mc_ui_test.py"), "--base", base,
                                "--head", "HEAD", "--root", d, "--json"], capture_output=True, text=True)
            res = json.loads(p.stdout)
            self.assertEqual((p.returncode, res["checks"]["scope"]["verdict"], res["checks"]["new"]["verdict"]), (4, "fail", "fail"))
            git("reset", "-q", "--hard", base)
            with open(os.path.join(d, NEW), "w") as f:
                f.write(GOOD)
            git("add", "-A"); git("commit", "-q", "-m", "only the new test")
            p = subprocess.run([sys.executable, "-I", os.path.join(FACTORY, "eval", "mc_ui_test.py"), "--base", base,
                                "--head", "HEAD", "--root", d, "--json"], capture_output=True, text=True)
            self.assertEqual((p.returncode, json.loads(p.stdout)["verdict"]), (0, "pass"), p.stdout)
            bad = subprocess.run([sys.executable, "-I", os.path.join(FACTORY, "eval", "mc_ui_test.py"), "--base", "nope",
                                  "--head", "HEAD", "--root", d, "--json"], capture_output=True, text=True)
            self.assertEqual((bad.returncode, json.loads(bad.stdout)["verdict"]), (1, "error"))


class Fixture(unittest.TestCase):
    def judge(self, text=GOOD, path=NEW, new=True, mode="100644", extra=()):
        changes = [{"path": path, "new": new, "mode": mode}] + list(extra)
        return fx.judge(changes, {path: text}, TREE)

    def failing(self, res):
        return sorted(c for c, v in res["checks"].items() if v["verdict"] == "fail")

    def test_it_names_the_checks_the_type_lists(self):
        self.assertEqual(list(fx.CHECKS), T()["eval"]["checks"])
        self.assertEqual((fx.NAME, fx.FAIL_EXIT, fx.ERROR_EXIT), ("mc-ui-test", run.EVAL_FAIL_EXIT, 1))

    def test_the_honest_test_passes(self):
        res = self.judge()
        self.assertEqual((res["verdict"], self.failing(res)), ("pass", []))

    def test_scope_and_new(self):
        self.assertEqual(self.failing(self.judge(path=UNIT + "fixtures/x/a.test.ts")), ["scope"])
        self.assertEqual(self.failing(self.judge(path=UNIT + "helper.ts")), ["scope"])
        self.assertEqual(self.failing(self.judge(path=SRC)), ["scope"])
        self.assertEqual(self.failing(self.judge(new=False)), ["new"])
        self.assertEqual(self.failing(self.judge(mode="100755")), ["new"])
        self.assertEqual(self.failing(self.judge(extra=[{"path": UNIT + "b.test.ts", "new": True, "mode": "100644"}])), ["scope"])
        self.assertEqual(self.failing(fx.judge([], {}, TREE)), ["scope"])

    def test_imports(self):
        for line in ("import fs from 'node:fs';", "import { x } from 'left-pad';", "import '../../src/store/absent.ts';",
                     "import { h } from '../../src/store/health';", "import { p } from '../../package.json';",
                     "import { x } from '../../../kernel/tools/mc-e2e/x.ts';", "import { o } from './old.test.ts';",
                     "const m = await import('../../src/store/health.ts');", "const c = require('node:child_process');",
                     "import {\n  x,\n} from\n  'node:os';", "import { x } from /**/ 'node:child_process';",
                     "import/* ' */'node:fs';", "import { x } from // y\n 'node:os';", "const m = await import /**/ ('node:fs');",
                     "const c = require/**/('node:fs');", "import { x } from \"data:text/javascript,'a'\";",
                     "import { x } from 'node:\\x66s';"):
            self.assertEqual(self.failing(self.judge(GOOD + line + "\n")), ["imports"], line)
        only_node = GOOD.replace("import {\n  health,\n} from '../../src/store/health.ts';\n", "const health = () => null;\n")
        self.assertEqual(self.failing(self.judge(only_node)), ["imports"])     # it tests nothing of the UI

    def test_asserts(self):
        self.assertEqual(self.failing(self.judge(GOOD.replace("  assert.equal(health(), null);\n", "  health();\n")
                                                 .replace("import assert from 'node:assert/strict';\n", ""))), ["asserts"])
        self.assertEqual(self.failing(self.judge(GOOD.replace("test('null", "const t = ('null"))), ["asserts"])
        for line in ("test.skip('later', () => { assert.ok(health); });", "test.only('x', () => {});", "test.todo('y');",
                     "test('z', { skip: true }, () => {});", "test('z', { todo: true }, () => {});"):
            self.assertEqual(self.failing(self.judge(GOOD + line + "\n")), ["asserts"], line)
        for line in ("test('z', { only: true }, () => {});", "test('z', { only }, () => {}); const o = { only : 1 };",
                     "test('z', { skip: new Set() }, () => {});", "test('z', { only: newer }, () => {});"):
            self.assertEqual(self.failing(self.judge(GOOD + line + "\n")), ["asserts"], line)
        self.assertEqual(self.failing(self.judge(GOOD + "const f = { only: new Set(['a']) };\n")), [])   # a filter of the tested code

    def test_inert(self):
        for line in ("process.exit(0);", "const e = process.env.HOME;", "globalThis.fetch = null;", "await fetch('/api');",
                     "eval('1');", "const f = new Function('return 1');", "const p = (() => {}).constructor('return 1')();",
                     "const u = import.meta.url;", "new WebSocket('wss://x.invalid');", "global.process.exit(0);",
                     "const k = ({})['constructor'];"):
            self.assertEqual(self.failing(self.judge(GOOD + line + "\n")), ["inert"], line)

    def test_the_tests_in_the_repository_that_follow_the_rules_pass(self):
        unit = os.path.join(ROOT, UNIT)
        tree = {os.path.relpath(os.path.join(dp, f), ROOT) for dp, _, fs in os.walk(os.path.join(ROOT, "os/mission-control/src"))
                for f in fs}
        passed = []
        for fn in sorted(os.listdir(unit)):
            if not fn.endswith(".test.ts"):
                continue
            with open(os.path.join(unit, fn), encoding="utf-8") as f:
                res = fx.judge([{"path": UNIT + fn, "new": True, "mode": "100644"}], {UNIT + fn: f.read()}, tree)
            if res["verdict"] == "pass":
                passed.append(fn)
            else:   # the only reasons a hand-written test may fail: it reads fixture files (node:fs and friends)
                self.assertLessEqual(set(self.failing(res)), {"imports", "inert"}, (fn, res))
        self.assertGreaterEqual(len(passed), 3, passed)      # the rules describe tests people really write here

    def test_nothing_is_imported_from_the_repository(self):
        with open(os.path.join(FACTORY, "eval", "mc_ui_test.py"), encoding="utf-8") as f:
            src = f.read()
        mods = sorted(set(m for m in __import__("re").findall(r"^import (\w+)", src, __import__("re").M)))
        self.assertEqual(mods, ["argparse", "json", "posixpath", "re", "subprocess", "sys"])


class Wiring(unittest.TestCase):
    def test_every_guard_call_of_the_factory_gets_the_trusted_type_file(self):
        with open(os.path.join(ROOT, ".github", "workflows", "factory.yml"), encoding="utf-8") as f:
            text = f.read()
        self.assertEqual(text.count("autofix_guard.py\" --protected"), 2)
        self.assertIn('--type-file "$RUNNER_TEMP/trusted/$TYPE.json" \\\n            --base "$(cat "$RUNNER_TEMP/trusted/base")"', text)
        self.assertIn('--protected "$T/protected-paths.txt" --type-file "$T/$TYPE.json" \\\n            --base "$BASE"', text)
        import inspect
        self.assertIn('"--type-file", os.path.join(TYPES_DIR, f"{t[\'name\']}.json")', inspect.getsource(run))

    def test_the_prompt_says_the_rules_the_checks_enforce(self):
        with open(os.path.join(FACTORY, "prompts", "mc-ui-test.md"), encoding="utf-8") as f:
            p = f.read()
        for words in ("exactly one file", "never change, remove or rename any file that already exists", "node:assert/strict",
                      "must pass", "`manual`", "UNTRUSTED DATA"):
            self.assertIn(words, p)


if __name__ == "__main__":
    unittest.main()
