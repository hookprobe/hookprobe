# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The autofix guard's second A1 exception (ADR 0084 Amendment A2): a NEW unit test file inside a protected
directory, only for a trusted type file that states `new_files_only`, and nothing wider."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

CI = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ROOT = os.path.abspath(os.path.join(CI, "..", ".."))
sys.path[:0] = [os.path.join(CI, "heal")]
import autofix_guard as g  # noqa: E402

UNIT = "os/mission-control/tests/unit/"
GLOB = UNIT + "*.test.ts"
BODY = ["import { test } from 'node:test';", "import assert from 'node:assert/strict';",
        "test('x', () => { assert.equal(f(1), 2); });"]


def new(path, lines=BODY, mode="100644"):
    body = "".join(f"+{ln}\n" for ln in lines)
    return (f"diff --git a/{path} b/{path}\nnew file mode {mode}\nindex 0000000..1111111\n--- /dev/null\n+++ b/{path}\n"
            f"@@ -0,0 +1,{len(lines)} @@\n{body}")


def edit(path, add=("x",), rm=("y",)):
    body = "".join(f"-{ln}\n" for ln in rm) + "".join(f"+{ln}\n" for ln in add)
    return f"diff --git a/{path} b/{path}\nindex 1111111..2222222 100644\n--- a/{path}\n+++ b/{path}\n@@ -1 +1 @@\n{body}"


class NewFiles(unittest.TestCase):
    def setUp(self):
        self.prot = g.load_protected()

    def ev(self, diff, new_ok=(GLOB,)):
        return g.evaluate(g.parse_diff(diff), self.prot, "factory/x", False, new_ok)

    def test_a_part_of_the_radio_code(self):
        rf = ("os/rf/*/tests/*.rs",)
        self.assertEqual(self.ev(new("os/rf/hop-detector/tests/limits.rs"), rf), [])
        for d in (edit("os/rf/hop-detector/tests/rule_vectors.rs"), new("os/rf/hop-detector/tests/support/mod.rs"),
                  new("os/rf/hop-detector/tests/x.txt"), new("os/rf/a/b/tests/x.rs"), new("os/rf/tests/x.rs"),
                  new("os/rf/hop-detector/tests/.rs"), new("os/rf/../tests/x.rs"), new("os/rf/hop-detector/tests/limits.rs", mode="100755")):
            self.assertTrue(self.ev(d, rf) or not g.is_protected(d.split(" b/")[1].split("\n")[0], self.prot), d.split("\n")[0])
        self.assertTrue(self.ev(new("os/rf/hop-detector/tests/limits.rs")))         # not with the other type's pattern

    def test_the_directory_is_protected_and_the_list_is_two_patterns(self):
        self.assertEqual(g.NEW_FILE_EXCEPTIONS, (GLOB, "os/rf/*/tests/*.rs"))
        self.assertTrue(g.is_protected(UNIT + "a.test.ts", self.prot))

    def test_a_new_test_file_passes_only_with_the_exception(self):
        d = new(UNIT + "healthBeforeReport.test.ts")
        self.assertEqual(self.ev(d), [])
        self.assertEqual(self.ev(d, ()), [f"A1 touches protected path {UNIT}healthBeforeReport.test.ts"])
        self.assertEqual(g.evaluate(g.parse_diff(d), self.prot), [f"A1 touches protected path {UNIT}healthBeforeReport.test.ts"])

    def test_what_stays_refused(self):
        for d in (edit(UNIT + "explain.test.ts"),                              # an existing test changed
                  edit(UNIT + "explain.test.ts", add=(), rm=("test('x', () => {});",)),
                  new(UNIT + "fixtures/device-answer/x.test.ts"),               # not directly in the directory
                  new(UNIT + "fixtures/device-answer/extra.json"),
                  new(UNIT + "helper.ts"), new(UNIT + "x.test.mjs"), new(UNIT + ".test.ts"),
                  new(UNIT + "a b.test.ts"),
                  new(UNIT + "x.test.ts", mode="100755"),                       # executable
                  new("os/mission-control/tests/ui/specs/x.test.ts"),           # another protected directory
                  new("tools/ci/x.test.ts"), new(".github/workflows/x.test.ts"),
                  new("os/mission-control/package.json")):
            self.assertTrue([v for v in self.ev(d) if v.startswith("A1 ")], d.splitlines()[0])

    def test_a_rename_or_copy_of_an_existing_test_is_not_a_new_file(self):
        p = UNIT + "copy.test.ts"
        d = (f"diff --git a/{UNIT}explain.test.ts b/{p}\nsimilarity index 100%\nrename from {UNIT}explain.test.ts\n"
             f"rename to {p}\n")
        self.assertEqual(len([v for v in self.ev(d) if v.startswith("A1 ")]), 2)

    def test_a_content_line_cannot_claim_to_be_new(self):
        d = edit(UNIT + "explain.test.ts", add=("new file mode 100644",), rm=("old",))
        self.assertFalse(g.parse_diff(d)[UNIT + "explain.test.ts"].get("new"))
        self.assertTrue(self.ev(d))

    def test_the_other_rules_still_judge_the_new_file(self):
        self.assertTrue([v for v in self.ev(new(UNIT + "x.test.ts", BODY + ["assert.ok(true);"])) if v.startswith("A2 ")])
        self.assertTrue([v for v in self.ev(new(UNIT + "x.test.ts", BODY + ["// eslint-disable-next-line"])) if v.startswith("A3 ")])
        p = UNIT + "x.test.ts"
        binary = (f"diff --git a/{p} b/{p}\nnew file mode 100644\nindex 0000000..1111111\n"
                  f"Binary files /dev/null and b/{p} differ\n")
        got = self.ev(binary)
        self.assertTrue([v for v in got if v.startswith("A1 ")] and [v for v in got if v.startswith("A7 ")], got)

    def test_a_line_break_only_some_programs_see_hides_nothing(self):
        for ch in ("\x0c", "\x0b", "\x1c", "\x85", "\u2028", "\u2029", "\r"):
            files = g.parse_diff(edit("src/lib.rs", add=(f"// ok{ch}#[ignore]",), rm=()))
            self.assertEqual(files["src/lib.rs"]["add"], [f"// ok{ch}#[ignore]"])
            self.assertTrue([v for v in g.evaluate(files, []) if v.startswith("A8")], ascii(ch))

    def test_characters_a_reviewer_cannot_see_are_refused(self):
        for ch in ("\u202e", "\u200b", "\u2066", "\ufeff", "\x00", "\ue000"):
            v = g.evaluate(g.parse_diff(edit("src/lib.rs", add=(f"let a{ch} = 1;",), rm=())), [])
            self.assertEqual([x[:2] for x in v], ["A8"], ascii(ch))
            self.assertTrue(v[0].isascii())
        for ok in ("\tlet a = 1;", "let a = 1;\r", "caf\u00e9 \u2014 \u2713"):
            self.assertEqual(g.evaluate(g.parse_diff(edit("src/lib.rs", add=(ok,), rm=())), []), [])

    def test_a_changed_link_target_is_seen(self):
        for mode in ("120000", "160000"):
            d = f"diff --git a/l b/l\nindex 1111111..2222222 {mode}\n--- a/l\n+++ b/l\n@@ -1 +1 @@\n-x\n+../y\n"
            self.assertTrue([v for v in g.evaluate(g.parse_diff(d), []) if v.startswith("A7")])

    def test_a_pattern_outside_the_list_grants_nothing(self):
        d = new("tools/ci/x.test.ts")
        self.assertTrue(self.ev(d, ("tools/ci/*.test.ts",)))
        self.assertTrue(self.ev(new(UNIT + "x.json"), (UNIT + "*",)))

    def test_the_type_file_must_ask(self):
        with tempfile.TemporaryDirectory() as t:
            def tf(doc):
                p = os.path.join(t, "t.json")
                with open(p, "w") as f:
                    json.dump(doc, f)
                return p
            self.assertEqual(g.new_file_globs(None), [])
            self.assertEqual(g.new_file_globs(tf({"new_files_only": True, "allow": [GLOB]})), [GLOB])
            self.assertEqual(g.new_file_globs(tf({"new_files_only": True, "allow": [GLOB, "tools/ci/*.py", ".github/*"]})), [GLOB])
            for doc in ({"allow": [GLOB]}, {"new_files_only": False, "allow": [GLOB]}, {"new_files_only": "true", "allow": [GLOB]},
                        {"new_files_only": True, "allow": GLOB}, {"new_files_only": True}, [GLOB]):
                self.assertEqual(g.new_file_globs(tf(doc)), [], doc)

    def test_only_the_new_type_asks_and_heal_never_passes_a_type_file(self):
        types = os.path.join(ROOT, "tools", "factory", "types")
        asks = sorted(fn for fn in os.listdir(types) if g.new_file_globs(os.path.join(types, fn)))
        self.assertEqual(asks, ["mc-ui-test.json", "rf-test.json"])
        for rel in (".github/workflows/autoheal.yml", "tools/ci/heal/heal.py"):
            with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
                self.assertNotIn("--type-file", f.read(), rel)

    def test_the_command_line_end_to_end(self):
        with tempfile.TemporaryDirectory() as t:
            def git(*a):
                return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                                       "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", *a],
                                      cwd=t, capture_output=True, text=True, check=True).stdout.strip()
            git("init", "-q", "-b", "main")
            os.makedirs(os.path.join(t, UNIT))
            with open(os.path.join(t, UNIT, "old.test.ts"), "w") as f:
                f.write("test('a', () => { assert.equal(1, f()); });\n")
            git("add", "-A"); git("commit", "-q", "-m", "base")
            base = git("rev-parse", "HEAD")
            with open(os.path.join(t, UNIT, "fresh.test.ts"), "w") as f:
                f.write("\n".join(BODY) + "\n")
            git("add", "-A"); git("commit", "-q", "-m", "new")
            tfile = os.path.join(t, "..", os.path.basename(t) + "-type.json")
            with open(tfile, "w") as f:
                json.dump({"new_files_only": True, "allow": [GLOB]}, f)
            try:
                run = lambda *extra: subprocess.run(   # noqa: E731
                    [sys.executable, "-I", os.path.join(CI, "heal", "autofix_guard.py"), "--base", base, "--head", "HEAD",
                     "--branch", "factory/x", *extra], cwd=t, capture_output=True, text=True)
                self.assertEqual(run("--type-file", tfile).returncode, 0)
                no = run()
                self.assertEqual(no.returncode, 1)
                self.assertIn(f"A1 touches protected path {UNIT}fresh.test.ts", no.stdout)
                bad = run("--type-file", os.path.join(t, "absent.json"))
                self.assertEqual(bad.returncode, 1)
                self.assertIn("fail-closed", bad.stdout)
                with open(os.path.join(t, UNIT, "old.test.ts"), "a") as f:
                    f.write("test('b', () => { assert.equal(2, f()); });\n")
                git("commit", "-qam", "edit")
                both = run("--type-file", tfile)
                self.assertEqual(both.returncode, 1)
                self.assertIn(f"A1 touches protected path {UNIT}old.test.ts", both.stdout)
                self.assertNotIn("fresh.test.ts", both.stdout)
            finally:
                os.remove(tfile)


if __name__ == "__main__":
    unittest.main()
