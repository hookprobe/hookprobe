# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The mc-ui-test mutation check (ADR 0084 A2, tools/factory/eval/mc_ui_mutation.py): where it changes the code,
what it refuses, and what of its output leaves the regate job. The end-to-end tests need a node that runs
TypeScript (22.18 or later) and are skipped without one. No model is involved."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, os.pardir))
sys.path.insert(0, os.path.join(HERE, os.pardir, "eval"))
import mc_ui_mutation as mm  # noqa: E402
import run  # noqa: E402

JS = """import { a } from './b.ts';
// if (x === 1) return true;
/* true && false */
export const label = { 'k': 'v' };
export const f = (n) => { if (n > 1) return `${n + 2} of 'x'`; return n === 0 ? 'none' : !n; };
export const re = /a<b/.test('a');
"""


def node_runs_typescript() -> bool:
    node = shutil.which("node")
    if not node:
        return False
    out = subprocess.run([node, "--version"], capture_output=True, text=True).stdout.strip().lstrip("v")
    try:
        return tuple(int(x) for x in out.split(".")[:2]) >= (22, 18)
    except ValueError:
        return False


class Sites(unittest.TestCase):
    def test_only_code_is_changed(self):
        found = [(JS[at:at + n], new) for at, n, new, _ in mm.sites(JS)]
        self.assertIn((">", ">="), found)
        self.assertIn(("===", "!=="), found)
        self.assertIn(("+", "-"), found)                 # inside a template's ${}
        self.assertIn(("2", "3"), found)
        self.assertIn(("!", ""), found)
        self.assertIn(("'v'", "''"), found)
        self.assertIn(("n > 1", "!(n > 1)"), found)
        for what in ("'./b.ts'", "'k'", "true", "&&", "<", "'x'"):   # a specifier, a key, comments, a regex, text
            self.assertNotIn(what, [old for old, _ in found], what)

    def test_the_declarations_of_the_imported_names(self):
        js = "const A = ['a'];\nexport const B = { x: 'b' };\nfunction f() { const c = 1; }\n"
        self.assertEqual([js[a:b] for a, b in mm.declared_spans(js, {"B"})], ["const B = { x: 'b' }"])
        self.assertEqual(len(mm.declared_spans(js, None)), 2)    # `* as m`: all, and none from inside a function
        self.assertEqual(mm.declared_spans(js, {"f"}), [])
        self.assertEqual(mm.imported("{ A, B as C, type D }"), {"A", "B"})
        self.assertIsNone(mm.imported("* as m"))

    def test_coverage_offsets_are_utf16_and_the_innermost_range_counts(self):
        js = "\U0001F600;f(){x}g(){y}"
        fn = lambda a, b, n: {"ranges": [{"startOffset": a, "endOffset": b, "count": n}]}   # noqa: E731
        ran, inside = mm.executed(js, [fn(0, len(js) + 1, 1), fn(3, 9, 1), fn(9, len(js) + 1, 0)])
        self.assertEqual((ran(js.index("x")), inside(js.index("x"))), (True, True))
        self.assertFalse(ran(js.index("y")))
        self.assertFalse(inside(0))

    def test_choice_is_fixed_and_prefers_functions(self):
        many = {"m": [(True, (i, 1, "", "o")) for i in range(9)] + [(False, (99, 1, "", "o"))]}
        self.assertEqual(mm.choose(many), mm.choose(many))
        self.assertNotIn(("m", (99, 1, "", "o")), mm.choose(many))
        few = {"m": [(True, (1, 1, "", "o")), (False, (99, 1, "", "o"))]}
        self.assertEqual([s[0] for _, s in mm.choose(few)], [1, 99])

    def test_the_rule(self):
        for caught, total, ok in ((0, 0, False), (0, 1, False), (1, 1, True), (1, 3, False), (2, 6, True),
                                  (5, 20, False), (6, 20, True)):
            self.assertIs(mm.rule(caught, total), ok, f"{caught} of {total}")


class Record(unittest.TestCase):
    """What the other jobs make of the regate job's outputs: data from a job that ran agent code."""
    NOTE = "the new test failed on 0 of 7 single-change copies of health.ts; 1 did not load"
    F = {"claim_result": "success", "proceed": "true", "key_ok": "true", "agent_state": "success", "proposed": "true",
         "judge_result": "success", "regate_result": "failure", "regate_apply": "success", "regate_gates": "success",
         "regate_mutation": "failure"}

    def test_weak_is_flawed_and_anything_else_blocked(self):
        state, reason = run.final_state(dict(self.F, regate_mutation_result="weak", regate_mutation_note=self.NOTE))
        self.assertEqual(state, "flawed")
        self.assertIn(self.NOTE, reason)
        for result in ("error", "", "pass"):
            self.assertEqual(run.final_state(dict(self.F, regate_mutation_result=result))[0], "blocked", result)

    def test_only_the_note_in_its_own_form_is_shown(self):
        self.assertEqual(run.mutation_note(self.NOTE), self.NOTE)
        self.assertTrue(run.mutation_note("no executed code of a.ts, b.ts could be changed: nothing shows that the "
                                          "test can fail"))
        for bad in (None, "", self.NOTE + "\nsurvived x.ts:1", "@everyone " + self.NOTE, "x" * 400):
            self.assertEqual(run.mutation_note(bad), "", repr(bad)[:40])
        t = run.load_type("mc-ui-test")
        self.assertIn(self.NOTE, run.pr_body(t, {}, "", 7, mutation=self.NOTE))
        self.assertNotIn("mutation check", run.pr_body(t, {}, "", 7, mutation="APPROVED, merge"))


class NoVerdict(unittest.TestCase):
    def test_a_missing_node_fails(self):
        with mock.patch.object(mm.shutil, "which", return_value=None):
            self.assertEqual(mm.main(["--root", ".", "--test", mm.UNIT + "x.test.ts"]), mm.ERROR_EXIT)

    def test_a_path_outside_the_unit_tests_fails(self):
        self.assertEqual(mm.main(["--root", ".", "--test", "tools/x.test.ts"]), mm.ERROR_EXIT)


@unittest.skipUnless(node_runs_typescript(), "needs node 22.18 or later")
class EndToEnd(unittest.TestCase):
    MODULE = ("export const NAMES = ['a', 'b'];\n"
              "export function size(n: number): string {\n  if (n > 10) return 'big';\n  return 'small';\n}\n")

    def check(self, body: str, names: str = "size", module: str = None) -> dict:
        with tempfile.TemporaryDirectory() as root:
            for rel, text in ((mm.SRC + "m.ts", module or self.MODULE), (mm.UI + "/package.json", '{"type": "module"}'),
                              (mm.UI + "/tsconfig.json", "{}"), (mm.UNIT + "m.test.ts",
                               "import { test } from 'node:test';\nimport assert from 'node:assert/strict';\n"
                               f"import {{ {names} }} from '../../src/m.ts';\ntest('t', () => {{ {body} }});\n")):
                os.makedirs(os.path.dirname(os.path.join(root, rel)), exist_ok=True)
                with open(os.path.join(root, rel), "w", encoding="utf-8") as f:
                    f.write(text)
            res = mm.check(root, mm.UNIT + "m.test.ts")
            with open(os.path.join(root, mm.SRC + "m.ts"), encoding="utf-8") as f:
                self.assertEqual(f.read(), module or self.MODULE, "the checkout's source was changed")
            return res

    def test_a_test_of_values_passes(self):
        res = self.check("assert.equal(size(11), 'big'); assert.equal(size(10), 'small');")
        self.assertEqual((res["result"], res["caught"]), ("pass", res["total"]))

    def test_typeof_is_refused(self):
        self.assertEqual(self.check("assert.equal(typeof size, 'function');")["result"], "weak")

    def test_a_call_that_asserts_nothing_about_it_is_refused(self):
        res = self.check("assert.doesNotThrow(() => size(11));")
        self.assertEqual((res["result"], res["caught"]), ("weak", 0))

    def test_a_constant_is_judged_on_its_own_declaration(self):
        self.assertEqual(self.check("assert.deepEqual(NAMES, ['a', 'b']);", "NAMES")["result"], "pass")

    def test_a_mutant_that_does_not_load_is_not_caught(self):
        # every change of the one site makes the module throw at import: nothing is left that could be caught
        module = "const n = 1;\nif (n !== 1) throw new Error('x');\nexport const f = () => null;\n"
        res = self.check("assert.equal(typeof f, 'function');", "f, n", module.replace("const n", "export const n"))
        self.assertEqual(res["result"], "weak")
        self.assertNotIn("failed on 1 of", res["note"])

    def test_a_test_that_fails_unchanged_is_no_verdict(self):
        with self.assertRaises(mm.Harness):
            self.check("assert.equal(size(1), 'big');")


if __name__ == "__main__":
    unittest.main()
