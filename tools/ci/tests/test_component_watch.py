#!/usr/bin/env python3
"""tools/ci/component_watch.py — a component without an answer, or with one that is not there, fails."""
import copy
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import component_watch as w  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
FILES = {"a.rs": '// only_in_comment\nkprint!("[P-probe-x] PASS");\nfn refuse() {}\nconst RULE_X_LONG: u16 = 1;\n'}
OK = {"file": "a.rs", "symbol": "P-probe-x"}


def table(**changes):
    c = {"name": "x", **{q: dict(OK) for q in w.QUESTIONS}}
    c.update(changes)
    return {"component": [c]}


def run(t, names=("x", "other"), baseline=()):
    return w.problems(copy.deepcopy(t), list(names), set(baseline), FILES.get)[0]


class ComponentWatch(unittest.TestCase):
    def test_a_full_table_passes(self):
        self.assertEqual(run(table()), [])

    def test_a_supervised_component_must_be_in_the_table(self):
        self.assertTrue(run(table(), names=("x", "y"))[0].startswith("C1 y"))
        self.assertTrue(run(table(), names=())[0].startswith("C1"))

    def test_a_missing_or_empty_answer_fails(self):
        for bad in ({}, {"gap": ""}, {"file": "a.rs"}, "yes", {**OK, "gap": "both"}):
            self.assertTrue(run(table(alive=bad))[0].startswith("C2"), bad)
        t = table()
        del t["component"][0]["failure"]
        self.assertTrue(run(t)[0].startswith("C2 x failure"))

    def test_evidence_must_be_there(self):
        for bad in ({"file": "b.rs", "symbol": "refuse"}, {"file": "a.rs", "symbol": "only_in_comment"},
                    {"file": "a.rs", "symbol": "RULE_X"}, {"file": "../a.rs", "symbol": "refuse"}):
            self.assertTrue(run(table(events=bad))[0].startswith("C3"), bad)

    def test_a_gap_is_allowed_only_while_the_baseline_has_it(self):
        t = table(detection={"gap": "no rule"})
        self.assertTrue(run(t)[0].startswith("C4 x detection"))
        self.assertEqual(run(t, baseline=["x detection"]), [])

    def test_a_closed_gap_leaves_the_baseline(self):
        self.assertTrue(run(table(), baseline=["x detection"])[0].startswith("C5 x detection"))

    def test_the_repository_passes(self):
        r = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "tools/ci/component_watch.py"), "--root", ROOT],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
