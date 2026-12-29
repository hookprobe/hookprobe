#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""tools/ci/heal/unsteady.py: a test that failed and then passed on the same commit is noted, once per test."""
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "tools", "ci", "heal"))
import unsteady  # noqa: E402

BOT, PERSON = {"login": "app/github-actions"}, {"login": "somebody"}
R1, R2, HEAL = (f"https://github.com/o/r/actions/runs/{n}" for n in (1, 2, 9))


def failure(run, *lines):
    return "\n".join(["**test_failure** in gate `g1`", "", f"- run: {run}", "- branch: `main` at `abc`", "~~~~text", *lines, "~~~~"])


CUT = "thread 'power_lost' (?) panicked at hsp-sync/tests/power.rs:97:5:"
PY = "FAIL: test_a_day (tests.test_x.Day.test_a_day)"


class Gh:
    def __init__(self, issue, there=()):
        self.issue, self.there, self.calls = issue, list(there), []

    def __call__(self, *a):
        self.calls.append(a)
        return {"view": json.dumps(self.issue), "list": json.dumps(self.there), "create": "https://github.com/o/r/issues/7\n"}.get(a[1], "")

    def did(self, what):
        return [c for c in self.calls if c[:2] == ("issue", what)]


def run(issue, there=()):
    gh = Gh(issue, there)
    return unsteady.note("o/r", 5, HEAL, gh), gh


class Unsteady(unittest.TestCase):
    def test_one_issue_for_each_test_with_its_runs(self):
        done, gh = run({"author": BOT, "body": failure(R1, CUT, PY), "comments": [{"author": BOT, "body": failure(R2, CUT)}]})
        self.assertEqual([d.split(":")[0] for d in done], ["power_lost", "test_a_day"])
        first = gh.did("create")[0]
        self.assertEqual(first[first.index("--title") + 1], "[unsteady test] power_lost")
        text = first[first.index("--body") + 1]
        self.assertTrue(all(x in text for x in (R1, R2, HEAL, "#5", "hsp-sync/tests/power.rs")))
        self.assertEqual(gh.did("comment") + gh.did("reopen"), [])

    def test_again(self):
        issue = {"author": BOT, "body": failure(R1, CUT), "comments": []}
        for state, reopened in (("CLOSED", 1), ("OPEN", 0)):
            done, gh = run(issue, [{"number": 7, "title": "[unsteady test] power_lost", "state": state}])
            self.assertEqual((len(gh.did("create")), len(gh.did("comment")), len(gh.did("reopen"))), (0, 1, reopened))
            self.assertIn("#7", done[0])

    def test_only_since_it_was_last_nothing(self):
        closed = {"author": BOT, "body": "The failing gate passed when the heal loop re-ran it on the same commit (run 3)"}
        done, _ = run({"author": BOT, "body": failure(R1, PY), "comments": [closed, {"author": BOT, "body": failure(R2, CUT)}]})
        self.assertEqual([d.split(":")[0] for d in done], ["power_lost"])

    def test_nobody_else_can_name_a_test(self):
        done, gh = run({"author": PERSON, "body": failure(R1, CUT), "comments": [{"author": PERSON, "body": failure(R2, PY)}]})
        self.assertEqual((done, len(gh.calls)), (["#5 names no test"], 1))

    def test_a_log_is_data(self):
        odd = ["thread '<unnamed>' (?) panicked at a.rs:1:1:", "thread 'main' (?) panicked at a.rs:1:1:",
               "thread 'x' * 9 (?) panicked at a.rs:1:1:", "thread '$(id) @all' (?) panicked at a.rs:1:1:",
               "thread 'fine' (?) panicked at `a`.rs:1:1:", "thread '" + "a" * 200 + "' (?) panicked at a.rs:1:1:"]
        self.assertEqual(run({"author": BOT, "body": failure(R1, *odd), "comments": []})[0], ["#5 names no test"])
        many = [f"thread 'test_{n}' (?) panicked at a.rs:1:1:" for n in range(9)]
        self.assertEqual(len(run({"author": BOT, "body": failure(R1, *many), "comments": []})[0]), unsteady.MOST)

    def test_the_forms_are_the_ones_triage_writes(self):
        import triage_run
        d = {"category": "test_failure", "gate": "g1", "job": "g1", "action": "autofix", "ids": [], "evidence": [CUT], "signature": "s"}
        text = triage_run.issue_body(d, R1, {"head_branch": "main", "head_sha": "a" * 40})
        self.assertEqual(unsteady.tests([text]), {("power_lost", "hsp-sync/tests/power.rs"): [R1]})

    def test_the_workflow_notes_it_before_it_closes(self):
        with open(os.path.join(ROOT, ".github", "workflows", "autoheal.yml"), encoding="utf-8") as f:
            text = f.read()
        noted, closed = text.index("unsteady.py --repo"), text.index("gh issue close")
        self.assertLess(noted, closed)
        self.assertLess(text.rindex("status == 'already_green'", 0, noted), noted)


if __name__ == "__main__":
    unittest.main()
