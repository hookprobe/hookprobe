#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The monthly report's lessons section (ADR 0084 D9 as decided 2026-12-15): lessons given to runs, and the net
lesson lifecycle changes of the month, read from git with no model and no write."""

import json
import os
import subprocess
import sys
import unittest

FACTORY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, FACTORY)
import metrics  # noqa: E402


def run(lessons=None):
    return {"lessons": lessons}


class FakeGit:
    def __init__(self, head="h", base="b"):
        self.calls, self.head, self.base = [], head, base

    def __call__(self, args):
        self.calls.append(args)
        before = [a for a in args if a.startswith("--before=")][0]
        return ((self.head if before.startswith("--before=2027-01-01") else self.base) + "\n").encode()


def events(*details):
    return lambda base, head: [{"detail": json.dumps(d)} for d in details]


class Section(unittest.TestCase):
    def test_lessons_given_to_runs_are_counted(self):
        out = metrics.lessons_section("2026-12", [run(["0005"]), run(), run(["0005", "0001"])], None, "origin/main")
        self.assertIn("- runs given at least one lesson: 2 of 3 (0001 in 1, 0005 in 2)", out)
        self.assertIn("- lifecycle changes: not checked (--offline)", out)

    def test_lifecycle_changes_are_listed_with_their_move(self):
        git = FakeGit()
        out = metrics.lessons_section("2026-12", [], git, "origin/main", events(
            {"id": "0001", "change": "changed", "status": "active", "previous": "candidate"},
            {"id": "0006", "change": "added", "status": "candidate"},
            {"id": "0002", "change": "changed", "status": "candidate", "previous": "candidate"}))
        self.assertEqual(out[2:], ["- lesson 0001 changed: candidate -> active", "- lesson 0006 added: candidate",
                                   "- lesson 0002 changed: candidate"])
        self.assertEqual([c[:3] for c in git.calls], [["git", "rev-list", "-1"]] * 2)
        self.assertIn("--before=2027-01-01T00:00:00Z", git.calls[0])
        self.assertIn("--before=2026-12-01T00:00:00Z", git.calls[1])
        self.assertTrue(all(c[-1] == "origin/main" for c in git.calls))

    def test_no_commit_in_the_month_means_none(self):
        out = metrics.lessons_section("2026-12", [], FakeGit(head="x", base="x"), "origin/main",
                                      events({"id": "0001", "change": "added", "status": "active"}))
        self.assertEqual(out[-1], "- lifecycle changes: none")

    def test_git_failure_is_said_not_hidden(self):
        def broken(args):
            raise subprocess.CalledProcessError(128, args)
        out = metrics.lessons_section("2026-12", [], broken, "origin/main")
        self.assertEqual(out[-1], "- lifecycle changes: not checked (CalledProcessError)")

    def test_the_real_history_of_december(self):
        p = subprocess.run(["git", "rev-parse", "--verify", "-q", "origin/main"], capture_output=True, cwd=FACTORY)
        if p.returncode:
            self.skipTest("no origin/main")
        # A shallow clone (actions/checkout's default fetch-depth 1) has origin/main but not December's history:
        # the month's base commit cannot be found and the events come back empty (main went red on g0, #2497).
        # Skip unless the commit before the month is actually there.
        base = subprocess.run(["git", "rev-list", "-1", "--before=2026-12-01T00:00:00Z", "origin/main"],
                              capture_output=True, text=True, cwd=FACTORY)
        if base.returncode or not base.stdout.strip():
            self.skipTest("origin/main is shallow: no commit before 2026-12-01")
        got = metrics.month_lessons("2026-12", metrics.run_cmd, "origin/main")
        self.assertIn("0005", {d["id"] for d in got})


if __name__ == "__main__":
    unittest.main()
