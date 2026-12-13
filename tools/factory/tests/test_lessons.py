# SPDX-License-Identifier: AGPL-3.0-only
"""tools/factory/lessons.py — format validation and deterministic matching (ADR 0084 D6)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import lessons  # noqa: E402

GOOD = """---
id: 0007
title: A rule
status: active
date: 2026-12-13
paths:
  - tools/ci/heal/**
  - os/mission-control/package.json
evidence:
  - PR #1
gate: g0
---
**Rule.** Body.
"""
NAME = "0007-a-rule.md"


def entry(text=GOOD, name=NAME):
    fm, body = lessons.parse(text)
    return (name, fm, body)


class Format(unittest.TestCase):
    def test_good_lesson_is_valid(self):
        self.assertEqual(lessons.problems(NAME, GOOD), [])

    def test_lists_and_scalars_parse(self):
        fm, body = lessons.parse(GOOD)
        self.assertEqual(fm["paths"], ["tools/ci/heal/**", "os/mission-control/package.json"])
        self.assertEqual(fm["gate"], "g0")
        self.assertIn("Body.", body)

    def test_evidence_is_required(self):
        bad = GOOD.replace("evidence:\n  - PR #1\n", "")
        self.assertTrue(any("evidence" in p for p in lessons.problems(NAME, bad)))
        empty = GOOD.replace("  - PR #1\n", "")
        self.assertTrue(any("evidence" in p for p in lessons.problems(NAME, empty)))

    def test_bad_status_id_date_key_and_name(self):
        self.assertTrue(lessons.problems(NAME, GOOD.replace("status: active", "status: approved")))
        self.assertTrue(lessons.problems("0008-a-rule.md", GOOD))
        self.assertTrue(lessons.problems(NAME, GOOD.replace("2026-12-13", "13 Dec")))
        self.assertTrue(lessons.problems(NAME, GOOD.replace("gate: g0", "owner: me")))
        self.assertTrue(lessons.problems("lesson.md", GOOD))

    def test_missing_front_matter_and_empty_body(self):
        self.assertTrue(lessons.problems(NAME, "just text"))
        self.assertTrue(lessons.problems(NAME, GOOD.replace("**Rule.** Body.\n", "")))


class Match(unittest.TestCase):
    def test_active_lesson_matches_by_glob_and_exact_path(self):
        ls = [entry()]
        self.assertEqual(len(lessons.match(ls, ["tools/ci/heal/heal.py"])), 1)
        self.assertEqual(len(lessons.match(ls, ["./os/mission-control/package.json"])), 1)
        self.assertEqual(lessons.match(ls, ["tools/ci/gates.sh"]), [])
        self.assertEqual(lessons.match(ls, ["tools/ci/healthy.py"]), [])

    def test_candidate_is_not_given_to_runs_unless_asked(self):
        ls = [entry(GOOD.replace("status: active", "status: candidate"))]
        self.assertEqual(lessons.match(ls, ["tools/ci/heal/heal.py"]), [])
        self.assertEqual(len(lessons.match(ls, ["tools/ci/heal/heal.py"], all_states=True)), 1)

    def test_superseded_and_rejected_are_never_given(self):
        for s in ("superseded", "rejected"):
            ls = [entry(GOOD.replace("status: active", f"status: {s}"))]
            self.assertEqual(lessons.match(ls, ["tools/ci/heal/heal.py"], all_states=True), [])


class Repository(unittest.TestCase):
    def test_every_committed_lesson_is_valid(self):
        self.assertEqual(lessons.check(), [])
        self.assertGreaterEqual(len(lessons.load()), 3)


if __name__ == "__main__":
    unittest.main()
