# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""heal.py gives the agent the reviewed lessons for the failing gate or signature (ADR 0084 D6)."""
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "heal"))
sys.path.insert(0, os.path.join(HERE, "..", "..", "factory"))
import heal  # noqa: E402
import lessons  # noqa: E402

DECISION = {"gate": "g1", "category": "test_failure", "signature": "test-failure-abc", "ids": [], "evidence": ["x"]}
FM = {"id": "0009", "title": "Check the base first", "status": "active", "gate": "g1", "paths": ["a/**"], "evidence": ["PR #1"]}


class HealLessons(unittest.TestCase):
    def test_prompt_has_a_lessons_slot_and_no_unfilled_placeholder(self):
        with mock.patch.object(lessons, "load", return_value=[]):
            p = heal.render_prompt(DECISION, "log")
        self.assertIn("(none recorded for this gate or signature)", p)
        self.assertNotIn("{{", p)

    def test_active_lesson_for_the_gate_is_in_the_prompt(self):
        with mock.patch.object(lessons, "load", return_value=[("0009-check.md", FM, "**Rule.** Look at the base.")]):
            p = heal.render_prompt(DECISION, "log")
        self.assertIn("### Lesson 0009: Check the base first", p)
        self.assertIn("Look at the base.", p)

    def test_candidate_lesson_is_not_in_the_prompt(self):
        fm = dict(FM, status="candidate")
        with mock.patch.object(lessons, "load", return_value=[("0009-check.md", fm, "**Rule.** Unreviewed.")]):
            p = heal.render_prompt(DECISION, "log")
        self.assertNotIn("Unreviewed.", p)

    def test_a_broken_lesson_store_does_not_break_the_heal(self):
        with mock.patch.object(lessons, "load", side_effect=OSError("gone")):
            self.assertEqual(heal.lessons_for(DECISION), "")

    def test_the_lesson_store_and_tool_are_protected_paths(self):
        prot = heal.autofix_guard.load_protected()
        self.assertIn("docs/factory/", prot)
        self.assertIn("tools/factory/", prot)


if __name__ == "__main__":
    unittest.main()
