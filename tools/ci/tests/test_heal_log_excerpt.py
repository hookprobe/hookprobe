#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""What the heal agent is shown of a red log (classify.log_excerpt, heal.render_prompt): the lines around the
classifier's own matches, then the last lines. The last 80 alone missed a cause printed earlier."""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "heal"))
import classify  # noqa: E402
import heal  # noqa: E402

TAIL, MAX = classify.LOG_TAIL_LINES, classify.LOG_MAX_LINES


def log(n, **at):
    """n filler lines, with `l<index>` replacing the line at that index."""
    lines = [f"filler {i}" for i in range(n)]
    for k, v in at.items():
        lines[int(k[1:])] = v
    return "\n".join(lines)


def shown(out):
    """The output without the markers."""
    return [l for l in out.splitlines() if not l.startswith("[... ")]


class Excerpt(unittest.TestCase):
    def test_the_prompt_holds_a_cause_500_lines_before_the_end(self):
        text = log(600, l99="error[E0308]: mismatched types", l100="  --> os/kernel/x.rs:7:5")
        d = {"gate": "g1", "category": "build_error", "signature": "build_error-0", "ids": [], "evidence": []}
        parts = {}
        prompt = heal.render_prompt(d, text, parts=parts)
        self.assertIn("error[E0308]: mismatched types\n  --> os/kernel/x.rs:7:5", prompt)
        self.assertIn("filler 599", parts["log_tail"])

    def test_window_marker_and_tail(self):
        out = classify.log_excerpt(log(600, l100="thread panicked at src/a.rs:1")).splitlines()
        b, a = classify.LOG_BEFORE, classify.LOG_AFTER
        self.assertEqual(out[0], f"[... {100 - b} lines left out ...]")
        self.assertEqual(out[1], f"filler {100 - b}")
        self.assertEqual(out[1 + b], "thread panicked at src/a.rs:1")
        self.assertEqual(out[2 + b + a], f"[... {600 - TAIL - (100 + a + 1)} lines left out ...]")
        self.assertEqual(out[-TAIL:], [f"filler {i}" for i in range(520, 600)])
        self.assertEqual(len(out), 2 + b + 1 + a + TAIL)

    def test_overlapping_windows_merge_in_log_order(self):
        out = classify.log_excerpt(log(600, l300="test result: FAILED. 1 failed", l100="panicked at one",
                                       l104="panicked at two"))
        self.assertEqual(out.count("left out"), 3)
        self.assertEqual(shown(out).count("filler 102"), 1)
        self.assertLess(out.index("panicked at one"), out.index("panicked at two"))
        self.assertLess(out.index("panicked at two"), out.index("test result: FAILED"))

    def test_a_window_reaching_the_tail_repeats_nothing(self):
        out = classify.log_excerpt(log(200, l118="panicked at edge")).splitlines()
        self.assertEqual(out[0], "[... 113 lines left out ...]")
        self.assertEqual(out[1:], log(200, l118="panicked at edge").splitlines()[113:])

    def test_bounded_and_the_first_match_of_every_rule_is_kept(self):
        at = {f"l{i}": "panicked at noise" for i in range(1000, 4000, 30)}
        at["l50"] = "error[E0425]: cannot find value"          # the earliest rule match
        at["l10"] = "x" * 5000 + " panicked at long"
        out = classify.log_excerpt(log(5000, **at))
        self.assertLessEqual(len(shown(out)), MAX)
        self.assertIn("error[E0425]", out)
        self.assertIn("x" * classify.LOG_LINE_CAP, out)
        self.assertNotIn("x" * (classify.LOG_LINE_CAP + 1), out)

    def test_a_gh_prefixed_line_matches_and_is_shown_as_it_is(self):
        line = "g1\tRun\t2026-12-28T10:00:00.000Z   FAIL  check: detail"
        self.assertIn(line, classify.log_excerpt(log(600, l100=line)))

    def test_no_match_is_the_last_lines_as_before(self):
        for n in (0, 5, TAIL, 600):
            text = log(n) if n else ""
            self.assertEqual(classify.log_excerpt(text), "\n".join(text.splitlines()[-TAIL:]))
        text = log(600, l590="panicked at late")    # a match inside the last lines needs a window only for its context
        self.assertEqual(shown(classify.log_excerpt(log(600))), log(600).splitlines()[-TAIL:])
        self.assertIn("panicked at late", classify.log_excerpt(text))


if __name__ == "__main__":
    unittest.main()
