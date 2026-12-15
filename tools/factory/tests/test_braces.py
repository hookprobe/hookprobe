#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Brace paths (gap O1): `a/{b,c}.rs` names each of its paths, and the fixture and the claim judge each on its own."""

import os
import sys
import unittest

FACTORY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [FACTORY, os.path.join(FACTORY, "eval")]
import docs_fix  # noqa: E402
import find  # noqa: E402
import run  # noqa: E402


class Expand(unittest.TestCase):
    def test_one_list(self):
        self.assertEqual(run.expand_braces("os/kernel/{hal,kernel}/src/lib.rs"),
                         "os/kernel/hal/src/lib.rs os/kernel/kernel/src/lib.rs")

    def test_lists_multiply(self):
        self.assertEqual(run.expand_braces("a/{b,c}/{d,e}.md"), "a/b/d.md a/b/e.md a/c/d.md a/c/e.md")

    def test_left_as_written(self):
        for t in ("x/{a}.rs", "docs/{a,b{c,d}}.md", "a{b,c", "{", 'json {"k": 1}', "fn x() { a, b }",
                  "a/{b c,d}.md", "a/{" + ",".join(str(i) for i in range(17)) + "}.md"):
            self.assertEqual(run.expand_braces(t), t, t)

    def test_cap_on_the_product(self):
        t = "a/{1,2,3,4,5}/{1,2,3,4}.md"          # 20 paths, over BRACE_MAX
        self.assertEqual(run.expand_braces(t), t)
        self.assertEqual(len(run.expand_braces("a/{1,2,3,4}/{1,2,3,4}.md").split()), 16)

    def test_plain_text_unchanged(self):
        t = "See `docs/factory/README.md`, and https://example.com/a/b."
        self.assertEqual(run.expand_braces(t), t)


class Candidates(unittest.TestCase):
    def test_issue_text_names_each_path(self):
        self.assertEqual(run.path_candidates("", "`tools/factory/{run,find}.py`"),
                         ["tools/factory/run.py", "tools/factory/find.py"])

    def test_a_glob_still_claims_nothing(self):
        self.assertEqual(run.path_candidates("", "`docs/*.md` `docs/{a}.md`"), [])


class Fixture(unittest.TestCase):
    TREE = docs_fix.tree_index(["docs/a.md", "docs/b.md", "os/x/lib.rs"])

    def test_every_expanded_path_is_judged(self):
        self.assertEqual(docs_fix.path_tokens("docs/{a,b}.md", self.TREE), ["docs/a.md", "docs/b.md"])
        self.assertEqual(docs_fix.path_tokens("docs/{a,gone}.md", self.TREE), ["docs/a.md", "docs/gone.md"])
        bad = [p for p in docs_fix.path_tokens("docs/{a,gone}.md", self.TREE) if not docs_fix.exists(p, self.TREE)]
        self.assertEqual(bad, ["docs/gone.md"])


class Finder(unittest.TestCase):
    def test_the_weekly_finder_still_skips_brace_paths(self):
        # Deliberate: the finder files issues unattended, so it stays conservative (find.py docstring); the
        # fixture and the claim, whose results a person reads, judge each expanded path.
        self.assertEqual(find._path_tokens("docs/{a,gone}.md", {"docs"}), [])


if __name__ == "__main__":
    unittest.main()
