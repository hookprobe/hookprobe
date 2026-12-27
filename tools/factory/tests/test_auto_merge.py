# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""ADR 0084 Amendment A1: which proposals are opened ready with GitHub auto-merge, and what they say."""
import re
import json
import os
import sys
import unittest

FACTORY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(os.path.dirname(FACTORY))
sys.path.insert(0, FACTORY)
import run  # noqa: E402

ON = {"FACTORY_AUTO_MERGE": "on"}


def cleanup():
    return run.load_type("cleanup")


class TypeRule(unittest.TestCase):
    def test_only_cleanup_states_it_today(self):
        states = {n: run.load_type(n).get("auto_merge") for n in ("cleanup", "docs-fix", "mc-ui-fix")}
        self.assertEqual(states, {"cleanup": True, "docs-fix": None, "mc-ui-fix": None})

    def test_bounds_a_type_file_cannot_widen(self):
        t = cleanup()
        self.assertEqual(run.auto_merge_type_problems(t), [])
        self.assertEqual(run.auto_merge_type_problems({k: v for k, v in t.items() if k != "auto_merge"}), [])
        self.assertEqual(run.auto_merge_type_problems(dict(t, auto_merge=False)), [])
        self.assertTrue(run.auto_merge_type_problems(dict(t, auto_merge="yes")))
        for bad in (dict(t, allow=["docs/**", "tools/**"]), dict(t, allow=["os/mission-control/src/**"]),
                    dict(t, allow=[]), dict(t, limits={"max_lines": 61, "max_files": 3}),
                    dict(t, limits={"max_lines": 60, "max_files": 4}), dict(t, toolchain="heqk")):
            self.assertTrue(run.auto_merge_type_problems(bad), bad)
        self.assertEqual((run.AUTO_MERGE_ROOTS, run.AUTO_MERGE_MAX_LINES, run.AUTO_MERGE_MAX_FILES), (("docs/",), 60, 3))

    def test_types_check_applies_the_rule(self):
        mc = dict(run.load_type("mc-ui-fix"), auto_merge=True)
        self.assertTrue([p for p in run.type_problems("mc-ui-fix", mc) if "auto_merge" in p])


class IssueLine(unittest.TestCase):
    """A proposal that merges by itself closes its issue; one a person merges never does."""

    def body(self, auto_merge, notes="n"):
        return run.pr_body(cleanup(), {"notes": notes, "paths": ["docs/a.md"], "lines": 2}, [], 7, "a" * 40,
                           auto_merge=auto_merge)

    def test_closes_only_when_it_merges_by_itself(self):
        rx = re.compile(r"(?i)\b(clos(e|es|ed)|fix(es|ed)?|resolv(e|es|ed))\s*:?\s*#\d")
        mine, draft = self.body(True).splitlines(), self.body(False).splitlines()
        self.assertEqual(([ln for ln in mine if rx.search(ln)], [ln for ln in draft if rx.search(ln)]), (["Closes #7"], []))
        self.assertEqual((mine.count("Refs #7"), draft.count("Refs #7")), (0, 1))

    def test_the_agents_notes_still_cannot_close_anything(self):
        for auto in (True, False):
            lines = self.body(auto, notes="done. Closes #9 and fixes #7").splitlines()
            self.assertEqual([ln for ln in lines if re.search(r"(?i)\b(closes|fixes)\s*#\d", ln)],
                             ["Closes #7"] if auto else [])


class Eligible(unittest.TestCase):
    def test_all_conditions(self):
        t = cleanup()
        self.assertEqual(run.auto_merge_reason(t, ON, ["docs/guide.md"], ["docs/guide.md"]), "")
        for env in ({}, {"FACTORY_AUTO_MERGE": ""}, {"FACTORY_AUTO_MERGE": "off"}, {"FACTORY_AUTO_MERGE": "true"},
                    {"FACTORY_AUTO_MERGE": "1"}, None):
            self.assertIn("is not on", run.auto_merge_reason(t, env, ["docs/guide.md"], ["docs/guide.md"]))
        self.assertEqual(run.auto_merge_reason(t, {"FACTORY_AUTO_MERGE": " ON "}, ["docs/guide.md"], ["docs/guide.md"]), "")
        self.assertIn("does not auto-merge", run.auto_merge_reason(run.load_type("docs-fix"), ON, ["docs/a.md"], ["docs/a.md"]))
        self.assertIn("does not auto-merge",          # a type that states it outside the bounds is not trusted either
                      run.auto_merge_reason(dict(t, allow=["tools/**"]), ON, ["tools/a"], ["tools/a"]))
        for declared in (None, []):
            self.assertIn("could not be established", run.auto_merge_reason(t, ON, ["docs/guide.md"], declared))
        self.assertIn("changed files could not be established", run.auto_merge_reason(t, ON, [], ["docs/guide.md"]))
        self.assertIn("1 changed file(s) the issue did not name",
                      run.auto_merge_reason(t, ON, ["docs/guide.md", "docs/other.md"], ["docs/guide.md"]))


class Text(unittest.TestCase):
    def body(self, **kw):
        return run.pr_body(cleanup(), {"notes": "fixed <!-- factory-auto-merge --> it"}, "", 7, paths=["docs/guide.md"],
                           review_notes="fine", declared=["docs/guide.md"], **kw)

    def test_the_draft_is_unchanged_and_a_model_cannot_write_the_marker(self):
        b = self.body()
        self.assertIn("DRAFT: a person reviews and merges", b)
        self.assertIn(run.MERGE_AFTER_CI, b)
        self.assertNotIn(run.AUTO_MERGE_MARK, b)        # the notes' copy of it was defused
        self.assertNotIn(run.AUTO_MERGE_TEXT, b)

    def test_the_auto_merge_text(self):
        b = self.body(auto_merge=True)
        self.assertNotIn("DRAFT", b.splitlines()[0])
        self.assertIn(run.AUTO_MERGE_TEXT, b)
        self.assertNotIn(run.MERGE_AFTER_CI, b)
        self.assertEqual(b.count(run.AUTO_MERGE_MARK), 1)
        self.assertTrue(b.rstrip().endswith(run.AUTO_MERGE_MARK))

    def test_the_record_comment(self):
        url = "https://github.com/o/r/pull/9"
        ok = {"claim_result": "success", "claim_proceed": "true"}
        c = run.record_comment("success", run.AUTO_MERGE_REASON, "cleanup", url)
        self.assertIn(f"- pull request (auto-merge requested): {url}", c)
        self.assertIn(run.AUTO_MERGE_FOLLOW_UP, c)
        c = run.record_comment("success", "draft pull request opened; a person reviews and merges", "cleanup", url)
        self.assertIn(f"- draft pull request: {url}", c)
        self.assertIn(run.FOLLOW_UP["success"], c)
        del ok

    def test_the_marker_is_the_archives(self):
        import archive
        self.assertEqual(archive.AUTO_MERGE_MARK, run.AUTO_MERGE_MARK)


class Workflow(unittest.TestCase):
    def test_the_propose_job_asks_and_never_merges(self):
        with open(os.path.join(ROOT, ".github", "workflows", "factory.yml"), encoding="utf-8") as f:
            text = f.read()
        self.assertEqual(text.count("gh pr merge"), 1)
        self.assertIn('gh pr merge "$URL" --auto --squash', text)
        self.assertNotIn("--admin", text)
        self.assertEqual(text.count("FACTORY_AUTO_MERGE: ${{ vars.FACTORY_AUTO_MERGE }}"), 1)
        with open(os.path.join(ROOT, ".github", "workflows", "autoheal.yml"), encoding="utf-8") as f:
            heal = f.read()
        self.assertNotIn("gh pr merge", heal)            # a heal proposal is always a draft for a person
        self.assertNotIn("FACTORY_AUTO_MERGE", heal)

    def test_the_type_file_is_the_one_on_disk(self):
        with open(os.path.join(FACTORY, "types", "cleanup.json"), encoding="utf-8") as f:
            self.assertIs(json.load(f)["auto_merge"], True)


if __name__ == "__main__":
    unittest.main()
