# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The monthly metrics issue (factory-metrics.yml, ADR 0084 D9): last-month, the once-per-month dedupe and the
issue body. gh is a stand-in throughout; nothing here reaches GitHub."""
import datetime
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import metrics  # noqa: E402

REPO = "hookprobe/hookprobe"
WF = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", ".github", "workflows",
                  "factory-metrics.yml")


def listing(*items):
    """What `gh api --paginate … -q REPORT_JQ` prints: one JSON object per line."""
    return "\n".join(json.dumps({"login": login, "head": head}) for login, head in items) + ("\n" if items else "")


class StandIn:
    def __init__(self, issues="", fail_list=False, fail_create=False):
        self.issues, self.fail_list, self.fail_create = issues, fail_list, fail_create
        self.calls, self.bodies = [], []

    def __call__(self, *args):
        self.calls.append(args)
        if args[0] == "api":
            if self.fail_list:
                raise RuntimeError("gh api failed (exit 1): HTTP 502")
            return self.issues
        if args[:2] == ("issue", "create"):
            if self.fail_create:
                raise RuntimeError("gh issue create failed (exit 1)")
            with open(args[args.index("--body-file") + 1], encoding="utf-8") as f:
                self.bodies.append(f.read())
            return "https://github.com/hookprobe/hookprobe/issues/9999\n"
        raise AssertionError(f"unexpected gh call {args}")


class LastMonth(unittest.TestCase):
    def test_month_before(self):
        self.assertEqual(metrics.last_month(datetime.date(2027, 1, 1)), "2026-12")
        self.assertEqual(metrics.last_month(datetime.date(2026, 12, 15)), "2026-11")
        self.assertEqual(metrics.last_month(datetime.date(2026, 3, 31)), "2026-02")


class FileReport(unittest.TestCase):
    def test_files_once_with_the_marker_first(self):
        gh = StandIn()
        url = metrics.file_report(REPO, "2026-12", "# Factory metrics, 2026-12\n", "", gh, say=lambda *_: None)
        self.assertTrue(url.endswith("/issues/9999"))
        self.assertEqual(len(gh.bodies), 1)
        self.assertTrue(gh.bodies[0].startswith("<!-- factory-metrics 2026-12 -->\n# Factory metrics, 2026-12"))
        create = [c for c in gh.calls if c[:2] == ("issue", "create")][0]
        self.assertNotIn("--label", create)
        self.assertIn("Factory metrics, 2026-12 (ADR 0084 D9)", create)

    def test_month_already_filed_open_or_closed_files_nothing(self):
        gh = StandIn(listing(("github-actions[bot]", "<!-- factory-metrics 2026-12 -->\n# x")))
        self.assertEqual(metrics.file_report(REPO, "2026-12", "r\n", "", gh, say=lambda *_: None), "")
        self.assertFalse([c for c in gh.calls if c[:2] == ("issue", "create")])

    def test_other_month_does_not_count(self):
        gh = StandIn(listing(("github-actions[bot]", "<!-- factory-metrics 2026-11 -->\n")))
        self.assertTrue(metrics.file_report(REPO, "2026-12", "r\n", "", gh, say=lambda *_: None))

    def test_marker_by_a_person_or_not_at_the_start_suppresses_nothing(self):
        gh = StandIn(listing(("homepods", "<!-- factory-metrics 2026-12 -->\n"),
                             ("github-actions[bot]", "see <!-- factory-metrics 2026-12 -->")))
        self.assertTrue(metrics.file_report(REPO, "2026-12", "r\n", "", gh, say=lambda *_: None))

    def test_unreadable_list_files_nothing(self):
        gh = StandIn(fail_list=True)
        with self.assertRaises(RuntimeError):
            metrics.file_report(REPO, "2026-12", "r\n", "", gh, say=lambda *_: None)
        self.assertFalse([c for c in gh.calls if c[:2] == ("issue", "create")])

    def test_malformed_list_files_nothing(self):
        gh = StandIn('{"login": 3, "head": "x"}\n')
        with self.assertRaises(ValueError):
            metrics.file_report(REPO, "2026-12", "r\n", "", gh, say=lambda *_: None)
        self.assertFalse([c for c in gh.calls if c[:2] == ("issue", "create")])

    def test_bad_inputs_refused_before_any_gh_call(self):
        for repo, month, text, url in ((REPO, "2026-13", "r", ""), (REPO, "26-12", "r", ""), ("a b/c", "2026-12", "r", ""),
                                       (REPO, "2026-12", "  \n", ""), (REPO, "2026-12", "r", "https://evil.example/x"),
                                       (REPO, "2026-12", "r", "https://github.com/o/r/actions/runs/1; rm -rf /")):
            gh = StandIn()
            with self.assertRaises(ValueError):
                metrics.file_report(repo, month, text, url, gh, say=lambda *_: None)
            self.assertEqual(gh.calls, [])

    def test_body_is_capped_and_names_the_run(self):
        gh = StandIn()
        url = "https://github.com/hookprobe/hookprobe/actions/runs/123"
        metrics.file_report(REPO, "2026-12", "x" * (metrics.REPORT_CAP + 500), url, gh, say=lambda *_: None)
        body = gh.bodies[0]
        self.assertLess(len(body), 65536)
        self.assertIn("(cut at the issue size limit)", body)
        self.assertIn(url, body)

    def test_cli_returns_1_and_says_nothing_was_filed(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "r.md")
            with open(p, "w") as f:
                f.write("r\n")
            self.assertEqual(metrics.main(["file-report", "--month", "2026-13", "--report", p, "--repo", REPO]), 1)
            self.assertEqual(metrics.main(["file-report", "--month", "2026-12", "--report", os.path.join(d, "none"),
                                           "--repo", REPO]), 1)


class AfterMerge(unittest.TestCase):
    """A PR's own merge and its reverts are known by subject too: after main's history rewrite GitHub still names
    the pre-rewrite merge id, which matches no commit on main."""
    PR = {"number": 2428, "merged_at": "2026-12-14T16:50:00Z", "merge_commit": "270a2fe7" + "0" * 32,
          "files": ["docs/a.md"]}

    def git(self, log, files):
        def run(args):
            if "--" in args:
                return "".join(f"{h}\t{s}\n" for h, s in files).encode()
            return "".join(f"{h}\t{s}\t{b}\x1e" for h, s, b in log).encode()
        return run

    def test_own_squash_merge_under_a_new_id_is_not_a_follow_up(self):
        own = ("3d19a654c" + "0" * 31, "factory(docs-fix): issue #2426 (#2428)")
        later = ("aaaaaaaaa" + "0" * 31, "docs: tidy (#2500)")
        reverts, follow = metrics.after_merge(self.PR, self.git([own + ("",)], [own, later]))
        self.assertEqual(reverts, [])
        self.assertEqual(follow, [f"aaaaaaaaa docs: tidy (#2500)"])

    def test_revert_known_by_subject_when_the_id_is_stale(self):
        rv = ("bbbbbbbbb" + "0" * 31, 'Revert "factory(docs-fix): issue #2426 (#2428)" (#2501)', "This reverts commit 3d19a654c.")
        reverts, follow = metrics.after_merge(self.PR, self.git([rv], [rv[:2]]))
        self.assertEqual(len(reverts), 1)
        self.assertEqual(follow, [])

    def test_other_pr_number_is_not_matched(self):
        other = ("ccccccccc" + "0" * 31, "fix (#24280)")
        reverts, follow = metrics.after_merge(self.PR, self.git([other + ("",)], [other]))
        self.assertEqual(reverts, [])
        self.assertEqual(len(follow), 1)


class Workflow(unittest.TestCase):
    def setUp(self):
        with open(WF, encoding="utf-8") as f:
            self.text = f.read()

    def test_permissions_and_no_expression_in_run(self):
        import re
        self.assertIn("issues: write", self.text)
        self.assertIn("actions: read", self.text)
        self.assertNotIn("secrets.", self.text)
        self.assertNotIn("contents: write", self.text)
        self.assertIn("persist-credentials: false", self.text)
        runs = re.findall(r"run: \|\n((?:          .*\n|\n)+)", self.text)
        self.assertEqual(len(runs), 2)
        for r in runs:
            self.assertNotIn("${{", r)

    def test_files_with_metrics_py_and_no_label(self):
        self.assertIn("metrics.py file-report", self.text)
        self.assertNotIn("--label", self.text)


if __name__ == "__main__":
    unittest.main()
