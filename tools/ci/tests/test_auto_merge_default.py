"""auto_merge.py: every pull request into main but a draft merges by itself after ci-ok (operator, 2026-12-28)."""
import contextlib
import io
import json
import os
import sys
import unittest

import yaml

CI = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, CI)
import auto_merge as am  # noqa: E402


def pr(n, **kw):
    return {"number": n, "isDraft": False, "baseRefName": "main", "headRefName": "feat/x", "isCrossRepository": False,
            "autoMergeRequest": None, "timelineItems": {"nodes": []}, **kw}


class Default(unittest.TestCase):
    def test_who_is_left_alone(self):
        self.assertEqual(am.why_not(pr(1), "main"), "")
        self.assertEqual(am.why_not(pr(1, headRefName="autofix/issue-3"), "main"), "")       # ready = a person decided
        for kw, word in (({"isDraft": True}, "draft"), ({"baseRefName": "feat/y"}, "base"), ({"isCrossRepository": True}, "fork"),
                         ({"headRefName": "canary/1"}, "canary"), ({"autoMergeRequest": {"enabledAt": "x"}}, "already"),
                         ({"timelineItems": {"nodes": [{"__typename": "AutoMergeDisabledEvent"}]}}, "turned auto-merge off")):
            self.assertIn(word, am.why_not(pr(1, **kw), "main"))

    def test_marked_ready_again_after_it_was_turned_off(self):
        self.assertEqual(am.why_not(pr(1, timelineItems={"nodes": [{"__typename": "ReadyForReviewEvent"}]}), "main"), "")

    def sweep(self, pages, *args, refuse=()):
        calls, pages = [], list(pages)

        def run(*a):
            if a[0] == "api":
                nodes, more = pages.pop(0)
                calls.append(("page", [x for x in a if x.startswith("after=")]))
                return json.dumps({"data": {"repository": {"defaultBranchRef": {"name": "main"}, "pullRequests": {
                    "nodes": nodes, "pageInfo": {"hasNextPage": more, "endCursor": "C1"}}}}})
            calls.append(a)
            if a[2] in refuse:
                raise RuntimeError("refusing to allow a token\nwithout `workflow` scope")
            return ""
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = am.main(["--repo", "o/r", *args], run)
        return rc, calls, out.getvalue()

    def test_every_page_is_read_and_one_refusal_stops_no_other(self):
        rc, calls, out = self.sweep([([pr(1), pr(2, isDraft=True)], True), ([pr(3), pr(4)], False)], refuse=("3",))
        self.assertEqual([c for c in calls if c[0] == "page"], [("page", []), ("page", ["after=C1"])])
        self.assertEqual([c for c in calls if c[0] == "pr"],
                         [("pr", "merge", n, "--repo", "o/r", "--auto", "--squash") for n in ("1", "3", "4")])
        self.assertEqual(rc, 1)
        self.assertIn("::warning::#3: auto-merge could not be turned on: refusing to allow a token without `workflow` scope", out)

    def test_it_never_merges_past_a_check(self):
        with open(os.path.join(CI, "auto_merge.py"), encoding="utf-8") as f:
            code = f.read().split('"""', 2)[2]
        self.assertNotIn("--admin", code)
        self.assertEqual(code.count('"merge"'), 1)
        rc, calls, _ = self.sweep([([pr(1)], False)], "--dry-run")
        self.assertEqual((rc, [c for c in calls if c[0] == "pr"]), (0, []))

    def test_the_token_is_only_used_with_the_default_branch_s_code(self):
        with open(os.path.join(CI, "..", "..", ".github", "workflows", "auto-merge.yml"), encoding="utf-8") as f:
            wf = yaml.safe_load(f)
        self.assertEqual(set(wf[True]), {"workflow_run", "schedule", "workflow_dispatch"})     # never `pull_request`
        co = wf["jobs"]["enable"]["steps"][0]["with"]
        self.assertEqual((co["ref"], co["persist-credentials"]), ("${{ github.event.repository.default_branch }}", False))


if __name__ == "__main__":
    unittest.main()
