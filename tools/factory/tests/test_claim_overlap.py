# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""ADR 0084 D3 at the claim (P1, "move the overlap check ahead of the model call"): the paths an issue declares,
checked against the open factory/* and autofix/* pull requests before any model starts. The late check in the
propose job stays; it is tested in test_run.py (class Overlap) and by the drill."""
import datetime
import json
import os
import re
import sys
import unittest
from unittest.mock import patch

import yaml

FACTORY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(os.path.dirname(FACTORY))
sys.path[:0] = [FACTORY]
import run  # noqa: E402

DOCS_FIX = run.load_type("docs-fix")
NOW = datetime.datetime(2026, 12, 14, 12, 0, tzinfo=datetime.timezone.utc)
TREE = ["docs/guide.md", "docs/other.md", "docs/sub/a.md", "docs/sub/b.md", "docs/adr/0001-x.md",
        "docs/factory/README.md", "src/code.py", "README.md", "tools/ci/README.md"]


def event(title="docs/guide.md has a dead link", body="", login="maintainer"):
    return {"action": "labeled", "label": {"name": "factory:docs-fix"}, "sender": {"login": login},
            "issue": {"number": 7, "state": "open", "title": title, "body": body}}


class Gh:
    """Stands in for `gh`: the labeller's permission, an empty month of comments, and the open pull requests."""

    def __init__(self, pulls=(), files=None, fail=None):
        self.pulls, self.files, self.fail, self.calls = list(pulls), files or {}, fail, []

    def __call__(self, *args):
        self.calls.append(args)
        path = args[1] if args[1] != "--paginate" else args[2]
        if self.fail and self.fail in path:
            raise RuntimeError("gh api: HTTP 502")
        if "/collaborators/" in path:
            return json.dumps({"permission": "write", "role_name": "write"})
        if "issues/comments" in path or re.search(r"/issues/\d+/comments|/actions/", path):   # M6: none
            return ""
        if path.startswith("repos/o/r/pulls?state=open"):
            return "\n".join(json.dumps(p) for p in self.pulls)
        m = re.fullmatch(r"repos/o/r/pulls/(\d+)/files\?per_page=100", path)
        if m:
            return "\n".join(json.dumps({"filename": f, "previous_filename": None})
                             for f in self.files.get(int(m.group(1)), []))
        raise AssertionError(args)

    def asked_pulls(self):
        return [c for c in self.calls if "pulls" in " ".join(c)]


def pr(number, ref, repo="o/r"):
    return {"number": number, "ref": ref, "repo": repo}


class Candidates(unittest.TestCase):
    def test_backticked_bare_linked_and_fenced_paths_count(self):
        body = ("See `docs/sub/a.md` and docs/other.md, [x](docs/sub/b.md).\n```\ncat `docs/guide.md`\n```\n"
                "~~~\ndocs/adr/0001-x.md\n~~~")
        # `[x]`: a bracket is a glob character, so the link text is skipped; its target counts
        self.assertEqual(run.path_candidates("", body)[:5],
                         ["See", "docs/sub/a.md", "and", "docs/other.md", "docs/sub/b.md"])
        got = run.path_candidates("", body)
        for p in ("docs/sub/a.md", "docs/other.md", "docs/sub/b.md", "docs/guide.md", "docs/adr/0001-x.md"):
            self.assertIn(p, got)

    def test_hostile_tokens_are_refused(self):
        for text in ("../docs/guide.md", "docs/../docs/guide.md", "docs/./guide.md", "/docs/guide.md",
                     "/etc/passwd", "docs//guide.md", "docs/*.md", "docs/gu?de.md", "docs/[a-z].md", "docs/{a,b}.md",
                     "https://github.com/o/r/blob/main/docs/guide.md", "file:///docs/guide.md",
                     "docs\\guide.md", "dôcs/guide.md", "x" * 250 + "/guide.md"):
            got = run.declared_paths(text, "", TREE, DOCS_FIX)
            self.assertNotIn("docs/guide.md", got["paths"], text)
            self.assertFalse([p for p in got["paths"] if p.startswith("docs/") and p != "docs/"], (text, got))

    def test_a_sentence_full_stop_and_a_leading_dot_slash_are_dropped(self):
        self.assertEqual(run.declared_paths("", "Fix docs/guide.md. Then ./docs/other.md.", TREE, DOCS_FIX)["paths"],
                         ["docs/guide.md", "docs/other.md"])

    def test_only_what_the_brief_shows_is_read(self):
        body = "x " * (run.BODY_CAP // 2) + " docs/guide.md"
        self.assertEqual(run.declared_paths("t", body, TREE, DOCS_FIX)["paths"], [])
        self.assertEqual(run.declared_paths("y" * run.TITLE_CAP + " docs/guide.md", "", TREE, DOCS_FIX)["paths"], [])
        huge = ("docs/guide.md " * 200000)            # a huge body is cut before it is scanned
        self.assertEqual(run.declared_paths("", huge, TREE, DOCS_FIX)["paths"], ["docs/guide.md"])


class Declared(unittest.TestCase):
    def test_tracked_files_inside_the_scope_only(self):
        got = run.declared_paths("docs/guide.md", "docs/adr/0001-x.md docs/factory/README.md src/code.py "
                                 "README.md tools/ci/README.md docs/missing.md docs/guide.md", TREE, DOCS_FIX)
        self.assertEqual(got, {"paths": ["docs/guide.md"], "more": 0})

    def test_directories(self):
        dec = lambda text: run.declared_paths("", text, TREE, DOCS_FIX)["paths"]   # noqa: E731
        self.assertEqual(dec("docs/sub/"), ["docs/sub/"])
        self.assertEqual(dec("docs/sub"), ["docs/sub/"])
        self.assertEqual(dec("docs/"), ["docs/"])
        self.assertEqual(dec("docs"), [])              # a bare word is prose, never a whole tree
        self.assertEqual(dec("docs/adr/ docs/factory"), [])   # every file in it is denied
        self.assertEqual(dec("src/"), [])              # outside the scope

    def test_a_directory_covers_only_what_the_type_could_change(self):
        cover = run.declared_covers(["docs/"], DOCS_FIX)
        self.assertTrue(cover("docs/guide.md"))
        self.assertTrue(cover("docs/new/file.md"))
        self.assertFalse(cover("docs/adr/0002-y.md"))
        self.assertFalse(cover("src/code.py"))
        cover = run.declared_covers(["docs/guide.md"], DOCS_FIX)
        self.assertTrue(cover("docs/guide.md"))
        self.assertFalse(cover("docs/guide.md.bak") or cover("docs/other.md") or cover(None))

    def test_the_count_is_capped_and_the_rest_counted(self):
        tree = [f"docs/f{i:03d}.md" for i in range(80)]
        got = run.declared_paths("", " ".join(tree + tree), tree, DOCS_FIX)
        self.assertEqual((len(got["paths"]), got["more"]), (run.DECLARED_MAX, 30))
        self.assertEqual(got["paths"][0], "docs/f000.md")


class Claim(unittest.TestCase):
    PULLS = [pr(40, "feature/person"), pr(41, "factory/docs-fix-3-1-1"), pr(42, "autofix/sig-r9"),
             pr(43, "factory/x", "mallory/r")]
    FILES = {40: ["docs/guide.md"], 41: ["docs/other.md"], 42: ["docs/sub/a.md", "src/x.rs"], 43: ["docs/guide.md"]}

    def claim(self, ev=None, tracked=TREE, **kv):
        gh, facts = Gh(kv.pop("pulls", self.PULLS), kv.pop("files", self.FILES), kv.pop("fail", None)), {}
        res = run.claim(ev or event(), "o/r", "", gh, NOW, facts=facts, tracked=tracked, env={}, **kv)
        return res, facts, gh

    def test_no_overlap_proceeds_and_says_what_was_checked(self):
        res, facts, gh = self.claim()
        self.assertEqual(res["proceed"], "true")
        self.assertEqual((facts["declared_paths"], facts["early_overlap"]), (["docs/guide.md"], "none"))
        # a person's branch and a fork's never count; only 41 and 42 are asked for their files
        self.assertEqual([c[2] for c in gh.asked_pulls() if "/files" in c[2]],
                         ["repos/o/r/pulls/41/files?per_page=100", "repos/o/r/pulls/42/files?per_page=100"])

    def test_an_overlap_stops_the_run_at_the_claim(self):
        for title, n, files in (("docs/other.md is stale", 41, ["docs/other.md"]),
                                ("docs/sub/ is stale", 42, ["docs/sub/a.md"])):
            res, facts, _ = self.claim(event(title))
            self.assertEqual((res["proceed"], res["state"]), ("false", "blocked"), title)
            self.assertIn(f"the issue's paths overlap open proposal #{n} ({files[0]})", res["reason"])
            self.assertIn("no model was started", res["reason"])
            self.assertEqual((facts["stopped_at"], facts["early_overlap"], facts["overlap_pr"], facts["overlap_files"]),
                             ("claim", "overlap", n, files))
            self.assertLessEqual(len(run.public(res["reason"])), run.REASON_CAP)

    def test_an_unreadable_list_fails_closed(self):
        for fail in ("pulls?state=open", "pulls/41/files"):
            res, facts, _ = self.claim(fail=fail)
            self.assertEqual((res["proceed"], res["state"]), ("false", "blocked"), fail)
            self.assertIn("the open proposals could not be read", res["reason"])
            self.assertEqual(facts["early_overlap"], "unreadable")

    def test_an_issue_that_names_no_path_proceeds_unchecked(self):
        res, facts, gh = self.claim(event("The guide has a dead link", "see src/code.py and tools/ci/README.md"))
        self.assertEqual(res["proceed"], "true")
        self.assertEqual(facts["declared_paths"], [])
        self.assertEqual(facts["early_overlap"], "not checked (the issue names no path in scope)")
        # the list is read once for gap O2 (one open proposal per issue); no proposal's files are read
        self.assertEqual([c[2] for c in gh.asked_pulls()], ["repos/o/r/pulls?state=open&per_page=100"])

    def test_no_path_like_token_means_the_tree_is_not_even_listed(self):
        with patch.object(run, "tracked_files", side_effect=AssertionError("listed")):
            res, facts, _ = self.claim(event("", ""), tracked=None)
        self.assertEqual(res["proceed"], "true")

    def test_a_tree_that_cannot_be_listed_is_recorded_and_the_late_check_remains(self):
        with patch.object(run, "tracked_files", side_effect=OSError("no git")):
            res, facts, gh = self.claim(tracked=None)
        self.assertEqual(res["proceed"], "true")
        self.assertTrue(facts["early_overlap"].startswith("not checked (the checked-out tree could not be listed"))
        self.assertEqual([c[2] for c in gh.asked_pulls()], ["repos/o/r/pulls?state=open&per_page=100"])

    def test_the_real_tree_is_listed_when_none_is_given(self):
        files = run.tracked_files(ROOT)
        self.assertIn("tools/factory/run.py", files)
        self.assertIn("docs/factory/README.md", files)

    def test_earlier_refusals_win_and_never_read_the_pull_requests(self):
        res, facts, gh = self.claim(event(login="dependabot[bot]"))
        self.assertEqual(res["state"], "blocked")
        self.assertNotIn("early_overlap", facts)
        self.assertEqual(gh.asked_pulls(), [])

    def test_the_list_is_read_once_for_both_checks(self):
        _, facts, gh = self.claim()
        self.assertEqual(len([c for c in gh.asked_pulls() if "state=open" in c[2]]), 1)
        self.assertEqual((facts["issue_check"], facts["issue_proposals"]), ("none", []))

    def test_a_blocked_claim_is_never_counted(self):
        res, _, _ = self.claim(event("docs/other.md is stale"))
        f = {"claim_result": "success", "claim_state": res["state"], "claim_reason": res["reason"],
             "proceed": res["proceed"]}
        self.assertEqual(run.final_state(f), ("blocked", res["reason"]))
        body = run.record_comment("blocked", res["reason"], "docs-fix", counted=False)
        self.assertEqual(body.splitlines()[0], run.NOTE_MARK)
        self.assertIn("counted toward the monthly cap: no", body)


class OneProposalPerIssue(unittest.TestCase):
    """Gap O2: a second run for an issue that already has an open factory/<type>-<issue>-* pull request stops at the
    claim, before any model, the way an early overlap does."""

    def claim(self, pulls, title="docs/guide.md has a dead link", **kv):
        gh, facts = Gh(pulls, {45: ["docs/other.md"]}, kv.pop("fail", None)), {}
        res = run.claim(event(title), "o/r", "", gh, NOW, facts=facts, tracked=TREE, env={})
        return res, facts, gh

    def test_an_open_proposal_for_the_issue_stops_the_run(self):
        for ref in ("factory/docs-fix-7-555-1", "factory/docs-fix-7-anything", "factory/mc-ui-fix-7-555-2",
                    "factory/fix-2-7-555-1"):
            res, facts, gh = self.claim([pr(45, ref)])
            self.assertEqual((res["proceed"], res["state"]), ("false", "blocked"), ref)
            self.assertIn("issue #7 already has an open proposal: pull request #45", res["reason"])
            self.assertIn("no model was started", res["reason"])
            self.assertEqual((facts["stopped_at"], facts["issue_check"], facts["issue_proposals"], facts["issue_pr"]),
                             ("claim", "open", [45], 45))
            self.assertNotIn("early_overlap", facts)                         # it stops before the path check
            self.assertFalse([c for c in gh.asked_pulls() if "/files" in c[2]])   # read only the list
            self.assertLessEqual(len(run.public(res["reason"])), run.REASON_CAP)

    def test_other_issues_people_and_forks_never_block(self):
        pulls = [pr(41, "factory/docs-fix-70-1-1"), pr(42, "factory/docs-fix-17-1-1"), pr(43, "factory/docs-fix-7-1-1", "mallory/r"),
                 pr(44, "feature/issue-7"), pr(46, "autofix/docs-fix-7-1-1"), pr(47, "factory/docs-fix-77"),
                 pr(48, "factory/docs-fix-7")]
        res, facts, _ = self.claim(pulls)
        self.assertEqual(res["proceed"], "true", res["reason"])
        self.assertEqual((facts["issue_check"], facts["issue_proposals"]), ("none", []))

    def test_the_branch_rule(self):
        heads = [(1, "factory/docs-fix-7-9-1"), (2, "factory/docs-fix-70-9-1"), (3, "factory/a-7-9-1"),
                 (4, "factory/docs-fix-7-x"), (5, "factory/x-7-9"), (6, "autofix/docs-fix-7-9-1")]
        self.assertEqual(run.issue_proposals(heads, 7, "docs-fix"), [1, 3, 4])
        self.assertEqual(run.issue_proposals(heads, 70, "docs-fix"), [2])
        self.assertEqual(run.issue_proposals([], 7, "docs-fix"), [])

    def test_an_unreadable_list_fails_closed_even_when_the_issue_names_no_path(self):
        res, facts, _ = self.claim([], title="no path here", fail="pulls?state=open")
        self.assertEqual((res["proceed"], res["state"]), ("false", "blocked"))
        self.assertIn("another open proposal for this issue could not be ruled out", res["reason"])
        self.assertIn("no model was started", res["reason"])
        self.assertEqual((facts["issue_check"], facts["stopped_at"]), ("unreadable", "claim"))

    def test_earlier_refusals_never_read_the_list(self):
        gh, facts = Gh([pr(45, "factory/docs-fix-7-1-1")]), {}
        res = run.claim(event(login="dependabot[bot]"), "o/r", "", gh, NOW, facts=facts, tracked=TREE, env={})
        self.assertEqual(res["state"], "blocked")
        self.assertNotIn("issue_check", facts)
        self.assertEqual(gh.asked_pulls(), [])


class Trace(unittest.TestCase):
    class JT:
        def __init__(self):
            self.events = []

        def store(self, data, role):
            return None

        def emit(self, name, status, **kw):
            self.events.append((name, status, kw.get("attrs") or {}))
            return {"event_id": str(len(self.events))}

        def problem(self, text):
            raise AssertionError(text)

    def events(self, ev, **kv):
        gh, facts = Gh(Claim.PULLS, Claim.FILES, kv.pop("fail", None)), {}
        res = run.claim(ev, "o/r", "", gh, NOW, facts=facts, tracked=TREE, env={})
        jt = self.JT()
        run.trace_claim(jt, ev, res, facts)
        return {name: (status, attrs) for name, status, attrs in jt.events}

    def test_run_claimed_carries_the_declared_set_and_the_early_result(self):
        evs = self.events(event())
        self.assertEqual(evs["run.claimed"][1]["declared_paths"], ["docs/guide.md"])
        self.assertEqual(evs["run.claimed"][1]["early_overlap"], "none")
        self.assertNotIn("run.blocked", evs)
        evs = self.events(event("no path here"))
        self.assertEqual((evs["run.claimed"][1]["declared_paths"], evs["run.claimed"][1]["early_overlap"]),
                         ([], "not checked (the issue names no path in scope)"))

    def test_run_blocked_names_the_pull_request_and_the_files(self):
        evs = self.events(event("docs/other.md is stale"))
        status, a = evs["run.blocked"]
        self.assertEqual(status, "blocked")
        self.assertEqual((a["stopped_at"], a["overlap_pr"], a["files"], a["overlap"]),
                         ("claim", 41, ["docs/other.md"], "overlap"))
        self.assertIn("#41", a["reason"])
        _, a = self.events(event(), fail="pulls?state=open")["run.blocked"]
        self.assertEqual((a["stopped_at"], a["overlap"], a["files"]), ("claim", "unreadable", []))

    def test_a_second_proposal_is_named_on_run_claimed_and_run_blocked(self):
        gh, facts = Gh([pr(45, "factory/docs-fix-7-555-1")], {}), {}
        ev = event()
        res = run.claim(ev, "o/r", "", gh, NOW, facts=facts, tracked=TREE, env={})
        jt = self.JT()
        run.trace_claim(jt, ev, res, facts)
        evs = {name: (status, attrs) for name, status, attrs in jt.events}
        self.assertEqual((evs["run.claimed"][1]["issue_check"], evs["run.claimed"][1]["issue_proposals"]), ("open", [45]))
        self.assertEqual(evs["run.claimed"][1]["early_overlap"], "not reached (the claim stopped before it)")
        status, a = evs["run.blocked"]
        self.assertEqual((status, a["stopped_at"], a["issue_pr"], a["issue_prs"]), ("blocked", "claim", 45, [45]))
        self.assertNotIn("overlap_pr", a)
        self.assertEqual(self.events(event())["run.claimed"][1]["issue_check"], "none")

    def test_a_claim_stopped_earlier_says_the_check_was_not_reached(self):
        evs = self.events(event(login="x y"))
        self.assertEqual(evs["run.claimed"][1]["early_overlap"], "not reached (the claim stopped before it)")
        self.assertEqual(evs["run.claimed"][1]["declared_paths"], [])

    def test_no_new_event_name(self):
        src = run.trace_claim.__code__.co_consts
        self.assertFalse([c for c in src if isinstance(c, str) and c.startswith("run.") and " " not in c and c not in
                          ("run.claimed", "run.blocked")])


class Permissions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(ROOT, ".github", "workflows", "factory.yml"), encoding="utf-8") as f:
            cls.doc = yaml.safe_load(f)

    def test_the_claim_gains_exactly_pull_requests_read(self):
        j = self.doc["jobs"]["claim"]
        # VAE v1 M6: and actions read, to count the factory and heal runs in progress (the concurrency limit)
        self.assertEqual(j["permissions"], {"contents": "read", "issues": "read", "pull-requests": "read", "actions": "read"})
        env = next(st for st in j["steps"] if st.get("id") == "c")["env"]
        self.assertEqual(env["GH_TOKEN"], "${{ github.token }}")      # read-only scopes; never AUTOFIX_TOKEN
        self.assertNotIn("secrets.", json.dumps(j))

    def test_no_expression_inside_a_run_script(self):
        for jid, job in self.doc["jobs"].items():
            for st in job["steps"]:
                self.assertNotIn("${{", str(st.get("run", "")), (jid, st.get("name") or st.get("id")))


if __name__ == "__main__":
    unittest.main()
