# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""ADR 0084 Amendment A1: which proposals are opened ready with GitHub auto-merge, and what they say."""
import re
import json
import os
import subprocess
import sys
import tempfile
import datetime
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
        states = {n: run.load_type(n).get("auto_merge") for n in ("cleanup", "docs-fix", "mc-ui-fix", "mc-ui-feature")}
        self.assertEqual(states, {"cleanup": True, "docs-fix": None, "mc-ui-fix": None, "mc-ui-feature": None})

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


NOW = datetime.datetime(2026, 12, 28, 12, tzinfo=datetime.timezone.utc)
MERGE = "factory(cleanup): issue #3 (#41)"
REVERT = f'Revert "{MERGE}" (#42)'


class Paused(unittest.TestCase):
    """A1, added 2026-12-28: a reverted self-merged proposal pauses self-merging of its type for 28 days."""

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.repo, self.asked = d.name, []
        self.git("init", "-q", "-b", "main")
        self.merge = self.commit(MERGE, days=40)

    def git(self, *args, when=None):
        env = {"PATH": os.environ["PATH"], "HOME": self.repo, "GIT_CONFIG_NOSYSTEM": "1",
               "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
               "GIT_COMMITTER_EMAIL": "t@t"}
        if when:
            env.update(GIT_AUTHOR_DATE=when, GIT_COMMITTER_DATE=when)
        return subprocess.run(["git", "-c", "commit.gpgsign=false", *args], cwd=self.repo, env=env, check=True,
                              capture_output=True, text=True).stdout.strip()

    def commit(self, subject, body="", days=1):
        self.git("commit", "-q", "--allow-empty", "-m", subject, "-m", body,
                 when=(NOW - datetime.timedelta(days=days)).isoformat())
        return self.git("rev-parse", "HEAD")

    def pause(self, body=run.AUTO_MERGE_MARK, type_name="cleanup", repo=None, cwd=None, base="HEAD", gh=None):
        def fake(*args):
            self.asked.append(args)
            return json.dumps({"number": int(args[1].rsplit("/", 1)[1]), "body": body})
        return run.auto_merge_pause(type_name, "o/r" if repo is None else repo, base, cwd or self.repo, gh or fake, NOW)

    def test_a_reverted_self_merged_proposal_pauses_its_type_and_only_it(self):
        self.assertEqual(self.pause()["why"], "")
        self.assertEqual(self.asked, [])                     # nothing reverted: nothing is asked
        sha = self.commit(REVERT, days=2)
        p = self.pause()
        self.assertEqual((p["prs"], p["error"]), ([41], ""))
        for word in ("#41 was reverted", sha[:9], "28 days", "2027-01-23 12:00 UTC"):
            self.assertIn(word, p["why"])
        self.assertEqual(self.asked, [("api", "repos/o/r/pulls/41", "-q", run.PULL_BODY_JQ)])
        self.assertEqual(self.pause(type_name="docs-fix")["why"], "")

    def test_a_proposal_a_person_merged_does_not_pause(self):
        self.commit(REVERT)
        for body in ("Refs #3", "", None):
            self.assertEqual(self.pause(body=body)["why"], "", body)

    def test_the_window_is_counted_from_the_revert(self):
        self.commit(REVERT, days=29)
        self.assertEqual(self.pause()["why"], "")
        self.commit('Revert "something else (#41)"', days=27)
        self.assertEqual(self.pause()["prs"], [41])

    def test_every_way_a_revert_is_written(self):
        for subject, body in ((REVERT, ""), ("undo it", f"This reverts commit {self.merge}."),
                              ("revert: the cleanup (#41), it broke a link (#43)", ""),
                              ("undo the cleanup (#44)", "Reverts o/r#41"),
                              (f'Revert "{REVERT}" (#45)', "")):          # a reland: still counted, only tightens
            with self.subTest(subject=subject, body=body):
                self.git("checkout", "-q", "-B", "t", self.merge)
                self.commit(subject, body)
                self.assertEqual(self.pause()["prs"], [41])
        self.git("checkout", "-q", "-B", "t", self.merge)
        self.commit("later work (#46)", "Reverts o/r#4\nsee #41")
        self.assertEqual(self.pause()["why"], "")

    def test_what_cannot_be_read_does_not_merge_itself(self):
        self.commit(REVERT)

        def down(*args):
            raise RuntimeError("HTTP 500")
        shallow = tempfile.TemporaryDirectory()
        self.addCleanup(shallow.cleanup)
        self.git("clone", "-q", "--depth", "1", "file://" + self.repo, shallow.name)
        for kw in ({"gh": down}, {"gh": lambda *a: "[]"}, {"gh": lambda *a: '{"number": 9, "body": ""}'},
                   {"cwd": shallow.name}, {"base": "0" * 40}, {"base": ""}, {"base": None}, {"repo": ""}):
            with self.subTest(kw=kw):
                p = self.pause(**kw)
                self.assertEqual(p["why"], "the history of reverted proposals could not be read")
                self.assertTrue(p["error"])

    def test_the_draft_says_why(self):
        self.commit(REVERT)
        why = self.pause()["why"]
        b = run.pr_body(cleanup(), {"notes": "n"}, "", 7, paths=["docs/guide.md"], paused=why)
        self.assertIn(f"**Auto-merge is paused (ADR 0084 A1):** {why}.", b)
        self.assertIn("DRAFT: a person reviews and merges", b)
        self.assertNotIn(run.AUTO_MERGE_MARK, b)
        self.assertIn("Refs #7", b.splitlines())
        self.assertNotRegex(b, r"(?i)\b(clos(e|es|ed)|fix(es|ed)?|resolv(e|es|ed))\s*:?\s*#\d")


class Workflow(unittest.TestCase):
    def test_the_propose_job_can_read_the_history(self):
        with open(os.path.join(ROOT, ".github", "workflows", "factory.yml"), encoding="utf-8") as f:
            job = f.read().split("\n  propose:\n")[1].split("\n  record:\n")[0]
        self.assertIn("fetch-depth: 0", job)
        self.assertIn("pull-requests: write", job)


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
