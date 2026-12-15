# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""ADR 0084 D8, F6: the cleanup run's finder (tools/factory/find.py). The finder's rules on throwaway repositories,
the dedupe against earlier issues with a stand-in for gh, and what an issue may carry when a file name or a token
is hostile."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

FACTORY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(os.path.dirname(FACTORY))
sys.path[:0] = [FACTORY, os.path.join(FACTORY, "eval")]
import find  # noqa: E402
import run  # noqa: E402

FINDER = os.path.join(FACTORY, "find.py")


def git(cwd, *args) -> str:
    return subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "-c", "user.name=t", "-c", "user.email=t@t",
                           "-c", "commit.gpgsign=false", *args], cwd=cwd, check=True, capture_output=True,
                          text=True).stdout.strip()


TREE = {
    "tools/ci/gates.sh": "x\n",
    "tools/factory/run.py": "x\n",
    "os/kernel/tools/mc-e2e.sh": "x\n",
    "os/build/README.md": "x\n",
    "docs/adr/0075-storage.md": "# ADR\n",
    "docs/other.md": "# Other\n",
    "legacy/v1/README.md": "x\n",
}


class Repo:
    """A throwaway repository with one commit: TREE plus the files a test gives."""

    def __init__(self, files: dict, gitignore: str = None):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        git(self.root, "init", "-q", "-b", "main")
        self.write(dict(TREE, **files))
        if gitignore is not None:
            self.write({".gitignore": gitignore})
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "base")

    def write(self, files: dict):
        for rel, text in files.items():
            path = os.path.join(self.root, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)

    def commit(self, files: dict = None, remove=()):
        self.write(files or {})
        for rel in remove:
            git(self.root, "rm", "-q", "-r", rel)
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "change")
        return git(self.root, "rev-parse", "HEAD")

    def findings(self):
        return find.dead_refs(self.root)[1]

    def tokens(self):
        return [(f["file"], f["line"], f["kind"], f["token"]) for f in self.findings()]

    def close(self):
        self.tmp.cleanup()


class Rules(unittest.TestCase):
    def check(self, doc_text: str, want: list, doc: str = "docs/guide.md", **kw):
        r = Repo({doc: doc_text}, **kw)
        try:
            self.assertEqual([(t[2], t[3]) for t in r.tokens() if t[0] == doc], want, doc_text)
        finally:
            r.close()

    def test_a_dead_link_and_a_dead_backticked_path_are_found_and_live_ones_are_not(self):
        self.check("# G\n\nSee [other](other.md), [gone](gone.md), [root](/tools/ci/gates.sh), [far](../../x.md).\n"
                   "Run `tools/ci/gates.sh` and `tools/ci/no-such.sh`; read `os/build/` and `os/build/nothing/`.\n",
                   # by line, then kind, then token
                   [("link", "../../x.md"), ("link", "gone.md"), ("path", "os/build/nothing/"),
                    ("path", "tools/ci/no-such.sh")])

    def test_urls_anchors_and_mail_are_not_links_to_judge(self):
        self.check("[a](https://example.org/x) [b](#top) [c](mailto:x@example.org) [d](other.md#sec)\n", [])

    def test_path_line_is_judged_by_its_path(self):
        self.check("`os/kernel/tools/mc-e2e.sh:12` is fine; `tools/ci/gone.py:40` is not.\n",
                   [("path", "tools/ci/gone.py")])

    def test_lesson_0005_inside_form_is_judged_as_d_slash_p(self):
        self.check("`tools/mc-e2e.sh` inside `os/kernel` is fine;\n\n`tools/mc-e2e.sh` alone is not.\n",
                   [("path", "tools/mc-e2e.sh")])
        self.check("`tools/mc-e2e.sh` inside `os/kernel`\n", [])

    def test_exempt_lines_say_the_name_is_gone_or_not_yet_there(self):
        for word in ("removed", "deleted", "historical", "no longer", "not in this repository", "git show",
                     "renamed", "moved", "formerly", "superseded", "retired", "planned", "not yet", "gitignored",
                     "(new)", "(now x)", "(done: elsewhere)", "written by the operator", "the branch"):
            with self.subTest(word=word):
                self.check(f"The file `tools/ci/gone.sh` {word}.\n", [])

    def test_an_exempt_word_on_the_line_before_counts_in_the_same_paragraph_only(self):
        self.check("only the operator writes\n`tools/ci/signoff.md`.\n", [])
        self.check("only the operator writes\n\n`tools/ci/signoff.md`.\n", [("path", "tools/ci/signoff.md")])
        self.check("| removed |\n| `tools/ci/x.sh` |\n", [("path", "tools/ci/x.sh")])

    def test_fenced_code_is_not_judged(self):
        self.check("```\n`tools/ci/gone.sh` [x](gone.md)\n```\n~~~~\n`tools/ci/gone.sh`\n~~~~\n", [])

    def test_placeholders_globs_variables_ellipses_and_braces_are_not_paths(self):
        self.check("`os/build/…` `os/build/...` `docs/<name>.md` `tools/ci/*.sh` `$ROOT/tools/ci/x.sh` "
                   "`tools/{a,b}/c.py` `tools/ci/x.sh=1` `git grep \"tools/ci/x.sh\"` [x](<gone-$V>.md) [y](a*.md)\n", [])

    def test_only_real_top_level_directories_and_paths_with_a_slash_count(self):
        self.check("`src/foo.py` `nothere/x.md` `README.md` `tools` `out/x/y`\n", [])

    def test_build_output_segments_are_not_judged(self):
        self.check("`os/kernel/target/aarch64/heqk8.img` `tools/x/node_modules/y` `os/build/dist/z`\n", [])

    def test_a_short_form_of_a_tracked_name_is_not_dead(self):
        self.check("See `docs/adr/0075` and `docs/adr/0076`.\n", [("path", "docs/adr/0076")])

    def test_upstream_projects_paths_are_not_this_repository_s(self):
        self.check("QEMU `docs/specs/fw_cfg.rst`, U-Boot `tools/rkcommon.c`, their prebuilt `tools/sd_update`; "
                   "ours `tools/ci/gone.sh`.\n", [("path", "tools/ci/gone.sh")])

    def test_dated_rows_dated_documents_and_excluded_directories_are_not_scanned(self):
        dead = "`tools/ci/gone.sh`\n"
        self.check("| 2026-07-05 | `tools/ci/gone.sh` |\n| x | `tools/ci/gone.sh` |\n", [("path", "tools/ci/gone.sh")])
        for doc in ("docs/adr/0099-x.md", "docs/factory/x.md", "docs/research/x.md", "docs/PATHS.md",
                    "docs/design/plan-2026-11-05.md", "docs/design/metal-evidence/20261108-x.md", "os/build/notes.md",
                    "docs/guide.txt"):
            with self.subTest(doc=doc):
                self.check(dead, [], doc=doc)

    def test_ignored_build_output_is_skipped_but_a_removed_then_ignored_path_is_reported(self):
        r = Repo({"legacy/linux-tier/a.txt": "x\n", "docs/guide.md": "`legacy/linux-tier/` `os/build/generated/x.img`\n"},
                 gitignore="os/build/generated/\n")
        try:
            self.assertEqual(r.tokens(), [])
            r.commit({".gitignore": "os/build/generated/\nlegacy/linux-tier/\n"}, remove=["legacy/linux-tier"])
            self.assertEqual(r.tokens(), [("docs/guide.md", 1, "path", "legacy/linux-tier/")])
        finally:
            r.close()

    def test_a_file_on_disk_but_not_in_the_tree_cannot_answer_for_a_path(self):
        r = Repo({"docs/guide.md": "`tools/ci/local.sh`\n"})
        try:
            r.write({"tools/ci/local.sh": "untracked\n"})
            self.assertEqual(r.tokens(), [("docs/guide.md", 1, "path", "tools/ci/local.sh")])
        finally:
            r.close()

    def test_the_id_is_stable_when_lines_move_and_one_per_token_per_file(self):
        r = Repo({"docs/guide.md": "# G\n\n`tools/ci/gone.sh` twice: `tools/ci/gone.sh`\n",
                  "docs/b.md": "`tools/ci/gone.sh`\n"})
        try:
            before = r.findings()
            self.assertEqual([(f["file"], f["line"]) for f in before], [("docs/b.md", 1), ("docs/guide.md", 3)])
            r.commit({"docs/guide.md": "# G\n\nNew text.\n\nMore.\n\n`tools/ci/gone.sh`\n"})
            after = r.findings()
            g0 = [f for f in before if f["file"] == "docs/guide.md"][0]
            g1 = [f for f in after if f["file"] == "docs/guide.md"][0]
            self.assertEqual((g1["line"], g1["id"]), (7, g0["id"]))
            self.assertEqual(g0["id"], find.finding_id("path", "docs/guide.md", "tools/ci/gone.sh"))
            self.assertNotEqual(g0["id"], [f for f in before if f["file"] == "docs/b.md"][0]["id"])
        finally:
            r.close()

    def test_the_order_is_deterministic(self):
        docs = {"docs/b.md": "`tools/ci/z.sh` [x](gone.md) `tools/ci/a.sh`\n", "docs/a.md": "\n`tools/ci/q.sh`\n"}
        got = find.scan(docs, list(TREE))
        self.assertEqual([(f["file"], f["kind"], f["token"]) for f in got],
                         [("docs/a.md", "path", "tools/ci/q.sh"), ("docs/b.md", "link", "gone.md"),
                          ("docs/b.md", "path", "tools/ci/a.sh"), ("docs/b.md", "path", "tools/ci/z.sh")])
        self.assertEqual(got, find.scan(dict(reversed(list(docs.items()))), list(reversed(list(TREE)))))

    def test_cli_json_and_text(self):
        r = Repo({"docs/guide.md": "`tools/ci/gone.sh`\n`tools/ci/gone2.sh`\n"})
        try:
            p = subprocess.run([sys.executable, "-I", FINDER, "dead-refs", "--root", r.root, "--json", "--limit", "1"],
                               capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            doc = json.loads(p.stdout)
            self.assertEqual((doc["count"], doc["distinct"], len(doc["findings"])), (2, 2, 1))
            self.assertEqual(doc["lines"], {doc["findings"][0]["id"]: "`tools/ci/gone.sh`"})
            self.assertEqual(doc["commit"], git(r.root, "rev-parse", "HEAD"))
            p = subprocess.run([sys.executable, "-I", FINDER, "dead-refs", "--root", r.root], capture_output=True, text=True)
            self.assertIn("dead references: 2 in 1 document(s), 2 distinct", p.stdout)
            p = subprocess.run([sys.executable, "-I", FINDER, "dead-refs", "--root", os.path.join(r.root, "nope")],
                               capture_output=True, text=True)
            self.assertEqual(p.returncode, 1)
        finally:
            r.close()


# ---------------------------------------------------------------- dedupe and filing (gh is a stand-in)
GUIDE = {"file": "docs/guide.md", "line": 3, "kind": "path", "token": "tools/ci/READ.md"}
OTHER = {"file": "docs/other.md", "line": 5, "kind": "link", "token": "gone.md", "resolved": "docs/gone.md"}
for _f in (GUIDE, OTHER):
    _f["id"] = find.finding_id(_f["kind"], _f["file"], _f["token"])
REPO = "o/r"


def findings_doc(*fs):
    return {"commit": "a" * 40, "count": len(fs), "findings": [dict(f) for f in fs],
            "lines": {f["id"]: f"line of {f['file']}" for f in fs}}


def issue(number, state, body, login=run.BOT_LOGIN):
    return {"number": number, "state": state, "login": login, "head": body[:100]}


class FakeGh:
    def __init__(self, issues=(), fail=()):
        self.issues, self.fail, self.calls, self.bodies = list(issues), set(fail), [], []

    def __call__(self, *args):
        self.calls.append(args)
        if args[0] in self.fail or (args[:2] == ("issue", "create") and "create" in self.fail):
            raise RuntimeError("gh api failed (exit 1): HTTP 502")
        if args[0] == "api":
            assert args[1] == "--paginate" and args[2] == f"repos/{REPO}/issues?state=all&per_page=100", args
            assert args[3:] == ("-q", find.ISSUES_JQ), args
            return "".join(json.dumps(i) + "\n" for i in self.issues)
        if args[:2] == ("issue", "create"):
            with open(args[args.index("--body-file") + 1], encoding="utf-8") as f:
                self.bodies.append(f.read())
            return "https://github.com/o/r/issues/9\n"
        raise AssertionError(args)

    def creates(self):
        return [c for c in self.calls if c[:2] == ("issue", "create")]


class Filing(unittest.TestCase):
    def file(self, doc, gh):
        said = []
        url = find.file_issue(REPO, doc, gh, said.append)
        return url, said

    def test_unfiled_findings_file_exactly_one_issue_the_first(self):
        gh = FakeGh([issue(1, "open", "no marker", "p")])
        url, said = self.file(findings_doc(GUIDE, OTHER), gh)
        self.assertEqual(url, "https://github.com/o/r/issues/9")
        self.assertEqual(len(gh.creates()), 1)
        c = gh.creates()[0]
        self.assertEqual(c[c.index("--title") + 1], find.issue_title(GUIDE))
        self.assertNotIn("--label", c)
        self.assertTrue(gh.bodies[0].startswith(find.MARKER.format(GUIDE["id"]) + "\n"))
        self.assertIn("A person starts the factory run by adding the label `factory:cleanup`.", gh.bodies[0].splitlines())
        self.assertIn("1 more unfiled finding(s)", said[-1])

    def test_an_open_filed_finding_is_skipped(self):
        gh = FakeGh([issue(1, "open", find.MARKER.format(GUIDE["id"]) + "\nx")])
        self.file(findings_doc(GUIDE, OTHER), gh)
        self.assertEqual(gh.bodies[0].splitlines()[0], find.MARKER.format(OTHER["id"]))

    def test_a_closed_filed_finding_is_never_filed_again(self):
        gh = FakeGh([issue(1, "closed", find.MARKER.format(GUIDE["id"])),
                     issue(2, "closed", find.MARKER.format(OTHER["id"]))])
        url, said = self.file(findings_doc(GUIDE, OTHER), gh)
        self.assertEqual((url, gh.creates()), ("", []))
        self.assertIn("nothing filed", said[-1])

    def test_a_marker_from_a_person_or_not_at_the_start_does_not_count(self):
        gh = FakeGh([issue(1, "open", find.MARKER.format(GUIDE["id"]), "visitor"),
                     issue(2, "open", "see " + find.MARKER.format(GUIDE["id"]))])
        self.file(findings_doc(GUIDE), gh)
        self.assertEqual(gh.bodies[0].splitlines()[0], find.MARKER.format(GUIDE["id"]))

    def test_zero_findings_file_nothing_and_ask_nothing(self):
        gh = FakeGh()
        url, said = self.file(findings_doc(), gh)
        self.assertEqual((url, gh.calls), ("", []))
        self.assertIn("nothing filed", said[0])

    def test_a_duplicate_id_is_one_finding(self):
        gh = FakeGh([issue(1, "open", find.MARKER.format(GUIDE["id"]))])
        url, _ = self.file(findings_doc(GUIDE, dict(GUIDE, line=9)), gh)
        self.assertEqual((url, gh.creates()), ("", []))

    def test_a_gh_failure_files_nothing(self):
        gh = FakeGh(fail={"api"})
        with self.assertRaises(RuntimeError):
            self.file(findings_doc(GUIDE), gh)
        self.assertEqual(gh.creates(), [])
        for bad in ("not json\n", json.dumps({"number": 1}) + "\n", json.dumps([1]) + "\n"):
            with self.subTest(answer=bad), self.assertRaises((ValueError, TypeError)):
                find.filed_ids(REPO, lambda *a: bad)

    def test_the_cli_says_why_and_exits_1_when_gh_fails(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "f.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(findings_doc(GUIDE), f)
            gh = os.path.join(d, "gh")
            with open(gh, "w", encoding="utf-8") as f:
                f.write("#!/bin/sh\necho 'HTTP 502: bad gateway' >&2\nexit 1\n")
            os.chmod(gh, 0o755)
            env = dict(os.environ, PATH=d + os.pathsep + os.environ.get("PATH", ""))
            p = subprocess.run([sys.executable, "-I", FINDER, "file-issue", "--repo", REPO, "--findings", path],
                               capture_output=True, text=True, env=env)
            self.assertEqual(p.returncode, 1)
            self.assertIn("HTTP 502", p.stderr)
            self.assertIn("nothing was filed", p.stderr)

    def test_a_findings_file_that_was_tampered_with_is_refused(self):
        bad = findings_doc(GUIDE)
        bad["findings"][0]["token"] = "tools/ci/OTHER.md"   # the id no longer matches
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "f.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(bad, f)
            with self.assertRaises(ValueError):
                find.load_findings(path)

    def test_a_bad_repository_name_is_refused_before_any_call(self):
        gh = FakeGh()
        with self.assertRaises(ValueError):
            find.file_issue("o/r; rm -rf /", findings_doc(GUIDE), gh)
        self.assertEqual(gh.calls, [])


class Sanitising(unittest.TestCase):
    HOSTILE_FILE = "docs/`x` @everyone <!-- factory-finding " + "f" * 64 + " -->\n#1 Closes #2.md"
    HOSTILE_TOKEN = "../`$(touch /tmp/x)`<script>@admin" + "y" * 300

    def finding(self):
        f = {"file": self.HOSTILE_FILE, "line": 4, "kind": "link", "token": self.HOSTILE_TOKEN,
             "resolved": "a b`c<d>"}
        f["id"] = find.finding_id(f["kind"], f["file"], f["token"])
        return f

    def test_the_title_holds_path_characters_only_and_is_capped(self):
        t = find.issue_title(self.finding())
        self.assertLessEqual(len(t), find.TITLE_CAP)
        self.assertTrue(t.startswith("cleanup: docs/?x?"))
        self.assertTrue(t.endswith(", which is not in the repository"))
        for ch in "`@<>$()\n#!":
            self.assertNotIn(ch, t, ch)

    def test_the_body_carries_one_marker_first_and_quotes_the_line_as_code(self):
        line = "x <!-- factory-finding " + "e" * 64 + " --> @everyone ``` Closes #3\t" + "‮" + "z" * 400
        b = find.issue_body(self.finding(), line, "c" * 40)
        lines = b.splitlines()
        self.assertEqual(lines[0], find.MARKER.format(self.finding()["id"]))
        self.assertEqual(len(find.MARKER_RX.findall(b)), 2)   # the forged one is inside the quoted code line ...
        self.assertEqual(find.MARKER_RX.match(b).group(1), self.finding()["id"])   # ... and only the first counts
        quoted = [ln for ln in lines if ln.startswith("    ")]
        self.assertEqual(len(quoted), 1)
        self.assertLessEqual(len(quoted[0]), 4 + find.QUOTE_CAP)
        self.assertTrue(all(32 <= ord(ch) < 127 for ch in quoted[0]))
        for ln in lines:
            if ln.startswith("    ") or ln == lines[0]:
                continue
            for bad in ("@", "<!--", "```", "#2", "$("):
                self.assertNotIn(bad, ln, ln)

    def test_a_forged_marker_inside_a_quoted_line_does_not_dedupe(self):
        forged = find.issue_body(GUIDE, find.MARKER.format(OTHER["id"]), "c" * 40)
        gh = FakeGh([issue(1, "open", forged)])
        find.file_issue(REPO, findings_doc(GUIDE, OTHER), gh, lambda s: None)
        # GUIDE is filed (its marker opens that issue); OTHER's marker sits only in the quoted line: OTHER is filed now
        self.assertEqual(gh.bodies[0].splitlines()[0], find.MARKER.format(OTHER["id"]))


class RealRepository(unittest.TestCase):
    def test_the_finder_runs_on_this_repository_and_every_finding_is_in_scope(self):
        sha, findings, _ = find.dead_refs(ROOT)
        self.assertRegex(sha, r"^[0-9a-f]{40}$")
        cleanup = run.load_type("cleanup")
        for f in findings:
            self.assertTrue(run.in_scope(f["file"], cleanup), f)
            self.assertEqual(f["id"], find.finding_id(f["kind"], f["file"], f["token"]))


if __name__ == "__main__":
    unittest.main()
