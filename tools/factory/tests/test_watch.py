# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import find  # noqa: E402
import links  # noqa: E402
import watch  # noqa: E402

ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
RUST = """pub const LIMIT: usize = 5;
impl Rule {
    pub(crate) fn verdict(&self) -> bool {
        self.n > LIMIT
    }
    fn verdict_two() {}
}
pub enum Event {
    A,
}
"""


class Symbols(unittest.TestCase):
    def test_a_block_ends_where_it_ends(self):
        self.assertEqual(watch.symbol(RUST, "LIMIT"), "pub const LIMIT: usize = 5;")
        self.assertEqual(watch.symbol(RUST, "verdict").splitlines()[-1], "    }")
        self.assertNotIn("verdict_two", watch.symbol(RUST, "verdict"))
        self.assertEqual(watch.symbol(RUST, "Event"), "pub enum Event {\n    A,\n}")
        self.assertIsNone(watch.symbol(RUST, "LIM"))
        self.assertIsNone(watch.symbol(RUST, "n"))
        self.assertEqual(watch.symbol("def a():\n    b\n\n    c\n\ndef d(): pass\n", "a"), "def a():\n    b\n\n    c")
        self.assertEqual(watch.symbol("export function Page() {\n  x\n}\nrest\n", "Page"), "export function Page() {\n  x\n}")

    def test_parameters_on_several_lines_are_not_the_end(self):
        for head in ("pub fn fwd(\n    a: u8,\n) -> bool {", "fn fwd(\n    a: u8,\n)\nwhere\n    T: A,\n{", "fn fwd(\n    a: u8,\n) -> Result<\n    A,\n> {",
                     "export function fwd({\n  a,\n}: Props) {", "export const fwd = ({\n  a,\n}: Props) => {"):
            text = head + "\n    body(a)\n}"
            self.assertEqual(watch.symbol(text + "\n\nfn next() {\n}\n", "fwd"), text)
        self.assertEqual(watch.symbol("def fwd(\n    a,\n) -> int:\n    return a\n\ndef b():\n    c\n", "fwd"), "def fwd(\n    a,\n) -> int:\n    return a")
        self.assertEqual(watch.symbol("fn fwd(\n    a: u8,\n) -> u8;\nfn b() {\n}\n", "fwd"), "fn fwd(\n    a: u8,\n) -> u8;")
        self.assertEqual(watch.symbol("pub fn len(&self) -> usize { self.n }\npub fn b() {\n}\n", "len"), "pub fn len(&self) -> usize { self.n }")

    def test_what_may_stand_before_fn(self):
        for line in ("pub const fn limit() -> u8 {", "const unsafe fn limit() {", 'pub unsafe extern "C" fn limit() {', "extern fn limit() {", "pub const limit: [u8; 1] = ["):
            text = line + "\n    1\n" + ("];" if line.endswith("[") else "}")
            self.assertEqual(watch.symbol(text, "limit"), text)
            self.assertRegex(text, links.DECLARED.format("limit"))


class Films(unittest.TestCase):
    FILM = {"scenes": [{"id": "s", "kind": "architecture", "proof": ["a-claim", "src/r.rs:verdict", "docs/x.md"]},
                       {"id": "t", "kind": "footage", "proof": ["ui/Page.tsx"]}]}

    def told(self, then, now):
        return watch.stale(self.FILM, then.get, now.get)

    def test_only_what_the_film_shows_counts(self):
        same = {"src/r.rs": RUST, "ui/Page.tsx": "a", "docs/x.md": "a"}
        self.assertEqual(self.told(same, same), [])
        self.assertEqual(self.told(same, {**same, "docs/x.md": "b", "src/r.rs": RUST.replace("= 5", "= 6")}), [])   # neither is what a scene shows
        self.assertEqual(self.told(same, {**same, "src/r.rs": RUST.replace("self.n >", "self.n >=")}), [("s", "src/r.rs:verdict", "has changed")])
        self.assertEqual(self.told(same, {**same, "ui/Page.tsx": "b"}), [("t", "ui/Page.tsx", "has changed")])

    def test_what_is_gone_or_never_was(self):
        same = {"src/r.rs": RUST, "ui/Page.tsx": "a"}
        self.assertIn("not there any more", self.told(same, {"ui/Page.tsx": "a"})[0][2])
        self.assertIn("not there any more", self.told(same, {**same, "src/r.rs": "fn other() {}"})[0][2])
        self.assertIn("was not there when", self.told({**same, "src/r.rs": ""}, {**same, "src/r.rs": ""})[0][2])
        self.assertIn("was not there when", self.told({**same, "src/r.rs": ""}, same)[0][2])

    def test_in_a_repository(self):
        with tempfile.TemporaryDirectory() as d:
            def git(*a):
                subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", *a], cwd=d, check=True, capture_output=True)

            def put(rel, text):
                os.makedirs(os.path.dirname(os.path.join(d, rel)), exist_ok=True)
                with open(os.path.join(d, rel), "w") as f:
                    f.write(text)
                git("add", "-A"), git("commit", "-qm", "x")
            git("init", "-q")
            put("src/r.rs", RUST)
            put("ui/Page.tsx", "a")
            put("brand/films/one/film.json", json.dumps({"name": "One", "state": "proposed", **self.FILM}))
            put("ui/Page.tsx", "b")
            self.assertEqual(watch.films(d), [])                          # a proposal is still being worked on
            self.assertEqual(len(watch.films(d, every=True)), 1)
            put("brand/films/one/film.json", json.dumps({"name": "One", "state": "approved", "looks": [{"answer": "Yes"}], **self.FILM}))
            self.assertIn("ui/Page.tsx", "\n".join(watch.films(d)[0]["body"]))      # the yes draws nothing: the film still shows the old page
            put("brand/films/one/film.json", json.dumps({"name": "One", "state": "approved", "seconds": 9, **self.FILM}))
            self.assertEqual(watch.films(d), [])                          # drawn again after the change
            put("ui/Page.tsx", "c")
            first = watch.films(d)
            self.assertIn("ui/Page.tsx", "\n".join(first[0]["body"]))
            put("ui/Page.tsx", "d")
            self.assertEqual([f["id"] for f in watch.films(d)], [f["id"] for f in first])   # one issue for one version of a film
            put("brand/films/one/report.md", "State of the film: approved.")
            self.assertEqual([f["id"] for f in watch.films(d)], [f["id"] for f in first])   # measured, and no other file
            put("brand/films/one/report.md", "`one-16x9.mp4`, SHA-256 `36b054c4`")
            self.assertEqual(watch.films(d), [])                          # the same project, drawn again


class Gaps(unittest.TestCase):
    PART = "os/rf/track-check"
    MISSED = "track-check/src/lib.rs:45:9: replace far -> bool with true\ntrack-check/src/lib.rs:50:12: replace < with <= in far\n"

    def test_every_part_has_its_turn(self):
        parts = watch.members(ROOT)
        self.assertIn(self.PART, parts)
        self.assertNotIn("os/rf/rf-fuzz", parts)
        seen = [p for week in range(len(parts)) for p in watch.turn(parts, week, 3)]
        self.assertEqual({seen.count(p) for p in parts}, {3})
        self.assertEqual(watch.turn(["a"], 7, 3), ["a"])
        for part, rc in ((self.PART, 0), ("os/kernel/certreq", 0), ("os/rf/rf-fuzz", 1), ("os/kernel/hal", 1), ("os/kernel/../rf", 1), ("x; id", 1)):
            with mock.patch("sys.stdout"), mock.patch("sys.stderr"):
                self.assertEqual(watch.main(["parts", "--root", ROOT, "--week", "1", "--part", part]), rc)

    def test_the_same_list_is_one_finding(self):
        one = watch.gaps(ROOT, self.PART, self.MISSED, 90)[0]
        self.assertIn("2 fault(s)", one["title"])
        self.assertIn("90 faults were tried", one["body"][0])
        self.assertEqual(one["id"], watch.gaps(ROOT, self.PART, self.MISSED.replace(":45:", ":46:"))[0]["id"])
        self.assertNotEqual(one["id"], watch.gaps(ROOT, self.PART, self.MISSED.replace("true", "false"))[0]["id"])
        self.assertEqual(watch.gaps(ROOT, self.PART, "\n"), [])
        self.assertIn(watch.LABEL, one["body"][-1])
        with mock.patch.object(watch, "members", return_value=["os/other/part"]):    # no task type writes tests there
            self.assertNotIn(watch.LABEL, "\n".join(watch.gaps(ROOT, "os/other/part", self.MISSED)[0]["body"]))
        rows = [x for x in watch.gaps(ROOT, self.PART, "b.rs:3:1: z\na.rs:12:1: y\na.rs:9:10: x\na.rs:9:4: w\n")[0]["body"] if x.startswith("| `")]
        self.assertEqual([x.split("|")[1].strip() for x in rows], ["`a.rs` line 9:4", "`a.rs` line 9:10", "`a.rs` line 12:1", "`b.rs` line 3:1"])
        for part, text in ((self.PART, "what is this\n"), ("os/kernel/hal", self.MISSED), ("../x", self.MISSED)):
            self.assertRaises(ValueError, watch.gaps, ROOT, part, text)

    def test_text_from_the_code_cannot_leave_its_cell(self):
        body = "\n".join(watch.gaps(ROOT, self.PART, "a/src/lib.rs:1:1: replace x with \"`|\"<!-- factory-finding\n")[0]["body"])
        self.assertIn("| `replace x with \"'/\"<!-- factory-finding` |", body)


class OneIssue(unittest.TestCase):
    def gh(self, filed=(), login=None):
        self.made = []

        def run(*args):
            if args[0] == "api":
                return "".join(json.dumps({"number": 1, "state": "closed", "login": login or find.run.BOT_LOGIN, "head": find.MARKER.format(i)}) + "\n" for i in filed)
            with open(args[args.index("--body-file") + 1], encoding="utf-8") as f:
                self.made.append((args, f.read()))
            return "https://github.com/o/r/issues/2\n"
        return run

    def test_one_new_issue_without_a_label(self):
        found = watch.gaps(ROOT, Gaps.PART, Gaps.MISSED) + watch.gaps(ROOT, "os/rf/band-plan", Gaps.MISSED)
        watch.file_one("o/r", found, self.gh(), say=lambda t: None)
        self.assertEqual(len(self.made), 1)
        args, body = self.made[0]
        self.assertNotIn("--label", args)
        self.assertTrue(body.startswith(find.MARKER.format(found[0]["id"])))
        watch.file_one("o/r", found, self.gh([found[0]["id"]]), say=lambda t: None)
        self.assertTrue(self.made[0][1].startswith(find.MARKER.format(found[1]["id"])))
        self.assertEqual(watch.file_one("o/r", found, self.gh([f["id"] for f in found]), say=lambda t: None), "")
        self.assertEqual(self.made, [])
        watch.file_one("o/r", found, self.gh([found[0]["id"]], login="somebody"), say=lambda t: None)
        self.assertTrue(self.made[0][1].startswith(find.MARKER.format(found[0]["id"])))       # nobody else can hold a finding back

    def test_nothing_found_asks_nobody(self):
        self.assertEqual(watch.file_one("o/r", [], lambda *a: self.fail("asked"), say=lambda t: None), "")
        self.assertRaises(ValueError, watch.file_one, "o/r", [{"id": "x"}], self.gh())


if __name__ == "__main__":
    unittest.main()
