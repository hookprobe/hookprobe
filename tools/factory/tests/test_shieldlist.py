"""The weekly renewal of Shield's list: when a pull request is due, and one issue for a failure. No network, no model."""
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, os.path.join(ROOT, "tools", "factory"))
import shieldlist as s  # noqa: E402

RECORD = os.path.join(ROOT, "tools", "shield-lists", "renewal.json")


def record():
    with open(RECORD, encoding="utf-8") as f:
        return json.load(f)


class Changed(unittest.TestCase):
    def test_the_record_on_main_is_one(self):
        self.assertEqual(s.wrong(record()), "")

    def test_a_new_date_or_commit_alone_is_no_change(self):
        new = record()
        new["date"], new["built_at_commit"] = "2027-01-04", "a" * 40
        new["sources"]["adaway"]["commit"] = "b" * 40
        self.assertFalse(s.changed(record(), new))

    def test_another_list_or_file_of_ours_is_a_change(self):
        for path in (("sha256",), ("allow_sha256",), ("ours", "own_names.txt"), ("sources", "adaway", "sha256")):
            new = record()
            at = new
            for key in path[:-1]:
                at = at[key]
            at[path[-1]] = "c" * 64
            self.assertTrue(s.changed(record(), new), path)

    def test_what_is_not_a_record_is_refused(self):
        def but(change):
            new = copy.deepcopy(record())
            change(new)
            return new
        for bad in (None, [], {}, but(lambda r: r.update(note="x")), but(lambda r: r.update(names="8334")), but(lambda r: r.update(names=True)),
                    but(lambda r: r.update(date="2026-12-29\n")), but(lambda r: r.update(built_at_commit="main")),
                    but(lambda r: r["ours"].update({"../x": "c" * 64})), but(lambda r: r["sources"].clear()),
                    but(lambda r: r["sources"]["adaway"].update(commit="$(id)")), but(lambda r: r["sources"]["adaway"].update(url="x"))):
            self.assertNotEqual(s.wrong(bad), "", bad)

    def test_the_command(self):
        with tempfile.TemporaryDirectory() as d:
            bad = os.path.join(d, "renewal.json")
            with open(bad, "w", encoding="utf-8") as f:
                f.write("{")
            for new, code, said in ((RECORD, 0, "false\n"), (bad, 1, ""), (os.path.join(d, "none"), 1, "")):
                p = subprocess.run([sys.executable, "-I", s.__file__, "changed", RECORD, new], capture_output=True, text=True)
                self.assertEqual((p.returncode, p.stdout), (code, said), p.stderr)


class Report(unittest.TestCase):
    def fake(self, issues):
        self.calls = []

        def run(*args):
            self.calls.append(args)
            return "\n".join(json.dumps(i) for i in issues) if args[0] == "api" else "https://example.invalid/1\n"
        return run

    def test_one_issue_then_comments(self):
        title, body = s.issue_text("FAIL: x", "", "https://example.invalid/run", False)
        s.file_report("o/r", title, body, self.fake([{"number": 5, "body": "something else"}, {"number": 6, "body": None}]))
        self.assertEqual([c[:2] for c in self.calls], [("api", "--paginate"), ("issue", "create")])
        self.assertIn("added to the open issue #7", s.file_report("o/r", title, body, self.fake([{"number": 7, "body": body}])))
        self.assertEqual(self.calls[-1][:3], ("issue", "comment", "7"))

    def test_a_drill_is_never_mixed_with_a_real_failure(self):
        real, drill = (s.issue_text("FAIL: x", "", "u", d)[1] for d in (False, True))
        self.assertIn("filed", s.file_report("o/r", "t", drill, self.fake([{"number": 7, "body": real}])))
        self.assertIn("filed", s.file_report("o/r", "t", real, self.fake([{"number": 7, "body": drill}])))

    def test_without_a_report_the_output_is_shown(self):
        self.assertIn("FAILED to fetch: adaway", s.issue_text("", "FAILED to fetch: adaway", "u", False)[1])

    def test_other_peoples_words_stay_plain_text(self):
        said = s.quote("a\n````\n@somebody [x](https://example.invalid)\x1b[31m")
        self.assertEqual(said.count("````"), 2)
        self.assertTrue(said.startswith("````text\n") and said.endswith("\n````"))
        self.assertNotIn("\x1b", said)
        self.assertLess(len(s.quote("x" * 99999)), s.MOST + 100)


if __name__ == "__main__":
    unittest.main()
