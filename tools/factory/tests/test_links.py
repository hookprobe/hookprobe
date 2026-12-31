# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""tools/factory/links.py — code, claims, films and pictures stay connected (ADR 0084 A7)."""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import links  # noqa: E402

ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
SCAN = "os/kernel/kernel/src/scan.rs"
RUST = "pub const PORTS: usize = 50;\n// a note\nfn verdict(n: usize) -> bool {\n    n > PORTS\n}\n"
CLAIM = {"id": "scan", "state": "approved", "status": "Proven on hardware", "claim": "It notices port scans.", "checked": "2026-12-01",
         "evidence": [{"file": "docs/design/metal-evidence/one.md", "ref": "scan seen", "shows": "hardware"}]}
PLANNED = {"id": "later", "state": "approved", "status": "Planned", "claim": "Sharing is planned.", "checked": "2026-12-01", "evidence": []}
FILM = {"name": "One", "state": "proposed", "scenes": [{"id": "a", "proof": ["scan", f"{SCAN}:verdict"]}, {"id": "b", "proof": ["later"]}, {"id": "c"}]}


class Repo(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = d.name
        links.blob.cache_clear(), links.commits.cache_clear()
        self.git("init", "-q", "-b", "main")
        self.write(SCAN, RUST)
        self.write("brand/records/claims/scan.json", CLAIM)
        self.write("brand/records/claims/later.json", PLANNED)
        self.write("brand/records/assets/card.json", {"id": "card", "state": "approved", "claims": ["scan"]})
        self.write("brand/records/assets/old.json", {"id": "old", "state": "superseded", "claims": ["scan"]})
        self.write("brand/films/one/film.json", FILM)
        self.write(links.GATE, '  "P1|[P-one] PASS|impl|Verification|the first"\n')
        self.map(scan=[f"{SCAN}:verdict", f"{SCAN}:PORTS"])
        self.commit()

    def git(self, *a, when="2026-12-01T00:00:00Z"):
        env = {**os.environ, "GIT_AUTHOR_DATE": when, "GIT_COMMITTER_DATE": when}
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", *a], cwd=self.root, check=True, capture_output=True, text=True, env=env).stdout

    def write(self, rel, what):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(what if isinstance(what, str) else json.dumps(what))

    def map(self, **claims):
        self.write(links.MAP, {"schema": 1, "claims": claims})

    def commit(self, **kw):
        links.commits.cache_clear()
        self.git("add", "-A", **kw), self.git("commit", "-qm", "x", **kw)
        return self.git("rev-parse", "HEAD").strip()

    def one(self, words):
        out = links.problems(self.root)
        self.assertEqual(len(out), 1, out)
        self.assertIn(words, out[0])
        return out[0]


class Check(Repo):
    def test_a_claim_about_us_names_its_code(self):
        self.assertEqual(links.problems(self.root), [])        # and a planned one needs none
        self.map()
        self.assertIn('"scan": ["FILE:NAME"]', self.one("the claim scan has no code"))
        self.map(scan={"none": "The whole image does"})
        self.assertEqual(links.problems(self.root), [])

    def test_a_form_that_says_nothing(self):
        for entry in ([], {"none": " "}, {}, "x", [f"{SCAN}"], ["/etc/passwd:x"], ["os/../../x:y"], [f"{SCAN}:verdict", 3], None):
            self.map(scan=entry)
            self.one("is a list of FILE:NAME")
        self.map(scan=[f"{SCAN}:PORTS"], gone=[f"{SCAN}:PORTS"])
        self.one("there is no claim gone")

    def test_code_that_went_away_and_where_it_probably_is(self):
        self.write(SCAN, "// verdict and PORTS were here\nfn verdict_two() {}\n")
        self.map(scan=[f"{SCAN}:verdict"])
        self.assertIn("brand/records/claims/scan.json is not true either", self.one("Name what does its work now"))
        self.write("os/kernel/hal/src/judge.rs", "    pub(crate) fn verdict(n: usize) -> bool { n > 1 }\n")
        self.one("Probably now os/kernel/hal/src/judge.rs:verdict")
        self.write("os/kernel/hal/src/other.rs", "fn verdict() {}\n")
        self.one("The name is in os/kernel/hal/src/judge.rs, os/kernel/hal/src/other.rs")
        self.write("os/kernel/hal/target/x/verdict.rs", "fn verdict() {}\n")
        self.assertNotIn("target", self.one("The name is in"))

    def test_the_real_map_is_complete(self):
        self.assertEqual(links.problems(ROOT), [])


class Touched(Repo):
    def test_only_what_the_code_does_counts(self):
        base = self.git("rev-parse", "HEAD").strip()
        self.write(SCAN, "fn new() {}\n" + RUST.replace("// a note", "// another note").replace("    n >", "    // why\n        n >"))
        self.assertEqual(links.touched(self.root, base), [])   # moved down, another comment, another indent
        self.write(SCAN, RUST.replace("= 50", "= 40"))
        out = links.touched(self.root, base)
        self.assertEqual(len(out), 1)
        self.assertTrue(out[0].startswith('claim scan (PORTS): "It notices port scans." Used by: picture card, film one'), out)

    def test_a_film_whose_scene_shows_the_code(self):
        base = self.git("rev-parse", "HEAD").strip()
        self.write(SCAN, RUST.replace("n > PORTS", "n >= PORTS"))
        self.assertEqual(links.touched(self.root, base)[1:], ["film one: scene a shows scan.rs:verdict"])
        self.write("brand/films/one/film.json", {**FILM, "seconds": 3})
        self.assertEqual(len(links.touched(self.root, base)), 1)      # whoever changes the film too knows

    def test_a_film_names_code_that_is_there(self):
        base = self.git("rev-parse", "HEAD").strip()
        self.map(scan=[f"{SCAN}:PORTS"])
        self.write(SCAN, RUST.replace("fn verdict", "fn judge"))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(links.check(self.root, base), 0)            # the film belongs to somebody else: told
        self.assertIn("film one: scene a shows scan.rs:verdict", out.getvalue())
        self.write("brand/films/one/film.json", {**FILM, "seconds": 3})
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(links.check(self.root, base), 1)            # whoever writes the film corrects it
        self.assertIn("one/film.json: scene a names os/kernel/kernel/src/scan.rs:verdict, which is not there", out.getvalue())

    def test_a_claim_that_says_something_else(self):
        base = self.git("rev-parse", "HEAD").strip()
        self.write("brand/records/claims/scan.json", {**CLAIM, "checked": "2026-12-30"})
        self.assertEqual(links.touched(self.root, base), [])
        self.write("brand/records/claims/scan.json", {**CLAIM, "state": "archived"})
        self.assertIn("claim scan (the claim itself)", links.touched(self.root, base)[0])

    def test_it_tells_and_never_fails(self):
        base = self.git("rev-parse", "HEAD").strip()
        self.write(SCAN, RUST.replace("= 50", "= 40"))
        with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(links.check(self.root, base), 0)
            self.assertEqual(links.check(self.root, "no-such-branch"), 0)
        self.assertIn("::notice title=Is this still true?::claim scan (PORTS)", out.getvalue())
        self.assertIn("not checked", out.getvalue())
        self.map()
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(links.check(self.root, ""), 1)


class Moves(Repo):
    JOURNEY = "import bpy\nA = 1\n# ── the device: measured ──\nWIDE = 55\n# ── words ──\nx = 1\n# ── the device ──\ny = WIDE\n# ── end ──\nz = 1\n"
    PAGE = "---\nimport Shell from '../../layouts/Shell.astro';\nimport IncidentApp from '../../components/IncidentApp';\n---\n<IncidentApp />\n"
    REC = {"id": "dive", "state": "tested", "tested": {"day": "2026-12-01"}, "assets": ["The dot grid of brand/channels.json", "The device in film_journey.py"],
           "example": {"page": {"answers": "brand/films/data/scan.json"}, "screens": [{"open": "/investigate/incident/?id=1"}]}}

    def setUp(self):
        super().setUp()
        self.write(links.JOURNEY, self.JOURNEY), self.write(links.DOTS, {"dots": 1, "texts": "a"}), self.write("brand/films/data/scan.json", {"a": 1})
        self.write("os/mission-control/src/pages/investigate/incident.astro", self.PAGE)
        self.write("os/mission-control/src/components/IncidentApp.tsx", "export const A = 1;\n")
        self.write("brand/records/techniques/dive.json", self.REC)
        self.write("brand/records/techniques/idea.json", {**self.REC, "id": "idea", "state": "proposed", "tested": None})
        self.base = self.commit()

    def told(self):
        return links.touched(self.root, self.base)

    def test_what_a_technique_shows(self):
        for rel, text, what in ((links.JOURNEY, self.JOURNEY.replace("55", "56"), "the device in tools/brand/film_journey.py"),
                                (links.DOTS, '{"dots": 2, "texts": "a"}', "the dot grid in brand/channels.json"),
                                ("brand/films/data/scan.json", '{"a": 2}', "brand/films/data/scan.json"),
                                ("os/mission-control/src/components/IncidentApp.tsx", "export const A = 2;\n", "the page /investigate/incident/"),
                                ("os/mission-control/src/pages/investigate/incident.astro", self.PAGE.replace("<IncidentApp", "<Other"), "the page /investigate/incident/")):
            self.write(rel, text)
            self.assertEqual(self.told(), [f"motion library: {what} is shown by dive"], rel)
            self.git("checkout", "--", rel)
        self.assertEqual(self.told(), [])

    def test_what_it_does_not_show(self):
        self.write(links.JOURNEY, self.JOURNEY.replace("x = 1", "x = 2").replace("z = 1", "z = 2"))        # another part of that film
        self.write(links.DOTS, {"dots": 1, "texts": "b"})
        self.write("os/mission-control/src/components/IncidentApp.tsx", "// a note\nexport const A = 1;\n")
        self.assertEqual(self.told(), [])

    def test_until_it_is_drawn_again(self):
        self.write("brand/films/data/scan.json", {"a": 2})
        self.commit()
        self.assertEqual(links.changed_moves(self.root), [("dive", ["brand/films/data/scan.json"])])
        (f,) = links.claims_finding(self.root, "2026-12")
        self.assertIn("| `dive` | brand/films/data/scan.json |", f["body"])
        self.assertIn("the product behind 1 technique(s) has changed", f["title"])
        self.write("brand/records/techniques/dive.json", {**self.REC, "tested": {"day": "2026-12-30"}})
        self.commit()
        self.assertEqual(links.changed_moves(self.root), [])

    def test_the_real_records_name_things_that_are_there(self):
        read = links.disk(ROOT)
        self.assertTrue(any(links.moves(ROOT).values()))
        for name, things in links.moves(ROOT).items():
            for what, value in things.items():
                self.assertTrue(value(read), f"{name} shows {what}, and links.py finds nothing there")


class Ideas(Repo):
    PAGE = links.IDEAS + "scenarios.md"
    TEXT = ("# The pool\n\n## 1 · The row\n\n**Stands on:** `scan`. Status: \"x\".\n**In the code:** more than 50 (`scan.rs:PORTS`, `docs/x.md`).\n\n"
            "## 2 · Later\n\n**Stands on:** `later`.\n\n## 3 · No scenario\n\nWords, `scan.rs:gone`.\n")

    def setUp(self):
        super().setUp()
        self.write(self.PAGE, self.TEXT)
        self.base = self.commit()

    def check(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            return links.check(self.root, self.base), out.getvalue()

    def test_a_scenario_and_its_code(self):
        self.assertEqual({n: (i["title"], i["claims"], i["code"]) for n, i in links.ideas(self.root).items()},
                         {"1": ("The row", ["scan"], ["scan.rs:PORTS"]), "2": ("Later", ["later"], [])})
        self.write(SCAN, RUST.replace("= 50", "= 40"))
        self.assertIn("scenario 1, The row (PORTS): is its fact still the same?", links.touched(self.root, self.base))
        self.write(self.PAGE, self.TEXT.replace("more than 50", "more than 40"))
        self.assertFalse([r for r in links.touched(self.root, self.base) if r.startswith("scenario")])      # whoever changes both knows

    def test_whoever_writes_it_names_what_is_there(self):
        self.map(scan=[f"{SCAN}:verdict"])
        self.write(SCAN, RUST.replace("PORTS", "DOORS"))
        self.assertEqual(self.check()[0], 0)                              # the page belongs to somebody else: told
        self.assertIn("scenario 1, The row (PORTS)", self.check()[1])
        self.write(self.PAGE, self.TEXT.replace("`later`", "`never`") + "\nmore\n")
        code, text = self.check()
        self.assertEqual(code, 1)
        self.assertIn("scenario 1 names scan.rs:PORTS, which is not there", text)
        self.assertIn("scenario 2 stands on never, and there is no such claim", text)

    def test_what_waits_for_proof_and_for_a_person(self):
        self.write("brand/records/claims/weak.json", {**CLAIM, "id": "weak", "status": "Tested in QEMU"})
        self.write("brand/records/claims/ask.json", {**CLAIM, "id": "ask", "state": "review"})
        self.write("brand/records/techniques/dive.json", {"id": "dive", "state": "tested"})
        for n, state in (("0001-a", "active"), ("0002-b", "candidate")):
            self.write(f"docs/factory/lessons/{n}.md", f"---\nid: {n[:4]}\ntitle: T\nstatus: {state}\ndate: 2026-12-31\npaths:\n  - brand/**\nevidence:\n  - PR #1\n---\nText.\n")
        self.write(self.PAGE, self.TEXT.replace("`later`", "`weak`"))
        self.assertEqual(links.wanted(self.root), {"Built, not proven": {}, "Tested in QEMU": {"weak": ["scenario 2"]}})
        self.assertEqual(list(links.waiting(self.root).values()), [["ask"], [], ["dive"], ["one"], ["0002-b"]])
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(links.main(["waiting", "--root", self.root]), 0)
        self.assertIn("  weak: scenario 2", out.getvalue())

    def test_a_page_beside_the_scenarios_names_code_too(self):
        page = links.IDEAS + "worked.md"
        self.write(page, "# Worked out\n\nMore than fifty (`scan.rs:PORTS`).\n")
        self.write(".claude/skills/teller/SKILL.md", f"Look at `{SCAN}:verdict`.\n")
        self.assertEqual(links.written(self.root), {page: ["scan.rs:PORTS"], ".claude/skills/teller/SKILL.md": [f"{SCAN}:verdict"],
                                                          self.PAGE: ["scan.rs:gone"]})      # what a scenario names is not told twice
        self.base = self.commit()
        self.write(SCAN, RUST.replace("= 50", "= 40"))
        told = links.touched(self.root, self.base)
        self.assertIn(f"page {page} names PORTS: is what it says still right?", told)
        self.assertFalse([r for r in told if "teller" in r])              # verdict is what it was
        self.write(page, "More than forty (`scan.rs:DOORS`).\n")
        self.assertIn(f"{page}: names scan.rs:DOORS, which is not there", self.check()[1])

    def test_a_new_part_is_noticed(self):
        self.assertEqual(links.strangers(self.root), [])
        self.write("brand/voices/one.md", "x\n")
        self.write("brand/records/people/one.json", {"id": "one"})
        self.assertEqual(links.strangers(self.root), ["brand/voices/", "brand/records/people/"])
        after = self.commit()
        self.assertTrue([r for r in links.touched(self.root, self.base) if r.startswith("brand/voices/ is new")])
        self.assertEqual(self.check()[0], 0)                              # told, and nothing fails
        self.base = after
        self.assertFalse([r for r in links.touched(self.root, self.base) if "is new" in r])
        rows = "\n".join(links.parts(self.root))
        self.assertIn("NOT CONNECTED", rows)
        self.assertRegex(rows, r"brand/storyboards/ +2 ")

    def test_every_real_part_is_known(self):
        self.assertEqual(links.strangers(ROOT), [])

    def test_the_real_pool_is_read(self):
        pool = links.ideas(ROOT)
        self.assertGreater(len(pool), 30)
        self.assertTrue(all(i["claims"] for i in pool.values()))


class Guides(Repo):
    GUIDE = "docs/start.md"

    def setUp(self):
        super().setUp()
        self.write(self.GUIDE, "Sign in.\n")
        self.guide()
        self.base = self.commit()

    def guide(self, day="2026-12-01", code=(f"{SCAN}:verdict",), **more):
        self.write(links.MAP, {"schema": 1, "claims": {"scan": [f"{SCAN}:PORTS"]}, "guides": {self.GUIDE: {"checked": day, "code": list(code)}, **more}})

    def test_the_form_and_code_that_is_gone(self):
        self.assertEqual(links.problems(self.root), [])
        for bad in ({"checked": "soon"}, {"code": []}, {"code": ["x"]}, {"extra": 1}):
            self.write(links.MAP, {"schema": 1, "claims": {"scan": [f"{SCAN}:PORTS"]}, "guides": {self.GUIDE: {"checked": "2026-12-01", "code": [f"{SCAN}:verdict"], **bad}}})
            self.one("the guide docs/start.md has")
        self.guide(**{"docs/none.md": {"checked": "2026-12-01", "code": [f"{SCAN}:verdict"]}})
        self.one("there is no guide docs/none.md")
        self.guide(code=[f"{SCAN}:sign_in"])
        self.assertIn("does the step still work?", self.one("docs/start.md names os/kernel/kernel/src/scan.rs:sign_in"))

    def test_a_change_is_told_until_somebody_reads_the_guide(self):
        self.write(SCAN, RUST.replace("n > PORTS", "n >= PORTS"))
        told = "guide docs/start.md (verdict): do its steps still work?"
        self.assertIn(told, links.touched(self.root, self.base))
        self.write(self.GUIDE, "Sign in over HTTPS.\n")
        self.assertNotIn(told, links.touched(self.root, self.base))       # whoever changes both knows
        self.commit()
        self.assertEqual(links.changed_guides(self.root), [(self.GUIDE, [f"{SCAN}:verdict"])])      # but a changed word is no comparison
        (f,) = links.claims_finding(self.root, "2026-12")
        self.assertIn("| `docs/start.md` | `verdict` in `os/kernel/kernel/src/scan.rs` |", f["body"])
        self.assertIn("the product behind 1 guide(s) has changed", f["title"])
        self.guide(code=[f"{SCAN}:verdict", f"{SCAN}:PORTS"])
        self.commit()
        self.assertEqual(len(links.changed_guides(self.root)), 1)         # naming more code is none either
        self.guide(day="2026-12-30")
        self.commit()
        self.assertEqual(links.changed_guides(self.root), [])

    def test_guides_that_are_kept_elsewhere(self):
        self.write(SCAN, RUST.replace("n > PORTS", "n >= PORTS"))
        self.commit()
        os.remove(os.path.join(self.root, SCAN))                          # a checkout without the kernel is enough
        self.write("list.json", {"guides": {"a": {"compared": self.base, "code": [f"{SCAN}:verdict", f"{SCAN}:PORTS"]}, "b": {"compared": self.base, "code": [f"{SCAN}:none"]},
                                            "c": {"compared": "main", "code": [f"{SCAN}:PORTS"]}, "d": {"compared": self.base, "code": [f"{SCAN}:PORTS"]}}})
        out = links.since(self.root, os.path.join(self.root, "list.json"))
        self.assertEqual((out["a"], out["d"]), ({"changed": [f"{SCAN}:verdict"]}, {"changed": []}))
        self.assertIn("not at", out["b"]["error"]), self.assertIn("a full commit id", out["c"]["error"])


class OverTime(Repo):
    def names(self):
        return links.changed_claims(self.root)

    def test_until_somebody_compares(self):
        self.assertEqual(self.names(), [])
        self.write(SCAN, RUST.replace("= 50", "= 40"))
        self.commit()
        self.assertEqual(self.names(), [("scan", [f"{SCAN}:PORTS"])])
        self.map(scan=[f"{SCAN}:PORTS", f"{SCAN}:verdict"])
        self.commit()
        self.assertEqual(self.names(), [("scan", [f"{SCAN}:PORTS"])])      # naming the code is not comparing it
        self.write("brand/records/claims/scan.json", {**CLAIM, "never": ["x"]})
        self.commit()
        self.assertEqual(len(self.names()), 1)                             # nor is any other edit of the record
        self.write("brand/records/claims/scan.json", {**CLAIM, "checked": "2026-12-30"})
        self.commit()
        self.assertEqual(self.names(), [])

    def test_code_named_later_counts_from_that_day(self):
        self.write("os/kernel/hal/src/late.rs", "const LATE: u8 = 1;\n")
        self.map(scan=["os/kernel/hal/src/late.rs:LATE"])
        self.commit()
        self.assertEqual(self.names(), [])
        self.write("os/kernel/hal/src/late.rs", "const LATE: u8 = 2;\n")
        self.commit()
        self.assertEqual(len(self.names()), 1)

    def test_one_issue_a_month(self):
        self.assertEqual(links.claims_finding(self.root, "2026-12"), [])
        self.write(SCAN, RUST.replace("= 50", "= 40"))
        self.commit()
        (f,), (again,), (later,) = (links.claims_finding(self.root, m) for m in ("2026-12", "2026-12", "2027-01"))
        self.assertEqual(f["id"], again["id"])
        self.assertNotEqual(f["id"], later["id"])
        self.assertIn(f"| It notices port scans. (`scan`) | `PORTS` in `{SCAN}` | picture card, film one |", f["body"])
        with mock.patch.object(links.watch.find, "filed_ids", return_value={f["id"]}):
            self.assertEqual(links.watch.file_one("a/b", [f], say=lambda *_: None), "")

    def test_the_numbers(self):
        self.write(links.GATE, '  "P1|[P-one] PASS|impl|Verification|the first"\n  "P2|[P-two] PASS|impl|Verification|the second"\n  "P3|[P-no] PASS|plan|Verification|later"\n')
        self.write("docs/design/metal-evidence/one.md", "scan seen"), self.write("docs/design/metal-evidence/two.md", "other")
        self.commit(when="2027-01-20T00:00:00Z")
        when = links.datetime.datetime(2027, 1, 21, tzinfo=links.datetime.timezone.utc)
        self.assertEqual(links.new_proof(self.root, 31, when), {"tests": {"[P-two] PASS": "the second"}, "runs": ["two.md"]})
        self.assertEqual(links.new_proof(self.root, 90, when), {"tests": {}, "runs": []})      # before the first commit
        f = links.figures(self.root)
        self.assertEqual({k: f[k] for k in ("claims", "with_code", "changed", "unused", "scenes", "loose", "waiting")},
                         {"claims": 1, "with_code": 1, "changed": [], "unused": [], "scenes": 3, "loose": ["one/c"], "waiting": {"later": ["film one"]}})

    def test_the_command_line(self):
        for args, code in ((["show"], 0), (["show", "scan"], 0), (["show", "none"], 1), (["news"], 0), (["claims", "--month", "2026-12"], 0), (["claims", "--month", "12"], 1)):
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(links.main([args[0], "--root", self.root, *args[1:]]), code, args)


if __name__ == "__main__":
    unittest.main()
