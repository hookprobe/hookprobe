# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The motion library: an entry must be whole, a tested one must be what somebody looked at, and an approved one must not change."""
import ast
import copy
import hashlib
import json
import os
import pathlib
import re
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import bench  # noqa: E402
import library  # noqa: E402
import lint  # noqa: E402
import records  # noqa: E402
import techniques as te  # noqa: E402

ROOT = lint.tk.repo_root()
RULES = json.loads(lint.read(ROOT, "brand/rules.json"))
PULL = "https://github.com/hookprobe/hookprobe/pull/1"
SCENES = '''import film_kit
SHARED = 1


def one(s):
    return SHARED


def two(s):
    return 2


EXAMPLES = {"one": one, "two": two}
'''


def without(rec, *keys):
    return {k: v for k, v in rec.items() if k not in keys}


class Library(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        self.write(te.KIT, "KIT = 1\n")
        self.write("tools/brand/film_examples.py", SCENES)
        self.write(f"{te.PICTURES}/one.jpg", "the picture")
        shutil.copytree(os.path.join(ROOT, "brand/records/references"), os.path.join(self.root, "brand/records/references"))
        shutil.copy(os.path.join(ROOT, "brand/motion.json"), os.path.join(self.root, "brand/motion.json"))
        self.idea = without({**te.load(ROOT)["attack"], "id": "one", "state": "proposed"}, *te.MORE["techniques"])       # ours as a sample, without what its own state has added
        ex = {"file": "tools/brand/film_examples.py", "name": "one", "seconds": 4}
        self.tested = {**self.idea, "state": "tested", "example": ex, "preview": {"file": f"{te.PICTURES}/one.jpg", "sha256": hashlib.sha256(b"the picture").hexdigest()},
                       "tested": {"day": "2026-12-29", "with": "Blender 5.3.0", "code": te.code(self.root, ex), "seen": "It moves"}}

    def write(self, rel, text):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)

    def held(self, *recs):
        for rec in recs:
            self.write(f"brand/records/techniques/{rec['id']}.json", json.dumps(rec))
        return [e for e in records.findings(self.root, RULES, lint.check_text) if "techniques" in e or "one" in e], te.findings(self.root)

    def approved(self, rec):
        return {**rec, "state": "approved", "approval": {"pullRequest": PULL, "seal": te.seal(rec)}}

    def test_what_is_right_passes(self):
        self.assertEqual(self.held(self.idea), ([], [f"{te.PICTURES}/one.jpg belongs to no entry"]))
        for rec in (self.tested, self.approved(self.tested), {**self.tested, "state": "deprecated", "reason": "It wore out"}):
            with self.subTest(rec["state"]):
                self.assertEqual(self.held(rec), ([], []))

    def test_an_entry_is_whole(self):
        for wrong, says in (({"purpose": ""}, "purpose is empty"), ({"checks": []}, "checks is empty"), ({"glow": 1}, "there is no field glow"), ({"category": "wow"}, "the category is one of"), ({"version": "1"}, "version is three numbers"),
                            ({"engines": ["Motion Canvas"]}, "is not an engine we have"), ({"movements": ["dot.explode"]}, "there is no movement dot.explode"), ({"references": ["nobody"]}, "there is no reference nobody"),
                            ({"state": "final"}, "the state is one of"), ({"purpose": "A seamless, revolutionary experience"}, "")):
            with self.subTest(says or "a banned word"):
                got = self.held({**self.idea, **wrong})[0]
                self.assertTrue(got and any(says in e for e in got), got)

    def test_each_state_has_what_it_asks_for(self):
        for lost in ("example", "preview", "tested"):
            self.assertIn(f"needs {lost}", " ".join(self.held(without(self.tested, lost))[0]))
        self.assertIn("needs approval", " ".join(self.held({**self.tested, "state": "approved"})[0]))
        self.assertIn("needs reason", " ".join(self.held({**self.tested, "state": "deprecated"})[0]))
        self.assertIn("the operator decides on that first", " ".join(self.held({**self.tested, "needs": ["Motion Canvas"]})[0]))
        self.assertIn("nobody can use", " ".join(self.held({**self.tested, "state": "deprecated", "reason": "Old", "supersededBy": "gone"})[0]))

    def test_an_approved_entry_does_not_change_its_meaning(self):
        yes = self.approved(self.tested)
        for field, value in (("purpose", "It says something else"), ("behaves", "It bounces"), ("brand", "Any colour"), ("preview", {**yes["preview"], "sha256": "0" * 64})):
            with self.subTest(field):
                self.assertIn("it is not what was approved", " ".join(self.held({**yes, field: value})[0]))
        self.assertEqual(self.held({**yes, "also": ["another word to find it by"]})[0], [])
        self.assertIn("approval names the pull request", " ".join(self.held({**yes, "approval": {"pullRequest": "the agent says yes", "seal": te.seal(yes)}})[0]))

    def test_what_was_looked_at_is_what_is_there(self):
        self.held(self.tested)
        self.write("tools/brand/film_examples.py", SCENES.replace("return 2", "return 3"))              # somebody else's example
        self.assertEqual(te.findings(self.root), [])
        for rel, text in (("tools/brand/film_examples.py", SCENES.replace("return SHARED", "return 9")), ("tools/brand/film_examples.py", SCENES.replace("SHARED = 1", "SHARED = 2")), (te.KIT, "KIT = 2\n")):
            with self.subTest(text[-30:]):
                self.setUp()
                self.held(self.tested)
                self.write(rel, text)
                self.assertIn("is not what was tested", " ".join(te.findings(self.root)))
        self.setUp()
        self.held(self.tested)
        self.write(f"{te.PICTURES}/one.jpg", "another picture")
        self.write(f"{te.PICTURES}/lost.jpg", "nobody's")
        self.assertEqual(len(te.findings(self.root)), 2)

    def test_a_scene_names_an_entry_that_is_there(self):
        self.held(self.tested)
        film = {"id": "f", "scenes": [{"id": "s", "techniques": ["one"]}]}
        self.write("brand/films/f/film.json", json.dumps(film))
        self.assertEqual(te.findings(self.root), [])
        film["scenes"][0]["techniques"] = ["two"]
        self.write("brand/films/f/film.json", json.dumps(film))
        self.assertIn("names the technique two, which is missing", te.findings(self.root)[0])

    def test_a_reference_can_be_opened(self):
        name, rec = next(iter(te.load(ROOT, "references").items()))
        path = f"brand/records/references/{name}.json"
        for wrong, says in (({"link": "http://example.com"}, "https"), ({"checked": "yesterday"}, "checked is the day"), ({"state": "loved"}, "the state is one of"), ({"state": "dropped"}, "needs reason")):
            with self.subTest(says):
                self.write(path, json.dumps({**rec, **wrong}))
                self.assertIn(says, " ".join(records.findings(self.root, RULES, lint.check_text)))


class OurOwn(unittest.TestCase):
    """The library as it is today."""

    def test_an_approved_movement_does_not_change_its_meaning(self):
        motion = json.loads(pathlib.Path(ROOT, "brand/motion.json").read_text(encoding="utf-8"))
        wrong = lambda change: (m := json.loads(json.dumps(motion)), change(m), te.movement_findings(m, records.PULL))[2]
        first, nine = motion["primitives"][0], len(motion["primitives"])
        self.assertEqual((nine, {p["state"] for p in motion["primitives"]}, wrong(lambda m: None)), (9, {"approved"}, []))
        for field in ("name", "says", "does", "timing", "still"):
            with self.subTest(field):
                self.assertIn(f"{first['id']}: it is not what was approved", " ".join(wrong(lambda m: m["primitives"][0].update({field: "Something else"}))))
        self.assertEqual(len(wrong(lambda m: m["words"].update(step=400))), nine)                                  # the times are part of every yes
        self.assertEqual(len(wrong(lambda m: next(x for x in m["timing"] if x["id"] == "cinematic").update(ms=2000))), nine)
        self.assertEqual(wrong(lambda m: m["primitives"][0].update(films=[], web=False)), [])                       # where it is used is not its meaning
        self.assertEqual(wrong(lambda m: m["primitives"][0].update(says="Something new", state="proposed")), [])
        self.assertIn("approval names the pull request", " ".join(wrong(lambda m: m["primitives"][0].pop("approval"))))
        self.assertIn("is proposed, approved or deprecated", " ".join(wrong(lambda m: m["primitives"][0].update(state="done"))))

    def test_nobody_but_the_operator_approves(self):
        self.assertEqual([k for k, r in te.load(ROOT).items() if r["state"] == "approved" and not r.get("approval")], [])

    def test_every_example_has_an_entry(self):
        listed = set(re.findall(r'"([a-z-]+)": [a-z_]+[,}]', lint.read(ROOT, "tools/brand/film_examples.py").split("EXAMPLES = ")[1]))
        self.assertEqual(listed, {r["example"]["name"] for r in te.load(ROOT).values() if r.get("example")})
        self.assertGreaterEqual(len(listed), 12)

    def test_a_film_calls_an_attack_what_the_detector_calls_one(self):
        """The films show a hundred doors because the product counts to a hundred. When the product changes its number, the films are wrong, and this says so."""
        sure = int(re.search(r"SCAN_PORTS_CONFIRM: u64 = (\d+);", lint.read(ROOT, "os/kernel/kernel/src/ratelimit.rs"))[1])
        tried = {}
        for _, who, port in json.loads(lint.read(ROOT, "brand/films/data/connections.json"))["records"]:
            tried.setdefault(who, set()).add(port)
        self.assertEqual([who for who, ports in tried.items() if len(ports) >= sure], ["203.0.113.7"])
        self.assertLess(sorted(len(p) for p in tried.values())[-2], 10)      # and nobody else comes near it
        code = lint.read(ROOT, "tools/brand/film_examples.py")
        self.assertIn(f"n, whole, off = {sure}, ", code)
        self.assertIn(f"len(tried[who]) == {sure}:", code)
        self.assertIn(f"used[full] < {sure}:", code)

    def test_sound_is_only_tested_when_somebody_heard_it(self):
        self.assertEqual({r["state"] for r in te.load(ROOT).values() if r["category"] == "sound"}, {"proposed"})

    def test_the_kit_gives_the_device_every_name_it_uses(self):
        """film_kit.py reads the one model of the device out of film_journey.py. A new name there would stop our examples, and only Blender would say so."""
        kit = ast.parse(lint.read(ROOT, "tools/brand/film_kit.py"))
        given = next({k.value for k in n.value.keys} for n in ast.walk(kit) if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "space")
        source = te.device_source(lint.read(ROOT, "tools/brand/film_journey.py"), given)
        self.assertEqual(te.needs(source) - given, set())

    def test_a_name_that_nobody_gives_is_an_error_at_once(self):
        text = "WIDE = 4 * MANY\nMANY = 8\nA, B = 1, 2\n# ── the device: measured\nx = WIDE\n# ── the dots\n# ── the device ──\ny = add(x)\n# ── the end\n"
        self.assertEqual(te.device_source(text, {"add"}).splitlines()[:2], ["MANY = 8", "WIDE = 4 * MANY"])
        with self.assertRaisesRegex(ValueError, "nobody gives it: add"):
            te.device_source(text, set())
        with self.assertRaisesRegex(ValueError, "nobody gives it: B"):
            te.device_source(text.replace("y = ", "y = B + "), {"add"})
        with self.assertRaisesRegex(ValueError, "no device"):
            te.device_source("", set())

    def test_the_skills_name_what_exists(self):
        folder, names = os.path.join(ROOT, ".claude/skills"), set(te.load(ROOT))
        for skill in sorted(os.listdir(folder)):
            text = lint.read(ROOT, f".claude/skills/{skill}/SKILL.md")
            self.assertIn(f"name: {skill}\n", text)
            for word in re.findall(r"(?:tools|brand|os)/[\w./-]+\.\w+", text):
                if "ID" not in word and "NAME" not in word:
                    self.assertTrue(os.path.exists(os.path.join(ROOT, word)), f"{skill}: {word}")
            for word in re.findall(r"`([a-z]+(?:-[a-z]+)+)`", text):
                self.assertTrue(word in names or os.path.isdir(os.path.join(folder, word)), f"{skill}: {word}")


class Tools(unittest.TestCase):
    def test_find_understands_a_question(self):
        recs = te.load(ROOT)
        for asked, first in (("show the hardware", "hardware-reveal"), ("an attack happens", "attack"), ("the logo at the end", "logo-resolution")):
            with self.subTest(asked):
                self.assertEqual(library.rank(asked.split(), recs)[0], first)
        self.assertIn("evidence-graph", library.rank("who is connected to whom".split(), recs)[:3])
        self.assertEqual(library.rank(["zebra"], recs), [])

    def test_cuts_and_pauses(self):
        calm = [0.01] * 30
        self.assertEqual(library.shots(calm + [0.5] + calm, 30), [30])
        self.assertEqual(library.shots(calm + [0.02] + calm, 30), [])
        (begin, end), = library.pauses(calm + [0.0] * 30 + calm, 30)
        self.assertTrue(abs(begin - 1) < 0.05 and abs(end - 2) < 0.05, (begin, end))
        self.assertEqual(library.pauses(calm * 3, 30), [])

    def test_a_film_that_repeats_another(self):
        film = lambda n, *t: {"id": n, "scenes": [{"techniques": [x]} for x in t]}
        mine, twin, other = film("a", "x", "y", "z"), film("b", "x", "y", "z"), film("c", "q")
        got = {name: (share, row) for name, share, row in library.compare(mine, [mine, twin, other])}
        self.assertEqual(got["b"], (1.0, ["x", "y", "z"]))
        self.assertEqual(got.get("c", (0,))[0], 0)

    def test_a_picture_from_a_model_needs_a_yes(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "sky.png")
            with open(path, "wb") as fh:
                fh.write(b"a sky")

            def say(d):
                with open(path + ".json", "w", encoding="utf-8") as fh:
                    json.dump(d, fh)
            self.assertTrue(bench.plate_findings(path))                                             # nobody says where it comes from
            whole = {"model": "Some model 1", "licence": "Apache-2.0", "words": "dark air", "day": "2026-12-29", "cost": "0", "approval": PULL, "sha256": hashlib.sha256(b"a sky").hexdigest()}
            for right in (whole, {"made": "code", "by": "bench.py"}):
                say(right)
                self.assertEqual(bench.plate_findings(path), [])
            for lost in ("model", "licence", "words", "day", "cost", "approval", "sha256"):
                say(without(copy.deepcopy(whole), lost))
                self.assertEqual(len(bench.plate_findings(path)), 1, lost)


if __name__ == "__main__":
    unittest.main()
