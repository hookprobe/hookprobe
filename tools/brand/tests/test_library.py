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
import film_craft  # noqa: E402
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
        named = [r["example"] for r in te.load(ROOT).values() if r.get("example")]
        listed = set()
        for file in {e["file"] for e in named} | {"tools/brand/film_examples.py"}:           # an example may stand in a file of its own, such as film_light.py
            listed |= set(re.findall(r'"([a-z-]+)": [a-z_]+[,}]', lint.read(ROOT, file).split("EXAMPLES = ")[1].split("\n\n")[0]))
        self.assertEqual(listed, {e["name"] for e in named})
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

    def test_the_curves_of_craft_arrive_and_never_go_past(self):
        n = film_craft.craft(ROOT)
        self.assertEqual(set(n), {"settle", "camera", "stagger", "push", "air", "margin", "hold", "phone", "step", "cut"})
        for name in ("settle", "camera"):
            f = film_craft.curve(name, ROOT)
            way = [f(i / 200) for i in range(-20, 221)]
            self.assertEqual((way[0], f(0), f(1), way[-1]), (0.0, 0.0, 1.0, 1.0), name)
            self.assertTrue(all(b >= a - 1e-9 for a, b in zip(way, way[1:])), name)     # it never comes back
            self.assertLessEqual(max(way), 1.0, name)                                  # and nothing of ours overshoots
        self.assertGreater(film_craft.settle(0.1, 0, 0.5), 0.6)                         # fast at first: a fifth of the time, most of the way
        self.assertAlmostEqual(film_craft.glide(1.5, 1, 2), 0.5, places=6)              # the camera's curve is the same from both ends
        self.assertLess(film_craft.glide(1.1, 1, 2), 0.05)
        self.assertAlmostEqual(film_craft.bezier(0, 0, 1, 1)(0.3), 0.3, places=6)
        with self.assertRaises(ValueError):
            film_craft.bezier(1.2, 0, 0.3, 1)

    def test_things_of_a_group_begin_one_after_another(self):
        low, high = (ms / 1000 for ms in film_craft.craft(ROOT)["stagger"])
        self.assertEqual(film_craft.stagger(0), 0)
        self.assertTrue(low <= film_craft.stagger(1) <= high)
        for fps in (24, 25, 30, 60):
            step = film_craft.stagger(1, fps)
            self.assertAlmostEqual(step * fps, round(step * fps))                       # whole pictures
            self.assertGreaterEqual(step * fps, 1)                                      # and never in the same picture
        self.assertAlmostEqual(film_craft.stagger(3, 30), 0.1)

    def test_a_film_is_asked_before_a_person_sees_it(self):
        n = film_craft.craft(ROOT)
        word = lambda text, a, b, box, phone=14: {"text": text, "from": a, "to": b, "box": box, "phone": phone}
        good = {"words": [word("Sample data", 0, 3, [0.12, 0.8, 0.4, 0.88]), word("100 different ports", 1, 3.2, [0.6, 0.12, 0.88, 0.2])], "overlaps": [],
                "camera": {"peak": 0.5, "step": 0.06, "at": 2.0, "end": 0.0, "rests": [[4.0, 4.6]]}, "air": [0.9, 0.5, 0.31, 0.6]}
        self.assertEqual([r[0] for r in film_craft.judge(good, n) if r[3] is not True], [])
        failing = lambda change: [r[0] for r in film_craft.judge({**copy.deepcopy(good), **change}, n) if r[3] is False]
        self.assertEqual(failing({"words": [word("Too near", 0, 3, [0.05, 0.5, 0.3, 0.6])]}), ["Edge"])
        self.assertEqual(failing({"words": [word("Low", 0, 3, [0.2, 0.85, 0.5, 0.93])]}), ["Edge"])
        self.assertEqual(failing({"overlaps": [["Sample data", "100 different ports"]]}), ["Overlap"])
        self.assertEqual(failing({"words": [word("A flood?", 1.0, 2.4, [0.3, 0.4, 0.5, 0.5])]}), ["Time to read"])              # two words: a second and two thirds
        self.assertEqual(failing({"words": [word("Go", 1.0, 2.1, [0.3, 0.4, 0.5, 0.5])]}), ["Time to read"])                    # and never under 1.2 s
        self.assertEqual(failing({"words": [word("Small", 0, 3, [0.3, 0.4, 0.5, 0.5], 9)]}), ["Phone"])
        self.assertEqual(failing({"camera": {**good["camera"], "step": 0.52}}), ["Camera"])                                    # the jerk that macro-dive had
        self.assertEqual(failing({"camera": {**good["camera"], "end": 0.2}}), ["Last picture"])                                # it brakes when the film ends
        self.assertEqual(failing({"camera": {**good["camera"], "end": 0.8}}), [])                                              # a cut that still moves
        self.assertEqual(failing({"air": [0.9, 0.5, 0.24, 0.6]}), ["Room"])
        held = film_craft.judge({**good, "camera": {**good["camera"], "rests": [[2.0, 4.6]]}}, n)
        self.assertEqual([r[3] for r in held if r[0] == "Hold"], [None])                                                       # only a person sees whether the picture lives
        without = {"words": [word("One", 0, 3, [0.1, 0.1, 0.3, 0.2]), word("Two", 1, 4, [0.2, 0.15, 0.4, 0.25])]}             # no Blender measured it: the boxes decide
        self.assertEqual([r[0] for r in film_craft.judge(without, n) if r[3] is False], ["Overlap"])

    def test_the_review_reads_every_number_from_the_data(self):
        """A number that stands only in the code is a second source. The questions take theirs from motion.json."""
        code = lint.read(ROOT, "tools/brand/film_craft.py")
        judge = code.split("def judge")[1]
        for name in ("margin", "hold", "phone", "step", "cut", "push", "air"):
            self.assertIn(f'n["{name}"]', judge.replace("n['" + name + "']", f'n["{name}"]'), name)
        self.assertEqual(re.findall(r"cubic|0\.16|0\.65", code.split('"""', 2)[2].replace("cubic-bezier(x1, y1, x2, y2)", "")), [])
        self.assertIn("film_review.py", lint.read(ROOT, "tools/brand/library.py"))

    def test_a_light_is_data_and_every_lamp_has_a_job(self):
        """An example that names a `light` of brand/motion.json is drawn in it. The numbers stand in the data, each lamp says what it
        is for, none stands beside the camera, and the films that the operator approved do not know that this file exists."""
        light = json.loads(lint.read(ROOT, "brand/motion.json"))["light"]
        self.assertEqual(light["state"], "proposed")                                  # the operator saw one still of it. No film with it is approved
        self.assertNotIn("finish", json.loads(lint.read(ROOT, "brand/motion.json")))  # the look that the operator did not like is gone
        self.assertFalse(os.path.exists(os.path.join(ROOT, "tools/brand/film_real.py")))
        looks = {k: v for k, v in light.items() if isinstance(v, dict)}
        self.assertEqual(set(looks), {"night", "bench"})                              # every light is asked the same things
        for name, look in looks.items():
            self.assertEqual((look["size"], look["view"]), ([1920, 1080], "Standard"), name)      # the only view in which a colour of ours stays exact
            self.assertTrue(0 < look["white"] <= 0.02 and 16 <= look["samples"] <= 512 and 0 < look["noise"] < 0.2, name)
            self.assertTrue(look["lamps"], name)
            for lamp in look["lamps"]:
                self.assertTrue(lamp["job"].strip() and lamp["on"] in ("things", "ground"), (name, lamp["id"]))
                self.assertGreater(lamp["at"][2], lamp["to"][2], (name, lamp["id"]))  # it stands above what it lights
                if lamp.get("kind") != "spot":                                        # a large lamp stands behind what it lights: the camera looks along +y.
                    self.assertGreater(lamp["at"][1], lamp["to"][1], (name, lamp["id"]))      # Where a spot stands, the rule `side` reads from the scene of every film
            for part in ("horizon", "ground", "things", "lit"):
                self.assertTrue(look[part]["job"].strip(), (name, part))
        self.assertIn("lights nothing", looks["bench"]["card"]["job"])                # the card behind the camera is no lamp: only a mirror shows it
        self.assertNotIn("card", looks["night"])                                      # the field has no metal that faces the camera
        bench = {lamp["id"]: lamp for lamp in looks["bench"]["lamps"]}
        self.assertEqual(list(bench), ["behind", "side", "left"])                     # the operator chose this picture on 2027-01-01: one lamp left dark outlines without form
        self.assertEqual([k for k, lamp in bench.items() if lamp.get("kind") == "spot"], ["side", "left"])
        self.assertFalse([lamp["id"] for lamp in looks["night"]["lamps"] if lamp.get("kind") or lamp.get("off")])      # the field has its two lamps, no spot and no flag
        for name in looks:                                                            # light on a thing is white or nearly, on the device and on the dots: light that
            for lamp in looks[name]["lamps"]:                                         # went towards our ground gave the whole picture one tint. A pool of light on
                self.assertLessEqual(lamp["cool"], 0.3 if lamp["on"] == "things" else 1.0, (name, lamp["id"]))      # the ground may have the ground's colour
        self.assertGreater(bench["side"]["watts"], bench["left"]["watts"])            # one lamp leads, and the other shows the setting
        self.assertLess(set(bench["side"]["off"]), set(bench["left"]["off"]))         # a flag keeps both off the housings behind the lid, and the second off the lid too
        self.assertEqual(looks["bench"]["card"]["colour"], "grey")                    # metal mirrors our grey: a navy card made it blue
        self.assertEqual({r["id"] for r in light["rules"]}, {"behind", "dark", "warm", "mirror", "depth", "answer", "job"})
        code, lib = lint.read(ROOT, "tools/brand/film_light.py"), lint.read(ROOT, "tools/brand/library.py")
        made = code.split("class Night(Stage):")[1].split("\ndef one_light")[0]
        self.assertEqual(re.findall(r"(?:energy|size|spread|samples|adaptive_threshold|sample_clamp_indirect) = \d", made), [])      # no number of the light is written into the code
        self.assertIn("visible_glossy = False", made)                                 # a mirror image is never brighter than the thing
        self.assertIn("light_linking.receiver_collection", made)                      # the ground mirrors: the lamp behind lights the things only
        self.assertIn('lamp.get("off")', made)                                        # what a lamp does not light is data, like its strength
        self.assertIn('{"ground": s.GROUND, "grey": s.GREY}', lint.read(ROOT, "tools/brand/film_board.py"))      # the card has one of our colours, and none of its own
        self.assertIn('o.data.type in ("AREA", "SPOT")', lint.read(ROOT, "tools/brand/film_look.py"))            # the rule `side` asks a spot where it stands, like a large lamp
        self.assertIn('d.use = d.type != "CPU"', made)                                # others share the computer
        self.assertIn('print("SCENE done"', code)                                     # film.py takes any other last word for a break, and draws the last picture for ever
        for kept in ("film_kit.py", "film_examples.py", "film_journey.py", "techniques.py"):
            for new in ("film_light", "film_board", "film_look"):
                self.assertNotIn(new, lint.read(ROOT, "tools/brand/" + kept), (kept, new))      # an approved example is drawn as before, and its fingerprint is as before
        self.assertIn('job.get("light")', lib)
        for name, look in (("one-light-at-night", "night"), ("device-at-night", "bench")):
            entry = te.load(ROOT)[name]
            self.assertEqual((entry["example"]["light"], entry["example"]["file"]), (look, "tools/brand/film_light.py"))
            self.assertIsNotNone(te.code(ROOT, entry["example"]))                     # its code has a fingerprint, like every other example
        device = code.split("\ndef device_at_night")[1].split("\nEXAMPLES")[0]
        self.assertEqual(re.findall(r"(?:energy|watts|size|spread)\W{1,4}= ?\d", device), [])      # the device film writes no number of its light either
        self.assertIn("Illustration", device)                                         # the amber dot is our sign, and no lamp of the device
        self.assertIn("Illustration", te.load(ROOT)["device-at-night"]["brand"])

    def test_a_film_can_be_cut_from_one_light_into_another(self):
        """An example may name a second light as `then`. Both lights draw a picture in the same way, the film writes no number of either,
        every thing is shown on its own side of the cut only, the near view of the device is the one that the others come to, the
        device stands before the tall far wall of the data, and the lens of the near view closes after the cut and never at it."""
        light = json.loads(lint.read(ROOT, "brand/motion.json"))["light"]
        entry = te.load(ROOT)["map-to-table"]
        ex = entry["example"]
        self.assertEqual((ex["light"], ex["then"], ex["file"]), ("night", "bench", "tools/brand/film_light.py"))
        self.assertIsNotNone(te.code(ROOT, ex))
        self.assertEqual(library.lights(ROOT, ex), (light["night"], light["bench"]))
        self.assertEqual(library.lights(ROOT, te.load(ROOT)["device-at-night"]["example"]), (light["bench"], None))
        for k in library.DRAWN:
            self.assertEqual(light["night"][k], light["bench"][k], k)
        with tempfile.TemporaryDirectory() as tmp:       # a second light that draws with other numbers is refused before anything is drawn
            os.makedirs(os.path.join(tmp, "brand"))
            other = copy.deepcopy(light)
            other["bench"]["samples"] += 1
            with open(os.path.join(tmp, "brand", "motion.json"), "w", encoding="utf-8") as fh:
                json.dump({"light": other}, fh)
            with self.assertRaises(SystemExit) as stop:
                library.lights(tmp, ex)
            self.assertIn("samples", str(stop.exception))
        self.assertEqual(set(entry["movements"]), {"node.activate", "scene.transition"})      # two approved movements, and no new meaning
        self.assertIn("Illustration", entry["brand"])
        film = lint.read(ROOT, "tools/brand/film_light.py").split("\ndef map_to_table")[1].split("\nEXAMPLES")[0]
        self.assertEqual(re.findall(r"(?:energy|watts|size|spread)\W{1,4}= ?\d", film), [])      # no number of a light is written into the film
        self.assertIn("Illustration", film)
        self.assertIn('s.job["then"]', film)
        self.assertIn("s.shown(o, (lambda t: t < match) if o in first else (lambda t: t >= match))", film)      # one stage at a time
        wall = light["bench"]["horizon"]
        self.assertGreater(wall["tall"], wall["height"])                              # from far away the table mirrors nothing of the low wall
        self.assertNotIn("tall", light["night"]["horizon"])                           # the field needs no second wall
        self.assertIn('s.L = {**bench, "horizon": {**bench["horizon"], "height": bench["horizon"]["tall"]}}', film)      # the height comes from the data, and the film writes none
        self.assertEqual(film.count("s.horizon()"), 1)                                # both views of the device look down at the table: one wall, the tall one
        self.assertNotIn('"tall"', lint.read(ROOT, "tools/brand/film_light.py").split("\ndef map_to_table")[0])      # the stage and the two older films are drawn as before
        self.assertIn("given = stands(shots[2], 0, middle[1])", film)                 # the field comes to the tested view of the device
        self.assertEqual(film.count("meet(shots["), 3)                                # and the three other views are turned to it
        self.assertIn("s.L, s.lamps = field,", film)                                  # the stage has its own light again before the camera is set
        self.assertIn('wide, closed, closes = shots[2]["f"], 64 * stop, (match + 0.3, match + 1.7)', film)      # the match cut finds the lens as open as the tested view has it
        self.assertIn('if match <= t < far else s.at(t)[3]["f"]', film)               # and it closes in the near shot of the device only
        self.assertEqual(lint.read(ROOT, "tools/brand/film_light.py").split("\ndef map_to_table")[0].count("aperture_fstop"), 1)      # the stage sets the lens of a shot once, as before

    def test_the_device_of_a_film_in_a_light_is_the_real_board(self):
        """The films that have to look real show the carrier board as its maker drew it. Its numbers stand once, the films name the board
        inside themselves, so a film without a device keeps its tested code, and the board brings no colour, letter or mark of its own."""
        code, made = lint.read(ROOT, "tools/brand/film_light.py"), lint.read(ROOT, "tools/brand/film_board.py")
        head, field = code.split("\ndef one_light(")[0], code.split("\ndef one_light(")[1].split("\ndef device_at_night")[0]
        self.assertNotIn("film_board", head + field)                                  # the stage and the film of the field do not know the board
        for film in (code.split("\ndef device_at_night")[1].split("\ndef map_to_table")[0], code.split("\ndef map_to_table")[1].split("\nEXAMPLES")[0]):
            self.assertIn("    import film_board as board", film)
            self.assertEqual((film.count("board.real(s)"), film.count("board.mirror(s, "), film.count("s.device()")), (1, 1, 0))
            self.assertRegex(film, r"\n    s\.subject(, s\.peak)? = ")                 # it says what it watches: the rules of the look ask
        self.assertIn('DRAWING = {"board": (68.0, 55.0), "network ports": (21.55, 32.3, 13.5), "USB ports": (17.6, 15.1, 15.6), "pins": (5.2, 51.5)', made)
        self.assertIn("space = s.device()", made)                                     # one module, the one of the first films, and not a second
        self.assertEqual(re.findall(r"#[0-9a-fA-F]{6}\b|diffuse_color|Base Color|text_add|FONT", made), [])      # our colours from the device, no letter, no mark
        self.assertIn("o.visible_shadow = o.visible_diffuse = False", made.split("\ndef mirror")[1].split("\ndef built")[0])      # the card lights nothing
        self.assertNotIn("film_board", lint.read(ROOT, "tools/brand/techniques.py"))  # like the device before it, the board is not in a film's fingerprint

    def test_the_real_board_has_the_shapes_that_its_photos_show(self):
        """The drawing gives the measures, the maker's photos the shapes. What is read off a photo by eye stands once and says so, the
        outer measures stay those of the drawing, no two faces lie in one place, the same board is built every time, and what no photo
        shows is not made up. The device of the approved films is not touched."""
        made = lint.read(ROOT, "tools/brand/film_board.py")
        words, build, measured = made.split('"""')[1], made.split("\ndef real(s):")[1].split("\ndef mirror")[0], made.split("\ndef built")[1]
        self.assertIn("No number of `SEEN` is the maker's", words)                    # nobody takes an estimate for a measure
        self.assertIn("the back of the\nnetwork housing is plain metal", words)       # no photo shows it
        self.assertIn("is left out, because its place is not sure", words)
        seen = made.split("\nSEEN = {")[1].split("\nSIDES")[0]
        self.assertEqual(re.findall(r'"([a-z]+)":', seen), ["lid", "can", "fold", "spring", "tongue", "window", "collar", "parts"])
        self.assertIn('for name, shape in (("processor", "lid"), ("radio", "can")):\n        stepped(bpy.data.objects[name], *SEEN[shape])', build)
        self.assertIn("Its outer measures and its\n    height stay", made.split("\ndef stepped")[1].split("\ndef mixed")[0])      # every camera, lamp and dot finds the lid where it was
        self.assertIn('sheet = block("network ports, sheet", xa, xb, ya, yb, under, high, tin, 0, without=(0, 4))', build)       # one folded sheet, open below and to the outside
        self.assertIn("metal.thickness, metal.offset = t, -1.0", build)               # the sheet grows inwards: the drawing gives the outside
        for inside in ('block("network ports, wall", (xa + xb) / 2 - t / 2, (xa + xb) / 2 + t / 2, ya + 0.4, yb, under, high - 0.4,',
                       'block("network ports, floor", xa + t, xb - t, ya + t, yb, under,', 'block("network ports, inside", xa + t, xb - t, ya + t,'):
            self.assertIn(inside, build)                                              # what stands in the housing stands inside the sheet, and not in its faces
        for gone in ('"network ports, rear"', '"network ports, top"', '"network ports, slot"', '"pins, foot"', "latch"):
            self.assertNotIn(gone, made)
        self.assertEqual((build.count('"network ports, cut-out"'), build.count('bpy.data.meshes.new("network ports, spring")'), build.count("rise * math.sin(")), (1, 1, 1))      # a spring bows up out of its cut-out
        self.assertEqual((build.count('"USB ports, slit"'), build.count('"USB ports, tongue above"'), build.count('"USB ports, window"')), (1, 1, 1))
        self.assertIn("gap / 2 * (k > 0)", build)                                     # the gap lies between two collars: the row is as long as the drawing says
        self.assertIn("gap / 2 * (k < 19)", build)
        self.assertIn('size(("network ports, sheet",))', measured)                    # the review measures what is built now
        self.assertIn('size(("pins, collars",))[:2]', measured)
        mix = made.split("\ndef mixed")[1].split("\ndef real")[0]
        self.assertIn("np.random.default_rng(seed)", mix)                             # the same small parts in every drawing
        self.assertEqual(re.findall(r"random\.(?!default_rng)\w+\(|time\.|urandom", made), [])
        self.assertIn("            b.free()\n            mixed(o, chip)", build)      # after the feet of the old ports are gone: every part is a body and two ends
        for kept in ("film_journey.py", "film_kit.py"):
            self.assertEqual(re.findall(r"stepped|SEEN|collar", lint.read(ROOT, "tools/brand/" + kept)), [], kept)      # the device of the approved films is as it was

    def test_a_film_in_a_light_is_asked_for_its_look(self):
        """Thirteen rules say what makes a picture look real, each with its numbers in the data. The review asks a film in a light, a film
        that meets them passes, each rule finds its own fault, what only a person can say stays open, and such a film is not recorded while
        a rule is broken."""
        block = json.loads(lint.read(ROOT, "brand/motion.json"))["look"]
        ids = [r["id"] for r in block["rules"]]
        self.assertEqual(ids, ["subject", "dark", "warm", "top", "side", "jobs", "depth", "size", "surface", "rest", "finish", "pace", "sound"])
        for r in block["rules"]:
            self.assertTrue(r["name"].strip() and r["check"].strip(), r["id"])
            self.assertNotIn("{", film_craft.asked(r), r["id"])                       # every number of a rule is said in its sentence
        self.assertEqual(film_craft.look(ROOT), block)
        self.assertEqual(next(r for r in block["rules"] if r["id"] == "finish")["value"], ["corners", "grain", "glow"])      # two steps in their order, and what is never there
        self.assertEqual(next(r for r in block["rules"] if r["id"] == "top")["value"][3], 5)        # the brightest point is a block of points: grain is no light
        self.assertIn('n["top"][3]', lint.read(ROOT, "tools/brand/film_look.py"))
        skins, finishing = block["surfaces"]["skins"], block["finishing"]             # the picture that the operator chose, as numbers: every one has a job
        self.assertTrue(block["surfaces"]["job"].strip() and finishing["job"].strip())
        self.assertEqual(set(finishing) - {"job"}, {"corners", "grain"})              # nothing here adds light
        for name, skin in {**skins, **{k: v for k, v in finishing.items() if k != "job"}}.items():
            self.assertTrue(skin.get("is", skin.get("job", "")).strip(), name)
        for name, skin in skins.items():
            self.assertGreater(skin["smudge"], 0, name)                               # no surface has one even shine
            self.assertFalse(skin.get("lines") and skin.get("grain"), name)           # a sheet has lines, a moulded part a grain
        self.assertEqual({k for k, skin in skins.items() if skin.get("wave")}, {"lid", "metal", "tin"})      # metal bends what it mirrors a little; a moulded part mirrors nothing
        self.assertLess(skins["lid"]["wave"], skins["metal"]["wave"])                 # the lid is a thick plate, a housing is thin sheet
        self.assertLessEqual(finishing["corners"]["less"], 0.2)
        self.assertLessEqual(finishing["grain"]["swing"], 0.1)
        light, board = lint.read(ROOT, "tools/brand/film_light.py"), lint.read(ROOT, "tools/brand/film_board.py")
        stage = light.split("\nclass Night")[1].split("\ndef one_light")[0]
        self.assertIn("self.finish()", stage.split("def cool")[0])                    # every film in a light is finished, and the review can read it
        self.assertIn('craft.look()["finishing"]', stage)
        self.assertIn('craft.look()["surfaces"]', stage)
        self.assertIn('skin.get("wave")', stage)
        self.assertNotIn("Glare", light)                                              # nothing of ours has a halo
        self.assertEqual(sorted(set(re.findall(r'step\("([a-z ]+)"', stage))), ["corners", "grain", "grain of the dark"])
        self.assertIn("m.materials.append(tin)", board.split('bpy.data.meshes.new("pins")')[1])      # the pins in tin: a row of gold is warm, and a film has one warm thing
        self.assertIn("s.worn(m, m.name)", board)
        for name in ("lid", "metal", "tin", "gold", "chip", "solder mask", "part", "inside of the port", "copper under the mask", "a dot"):
            self.assertIn(name, skins)                                                # every surface of the board and of the field has its numbers
        judge = lint.read(ROOT, "tools/brand/film_craft.py").split("\ndef looks")[1]
        self.assertEqual(re.findall(r"[<>]=? ?\d*\.\d+|[<>]=? ?\d{2,}\b", judge), [])      # no number of a rule is written into the judging
        shot = lambda a, b, lens=85.0: {"from": a, "to": b, "lens": lens, "fills": 0.5, "side": 170.0}
        pic = lambda k, n: {"picture": n, "shot": k, "away": 0.03, "dark": 0.08, "warm": 0.03, "third": 0.0, "top": 250, "burnt": 0.001, "front": 0.05, "back": 0.3, "sharp": 0.2,
                            "edges": [3.0, 1.0], "lights": [20.0, 60.0]}
        good = {"fps": 30, "lamps": {"without a job": [], "sky": 0.012}, "shots": [shot(0.0, 4.0), shot(4.0, 6.0)], "peak": 4.0,
                "sizes": {"board": {"drawn": [68.0, 55.0], "built": [68.1, 55.1]}},
                "surfaces": [{"surface": "metal", "fills": 0.4, "changes": True, "edge": 30.0}, {"surface": "lit", "fills": 0.01, "changes": False, "edge": 90.0}],
                "finish": ["denoise", "corners", "grain", "grain of the dark"], "rests": [{"from": 5.0, "to": 6.0, "lives": True}, {"from": 1.0, "to": 1.2, "lives": False}],
                "sound": {"events": ["lit"], "cues": [{"play": "node", "on": "lit"}], "peak": -3.0}, "pictures": [pic(0, 1), pic(0, 120), pic(1, 121), pic(1, 180)]}
        rows = film_craft.looks(good, block)
        self.assertEqual([r[0] for r in rows], [r["name"] for r in block["rules"]])
        self.assertEqual([r[3] for r in rows], [True] * 12 + [None])                  # whether it sounds right, only a person can say
        self.assertEqual(library.unmet(ROOT, {"look": good}), [])
        self.assertEqual(library.unmet(ROOT, {"words": []}), [])                      # a film that is not drawn in a light is not asked

        def broken(**change):
            f = copy.deepcopy(good)
            for k, v in change.items():
                if k == "pictures":
                    f[k][-1].update(v)
                elif isinstance(v, dict):
                    f[k].update(v)
                else:
                    f[k] = v
            return [i for i, r in zip(ids, film_craft.looks(f, block)) if r[3] is False]
        for fault, rule in (({"pictures": {"away": 0.09}}, "subject"), ({"pictures": {"dark": 0.2}}, "dark"), ({"pictures": {"warm": 0.06}}, "warm"), ({"pictures": {"third": 0.002}}, "warm"),
                            ({"pictures": {"burnt": 0.01}}, "top"), ({"pictures": {"lights": [70.0, 60.0]}}, "depth"), ({"pictures": {"edges": [1.0, 2.0]}}, "depth"),
                            ({"shots": [shot(0.0, 4.0), {**shot(4.0, 6.0), "side": 80.0}]}, "side"), ({"lamps": {"sky": 0.5}}, "jobs"), ({"lamps": {"without a job": ["key"]}}, "jobs"),
                            ({"sizes": {"board": {"drawn": [68.0, 55.0], "built": [70.0, 55.0]}}}, "size"), ({"shots": [shot(0.0, 4.0), shot(4.0, 6.0, 35.0)]}, "size"),
                            ({"surfaces": [{"surface": "metal", "fills": 0.4, "changes": False, "edge": 30.0}]}, "surface"), ({"surfaces": [{"surface": "metal", "fills": 0.4, "changes": True, "edge": 90.0}]}, "surface"),
                            ({"rests": [{"from": 5.0, "to": 6.0, "lives": False}]}, "rest"), ({"finish": []}, "finish"), ({"finish": ["grain", "corners"]}, "finish"), ({"finish": ["glow", "corners", "grain"]}, "finish"),
                            ({"shots": [shot(0.0, 3.0), shot(3.0, 6.0)]}, "pace"), ({"peak": 1.0}, "pace"), ({"sound": {"cues": []}}, "sound"), ({"sound": {"peak": -0.2}}, "sound"),
                            ({"sound": {"cues": [{"play": "node", "on": "lit"}, {"play": "node", "on": "lit"}]}}, "sound")):
            self.assertEqual(broken(**fault), [rule], fault)
        dull = copy.deepcopy(good)
        for p in dull["pictures"][2:]:
            p["top"] = 230                                                            # a whole shot without a bright point. One soft picture in a shot is no fault
        self.assertEqual([i for i, r in zip(ids, film_craft.looks(dull, block)) if r[3] is False], ["top"])
        self.assertEqual(broken(pictures={"top": 230}), [])
        flat = copy.deepcopy(good)
        for p in flat["pictures"]:
            p["front"] = 0.0
        self.assertEqual([i for i, r in zip(ids, film_craft.looks(flat, block)) if r[3] is False], ["depth"])      # nothing soft in front, in no shot
        later = {k: v for k, v in good.items() if k != "pictures"}
        self.assertEqual([r[3] for r in film_craft.looks(later, block)][:4], [None] * 4)      # what only a picture says waits until the film is drawn
        self.assertEqual(len(library.unmet(ROOT, {"look": {**good, "finish": []}})), 1)
        lib, review = lint.read(ROOT, "tools/brand/library.py"), lint.read(ROOT, "tools/brand/film_review.py")
        record = lib.split("\ndef record")[1].split("\ndef write")[0]
        self.assertIn('if ex.get("light"):', record)
        self.assertIn("broken = unmet(root, made[\"facts\"])", record)               # a film that breaks a rule of the look is not recorded as tested
        self.assertLess(record.index("unmet(root"), record.index('r["state"] = "tested"'))
        self.assertIn('if job.get("light"):', review)                                 # only a film in a light is asked: the approved examples are asked as before
        self.assertIn("measure(blend, {**job, \"save\": None}, work, pictures=job[\"out\"])", lib)      # the pictures are measured while they are there
        ex = te.load(ROOT)["map-to-table"]["example"]
        read = library.read(ROOT, ex, [{"from": 0}, {"from": 2.6}, {"from": 4.8}, {"from": 7.0}])
        self.assertEqual((read[0], read[-1], len(read)), (1, 300, 36))                # every tenth picture, and the first and the last one of each shot
        for cut in (78, 79, 144, 145, 210, 211):
            self.assertIn(cut, read)
        with tempfile.TemporaryDirectory() as tmp:       # the loudest moment of a finished sound, as film_tape.py writes it
            import wave
            with wave.open(os.path.join(tmp, "s.wav"), "wb") as w:
                w.setnchannels(2), w.setsampwidth(2), w.setframerate(48000)
                w.writeframes(b"".join(int(v).to_bytes(2, "little", signed=True) for v in (0, 0, 16384, -100, -8192, 50)))
            self.assertEqual(library.loud(os.path.join(tmp, "s.wav")), -6.02)
        films = te.load(ROOT)                                                         # none of the three meets every rule that a program can ask, and each says so:
        self.assertEqual({n: (films[n]["state"], "tested" in films[n], "preview" in films[n]) for n in ("one-light-at-night", "device-at-night", "map-to-table")},      # one opens in the dark, and the
                         {n: ("proposed", False, False) for n in ("one-light-at-night", "device-at-night", "map-to-table")})                                            # two of the device break two rules
        for name in ("one-light-at-night", "device-at-night", "map-to-table"):        # in the white light that the operator chose on 2027-01-01
            self.assertIn("It is proposed and not tested", films[name]["checks"][-1], name)
        for name in ("device-at-night", "map-to-table"):
            self.assertIn("`subject`", films[name]["checks"][-1], name)               # the rule that the chosen picture breaks is named
        for name in ("one-light-at-night", "device-at-night", "map-to-table"):        # what a checksum does not hold is said where a reader looks
            self.assertTrue(any("checksum" in c and "brand/motion.json" in c for c in films[name]["checks"]), name)

    def test_going_on_keeps_only_pictures_of_the_same_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            work, mark = os.path.join(tmp, "work", "one"), os.path.join(tmp, "work", "one", "code.txt")
            picture = os.path.join(work, "0001.png")
            self.assertTrue(library.begin(work, "a", True))             # nothing is there yet: going on begins
            pathlib.Path(picture).write_text("drawn by a")
            self.assertTrue(library.begin(work, "a", True))             # the same code: its pictures stay
            self.assertTrue(os.path.isfile(picture))
            self.assertFalse(library.begin(work, "b", True))            # other code: refused, and nothing is touched
            self.assertTrue(os.path.isfile(picture))
            self.assertEqual(pathlib.Path(mark).read_text(), "a")
            os.remove(mark)
            self.assertFalse(library.begin(work, "a", True))            # nobody knows which code drew them
            self.assertTrue(library.begin(work, "b", False))            # from the start: the old pictures go
            self.assertFalse(os.path.isfile(picture))
            self.assertEqual(pathlib.Path(mark).read_text(), "b")
        self.assertIn("if not begin(work, te.code(root, ex), go_on):", lint.read(ROOT, "tools/brand/library.py"))

    def test_a_cut_is_asked_for_its_speed(self):
        """A film may be cut. The review does not take the cut for a movement, and asks whether the camera moved when it came."""
        rows = {r[0]: r for r in film_craft.judge({"words": [], "camera": {"peak": 0.1, "step": 0.0, "at": 1.0, "end": 0.0, "rests": [], "cuts": [{"at": 6.0, "speed": 0.17}]}})}
        self.assertIs(rows["Cut"][3], False)
        self.assertIn("17% at 6.00 s", rows["Cut"][2])
        rows = {r[0]: r for r in film_craft.judge({"words": [], "camera": {"peak": 0.1, "step": 0.0, "at": 1.0, "end": 0.0, "rests": [], "cuts": [{"at": 6.0, "speed": 0.42}]}})}
        self.assertIs(rows["Cut"][3], True)
        self.assertNotIn("Cut", {r[0] for r in film_craft.judge({"words": [], "camera": {"peak": 0.1, "step": 0.0, "at": 1.0, "end": 0.0, "rests": []}})})
        review = lint.read(ROOT, "tools/brand/film_review.py")
        self.assertIn('getattr(made, "STAGE", Stage)', review)                        # a file with a stage of its own is measured on that stage
        self.assertIn('getattr(s, "cuts", ())', review)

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
