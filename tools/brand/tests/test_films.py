# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The film studio must refuse what is wrong: a film without a story, a claim without proof, a file that a platform would not take.
Each test starts from something right and breaks one thing. Only the last one needs Blender: it makes a bad film and measures it."""
import copy
import hashlib
import json
import os
import re
import shutil
import struct
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
import wave
import zlib
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import build  # noqa: E402
import film  # noqa: E402
import film_check  # noqa: E402
import film_page  # noqa: E402
import film_screen  # noqa: E402
import records  # noqa: E402
import story  # noqa: E402
import tokens as tk  # noqa: E402

try:
    import numpy as np
    import film_flash
    import film_moves
except ImportError:
    np = None

ROOT = tk.repo_root()
MOTION = film.read(os.path.join(ROOT, "brand/motion.json"))
FILMS = {f["id"]: f for _, f in story.films(ROOT)}


class Story(unittest.TestCase):
    """A film is not drawn before its story is whole (ADR 0096, D8)."""

    def setUp(self):
        self.film = copy.deepcopy(FILMS["follow-the-dot"])

    def said(self, text):
        found = story.findings(ROOT, self.film)
        self.assertTrue(any(text in f for f in found), f"“{text}” not in {found}")

    def test_the_films_we_have_are_complete(self):
        self.assertEqual({k: story.findings(ROOT, f) for k, f in FILMS.items()}, {k: [] for k in FILMS})

    def test_every_answer_is_needed(self):
        for key, question in story.STORY.items():
            with self.subTest(key):
                self.film = copy.deepcopy(FILMS["follow-the-dot"])
                self.film["story"][key] = "yes"                      # an answer of one word is no answer
                self.said(question.lower())

    def test_a_scene_needs_its_fields(self):
        for key in story.SCENE:
            if key not in ("id", "from", "to"):
                with self.subTest(key):
                    self.film = copy.deepcopy(FILMS["follow-the-dot"])
                    del self.film["scenes"][2][key]
                    self.said(f"lacks {key}")

    def test_no_storyboard(self):
        self.film["scenes"] = []
        self.said("there is no storyboard")

    def test_a_gap_in_time(self):
        self.film["scenes"][3]["from"] += 1
        self.said("the one before ends at")

    def test_scenes_that_end_too_early(self):
        self.film["seconds"] += 5
        self.said("and the film at")

    def test_a_scene_without_proof(self):
        self.film["scenes"][2]["proof"] = []
        self.said("names no proof")

    def test_a_proof_that_is_not_there(self):
        self.film["scenes"][2]["proof"] = ["no-such-claim"]
        self.said("there is no claim and no file no-such-claim")

    def test_a_kind_that_does_not_exist(self):
        self.film["scenes"][2]["kind"] = "magic"
        self.said("`kind` is one of")

    def test_a_claim_that_is_not_approved(self):
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, "brand/records/claims"))
            for state, right in (("review", False), ("approved", True)):
                with open(os.path.join(root, "brand/records/claims/a.json"), "w", encoding="utf-8") as fh:
                    json.dump({"state": state}, fh)
                small = {**copy.deepcopy(FILMS["open-an-alert"])}
                small["scenes"][0]["proof"] = ["a"]
                self.assertEqual(any("not approved" in f for f in story.findings(root, small)), not right, state)

    def test_made_up_data_says_so(self):
        for g in self.film["words"]:
            for p in g["parts"]:
                p["text"] = re.sub("sample data", "our console", p.get("text", ""), flags=re.I)
        self.said("with made-up data")

    def test_a_plan_says_that_it_is_one(self):
        for g in self.film["words"]:
            for p in g["parts"]:
                p["text"] = p.get("text", "").replace("aim", "work").replace("pre-release", "version 1")
        self.said("is planned, and no word on screen says so")

    def test_words_that_nobody_can_read_in_time(self):
        g = self.film["words"][0]
        g["out"] = g["in"] + 1
        self.said("reading takes")

    def test_a_long_sentence(self):
        self.film["words"][0]["parts"][0].update(style="head", text="One two three four five six seven eight nine ten.")
        self.said("has more than 9 words")

    def test_the_creative_direction_comes_before_the_storyboard(self):
        self.film["stage"] = "planning"
        self.said("first the creative direction, then the storyboard")
        self.film["scenes"] = []
        self.assertEqual(story.findings(ROOT, self.film), [])        # an idea without a storyboard is a right project in planning
        del self.film["story"]["conflict"]
        self.said("the conflict, the chance or the change")
        self.film["stage"] = "started"
        self.said("`stage` is one of")

    def test_the_stages_are_the_words_we_have(self):
        self.assertLessEqual(set(story.STAGES), set(records.STAGES))

    def test_a_scene_says_how_it_passes_into_the_next(self):
        for wrong in (None, [1, 2], [0, 1, "a dot", "a cut", "It goes on"], [9.3, 9.5, "", "a cut", "It goes on"], [9.3, 9.5, "a dot", "a cut"]):
            with self.subTest(wrong):
                self.film["scenes"][1]["join"] = wrong
                self.said("scene strike does not say how it passes into the next one")

    def test_what_a_film_must_say_beside_its_scenes(self):
        for key, text in (("pictures", "what the pictures stand for"), ("voice", "whose voice"), ("sources", "where its material comes from")):
            with self.subTest(key):
                self.film = copy.deepcopy(FILMS["follow-the-dot"])
                del self.film[key]
                self.said(text)
        self.film["pictures"] = [{"see": "A dot"}]
        self.said("what the pictures stand for")

    def test_a_drawing_beside_a_real_screen_says_that_it_is_one(self):
        self.film["words"] = [g for g in self.film["words"] if g["id"] != "illustration"]
        self.said("scene record is architecture beside a real screen, and no word on screen says so (illustration)")

    def test_a_sound_belongs_to_something_one_sees(self):
        with open(os.path.join(ROOT, "tools", "brand", self.film["scene"]), encoding="utf-8") as fh:
            text = fh.read()
        moments = set(re.findall(r'"([a-z ]+)": (?:\[|gone_by|bars)', text.split("def moments():")[1].split("def at_time(")[0]))
        named = {c["on"] for c in self.film["cues"] if "on" in c}
        self.assertGreater(len(named), 20)
        self.assertEqual(named - moments, set())
        self.assertEqual({p[0] for c in [*self.film["cues"], {"points": self.film["hush"]}] for p in c.get("points", []) if isinstance(p[0], str)} - moments, set())
        for change, said in (({"on": None}, "does not say what one sees when it plays"), ({"after": -0.9}, "`after` means nothing to it"), ({"play": "boom"}, "there is no such voice"),
                             ({"play": "latch"}, "`takes` is missing")):
            film_ = copy.deepcopy(self.film)
            cue = next(c for c in film_["cues"] if c.get("on") == "hit" and c["play"] == "knock")
            cue.update(change)
            cue = {k: v for k, v in cue.items() if v is not None}
            film_["cues"] = [cue]
            self.assertIn(said, " ".join(story.findings(ROOT, film_)))
        self.film["hush"] = [[0, 1], [29.62, 1], [29.68, 0.12], [59, 1]]
        self.said("`hush` gets quieter at a time that somebody typed")

    def test_a_drawn_device_says_that_it_is_drawn(self):
        next(g for g in self.film["words"] if g["id"] == "illustration")["in"] = 15.4
        self.said("scene device is illustration of a device, and no word on screen says so (illustration)")

    def test_what_the_brief_asks_is_answered(self):
        self.assertEqual(story.findings(ROOT, self.film), [])
        for change in (lambda f: f["answers"].pop(), lambda f: f["answers"][3].update(a=""), lambda f: f["answers"][0].update(q="What is the dot?")):
            self.film = copy.deepcopy(FILMS["follow-the-dot"])
            change(self.film)
            self.said("does not answer each question of its brief")
        self.film = copy.deepcopy(FILMS["follow-the-dot"])
        self.film["references"] = []
        self.said("what was looked at")

    def test_from_the_review_on_everything_has_its_place(self):
        self.film.update(stage="review", delivers=[{"what": w, "where": "Here", "state": "There"} for w in story.DELIVERS])
        self.assertEqual(story.findings(ROOT, self.film), [])
        self.film["delivers"].pop()
        self.said(f"each of the {len(story.DELIVERS)} things")

    def test_a_label_that_is_gone_too_soon(self):
        self.film["labels"][0]["out"] = self.film["labels"][0]["in"] + 0.5
        self.said(f"the label “{self.film['labels'][0]['text']}” is there for 0.5 s only")

    def test_the_final_film_waits_for_the_operator(self):
        self.assertEqual(story.ready(self.film), [])
        yes = self.film["looks"][0]
        self.film["looks"] = [yes, {**yes, "answer": "Two wishes for the final film"}]      # a wish leaves the yes where it is
        self.assertEqual(story.ready(self.film), [])
        for looks in ([], [{**yes, "answer": "No, the port is unclear"}], [{**yes, "who": "A program"}], [yes, {**yes, "answer": "Not yet"}]):
            self.film["looks"] = looks
            self.assertEqual(len(story.ready(self.film)), 1)
        self.assertEqual(story.ready(FILMS["open-an-alert"]), [])
        with tempfile.TemporaryDirectory() as project:
            with open(os.path.join(project, "film.json"), "w", encoding="utf-8") as fh:
                json.dump(self.film, fh)
            with mock.patch.object(film, "tools", side_effect=AssertionError("it went on")):
                with self.assertRaisesRegex(SystemExit, "the operator has not said yes"):
                    film.main(["make", project])
                with self.assertRaisesRegex(AssertionError, "it went on"):
                    film.main(["make", project, "--draft"])
        self.film["looks"] = [{"day": "2026-12-29", "who": "The operator"}]
        self.said("`looks`, number 1: it needs day, shown, who, answer, why")

    def test_a_review_answers_every_question(self):
        for name in ("follow-the-dot", "one-node"):              # with the questions of its brief, and with the general ones
            self.film = copy.deepcopy(FILMS[name])
            asked = story.questions(self.film)
            self.assertEqual((len(asked), asked[-1]), (len(story.QUESTIONS), story.QUESTIONS[-1]))
            whole = {"day": "2026-12-30", "who": "Somebody else", "answers": [{"q": q, "a": "Yes", "why": "One can see it"} for q in asked]}
            self.film.update(state="approved", review=[])
            self.said("it is approved and has no review")
            self.film["review"] = [whole]
            self.assertEqual(story.findings(ROOT, self.film), [])
            for wrong in (whole["answers"][:-1], [{**whole["answers"][0], "why": ""}] + whole["answers"][1:]):
                self.film["review"] = [{**whole, "answers": wrong}]
                self.said(f"does not answer each of the {len(asked)} questions with a reason")
        self.assertEqual(FILMS["follow-the-dot"]["brief"]["gate"], story.questions(FILMS["follow-the-dot"])[:-2])

    def test_a_film_with_a_no_is_not_approved(self):
        no = {"day": "2026-12-30", "who": "Somebody else", "answers": [{"q": q, "a": "No" if i == 2 else "Yes", "why": "One can see it"} for i, q in enumerate(story.questions(self.film))]}
        self.film["review"] = [no]
        self.assertEqual(story.findings(ROOT, self.film), [])        # it may be written down while the film is being made
        self.film["state"] = "approved"
        self.said("an answer that is not yes")
        self.film.update(state="proposed", stage="approved", delivers=[{"what": w, "where": "Here", "state": "There"} for w in story.DELIVERS])
        self.said("an answer that is not yes")
        self.film["review"] = []
        self.said("it is approved and has no review")

    def test_the_questions_are_those_of_the_decision(self):
        with open(os.path.join(ROOT, "docs/adr/0096-story-first-creative-work-and-motion.md"), encoding="utf-8") as fh:
            part = fh.read().split("### D9.")[1].split("### D10.")[0]
        numbered = re.findall(r"^\d+\. (.+)$", part, re.M)
        self.assertEqual([*numbered, re.search(r"\*\*(Is this merely.+?)\*\*", part)[1]], list(story.QUESTIONS))

    def test_a_note_on_paper_does_not_make_the_film_old(self):
        was = story.drawn(self.film)
        self.film.update(stage="review", review=[], delivers=[])
        self.film["story"]["idea"] += ", again"
        self.assertEqual(story.drawn(self.film), was)
        self.film["words"][0]["parts"][0]["text"] = "Two dots."
        self.assertNotEqual(story.drawn(self.film), was)
        self.assertEqual(film_check.changed(ROOT, {"drawn": was, "sources": {}}, self.film), ["film.json"])

    def test_a_small_picture_answers_the_seven_questions(self):
        self.film = copy.deepcopy(FILMS["open-an-alert"])
        self.assertEqual(story.findings(ROOT, self.film), [])
        self.film["scenes"] *= 2
        self.said("a small picture has one scene")
        self.assertEqual(len(story.SMALL), 7)
        for key in story.SMALL:
            self.film = copy.deepcopy(FILMS["open-an-alert"])
            self.film["story"].pop(key)
            self.said(story.STORY[key].lower())

    def test_the_name_of_the_folder(self):
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, "brand/films/other"))
            with open(os.path.join(root, "brand/films/other/film.json"), "w", encoding="utf-8") as fh:
                json.dump(FILMS["open-an-alert"], fh)
            self.assertTrue(any("the folder has the name" in f for f in story.all_findings(root)))

    def test_the_page_for_people_has_every_scene(self):
        for name, f in FILMS.items():
            text = story.page(f)
            for i, s in enumerate(f["scenes"], 1):
                self.assertIn(f"**{s['id']}.**" if f.get("small") else f"### {i}. {s['id'].capitalize()}\n", text, name)
                for key in () if f.get("small") else story.ASKED:
                    self.assertIn(f"| **{story.ASKED[key]}** | {s[key]} |", text, name)


@unittest.skipIf(np is None, "numpy is not here. Blender brings it, and the films are drawn there")
class Weight(unittest.TestCase):
    """brand/10-motion.md, "Weight"."""

    def test_no_path_goes_past_its_points(self):
        dice = np.random.default_rng(1)
        for _ in range(60):
            n = int(dice.integers(4, 9))
            times, points, heavy = np.cumsum(dice.uniform(0.4, 3, n)), dice.uniform(-9, 9, n), dice.uniform(0.2, 1.5)
            way = film_moves.Glide(times, points, heavy, exact=[times[0], times[-1]]).p[:, 0]
            self.assertLess(max(way.max() - points.max(), points.min() - way.min()), 1e-9)
            rising = film_moves.Glide(times, np.sort(points), heavy, exact=[times[0], times[-1]]).p[:, 0]
            self.assertGreaterEqual(np.diff(rising).min(), -1e-9)

    def test_what_rests_rests(self):
        path = film_moves.Glide([0, 1, 3, 5, 8], [0, 1, 4, 4, 4], 1.4, exact=[0], still=5)
        self.assertEqual(float(path(0)[0]), 0)
        self.assertLess(abs(float(path(0.02)[0])), 0.001)
        self.assertEqual({float(path(t)[0]) for t in (5, 6.3, 8)}, {4.0})

    def test_a_hit_gives_way_once(self):
        way = film_moves.give(np.linspace(-1, 3, 4000), 0, 0.07)
        self.assertGreaterEqual(way.min(), 0)
        self.assertEqual(int((np.diff(np.sign(np.diff(way[way > 1e-9]))) != 0).sum()), 1)

    def test_what_falls_gets_faster(self):
        self.assertGreater(np.diff(film_moves.dropped(np.linspace(0, 3, 50)), 2).min(), 0)
        self.assertAlmostEqual(float(film_moves.drop_time(film_moves.dropped(1.7))), 1.7)


class Motion(unittest.TestCase):
    def test_every_time_is_a_name_of_the_tokens_or_for_films_only(self):
        t = tk.Tokens(tk.load(ROOT))
        for x in MOTION["timing"]:
            with self.subTest(x["id"]):
                self.assertEqual("value" in x, "ms" not in x)
                if "value" in x:
                    self.assertGreater(film.ms(t, x["value"]), 0)

    def test_every_movement_has_a_still_version_and_a_place(self):
        for p in MOTION["primitives"]:
            with self.subTest(p["id"]):
                self.assertTrue(p["still"] and p["says"] and p["does"])
                self.assertTrue(p["films"], "a movement that no film uses is not proven")
                self.assertLessEqual(set(p["films"]), set(FILMS))

    def test_nothing_is_approved_without_the_operator(self):
        self.assertEqual(MOTION["state"], "proposed")                      # the sound, the weight and the platforms. The movements have their own state
        self.assertEqual({f["state"] for f in FILMS.values()}, {"proposed"})

    def test_the_tables_come_from_the_data(self):
        ctx = {"motion": MOTION}
        t = tk.Tokens(tk.load(ROOT))
        for name, rows in (("motion-primitives", MOTION["primitives"]), ("motion-cards", MOTION["primitives"]), ("motion-timing", MOTION["timing"]), ("motion-platforms", MOTION["platforms"]), ("motion-sound", MOTION["sound"]["voices"]), ("motion-craft", MOTION["craft"]["rules"]), ("motion-light", MOTION["light"]["rules"]),
                           ("motion-night", MOTION["light"]["night"]["lamps"] + list(build.NIGHT)),
                           ("motion-bench", MOTION["light"]["bench"]["lamps"] + list(build.BENCH)), ("motion-look", MOTION["look"]["rules"])):
            self.assertEqual(len(build.REGIONS[name](t, ctx).splitlines()), len(rows) + 2, name)


def box(name, body=b""):
    return struct.pack(">I", len(body) + 8) + name.encode() + body


def mp4(index_first=False, edits=True):
    """The smallest file that has everything facts() reads: 60 pictures in 2 seconds, one stereo sound track."""
    data = box("mdat", b"PICTURES")
    head = box("ftyp", b"isom")

    def track(kind, scale, length, sample, count, where):
        table = box("stbl", box("stsd", bytes(4) + struct.pack(">I", 1) + struct.pack(">I", len(sample) + 4) + sample) + box("stsz", bytes(8) + struct.pack(">I", count)) + box("stco", bytes(4) + struct.pack(">II", 1, where)))
        media = box("mdia", box("mdhd", bytes(12) + struct.pack(">II", scale, length) + bytes(4)) + box("hdlr", bytes(8) + kind + bytes(12)) + box("minf", table))
        return box("trak", (box("edts", box("elst", bytes(8))) if edits else b"") + media)
    picture = b"avc1" + bytes(24) + struct.pack(">HH", 1080, 1920) + bytes(50) + b"avcC" + bytes([1, 100, 0, 40])
    sound = b"mp4a" + bytes(16) + struct.pack(">HH", 2, 16) + bytes(4) + struct.pack(">I", 48000 << 16)

    def moov(where):
        return box("moov", track(b"vide", 30, 60, picture, 60, where) + track(b"soun", 48000, 96000, sound, 94, where))
    if index_first:
        return head + moov(len(head) + len(moov(0)) + 8) + data
    return head + data + moov(len(head) + 8)


class File(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "a.mp4")

    def tearDown(self):
        self.dir.cleanup()

    def put(self, data):
        with open(self.path, "wb") as fh:
            fh.write(data)

    def test_it_reads_what_the_file_says(self):
        self.put(mp4())
        f = film.facts(self.path)
        self.assertEqual((f["size"], f["fps"], f["seconds"], f["profile"], f["video"]), ([1080, 1920], 30, 2, 100, "avc1"))
        self.assertEqual((f["audio"], f["rate"], f["channels"], f["audio_seconds"]), ("mp4a", 48000, 2, 2))
        self.assertEqual((f["index first"], f["edit list"]), (False, True))

    def test_the_index_goes_to_the_front_and_still_finds_the_pictures(self):
        self.put(mp4())
        film.tidy(self.path)
        f = film.facts(self.path)
        self.assertEqual((f["index first"], f["edit list"]), (True, False))
        with open(self.path, "rb") as fh:
            data = fh.read()
        places = [struct.unpack(">I", data[a + h + 8:a + h + 12])[0] for a, h, _ in film.find(data, "stco")]
        self.assertEqual([data[p:p + 8] for p in places], [b"PICTURES"] * 2)

    def test_a_file_that_is_right_stays_as_it_is(self):
        self.put(mp4(index_first=True, edits=False))
        film.tidy(self.path)
        with open(self.path, "rb") as fh:
            self.assertEqual(fh.read(), mp4(index_first=True, edits=False))

    def test_captions(self):
        self.assertEqual([film.stamp(s) for s in (0, 1.9996, 59.9999, 3661.5)], ["00:00:00,000", "00:00:02,000", "00:01:00,000", "01:01:01,500"])
        text = film.captions({"words": [{"in": 1, "out": 3, "parts": [{"text": "One dot."}, {"style": "logo"}]}], "sounds": [{"in": 0, "out": 1, "sound": "a low tone"}]})
        self.assertEqual(text, "1\n00:00:00,000 --> 00:00:01,000\n[a low tone]\n\n2\n00:00:01,000 --> 00:00:03,000\nOne dot.\n\n")

    def test_a_short_caption_does_not_wait_for_the_next_one(self):
        """A sound of half a second, then nothing for three: the words after it are not told early."""
        words = [{"in": 0, "out": 5, "parts": [{"text": "One."}]}, {"in": 11, "out": 14, "parts": [{"text": "Two."}]}]
        text = film.captions({"words": words, "sounds": [{"in": 7.2, "out": 7.7, "sound": "a low tone"}]})
        self.assertIn("00:00:07,200 --> 00:00:08,200\n[a low tone]\n\n", text)
        self.assertIn("00:00:11,000 --> 00:00:14,000\nTwo.\n\n", text)
        # and when the words come at once, it begins them, as before
        words[1]["in"] = 7.7
        self.assertIn("00:00:07,200 --> 00:00:14,000\nTwo.\n[a low tone]\n\n", film.captions({"words": words, "sounds": [{"in": 7.2, "out": 7.7, "sound": "a low tone"}]}))

    def test_captions_never_overlap_and_leave_nothing_out(self):
        for name, f in FILMS.items():
            text = film.captions(f)
            seconds = lambda s: sum(float(x.replace(",", ".")) * m for x, m in zip(s.split(":"), (3600, 60, 1)))
            times = [tuple(map(seconds, line.split(" --> "))) for line in text.splitlines() if " --> " in line]
            self.assertTrue(all(b - a >= 0.69 for a, b in times), name)
            self.assertTrue(all(b <= c for (_, b), (c, _) in zip(times, times[1:])), name)
            for said in [p["text"].replace("\n", " ") for g in f["words"] for p in g["parts"] if p.get("text")] + [w["text"] for w in f.get("labels", [])] + [s["sound"] for s in f.get("sounds", [])]:
                self.assertIn(said, text, name)


class Check(unittest.TestCase):
    """The check of a finished film: a right one passes, and each fault is named."""
    COLOURS = {"ground": [27, 43, 54], "lit": [238, 184, 104], "event": [211, 63, 73]}

    def setUp(self):
        self.film = {"fps": 30, "seconds": 4, "words": [{"id": "one", "in": 0, "out": 3, "parts": [{"after": 0}]}]}
        self.form = {"size": [1080, 1920], "safe": [270, 96, 380, 96]}
        self.facts = {"size": [1080, 1920], "fps": 30, "seconds": 4.0, "audio_seconds": 4.0, "video": "avc1", "profile": 100, "audio": "mp4a", "rate": 48000, "channels": 2, "index first": True, "edit list": False, "bytes": 4e6}
        self.seen = {"light": [0.1] * 120, "change": [0.01] * 120, "flashes": 0, "flash_at": 0, "words": [{"id": "one", "contrast": 12.0}], "ground": [27, 43, 54], "near": {"lit": 150, "event": 0}, "sound": {"lufs": -14.0, "peak": -1.0}}
        self.side = {"words": [{"id": "one", "box": [96, 300, 700, 500], "lines": 2}]}

    def wrong(self):
        return [r[1] for r in film_check.judge(self.film, "9x16", self.form, MOTION, self.facts, self.seen, self.side, self.COLOURS) if not r[3]]

    def test_a_right_film(self):
        self.assertEqual(self.wrong(), [])

    def test_each_fault_is_named(self):
        dark, still = [0.1] * 50 + [0.0] * 20 + [0.1] * 50, [0.01] * 10 + [0.0] * 70 + [0.01] * 40
        self.film["words"].append({"id": "two", "in": 3.2, "out": 4, "parts": [{"after": 0}]})
        for part, change, name in (
                ("facts", {"size": [1920, 1080]}, "Size"), ("facts", {"fps": 25}, "Pictures a second"), ("facts", {"seconds": 5.0}, "Length"), ("facts", {"audio_seconds": 3.0}, "Length"), ("facts", {"video": "hvc1"}, "Codec"),
                ("facts", {"channels": 1}, "Codec"), ("facts", {"index first": False}, "Index in front, no edit list"), ("facts", {"edit list": True}, "Index in front, no edit list"), ("seen", {"light": dark}, "Longest black stretch"),
                ("seen", {"change": still}, "Longest stretch without movement"), ("seen", {"flashes": 4, "flash_at": 1.0}, "Flashes in one place within a second"), ("seen", {"words": [{"id": "one", "contrast": 3.0}]}, "Contrast of “one”"),
                ("side", {"words": [{"id": "one", "box": [96, 100, 700, 300], "lines": 2}]}, "In the free area"), ("side", {"words": [{"id": "one", "box": [96, 300, 1070, 500], "lines": 2}]}, "In the free area"),
                ("side", {"words": [{"id": "one", "box": [96, 300, 700, 1200], "lines": 8}]}, "Lines"), ("seen", {"ground": [40, 43, 54]}, "Ground of the last picture"), ("seen", {"near": {"lit": 0, "event": 0}}, "Lit dot in the last picture"),
                ("seen", {"near": {"lit": 150, "event": 9}}, "No red in the last picture"), ("seen", {"sound": {"lufs": -20.0, "peak": -1.0}}, "Loudness"), ("seen", {"sound": {"lufs": None, "peak": -90.0}}, "Loudness"), ("seen", {"sound": {"lufs": -14.0, "peak": 0.0}}, "Highest point")):
            with self.subTest(name, change=str(change)[:60]):
                was = copy.deepcopy(getattr(self, part))
                getattr(self, part).update(change)
                self.assertEqual(self.wrong(), [name])
                setattr(self, part, was)

    def test_a_longer_still_stretch_at_the_end_hides_none_before_it(self):
        self.film["seconds"] = 12
        self.facts.update(seconds=12.0, audio_seconds=12.0)
        self.seen["light"] = [0.1] * 360
        self.seen["change"] = [0.01] * 240 + [0.0] * 120
        self.film["words"][0]["parts"] = [{"after": 7.9}]
        self.assertEqual(self.wrong(), [])                               # four seconds after the last words: allowed
        self.seen["change"][60:135] = [0.0] * 75
        self.assertEqual(self.wrong(), ["Longest stretch without movement"])
        row = next(r for r in film_check.judge(self.film, "9x16", self.form, MOTION, self.facts, self.seen, self.side, self.COLOURS) if not r[3])
        self.assertEqual(row[2], "2.5 s from 2.0 s")                     # and it names the one that is wrong

    def test_where_a_file_may_be_posted(self):
        rows = lambda f, small=None: {p: ok for p, _, ok in film_check.places(MOTION, "9x16", f, small)}
        self.assertTrue(all(rows({**self.facts, "seconds": 25.0, "bytes": 12e6}).values()))
        large = {**self.facts, "seconds": 25.0, "bytes": 32e6}
        self.assertEqual([p for p, ok in rows(large).items() if not ok], ["WhatsApp status"])
        self.assertTrue(rows(large, {**large, "bytes": 12e6})["WhatsApp status"])      # the small copy is for that
        self.assertFalse(rows({**large, "seconds": 75.0})["Instagram story"])

    def test_a_source_that_changed_is_named(self):
        with tempfile.TemporaryDirectory() as root:
            with open(os.path.join(root, "a.py"), "wb") as fh:
                fh.write(b"one")
            side = {"sources": {"a.py": hashlib.sha256(b"one").hexdigest(), "gone.py": "0"}}
            self.assertEqual(film_check.changed(root, side), ["gone.py"])
            with open(os.path.join(root, "a.py"), "wb") as fh:
                fh.write(b"two")
            self.assertEqual(film_check.changed(root, side), ["a.py", "gone.py"])

    def test_the_report_leaves_the_questions_open(self):
        f = FILMS["one-node"]
        rows = film_check.judge(self.film, "9x16", self.form, MOTION, self.facts, self.seen, self.side, self.COLOURS)
        one = {"file": "a.mp4", "sha": "0" * 64, "with": ["Blender"], "changed": [], "rows": rows, "places": []}
        text, good = film_check.report(f, {"9x16": one}, ROOT)
        self.assertTrue(good)
        self.assertEqual(text.count("- [ ] "), len(story.questions(f)))
        text, good = film_check.report(f, {"9x16": {**one, "rows": [("File", "Size", "1 × 1", False)]}}, ROOT)
        self.assertFalse(good)
        self.assertIn("Something is wrong", text)


@unittest.skipIf(np is None, "numpy is not here. Blender brings it, and the films are measured there")
class Flashing(unittest.TestCase):
    """More than three flashes in a second can hurt people (WCAG 2.2)."""

    def most(self, light, part=slice(None)):
        f = film_flash.Flashes()
        for v in light:
            here = np.full((12, 12), 0.05)
            here[part, part] = v
            f.see(here)
        return f.most(30)

    def test_each_flash_counts_the_first_one_too(self):
        for n in range(6):
            for dark, bright in ((0.05, 0.6), (0.6, 0.05)):              # a dark film that flashes bright, and a bright one that flashes dark
                with self.subTest(n, dark=dark):
                    self.assertEqual(self.most([dark] * 40 + ([bright] * 3 + [dark] * 3) * n + [dark] * 40)[0], n)
        self.assertAlmostEqual(self.most([0.05] * 40 + ([0.6] * 3 + [0.05] * 3) * 4 + [0.05] * 40)[1], 32 / 30)      # the first second that holds all of them

    def test_what_is_no_flash(self):
        rise = [0.05 + 0.8 * i / 60 for i in range(61)]
        self.assertEqual(self.most(rise)[0], 0)                          # one slow way up
        self.assertEqual(self.most([0.05] * 30 + [0.9] * 60)[0], 0)      # one cut to a bright scene
        self.assertEqual(self.most([0.30, 0.38] * 40)[0], 0)             # less than a tenth of white
        self.assertEqual(self.most([0.05, 0.05, 0.6, 0.6] * 20, slice(0, 1))[0], 0)      # a place smaller than a quarter of a field

    def test_flashes_far_apart_do_not_add_up(self):
        self.assertEqual(self.most(([0.6] * 3 + [0.05] * 57) * 4)[0], 1)


class GoOn(unittest.TestCase):
    """The pictures of a broken-off run stay only when nothing changed that they were drawn from."""

    def test_two_versions_are_never_mixed(self):
        with tempfile.TemporaryDirectory() as d:
            pictures, note, one = os.path.join(d, "grid"), os.path.join(d, "grid.json"), {"film_kit.py": "1", "film.json": "2"}
            there = os.path.join(pictures, "0001.png")

            def draw():
                os.makedirs(pictures, exist_ok=True)
                open(there, "w").close()

            film.begin(pictures, note, one, True)                         # nothing is there yet: it begins
            draw()
            film.begin(pictures, note, one, True)
            self.assertTrue(os.path.exists(there))
            with self.assertRaisesRegex(SystemExit, "begun: film_kit.py. Start again"):
                film.begin(pictures, note, {**one, "film_kit.py": "3"}, True)
            self.assertTrue(os.path.exists(there))                        # it refuses, it deletes nothing
            self.assertEqual(film.read(note), one)
            os.remove(note)
            with self.assertRaisesRegex(SystemExit, "left no note"):
                film.begin(pictures, note, one, True)
            film.begin(pictures, note, one, False)
            self.assertFalse(os.path.exists(there))

    def test_it_knows_what_a_picture_is_drawn_from(self):
        job = {"format": "9x16", "boxes": [], "colours": {}, "dots": [], "samples": 24, "percent": 100, "blur": True}
        f = copy.deepcopy(FILMS["follow-the-dot"])
        was = film.drawn_from(ROOT, f, job, "Blender 5")
        self.assertTrue({f["scene"], "film_moves.py", "brand/motion.json", "tokens.json", "Blender"} <= set(was))
        self.assertNotIn("film_check.py", was)
        self.assertNotEqual(was, film.drawn_from(ROOT, f, {**job, "percent": 50}, "Blender 5"))
        f["seconds"] += 1
        self.assertNotEqual(was, film.drawn_from(ROOT, f, job, "Blender 5"))


BLENDER = next((b for b in map(shutil.which, film.BLENDERS) if b), None)


@unittest.skipUnless(BLENDER, "Blender is not on this computer")
class BadFilm(unittest.TestCase):
    """Three seconds with everything that must not be in a film. The measuring itself is what is tested here."""
    SIZE, SEC = [270, 480], 3

    def picture(self, path, ground, box):
        w, h = self.SIZE
        plain = bytes(ground) * w
        with_box = bytes(ground) * 95 + bytes(box) * 80 + bytes(ground) * (w - 175)      # 80 by 80 points: a twentieth of the picture
        rows = b"".join(b"\0" + (with_box if 250 <= y < 330 else plain) for y in range(h))
        part = lambda name, body: struct.pack(">I", len(body)) + name + body + struct.pack(">I", zlib.crc32(name + body))
        with open(path, "wb") as fh:
            fh.write(b"\x89PNG\r\n\x1a\n" + part(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + part(b"IDAT", zlib.compress(rows)) + part(b"IEND", b""))

    def test_strobing_black_red_and_too_loud_are_all_seen(self):
        t = tk.Tokens(tk.load(ROOT))
        ground, red = film.rgb(t.hex("color.dark.surface.brand")), film.rgb(t.hex("color.signal.raspberry"))
        colours = {"ground": ground, "lit": film.rgb(t.hex("color.dark.brand.accent")), "event": red}
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "pictures"))
            for i in range(self.SEC * 30):
                look = (ground, [255] * 3 if i // 3 % 2 else ground) if i < 40 else ([0] * 3,) * 2 if i < 70 else ([90, 43, 54], red)
                self.picture(os.path.join(d, "pictures", f"{i:04d}.png"), *look)
            with wave.open(os.path.join(d, "loud.wav"), "wb") as w:
                w.setnchannels(2)
                w.setsampwidth(2)
                w.setframerate(48000)
                w.writeframes((struct.pack("<hh", 32000, 32000) * 55 + struct.pack("<hh", -32000, -32000) * 55) * (48000 * self.SEC // 110))
            path, result = os.path.join(d, "bad.mp4"), os.path.join(d, "result.json")
            film.blender(BLENDER, "film_cut.py", {"do": "cut", "fps": 30, "size": self.SIZE, "pictures": os.path.join(d, "pictures"), "sound": os.path.join(d, "loud.wav"), "out": path, "video": 3000, "audio": 192}, d, "cut")
            words = [{"id": "a", "in": 0, "out": 1, "lines": 1, "box": [10, 10, 100, 40]}]
            with mock.patch("sys.stdout"):
                film.blender(BLENDER, "film_measure.py", {"film": path, "fps": 30, "size": self.SIZE, "percent": 60, "work": d, "result": result, "words": words, "colours": colours}, d, "measure")
            seen, facts = film.read(result), film.facts(path)
        self.assertGreater(seen["flashes"], 3)
        one = {"fps": 30, "seconds": self.SEC, "words": [{"id": "a", "in": 0, "out": 1, "parts": [{"after": 0}]}]}
        rows = film_check.judge(one, "9x16", {"size": self.SIZE, "safe": [0, 0, 0, 0]}, MOTION, facts, seen, {"words": words}, colours)
        self.assertEqual([r[1] for r in rows if not r[3]], ["Index in front, no edit list", "Longest black stretch", "Flashes in one place within a second", "Contrast of “a”", "Ground of the last picture",
                                                            "Lit dot in the last picture", "No red in the last picture", "Loudness", "Highest point"])


class Letters(unittest.TestCase):
    """A film with letters that are not ours looks right at first sight, so the program has to say it."""

    def folder(self, *names):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        for n in names:
            open(os.path.join(d, n), "w").close()
        return d

    def test_all_three_are_needed(self):
        self.assertEqual(set(film.letters(self.folder("SpaceGrotesk.woff2", "Inter.woff2", "JetBrainsMono.woff2"))), {"Space Grotesk", "Inter", "JetBrains Mono"})
        with self.assertRaisesRegex(SystemExit, "Missing: JetBrains Mono$"):
            film.letters(self.folder("SpaceGrotesk.woff2", "Inter.woff2"))

    def test_neither_command_starts_without_them(self):
        for command, name in ((film.make, "one-node"), (film.screen, "open-an-alert")):
            a = mock.Mock(project=os.path.join(ROOT, story.FOLDER, name), fonts=None, draft=True)
            with self.subTest(name), mock.patch.object(film, "tools", return_value=("browser", "blender")), self.assertRaisesRegex(SystemExit, "our own letters"):
                command(a)


class Pages(unittest.TestCase):
    def test_the_site_answers_like_the_device(self):
        with tempfile.TemporaryDirectory() as folder:
            for name in ("incident", "queue"):
                os.makedirs(os.path.join(folder, "investigate", name))
                with open(os.path.join(folder, "investigate", name, "index.html"), "w", encoding="utf-8") as fh:
                    fh.write(name)
            site = film_page.Site(folder, {"/api/health": {"ok": True}})
            get = lambda path: urllib.request.urlopen(site.url + path, timeout=5).read().decode()
            try:
                self.assertEqual(get("/investigate/inc%3Aheqk%3A1/"), "incident")
                self.assertEqual(get("/investigate/queue/"), "queue")
                self.assertEqual(json.loads(get("/api/health")), {"ok": True})
                for path in ("/api/none", "/other/", "/../../etc/hosts"):
                    with self.assertRaises(urllib.error.HTTPError) as e:
                        get(path)
                    e.exception.close()
                    self.assertEqual(e.exception.code, 404, path)
                self.assertEqual(site.server.server_address[0], "127.0.0.1")
            finally:
                site.close()

    def test_a_change_is_answered_by_the_first_rule_that_fits_and_stays(self):
        told = {"/api/zone": {"zone": "full"}, "POST /api/zone": [
            {"if": {"dry_run": "1"}, "say": {"plan": "full to internet"}},
            {"if": {"zone": "internet"}, "say": {"ok": True}, "then": {"/api/zone": {"zone": "internet"}}}]}
        with tempfile.TemporaryDirectory() as folder:
            site = film_page.Site(folder, told)

            def ask(body=None):
                with urllib.request.urlopen(site.url + "/api/zone", data=body, timeout=5) as r:
                    return json.loads(r.read())
            try:
                self.assertEqual(ask(b"zone=internet&dry_run=1"), {"plan": "full to internet"})
                self.assertEqual(ask(), {"zone": "full"})                    # a preview changes nothing
                self.assertEqual(ask(b"zone=internet"), {"ok": True})
                self.assertEqual(ask(), {"zone": "internet"})
                with self.assertRaises(urllib.error.HTTPError) as e:
                    ask(b"zone=elsewhere")
                e.exception.close()
                self.assertEqual(told["/api/zone"], {"zone": "full"})        # the next film starts from the beginning
            finally:
                site.close()

    def test_sample_data_can_lie_over_other_sample_data(self):
        with tempfile.TemporaryDirectory() as folder:
            for name, data in (("home", {"/api/a": 1, "/api/b": 1}), ("camera", {"$from": "home.json", "/api/b": 2})):
                with open(os.path.join(folder, f"{name}.json"), "w", encoding="utf-8") as fh:
                    json.dump(data, fh)
            self.assertEqual(film_page.answers(folder, {"answers": "camera.json"}), {"/api/a": 1, "/api/b": 2})

    def test_something_can_happen_between_two_steps(self):
        class Page:                                                          # a browser that only remembers what the device said
            def open(self, _):
                seen.append(site.answers["/api/waiting"])

            def js(self, _):
                pass

            def picture(self, _):
                pass
        told, seen = {"/api/waiting": []}, []
        with tempfile.TemporaryDirectory() as folder:
            site = film_page.Site(folder, told)
            try:
                film_screen.act(Page(), {}, {"steps": [{"at": 0, "open": "/"}, {"at": 1, "open": "/", "then": {"/api/waiting": ["a phone"]}}]}, folder, site)
            finally:
                site.close()
        self.assertEqual(seen, [[], ["a phone"]])
        self.assertEqual(told, {"/api/waiting": []})                         # the next film starts from the beginning

    def test_the_steps_of_a_guide_have_time_words_and_a_picture(self):
        for change, said in (({"see": 9}, "is not its own"), ({"see": None}, "is not its own"), ({"text": "word " * 20}, "reading takes"), ({"alt": "A page"}, "what its picture shows")):
            f = copy.deepcopy(FILMS["camera-access"])
            f["guide"][1].update(change)
            if change.get("see", 0) is None:
                del f["guide"][1]["see"]
            self.assertIn(said, " ".join(story.findings(ROOT, f)), change)

    @unittest.skipUnless(os.path.isdir(os.path.join(ROOT, "os", "mission-control", "node_modules", "sharp")) and shutil.which("node"), "the packages of Mission Control are not installed")
    def test_a_guide_is_small_pictures_with_their_times(self):
        f = FILMS["camera-access"]
        states = [{"at": 0, "file": "state-000.png"}, {"at": 1.82, "file": "state-001.png", "hand": {"at": 1.7, "to": [195, 300], "press": True}}]
        with tempfile.TemporaryDirectory() as folder:
            for shade, s in enumerate(states):
                with open(os.path.join(folder, s["file"]), "wb") as fh:
                    row = b"\0" + bytes([0x20 + shade] * 3) * 8
                    piece = lambda kind, body: struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))
                    fh.write(b"\x89PNG\r\n\x1a\n" + piece(b"IHDR", struct.pack(">2I5B", 8, 8, 8, 2, 0, 0, 0)) + piece(b"IDAT", zlib.compress(row * 8)) + piece(b"IEND", b""))
            dest = os.path.join(folder, "guide")
            with mock.patch("builtins.print"):
                film.guide(ROOT, f, states, folder, dest)
            with open(os.path.join(dest, "guide.json"), encoding="utf-8") as fh:
                made = json.load(fh)
            self.assertEqual(made["states"], [{"at": 0, "file": "0.webp"}, {"at": 1.82, "file": "1.webp", "press": [1.7, 50.0, 50.0]}])
            self.assertEqual(made["steps"], f["guide"])
            self.assertEqual(sorted(os.listdir(dest)), ["0.webp", "1.webp", "guide.json"])
            with open(os.path.join(dest, "1.webp"), "rb") as fh:
                self.assertEqual(fh.read(12)[8:], b"WEBP")

    def test_a_step_does_not_show_an_earlier_screen_again(self):
        f = {**copy.deepcopy(FILMS["camera-access"]), "guide": [{"see": 1}, {"see": 2}, {"see": 4}]}
        states = [{"at": 0, "file": "list"}, {"at": 1.5, "file": "window"}, {"at": 3, "file": "list-again"}]
        with tempfile.TemporaryDirectory() as folder:
            for name, look in (("list", b"list"), ("window", b"window"), ("list-again", b"list")):
                with open(os.path.join(folder, name), "wb") as fh:
                    fh.write(look)
            with self.assertRaisesRegex(SystemExit, "step 3 of the guide shows the same screen as step 1"):
                film.guide(ROOT, f, states, folder, os.path.join(folder, "guide"))

    def test_the_stage_shows_the_mark_below_the_page_and_never_over_it(self):
        value = {"answer": 1, "press": 1, "look": 1, "easeIn": "linear", "standard": "linear"}
        f, states = FILMS["open-an-alert"], [{"at": 0, "file": "state-000.png"}]
        text, size = film_screen.stage(f, states, value, "Sample data")
        self.assertIn("<p>Sample data</p>", text)
        self.assertGreater(size[1], f["page"]["size"][1])
        self.assertEqual(film_screen.stage(f, states, value, "")[1], f["page"]["size"])


if __name__ == "__main__":
    unittest.main()
