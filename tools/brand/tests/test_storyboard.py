# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""A storyboard is asked what a film is asked, and becomes a film project without copying by hand. Each test breaks one thing in a real page."""
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import story  # noqa: E402
import storyboard as sb  # noqa: E402
import tokens as tk  # noqa: E402

ROOT = tk.repo_root()
NAME = "the-clock-in-the-dark"


class Storyboards(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)
        os.makedirs(os.path.join(self.root, "brand"))
        for part in ("storyboards", "records", "motion.json"):
            (shutil.copytree if os.path.isdir(os.path.join(ROOT, "brand", part)) else shutil.copy)(os.path.join(ROOT, "brand", part), os.path.join(self.root, "brand", part))
        for part in ("os", "appliance", "tools", "docs"):
            os.symlink(os.path.join(ROOT, part), os.path.join(self.root, part))
        for part in ("09-channels.md", "films"):
            os.symlink(os.path.join(ROOT, "brand", part), os.path.join(self.root, "brand", part))
        self.page = os.path.join(self.root, sb.FOLDER, f"worked-{NAME}.md")

    def change(self, old, new, path=None):
        with open(path or self.page, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn(old, text)
        with open(path or self.page, "w", encoding="utf-8") as fh:
            fh.write(text.replace(old, new, 1))

    def said(self, text):
        found = sb.findings(self.root, NAME)
        self.assertTrue(any(text in f for f in found), f"“{text}” not in {found}")

    def test_the_storyboards_we_have(self):
        self.assertGreater(len(sb.names(ROOT)), 30)
        # whoever moves code is told by tools/factory/links.py: a pull request to the kernel does not run this test, so it must not fail on main for it
        self.assertEqual([f for n in sb.names(ROOT) for f in sb.findings(ROOT, n) if "there is no claim and no file os/" not in f], [])

    def test_the_copy_is_right_before_anything_is_broken(self):
        self.assertEqual(sb.findings(self.root, NAME), [])

    def test_the_shots_and_their_table(self):
        self.change("| 4 | `floors` | 19 to 26 |", "| 4 | `floors` | 19 to 25 |")
        self.said("the table says 19 to 25, and its heading 19 to 26")
        self.said("scene method starts at 26 s, and the one before ends at 25 s")

    def test_a_shot_that_is_not_in_the_table(self):
        self.change("### 6 · `decision`", "### 6 · `choice`")
        self.said("do not have the same names in the same order")

    def test_words_that_nobody_can_read_in_time(self):
        self.change("| `awake` | 8.0 | 12.6 |", "| `awake` | 8.0 | 9.0 |")
        self.said("is on screen for 1.0 s; reading takes 2.7 s")

    def test_a_wrong_time_to_read(self):
        self.change("One device is still awake. | 2.7 s", "One device is still awake. | 1.7 s")
        self.said("needs 2.7 s to read, and the table says 1.7 s")

    def test_words_after_the_end(self):
        self.change("| `yours` | 54.6 | 59.6 |", "| `yours` | 54.6 | 61.6 |")
        self.said("stays until 61.6 s, and the film ends at 60 s")

    def test_proof_movement_and_technique_are_there(self):
        self.change("`observe-by-default` |", "`observe-by-wish` |")
        self.said("there is no claim and no file observe-by-wish")
        self.change("`detection.confirm`", "`detection.explode`")
        self.said("there is no movement detection.explode")
        self.change("records/techniques/particle.json", "records/techniques/sparkle.json")
        self.said("there is no technique sparkle")

    def test_a_drawing_beside_a_real_page_says_so_to_its_end(self):
        self.change('"Illustration" from 14 to 49', '"Illustration" from 14 to 46')
        self.said("scene record is architecture beside a real screen, and no word on screen says so")

    def test_a_mark_with_two_times_is_read_twice(self):
        self.change('"Illustration" from 14 to 49', '"Illustration" from 14 to 20 and from 20 to 49')
        self.assertEqual([(w["in"], w["out"]) for w in sb.read(self.root, NAME)[0]["words"] if w["parts"][0]["text"] == "Illustration"], [(14, 20), (20, 49)])

    def test_what_is_not_proven_on_hardware_says_so(self):
        claim = os.path.join(self.root, "brand/records/claims/alert-with-evidence.json")
        with open(claim, encoding="utf-8") as fh:
            rec = json.load(fh)
        for status, wrong, told in (("Tested in QEMU", 0, 0), ("Built, not proven", 1, 1), ("Proven on hardware", 0, 1)):
            with self.subTest(status), open(claim, "w", encoding="utf-8") as fh:
                json.dump({**rec, "status": status}, fh)
                fh.flush()
                self.assertEqual([len(x) for x in sb.proven(self.root, sb.read(self.root, NAME)[0])], [wrong, told])
        self.assertEqual(sb.findings(self.root, NAME), [])       # proven since: told, and never a red gate

    def test_a_page_of_another_form_is_a_finding_and_no_crash(self):
        self.change("## The words", "## Words")
        self.said("it cannot be read as a storyboard: there is no section “The words”")

    def test_a_film_is_started_once_and_says_what_is_open(self):
        os.unlink(os.path.join(self.root, "brand", "films"))
        os.makedirs(os.path.join(self.root, "brand", "films"))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(sb.main(["--root", self.root, "start", NAME]), 0)
        for words in ("`story.why`", "`join` for each shot but the last", "the label “phone · television · smart plug”", "shot device: particles, needs"):
            self.assertIn(words, out.getvalue())
        with open(os.path.join(self.root, "brand", "films", NAME, "film.json"), encoding="utf-8") as fh:
            film = json.load(fh)
        self.assertEqual((film["seconds"], len(film["scenes"]), film["state"]), (60, 9, "proposed"))
        method = film["scenes"][4]
        self.assertEqual((method["from"], method["to"], method["kind"], method["techniques"], method["moves"]), (26, 41, "architecture", ["held-silence"], ["typography.reveal"]))
        self.assertTrue(film["scenes"][7]["sample"])
        self.assertNotIn(sb.OPEN, json.dumps(film))              # nothing is filled in that nobody wrote
        self.assertTrue(story.findings(self.root, film))          # and the film engine still refuses it
        with self.assertRaises(SystemExit), contextlib.redirect_stdout(io.StringIO()):
            sb.main(["--root", self.root, "start", NAME])

    def test_nothing_is_started_from_a_wrong_page(self):
        self.change("| `yours` | 54.6 | 59.6 |", "| `yours` | 54.6 | 61.6 |")
        os.unlink(os.path.join(self.root, "brand", "films"))
        with self.assertRaises(SystemExit):
            sb.main(["--root", self.root, "start", NAME])
        self.assertFalse(os.path.exists(os.path.join(self.root, "brand", "films")))


if __name__ == "__main__":
    unittest.main()
