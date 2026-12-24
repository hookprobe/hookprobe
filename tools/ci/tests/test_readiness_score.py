"""Self-tests for tools/release-gate/score.py, the README readiness slider (run by gate g0: CI tooling self-tests)."""
import contextlib
import importlib.util
import io
import json
import os
import tempfile
import tomllib
import unittest
import xml.etree.ElementTree as ET

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
_spec = importlib.util.spec_from_file_location("score", os.path.join(ROOT, "tools", "release-gate", "score.py"))
score = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(score)

CFG = """
[[area]]
key = "a"
name = "A"
weight = 60
items = ["G-1", "G-2", "X-1"]

[[area]]
key = "b"
name = "B"
weight = 40
items = ["G-3", "X-2"]

[item."G-2"]
label = "two"
partial = { credit = 0.5, note = "half", evidence = ["anyfile:ev/*soak*.md:Verdict: PASS"] }
[item."G-3"]
label = "three"
partial = { credit = 0.5, note = "built", evidence = ["nonsignoff:G-3"] }
[item."X-1"]
label = "host"
evidence = ["log:host:^HOST-TESTS: PASS"]
[item."X-2"]
label = "qemu"
evidence = ["ci:g2"]
"""

GATE = {"G-1": ["phase:Pa"], "G-2": ["blocked:not run"], "G-3": ["phase:Pb", "signoff:review"]}


def tree(soak=True):
    d = tempfile.mkdtemp()
    os.makedirs(os.path.join(d, "ev"))
    with open(os.path.join(d, "ev", "x-soak72.md"), "w", encoding="utf-8") as f:
        f.write("**Verdict: PASS**\n" if soak else "Verdict: FAIL\n")
    return d


def inputs(root, vlog=" Pa PASS x\n Pb PASS y\n", host="HOST-TESTS: PASS\n", gates=None):
    return score.Inputs(vlog, None, {"g2": "pass"} if gates is None else gates, {"host": host} if host else {}, root)


class Score(unittest.TestCase):
    def setUp(self):
        self.cfg = tomllib.loads(CFG)

    def test_credits_and_weighting(self):
        r = score.evaluate(self.cfg, inputs(tree()), GATE)
        it = r["items"]
        self.assertEqual(it["G-1"]["credit"], 1.0)
        self.assertEqual(it["G-2"]["credit"], 0.5)          # blocked, but the soak file holds
        self.assertEqual(it["G-3"]["credit"], 0.5)          # phase passes, sign-off missing
        self.assertEqual(it["X-1"]["credit"], 1.0)
        self.assertEqual(it["X-2"]["credit"], 1.0)
        # A: 2.5/3 * 60 = 50, B: 1.5/2 * 40 = 30
        self.assertEqual(r["score"], 80)
        self.assertEqual(r["unverified"], [])

    def test_partial_needs_its_evidence(self):
        r = score.evaluate(self.cfg, inputs(tree(soak=False), vlog=" Pa PASS\n"), GATE)
        self.assertEqual(r["items"]["G-2"]["credit"], 0.0)
        self.assertEqual(r["items"]["G-3"]["credit"], 0.0)  # Pb missing: no half credit either

    def test_missing_logs_are_unverified_not_zero(self):
        r = score.evaluate(self.cfg, score.Inputs(None, None, None, {}, tree()), GATE)
        self.assertTrue(any(u.startswith("G-1") for u in r["unverified"]))
        self.assertTrue(any("ci:g2" in u for u in r["unverified"]))
        self.assertTrue(any("log host" in u for u in r["unverified"]))

    def test_failed_ci_gate_is_zero(self):
        r = score.evaluate(self.cfg, inputs(tree(), gates={"g2": "fail"}), GATE)
        self.assertEqual(r["items"]["X-2"]["credit"], 0.0)
        self.assertEqual(r["unverified"], [])

    def test_weights_must_sum_to_100(self):
        self.cfg["area"][1]["weight"] = 30
        with self.assertRaises(ValueError):
            score.evaluate(self.cfg, inputs(tree()), GATE)

    def test_bar_and_bands(self):
        self.assertEqual(score.unicode_bar(59), "███████████▊░░░░░░░░")
        self.assertEqual(len(score.unicode_bar(0)), 20)
        self.assertEqual(score.unicode_bar(100), "█" * 20)
        self.assertEqual(score.band_labels(59)[:3], ["✓ Bring-Up", "✓ Datapath", "▶ Security / IPS"])
        self.assertEqual(score.band_labels(100)[-1], "✓ Production")

    def test_write_only_on_change(self):
        root = tree()
        os.makedirs(os.path.join(root, "docs", "assets"))
        os.makedirs(os.path.join(root, "docs", "design"))
        with open(os.path.join(root, "README.md"), "w", encoding="utf-8") as f:
            f.write("# x\n\n<!-- readiness:begin -->\n<!-- readiness:end -->\n\nrest\n")
        r = score.evaluate(self.cfg, inputs(root), GATE)
        self.assertTrue(score.write(r, root, "2026-12-16", 3))
        with open(os.path.join(root, "README.md"), encoding="utf-8") as f:
            readme = f.read()
        self.assertIn("80 %", readme)
        self.assertIn("two (½: half)", readme)
        self.assertTrue(readme.endswith("<!-- readiness:end -->\n\nrest\n"))
        self.assertFalse(score.write(r, root, "2026-12-17", 3))   # same credits: nothing rewritten
        with open(os.path.join(root, "docs", "design", "readiness.json"), encoding="utf-8") as f:
            state = json.load(f)
        self.assertEqual(state["changed"], "2026-12-16")
        r2 = score.evaluate(self.cfg, inputs(root, gates={"g2": "fail"}), GATE)
        self.assertTrue(score.write(r2, root, "2026-12-18", 3))

    def test_accepted_risk_is_not_shown_as_built(self):
        self.cfg["item"]["X-1"]["done_label"] = "x one (not built: risk accepted)"
        self.cfg["item"]["G-2"]["done_label"] = "never shown while open"
        items = score.evaluate(self.cfg, inputs(tree()), GATE)["items"]
        self.assertEqual(items["X-1"]["label"], "x one (not built: risk accepted)")
        self.assertNotEqual(items["G-2"]["label"], "never shown while open")

    def test_status_line(self):
        """The nightly's "last checked" image: date, commit and score, in valid XML; the README block shows it."""
        svg = score.render_status(65, "2026-12-23", "d0d950665")
        ET.fromstring(svg)
        self.assertIn("Last checked 2026-12-23 at commit d0d950665: 65 %", svg)
        r = score.evaluate(self.cfg, inputs(tree()), GATE)
        self.assertIn(score.STATUS_URL, score.render_block(r, "2026-12-18", 3))

    def test_status_never_written_unverified(self):
        """No logs: refused (exit 3) and no image, so a failed night cannot move the date. A bad commit is refused too."""
        out = os.path.join(tempfile.mkdtemp(), "status.svg")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(score.main(["--status-svg", out, "--commit", "d0d950665"]), 3)
            self.assertEqual(score.main(["--status-svg", out, "--commit", "x<y"]), 2)
        self.assertFalse(os.path.exists(out))

    def test_readme_without_markers_refused(self):
        with self.assertRaises(ValueError):
            score.replace_block("no markers here", "x")

    def test_repo_config_is_complete(self):
        """Every area item in the real score.toml is a gate item or has its own evidence; weights sum to 100."""
        with open(os.path.join(ROOT, "tools", "release-gate", "score.toml"), "rb") as f:
            cfg = tomllib.load(f)
        gate = score.gate_items()
        self.assertEqual(sum(a["weight"] for a in cfg["area"]), 100)
        listed = [i for a in cfg["area"] for i in a["items"]]
        self.assertEqual(len(listed), len(set(listed)))
        for iid in listed:
            self.assertTrue(iid in gate or cfg["item"].get(iid, {}).get("evidence"), iid)
        self.assertTrue(set(gate) <= set(listed), "a release-gate item is not scored: " + str(set(gate) - set(listed)))


if __name__ == "__main__":
    unittest.main()
