# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The brand gate must fail when it should. Each test breaks one thing and expects its rule to say so."""
import contextlib
import copy
import datetime
import hashlib
import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zlib
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import build  # noqa: E402
import channels  # noqa: E402
import colorlab  # noqa: E402
import export  # noqa: E402
import guide  # noqa: E402
import lint  # noqa: E402
import make  # noqa: E402
import records  # noqa: E402
import source  # noqa: E402
import story  # noqa: E402
import tokens as tk  # noqa: E402
import work  # noqa: E402

ROOT = tk.repo_root()
TREE = tk.load(ROOT)
with open(os.path.join(ROOT, "brand/rules.json"), encoding="utf-8") as _fh:
    RULES = json.load(_fh)
HELD = {k: records.load(ROOT)[0].get(k, {}) for k in records.KINDS}
PROOFS = sorted({e["file"] for rec in HELD.get("claims", {}).values() for e in rec["evidence"]} - {"README.md"})      # the claims are checked in the copy too
SCENES = sorted({p.split(":")[0] for _, f in story.films(ROOT) for s in f["scenes"] for p in s.get("proof", []) if os.path.isfile(os.path.join(ROOT, p.split(":")[0]))})      # and the scenes of the films
SHOWN = sorted({r["file"] for r in HELD.get("assets", {}).values()})     # and the assets
LIMITS = make.limits(tk.Tokens(TREE), RULES, build.type_parts)


def rules_hit(errs):
    return {e.split()[0] for e in errs}


class Colour(unittest.TestCase):
    def test_contrast_reference_values(self):
        self.assertAlmostEqual(colorlab.contrast("#000000", "#FFFFFF"), 21.0, places=2)
        self.assertAlmostEqual(colorlab.contrast("#767676", "#FFFFFF"), 4.54, places=2)

    def test_the_palette_is_the_five_colours_the_operator_fixed(self):
        t = tk.Tokens(copy.deepcopy(TREE))
        self.assertEqual(lint.check_palette(t), [])
        self.assertEqual({c["name"]: t.hex(c["token"]) for c in t.ext["palette"]},
                         {"Jet Black": "#1B2B36", "Emerald Depths": "#04624E", "Emerald": "#7EBC89", "Sunlit Clay": "#EEB868", "Raspberry": "#D33F49"})

    def test_a_colour_outside_the_palette_is_reported(self):
        blue = {"$value": {"colorSpace": "srgb", "components": [0.0, 0.7059, 1.0], "hex": "#00b4ff"}}
        for where in (("color", "signal", "sky"), ("color", "palette", "grey", "40"), ("color", "dark", "surface", "tint")):
            tree = copy.deepcopy(TREE)
            node = tree
            for key in where[:-1]:
                node = node[key]
            node[where[-1]] = copy.deepcopy(blue)
            found = lint.check_palette(tk.Tokens(tree))
            self.assertTrue(found and rules_hit(found) == {"T6"}, where)
        tree = copy.deepcopy(TREE)
        tree["$extensions"]["com.hookprobe.brand"]["outsidePalette"].append({"token": "color.dark"})
        self.assertEqual(rules_hit(lint.check_palette(tk.Tokens(tree))), {"T6"})

    def test_more_contrast_must_be_more(self):
        self.assertEqual(lint.check_more_contrast(tk.Tokens(TREE)), [])
        tree = copy.deepcopy(TREE)
        pairs = tree["$extensions"][tk.NS]["moreContrast"]
        pairs["text.muted"], pairs["border.control"] = "text.disabled", "border.subtle"      # weaker, not stronger
        found = "\n".join(lint.check_more_contrast(tk.Tokens(tree)))
        self.assertIn("with more contrast text.muted takes text.disabled", found)
        self.assertIn("with more contrast border.control takes border.subtle", found)

    def test_low_contrast_is_reported(self):
        t = tk.Tokens(copy.deepcopy(TREE))
        t.ext["contrast"] = [{"foreground": ["surface.raised"], "background": ["surface.canvas"], "min": 4.5, "why": "test"}]
        self.assertEqual(rules_hit(lint.check_contrast(t)), {"C1"})

    def test_close_colours_are_reported(self):
        t = tk.Tokens(copy.deepcopy(TREE))
        t.ext["separation"] = [{"tokens": ["surface.canvas", "surface.raised"], "pairs": "all", "minNormal": 15, "minCvd": 6}]
        self.assertEqual(rules_hit(lint.check_separation(t)), {"C2"})

    def test_a_recorded_exception_covers_its_pair_only_and_is_still_a_floor(self):
        t = tk.Tokens(copy.deepcopy(TREE))
        pair = ["surface.canvas", "surface.raised"]
        rule = {"tokens": pair + ["surface.overlay"], "pairs": "all", "minNormal": 0, "minCvd": 0}
        normal, cvd = next(s[2:] for s in build._separation(t, pair, "dark"))
        rule.update(minNormal=normal + 1, exceptions=[{"pair": pair[::-1], "minNormal": normal - 0.1, "minCvd": 0,
                                                       "decided": "test", "why": "test"}])
        t.ext["separation"] = [rule]
        self.assertFalse([f for f in lint.check_separation(t) if "dark: surface.canvas and surface.raised" in f])
        rule["exceptions"][0]["minNormal"] = normal + 0.5
        self.assertTrue([f for f in lint.check_separation(t) if "dark: surface.canvas and surface.raised" in f])

    def test_a_bad_exception_is_reported_and_does_not_apply(self):
        pair = ["surface.canvas", "surface.raised"]
        good = {"pair": pair, "minNormal": 0, "minCvd": 0, "decided": "test", "why": "test"}
        for change in ({"pair": ["surface.canvas", "surface.raisd"]}, {"pair": ["surface.canvas"]}, {"minCvd": None}, {"minNormal": "0"},
                       {"minNormal": 99}, {"decided": ""}, {"why": ""}):
            t = tk.Tokens(copy.deepcopy(TREE))
            t.ext["separation"] = [{"tokens": pair, "pairs": "all", "minNormal": 90, "minCvd": 6, "exceptions": [dict(good, **change)]}]
            found = lint.check_separation(t)
            self.assertTrue([f for f in found if f.startswith("C2 exception")], change)
            self.assertTrue([f for f in found if "surface.canvas and surface.raised are too close" in f], change)


class Tokens(unittest.TestCase):
    def test_shipped_tokens_are_valid(self):
        self.assertEqual(tk.validate(tk.Tokens(TREE)), [])

    def test_broken_alias_is_reported(self):
        tree = copy.deepcopy(TREE)
        tree["color"]["dark"]["text"]["primary"]["$value"] = "{color.palette.nope.10}"
        self.assertTrue(any(e.startswith("T3") for e in tk.validate(tk.Tokens(tree))))

    def test_recipe_problems_are_reported(self):
        t = tk.Tokens(copy.deepcopy(TREE))
        t.ext["components"]["card"]["textColor"] = "#123456"
        t.ext["components"]["chip"]["backgroundColor"] = "{color.surface.nope}"
        self.assertEqual(len(lint.check_recipes(t)), 3)     # one raw value, one missing role in each theme

    def test_an_unknown_recipe_key_is_reported_and_does_not_stop_the_build(self):
        t = tk.Tokens(copy.deepcopy(TREE))
        t.ext["components"]["card"]["shadow"] = "{shadow.raised}"
        t.ext["components"]["card"]["$note"] = 1
        self.assertEqual(rules_hit(lint.check_recipes(t)), {"R1"})
        self.assertNotIn("shadow", build.gen_components_css(t))

    def test_a_state_recipe_is_also_the_real_state(self):
        css = build.gen_components_css(tk.Tokens(TREE))
        for rule in (".hp-button-primary:hover", ".hp-button-primary:active", ".hp-input:focus", '.hp-input[aria-invalid="true"]'):
            self.assertIn(rule + " {", css)
        self.assertNotIn(".hp-diagram-node:focus", css)     # a diagram is a picture


class Words(unittest.TestCase):
    def check(self, text):
        return rules_hit(lint.check_text(text, RULES, "x.md"))

    def test_wrong_name_and_banned_word(self):
        self.assertEqual(self.check("Hookprobe is here"), {"V1"})
        for party in ("HookProbe B.V., a company", "engaged by HookProbe OÜ (", "HookProbe Inc.", "(c) HookProbe Technologies"):   # a brand, not a company
            self.assertEqual(self.check(party), {"V1"}, party)
        self.assertEqual(self.check("HookProbe limited the port. HookProbe OUI pack."), set())
        self.assertEqual(self.check("A Seamless, military-grade system"), {"V2"})

    def test_good_text_passes(self):
        self.assertEqual(self.check("HookProbe OS runs heqk. AEGIS plans; NAPSE detects."), set())

    def test_naming_a_word_is_allowed(self):
        self.assertEqual(self.check('Do not write `Hookprobe` or "seamless".\n```\nHEQK\n```\n'), set())

    def test_a_word_inside_a_path_or_a_longer_word_is_not_a_hit(self):
        self.assertEqual(self.check("See docs/MissionControl.md and the leverages of Hydra-like names."), set())
        self.assertEqual(self.check("MissionControl is the console."), {"V1"})

    def test_review_words_fail_only_on_their_pattern(self):
        self.assertEqual(self.check("Inter is an open source font."), set())
        self.assertEqual(self.check("HookProbe is open-source."), {"V2"})

    def test_line_numbers_survive_skipped_blocks(self):
        self.assertIn("x.md:5", lint.check_text("```\na\nb\n```\nHookprobe\n", RULES, "x.md")[0])

    def test_every_pattern_compiles_and_every_group_catches_an_example(self):
        for g in RULES["banned"]:
            if g["mode"] == "never":
                for e in g["examples"]:
                    self.assertEqual(self.check(e), {"V2"}, e)
        self.assertEqual(self.check("HookProbe OS is open source"), {"V2"})


class SaidTwice(unittest.TestCase):
    """A chapter may repeat a number that the data or a program holds, and it must be the same one. Each of these had drifted by 2026-12-31."""
    NUMBER = {w: n for n, w in enumerate(("zero", "one", "two", "three", "four", "five", "six", "seven", "eight"))}

    def numbers(self, where, text, says):
        """The numbers in the one sentence that the pattern finds. A line may break anywhere in it."""
        found = re.search(says, " ".join(text.split()))
        self.assertIsNotNone(found, f"{where} has no sentence like \"{says}\". If it was reworded, change the pattern in this test")
        return [int(n) if n.isdigit() else self.NUMBER.get(n.lower(), n) for n in found.groups()]

    def test_a_number_that_a_chapter_repeats_is_the_one_we_use(self):
        rule = {c["name"]: c for c in RULES["contexts"]}
        hero = next((x["right"] for x in RULES["scenarios"] if x["situation"] == "A hero section"), "")
        top = self.numbers("rules.json", hero, r"headline of up to (\w+) words")
        tags = self.numbers("rules.json", rule["Social and community"]["rules"], r"(\w+) hashtags at most")
        self.assertEqual(self.numbers("rules.json", rule["Marketing site and campaigns"]["length"], r"Headline (\w+) words, (\w+) at the top"), [make.HEADLINE_WORDS] + top)
        series = [sum(k.startswith("series-") for k in TREE["color"]["light"]["data"])]
        for path, says, held in (("brand/09-channels.md", r"(\w+) hashtags at most", tags),
                                 ("brand/03-visual-identity.md", r"series colours in order, and stop at (\w+)", series),
                                 ("DESIGN.md", r"\*\*Charts\*\* use series 1 to (\w+)", series),
                                 ("DESIGN.md", r"headline has at most (\w+) words, (\w+) at the top of a web page", [make.HEADLINE_WORDS] + top),
                                 ("brand/04-applications.md", r"\*\*Top of a page:\*\*[^*]*headline of up to (\w+) words", top),
                                 ("brand/golden-tests.md", r"one headline of up to (\w+) words", top),
                                 ("brand/04-applications.md", r"\*\*Social card:\*\* (\d+) x (\d+)px, with text inside an? (\d+)px margin\. Headline up to (\w+) words",
                                  [make.CARD_W, make.CARD_H, make.CARD_MARGIN, make.HEADLINE_WORDS])):
            with self.subTest(path=path, says=says), open(os.path.join(ROOT, path), encoding="utf-8") as fh:
                self.assertEqual(self.numbers(path, fh.read(), says), held)

    def test_a_reader_who_asks_for_less_motion_gets_none(self):
        css = build.gen_tokens_css(tk.Tokens(TREE))
        always, less = css.split("@media (prefers-reduced-motion: reduce)")
        names = set(re.findall(r"(--hp-motion-(?:duration|transition)-[\w-]+):", always)) - {"--hp-motion-duration-instant"}
        self.assertGreater(len(names), 8)
        self.assertEqual({n: "0ms" for n in names}, dict(re.findall(r"(--hp-motion-[\w-]+): ([^;]+);", less)))


class Logo(unittest.TestCase):
    def test_curve_bounds_use_the_true_extreme(self):
        x0, y0, x1, y1 = build.path_bbox("M 0 0 C 0 10 10 10 10 0 Z")
        self.assertEqual((x0, y0, x1), (0, 0, 10))
        self.assertAlmostEqual(y1, 7.5)

    def test_unknown_path_command_stops_the_build(self):
        with self.assertRaises(SystemExit):
            build.path_bbox("M 0 0 A 1 1 0 0 0 2 2")

    def test_a_new_canvas_colour_moves_the_palette_picture_and_not_the_logo(self):
        tree = copy.deepcopy(TREE)
        tree["color"]["dark"]["surface"]["canvas"]["$value"] = "{color.palette.neutral.94}"
        t, was = tk.Tokens(tree), tk.Tokens(TREE)
        self.assertEqual(build.gen_logos(ROOT, t), build.gen_logos(ROOT, was))
        self.assertIn(f'fill="{t.hex("color.palette.neutral.94")}"/>', build.gen_palette_svg(t).splitlines()[3])
        self.assertNotEqual(build.r_signal(t, {}), build.r_signal(was, {}))


class FrontMatter(unittest.TestCase):
    def test_every_reference_resolves(self):
        """DESIGN.md is read without tokens.json, so a recipe may only point at a name defined in the same block."""
        text = build.gen_front_matter(tk.Tokens(TREE))
        names, stack = set(), []
        for line in text.splitlines():
            m = re.match(r'( *)"?([\w-]+)"?:(.*)', line)
            if not m:
                continue
            depth = len(m.group(1)) // 2
            stack[depth:] = [m.group(2)]
            names.add(".".join(stack))
            if m.group(3).strip().startswith("{"):
                names.update(".".join(stack + [k]) for k in re.findall(r"[{,] ?([\w-]+):", m.group(3)))
        refs = set(re.findall(r"\{([a-z][\w.-]+)\}", text))
        self.assertGreater(len(refs), 20)
        self.assertEqual(sorted(refs - names), [])


class Styles(unittest.TestCase):
    def hit(self, css):
        return [r for r, _, _ in lint.style_findings(css, tk.Tokens(TREE))]

    def test_each_rule_fires(self):
        for rule, css in (("S1", "a{font-size:12.5px}"), ("S1", "a{font-size:1rem}"), ("S2", "a{border-radius:6px}"), ("S3", "a{padding:8px 10px}"),
                          ("S4", "a{z-index:250}"), ("S5", "a{transition:color 0.15s}"), ("S6", "a{font-weight:800}"), ("S7", "a{outline:none}"),
                          ("S1", "a{font:700 11.5px/1 sans-serif}"), ("S6", "a{font:800 12px var(--f)}"), ("S3", "a{padding:0.7rem}"),
                          ("S7", "a{outline-style:none}"), ("S7", "a{outline-color:transparent}"), ("E1", "<b>\u2713</b>"), ("S1", "<p style={{ 'font-size': '13.5px', 'font-weight': 600, padding: '8px' }}>")):
            self.assertEqual(self.hit(css), [rule], css)

    def test_scale_values_pass(self):
        self.assertEqual(self.hit("a{font:700 12px/1.5 var(--f)}b{font:inherit}c{font:var(--t)}d{padding:0.5rem;outline-offset:0;outline:0.5px solid}"), [])
        self.assertEqual(self.hit("a{padding:8px 16px;border-radius:50%;z-index:1;transition:color 120ms;font-size:var(--x, 9px);outline:2px solid}"), [])

    def test_every_type_class_sets_tracking(self):
        """letter-spacing inherits, so a class that leaves it out picks up its parent's."""
        css = build.gen_type_css(tk.Tokens(TREE))
        self.assertEqual(css.count("  font: "), css.count("letter-spacing: "))


class Colours(unittest.TestCase):
    """Rule D1: every way to write a colour, and nothing that only looks like one."""

    def count(self, text, name):
        return sum(r == "D1" for r, _, _ in lint.style_findings(text, tk.Tokens(TREE), name))

    def test_every_way_to_write_a_colour(self):
        for text in ("a{color:red}", "a{background:oklch(0.6 0.2 20)}", "a{color:RGB(1,2,3)}", "a{color:#FFF}", "a{border:1px solid Black}",
                     "a{background:color-mix(in srgb, red 10%, transparent)}", "a{background:color(display-p3 1 0 0)}", "a{--x: tomato}",
                     "a{background:url(//a);color:#ff0000}", "a{content:'/*';color:#ff0000;quotes:'*/'}"):
            self.assertEqual(self.count(text, "x.css"), 1, text)
        for text in ("const a = 'see // x'; const s = { color: '#ff0000' };", "<p style={{ color: on() ? 'red' : 'inherit' }}/>", '<rect fill="red"/>',
                     '<p style="color:red" class="blue">x</p>', "el.style.background = 'gold';", "<style>a{color:red}</style>",
                     "<b style={{ 'border-color': `red` }}/>", "<p>one // two</p><b style={{ color: '#f00' }}/>"):
            self.assertEqual(self.count(text, "x.tsx"), 1, text)

    def test_what_is_not_a_colour(self):
        for text in ("a{color:var(--hp-red)}", "a{background:url(red.png)}", "a{color:inherit;white-space:pre}", "a{font-family:'Red Hat'}", "/* red #fff */"):
            self.assertEqual(self.count(text, "x.css"), 0, text)
        for text in ("<p style={{ color: s === 'red' ? 'var(--a)' : 'inherit' }}/>", "<p style={{ color: { red: 'var(--a)', 'blue': 'inherit' }[x] }}/>",
                     "const x = 'red';", "// was red #fff", "<p>a red light</p>", "const u = 'https://a/b';", "<b>&#1234;</b>", "type P = { color: string };"):
            self.assertEqual(self.count(text, "x.tsx"), 0, text)


class Repository(unittest.TestCase):
    """Rules that read files, on a small copy so the repository is never written to."""

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)
        for d in ("brand", "tools/brand", "os/mission-control/src/styles", "os/mission-control/src/store"):
            shutil.copytree(os.path.join(ROOT, d), os.path.join(self.root, d), ignore=shutil.ignore_patterns("__pycache__"))
        for f in ("tokens.json", "DESIGN.md", "README.md", *SHOWN, *lint.LOGO_COPIES, *build.DEVICE_PAGES, *build.SCRIPTS, *PROOFS, *SCENES):
            os.makedirs(os.path.dirname(os.path.join(self.root, f)), exist_ok=True)
            shutil.copy(os.path.join(ROOT, f), os.path.join(self.root, f))

    def append(self, rel, text):
        with open(os.path.join(self.root, rel), "a", encoding="utf-8") as fh:
            fh.write(text)

    def test_clean_copy_passes(self):
        self.assertEqual(lint.check(self.root), [])

    def test_a_public_sentence_loses_its_proof(self):
        os.remove(os.path.join(self.root, next(f for f in PROOFS if "metal-evidence" in f)))
        errs = lint.check(self.root)
        self.assertEqual(rules_hit(errs), {"K3"}, errs)

    def test_a_name_with_no_value_or_a_retired_one_fails(self):
        self.assertEqual(lint.ui_names(self.root), ({}, {}))             # the real stylesheets, as copied
        self.append("os/mission-control/src/styles/shell.css",
                    ".x { --hp-own: 1px; margin: var(--hp-own); color: var(--hp-no-such-name); box-shadow: var(--hp-glow-purple); }\n")
        unknown, gone = lint.ui_names(self.root)
        self.assertEqual(list(unknown), ["--hp-no-such-name"])           # --hp-own is set in the file itself
        self.assertEqual(list(gone), ["--hp-glow-purple"])
        self.assertEqual(sum(e.startswith("N1 ") for e in lint.check(self.root)), 2)

    def test_a_faint_name_as_text_fails(self):
        t = tk.Tokens(tk.load(self.root))
        faint = lint.faint_names(t)
        self.assertIn("--hp-border", faint)
        self.assertNotIn("--hp-canvas", faint)                           # a surface is the text of a light button
        self.assertIn("--hp-color-status-critical", faint)               # Raspberry is about 3:1 on a dark surface
        self.assertIn("--hp-red", faint)                                 # the old name the bridge maps to it
        self.assertNotIn("--hp-color-status-critical-fg", faint)
        self.assertEqual(faint["--hp-color-status-ok"][1], "light")      # Emerald is text on dark only, so text takes the -fg name
        self.assertNotIn("--hp-color-status-ok-fg", faint)
        self.assertEqual(lint.check_text_colour(self.root, t), [])       # the real stylesheets, as copied
        self.append("os/mission-control/src/styles/shell.css",
                    ".x { color: var(--hp-red); border-color: var(--hp-red); background-color: var(--hp-red); }\n"
                    ".y { color: var(--hp-color-status-critical-fg); }\n")
        hits = [e for e in lint.check(self.root) if e.startswith("C3 ")]
        self.assertEqual(len(hits), 1, hits)                             # the text only: a border or a fill may take it

    def c3(self, name, text):
        rel = "os/mission-control/src/styles/" + name
        with open(os.path.join(self.root, rel), "w", encoding="utf-8") as fh:
            fh.write(text)
        hits = lint.check_text_colour(self.root, tk.Tokens(TREE))
        os.remove(os.path.join(self.root, rel))
        return len(hits)

    def test_faint_text_is_found_however_it_is_set(self):
        for name, text in (
                ("z.tsx", "<p style={{ color: bad() ? 'var(--hp-red)' : 'var(--hp-color-status-ok-fg)' }}/>"), ("z.tsx", '<text x="1" fill="var(--hp-red)">3</text>'),
                ("z.tsx", "const tone = (s: string) => s === 'bad' ? 'var(--hp-red)' : 'inherit';\nconst a = <p style={{ color: tone(x) }}/>;"),
                ("z.tsx", "el.style.color = 'var(--hp-red)';"), ("z.css", ".x { color: var(--hp-text-primary, var(--hp-red)); }"),
                ("z.css", ".x { --tone: var(--hp-red); }\n.y { color: var(--tone); }"), ("z.css", ".x { color: var(--hp-border); }"),
                ("z.css", "text { fill: var(--hp-red); }"), ("z.css", ".x { color: var(--hp-color-text-disabled); }")):
            self.assertEqual(self.c3(name, text), 1, text)
        for name, text in (
                ("z.tsx", "<p style={{ color: bad() ? 'var(--hp-color-status-critical-fg)' : 'inherit', 'border-color': 'var(--hp-red)' }}/>"),
                ("z.tsx", '<rect fill="var(--hp-red)"/>'), ("z.css", ".x { background: var(--hp-text-primary); color: var(--hp-void); }"),
                ("z.css", ".x:disabled { color: var(--hp-color-text-disabled); }")):
            self.assertEqual(self.c3(name, text), 0, text)

    def test_every_rule_fires_on_its_wrong_example_and_not_on_its_right_one(self):
        """The examples people and agents read are run, so a rule and its explanation cannot drift apart."""
        place = {"css": "os/mission-control/src/styles/{}.css", "tsx": "os/mission-control/src/styles/{}.tsx", "md": "brand/{}.md",
                 "svg": "assets/{}.svg", "brief": "brand/briefs/{}.json"}
        cards = [c for c in RULES["checks"] if "as" in c]
        for side in ("wrong", "right"):
            for c in cards:
                text = c[side] if c["as"] != "svg" else f'<svg xmlns="http://www.w3.org/2000/svg">{c[side]}</svg>'
                with open(os.path.join(self.root, place[c["as"]].format("example-" + c["id"])), "w", encoding="utf-8") as fh:
                    fh.write(text)
            if side == "right":
                self.assertEqual(build.main(["--root", self.root]), 0)
            errs = lint.check(self.root)
            for c in cards:
                mine = {e.split()[0] for e in errs if "example-" + c["id"] in e}
                self.assertEqual(mine - {"G1", "P2"}, {c["id"]} if side == "wrong" else set(), (c["id"], side, errs))

    def test_a_template_may_not_load_or_run_anything(self):
        for bad in ('<script src="https://example.com/x.js"></script>', '<link rel="stylesheet" href="//example.com/x.css">', '<img src="https://example.com/a.png">'):
            with open(os.path.join(self.root, "brand/templates/x.html"), "w", encoding="utf-8") as fh:
                fh.write(bad)
            self.assertEqual(rules_hit(lint.check_templates(self.root, tk.Tokens(TREE))), {"P1"}, bad)

    def test_the_browser_icon_wears_the_colour_of_the_logo(self):
        icon = os.path.join(self.root, "os/mission-control/public/favicon.svg")
        with open(icon, encoding="utf-8") as fh:
            text = fh.read()
        self.assertEqual(lint.check_logos(self.root), [])
        with open(icon, "w", encoding="utf-8") as fh:
            fh.write(text.replace(TREE["color"]["signal"]["jet-black"]["$value"]["hex"].lower(), "#0d1221"))
        self.assertEqual(rules_hit(lint.check_logos(self.root)), {"L1"})

    def test_a_file_the_build_does_not_make_is_refused(self):
        for rel, rule in (("brand/logo/hookprobe-logo-pink.svg", "L1"), ("brand/dist/old.css", "G1")):
            with open(os.path.join(self.root, rel), "w", encoding="utf-8") as fh:
                fh.write('<svg xmlns="http://www.w3.org/2000/svg"/>')
            self.assertEqual(rules_hit(lint.check(self.root)), {rule}, rel)
            os.remove(os.path.join(self.root, rel))

    def test_a_script_that_draws_has_no_colour_of_its_own(self):
        t = tk.Tokens(tk.load(self.root))
        for rel, names in build.SCRIPTS.items():
            path = os.path.join(self.root, rel)
            with open(path, encoding="utf-8") as fh:
                code = fh.read()
            used = set(re.findall(r"var\(--([a-z0-9-]+)\)|c\['([a-z]+)'\]", code))
            self.assertEqual({a or b for a, b in used} - {"mono", "sans"}, set(names), rel)
            block = build.COLOUR_BLOCK.search(code)[2]
            for change, stale, own in ((code.replace(block, block.replace("#1B2B36", "#00FF00", 1)), [rel], 0),
                                       (code + '\nX = "color: #00ff00;"\n', [], 1), (code, [], 0)):
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(change)
                self.assertEqual(build.stale(self.root), stale, rel)
                self.assertEqual(len(lint.check_shown_colours(self.root, t)), own, rel)
        # What tells one state from another must be seen on the page and on a panel; what is read as text needs more.
        for rel, floor, names in (("tools/factory/view.py", 3, "ok failed blocked started skipped unknown nr focus"),
                                  ("os/kernel/tools/gen-validation.py", 3, "metal qemu block"),
                                  ("os/kernel/tools/gen-validation.py", 4.5, "metal qemu ink ink-dim ink-faint"),
                                  ("tools/pi4-wsensor/wsensor-dashboard.py", 3, "off-line bad-line"),
                                  ("tools/pi4-wsensor/wsensor-dashboard.py", 4.5, "ok off fg mute"),
                                  ("tools/release-gate/score.py", 4.5, "txt sub done")):
            for theme in tk.THEMES:
                for name in names.split():
                    for ground in ("surface.canvas", "surface.raised"):
                        seen = colorlab.contrast(t.opaque(theme, build.SCRIPTS[rel][name]), t.opaque(theme, ground))
                        self.assertGreaterEqual(round(seen, 1), floor, (rel, theme, name, ground))

    def record(self, name, **fields):
        rec = {**HELD["assets"]["kernel-diagram"], "id": name, "claims": [], **fields}
        with open(os.path.join(self.root, f"brand/records/assets/{name}.json"), "w", encoding="utf-8") as fh:
            json.dump(rec, fh)

    def test_every_picture_and_template_has_a_record(self):
        self.assertEqual(lint.check_assets(ROOT), [])
        for rel, want in (("docs/a/x.svg", 1), ("assets/x.svg", 1), ("brand/templates/x.html", 1), ("docs/research/x.svg", 0), ("hardware/x.svg", 0)):
            os.makedirs(os.path.dirname(os.path.join(self.root, rel)), exist_ok=True)
            self.append(rel, "<svg/>")
            self.assertEqual(len(lint.check_assets(self.root)), want, rel)
            self.record("mine", file=rel, state="draft")
            self.assertEqual(len(lint.check_assets(self.root)), want, rel)              # a draft is not looked at yet
            self.record("mine", file=rel)
            self.assertEqual(lint.check_assets(self.root), [], rel)
            os.remove(os.path.join(self.root, rel))
            os.remove(os.path.join(self.root, "brand/records/assets/mine.json"))

    def test_a_page_does_not_show_what_is_replaced(self):
        self.record("architecture-diagram", file="assets/hookprobe-os-architecture.svg", state="superseded", supersededBy="kernel-diagram")
        self.assertEqual(build.main(["--root", self.root]), 0)          # our own list drops the link by itself
        self.assertEqual(lint.check_assets(self.root), ["P2 README.md: shows assets/hookprobe-os-architecture.svg, which is superseded: take `kernel-diagram`"])

    def test_the_figures_of_the_monthly_report(self):
        newest = max(records.day(r["checked"]) for r in HELD["claims"].values())      # a claim compared again later is no fault
        f = lint.figures(self.root, newest)
        self.assertEqual({k: sum(v.values()) for k, v in f["states"].items()}, {k: len(HELD[k]) for k in records.KINDS})
        self.assertEqual((f["unread"], f["due"], f["drift"], f["colours"][1]), (0, {k: [] for k in records.KINDS}, 0, 0))
        self.append("os/mission-control/src/styles/shell.css", ".x { color: #FF6B6B; }\n")
        self.record("mine", state="draft")
        self.append("brand/records/claims/broken.json", "{")
        f = lint.figures(self.root, newest + datetime.timedelta(days=731))
        self.assertEqual((f["unread"], f["drift"], f["colours"][1], f["states"]["assets"]["draft"]), (1, 1, 1, 1))
        self.assertEqual({k: len(v) for k, v in f["due"].items()}, {k: sum(r["state"] in records.LIVE for r in HELD[k].values()) + (k == "assets") for k in records.KINDS})      # and the draft above

    def test_the_list_of_uses(self):
        self.append("assets/twin.svg", lint.read(self.root, "assets/hookprobe-os-architecture.svg"))
        out = lint.used(self.root)
        self.assertIn("architecture-diagram: README.md", out)
        self.assertIn("same content: assets/hookprobe-os-architecture.svg, assets/twin.svg", out)

    def test_a_bitmap_is_looked_at_by_a_person_and_again_when_it_changes(self):
        for rel, want in (("docs/assets/x.PNG", 1), ("assets/deep/er/x.webp", 1), ("docs/research/x.png", 0), ("docs/factory/traces/x.gif", 0)):
            os.makedirs(os.path.dirname(os.path.join(self.root, rel)), exist_ok=True)
            with open(os.path.join(self.root, rel), "wb") as fh:
                fh.write(b"one")
            self.assertEqual(len(lint.check_assets(self.root)), want, rel)
            self.record("mine", file=rel, sha256=hashlib.sha256(b"one").hexdigest())
            self.assertEqual(lint.check_assets(self.root), [], rel)
            with open(os.path.join(self.root, rel), "wb") as fh:
                fh.write(b"two")
            self.assertEqual(len(lint.check_assets(self.root)), want, rel)
            os.remove(os.path.join(self.root, "brand/records/assets/mine.json"))
            os.rename(os.path.join(self.root, rel), os.path.join(self.root, "last"))
        os.rename(os.path.join(self.root, "last"), os.path.join(self.root, "docs/assets/x.png"))
        self.assertEqual(rules_hit(lint.check(self.root)), {"P2"})      # and the gate asks for it

    def test_a_drawing_holds_only_colours_of_the_palette(self):
        svg = '<svg xmlns="http://www.w3.org/2000/svg"><rect width="1" height="1" fill="%s"/></svg>'
        t = tk.Tokens(tk.load(self.root))
        for rel in ("assets/x.svg", "docs/assets/x.svg"):
            for colour, want in (("#D33F49", set()), ("rgb(255,255,255)", set()), ("#00e08a", {"D1"}), ("#0f8", {"D1"}),
                                 ("rgb(1, 2, 3)", {"D1"}), ("hsl(120, 50%, 50%)", {"D1"}), ("orange", {"D1"}), ("Tomato", {"D1"}), ("white", set()), ("none", set()), ("currentColor", set()),
                                 ("oklch(60% 0.2 30)", {"D1"}), ("lab(50 20 30)", {"D1"}), ("hwb(30 10% 10%)", {"D1"}), ("color(display-p3 1 0.5 0)", {"D1"}),
                                 ("color-mix(in srgb, #D33F49 40%, transparent)", set()), ("color-mix(in oklch, var(--line) 60%, transparent)", set()),
                                 ("color-mix(in srgb, #0f8 40%, transparent)", {"D1"}), ("color-mix(in srgb, #D33F49, #04624E)", {"D1"})):
                with open(os.path.join(self.root, rel), "w", encoding="utf-8") as fh:
                    fh.write(svg % colour)
                self.assertEqual(rules_hit(lint.check_shown_colours(self.root, t)), want, (rel, colour))
            os.rename(os.path.join(self.root, rel), os.path.join(self.root, "last"))
        os.rename(os.path.join(self.root, "last"), os.path.join(self.root, rel))
        self.assertEqual(rules_hit(lint.check(self.root)), {"D1", "P2"})      # and the gate asks for it, and for its record

    def test_a_colour_name_counts_only_where_a_colour_is_expected(self):
        ours = {"#ffffff"}
        for name, text, want in (("x.css", "a { color: tan; border: 1px solid Navy }", 2), ("x.css", ".gold { margin: 0 } /* orange */", 0), ("x.css", "a { background: url(red.png) }", 0),
                                 ("x.html", "<p>An orange, a red alert and a tan line</p>", 0), ("x.html", '<p style="color: orange">x</p><style>b { fill: red }</style>', 2),
                                 ("x.tsx", "<p style={{ color: on ? 'crimson' : 'white' }}>gold</p>", 1), ("x.tsx", "<p style={on ? { color: 'crimson' } : {}}>{list.map((x) => <b>{x}</b>)}</p>", 1),
                                 ("x.astro", "---\nconst s = [{ label: 'Approved', color: 'green' }];\n---\n<p class={s[0].color}>x</p>", 0),
                                 ("x.astro", "---\nconst s = [{ color: 'green' }];\n---\n{s.map((x) => <rect fill=\"orange\"/>)}<style>b { color: red }</style>", 2),
                                 ("x.svg", '<svg><path stroke="teal"/><text>teal</text></svg>', 1)):
            self.assertEqual(len(lint.foreign_colours(text, ours, src=lint._source(text, name))), want, text)

    def test_a_new_page_anywhere_takes_our_colours_and_fonts(self):
        t = tk.Tokens(tk.load(self.root))
        for rel, want in (("os/new/page.html", {"D1", "F1"}), ("tools/x/style.css", {"D1", "F1"}), ("legacy/v1/x.css", set()), ("docs/adr/x.html", set())):
            os.makedirs(os.path.dirname(os.path.join(self.root, rel)), exist_ok=True)
            with open(os.path.join(self.root, rel), "w", encoding="utf-8") as fh:
                fh.write("<style>a { color: #00B4FF; font-family: Orbitron }</style>" if rel.endswith("html") else "a { color: #00B4FF; font: 700 12px/1.5 Orbitron, monospace }")
            self.assertEqual(rules_hit(e for e in lint.check_shown_colours(self.root, t) + lint.check_fonts(self.root, t) if rel in e), want, rel)

    def test_every_piece_place_and_profile_agrees_with_its_template_and_its_room(self):
        path = os.path.join(self.root, channels.DATA)
        good = channels.load(self.root)

        def found(change):
            d = json.loads(json.dumps(good))
            change(d)
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(d, fh)
            return [e.split(": ", 1)[1] for e in channels.findings(self.root, RULES, lint.check_text)]
        field = {"field": "Bio", "max": 150}
        self.assertEqual(found(lambda d: None), [])
        for change, want in ((lambda d: d["pieces"][0].update(id="nowhere"), 6), (lambda d: d["pieces"].append(d["pieces"][0]), 1), (lambda d: d["pieces"][0].update(safe=[400, 0, 400, 0]), 1),
                             (lambda d: d["pieces"][0].pop("source"), 1), (lambda d: d["pieces"][0].update(template="none.html"), 2), (lambda d: d["profiles"][0]["fields"].append({**field, "text": "x" * 151}), 1),
                             (lambda d: d["profiles"][0]["fields"].append({**field, "text": "Hookprobe is an AI-powered platform."}), 2), (lambda d: d["profiles"][0]["fields"].append({**field, "from": ["No such text"]}), 1),
                             (lambda d: d["places"].append({"group": "x", "place": "x", "state": "made", "note": "soon"}), 1), (lambda d: d["places"][0].update(state="maybe"), 1)):
            errs = found(change)
            self.assertGreaterEqual(len(errs), 1, want)
            self.assertLessEqual(len(errs), want, errs)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({**good, "places": good["places"][:1] + [{**good["places"][1], "state": "maybe"}]}, fh)
        self.assertEqual(rules_hit(lint.check(self.root)) - {"G1"}, {"K1"})      # and the gate asks for it

    def test_the_dot_grid_has_one_geometry_and_one_lit_dot(self):
        data = channels.load(ROOT)
        post = next(p for p in data["pieces"] if p["id"] == "post")

        def found(ground="ink", rect='x="0" y="336" width="544" height="144"', at='cx="376" cy="408"', r="4", more=""):
            return channels.dot_findings(post, data["dots"], f'<div class="side {ground}"><svg class="field" aria-hidden="true"><rect {rect} fill="url(#nodes)"/>'
                                         f'<circle class="hit" {at} r="{r}"/><circle class="ring" {at} r="11"/>{more}</svg><div class="safe"></div></div>')
        self.assertEqual(found(), [])
        for errs, want in ((found(ground="paper"), "Jet Black only"), (found(more='<circle class="hit" cx="8" cy="8" r="4"/>'), "one lit dot"), (found(more='<line x1="0"/>'), "one lit dot"),
                           (found(at='cx="380" cy="408"'), "place of a dot"), (found(r="9"), "place of a dot"), (found(rect='x="0" y="330" width="544" height="144"'), "keeps its step"),
                           (found(at='cx="376" cy="200"'), "inside the grid"), (found(rect='x="96" y="336" width="320" height="144"'), "edge to edge"), (found(rect='x="0" y="368" width="544" height="112"'), "at least 12 dots wide and 8 high")):
            self.assertEqual(len(errs), 1, errs)
            self.assertIn(want, errs[0])

    def test_a_piece_is_laid_out_by_its_diagonal(self):
        data, sizes = channels.load(ROOT), {"display-lg": 60.0}
        post = {"id": "post", "unit": "px", "size": [1080, 1350], "scale": 2}          # drawn at 540 by 675: its diagonal is 864

        def found(width="190px", head="display-lg", **change):
            body = f'<img src="../logo/hookprobe-logo-white.svg" alt="HookProbe" style="width:{width}"><h1 class="hp-type-expressive-{head}">x</h1>'
            return channels.layout_findings({**post, **change}, data["layout"], body, sizes)
        self.assertEqual(found(), [])
        self.assertIn("the logo is 11.6 % of the diagonal wide", found("100px")[0])
        self.assertIn("the logo is 34.7 %", found("300px")[0])
        sizes["display-lg"] = 40.0
        self.assertIn("letters of 4.6 % of the diagonal; it needs 5 %", found()[0])
        self.assertEqual(found("100px", id="letterhead"), [])                            # it stands under `free`, with its reason
        self.assertEqual(channels.layout_findings({"id": "x", "unit": "mm", "size": [120, 160]}, data["layout"], '<img src="hookprobe-logo-ink.svg" style="width:44mm">', sizes), [])
        self.assertTrue(all(len(why) > 20 for why in data["layout"]["free"].values()))

    def test_the_two_rule_pictures_show_the_rule_as_it_is(self):
        out = build.outputs(ROOT)
        logo, layout = out[guide.LOGO], out[guide.LAYOUT]
        for words in guide.NEVER + ("120 px or more", "20 px or more", "16 px or more"):
            self.assertIn(f">{words}<", logo)
        rule = channels.load(ROOT)["layout"]
        for words in (f"Free edge: {rule['edge']} %", f"Logo: {rule['logo'][1]} % wide", f"Letters {rule['letters']} % or more, {rule['lines']} lines."):
            self.assertIn(words, layout)
        for svg in (logo, layout):
            ET.fromstring(svg)
            self.assertEqual(len(re.findall(f'<circle[^>]* fill="{tk.Tokens(TREE).hex("color.light.brand.accent")}"', svg)), 1)          # one dot is lit

    def test_a_parked_piece_is_made_only_by_name_and_says_so(self):
        made = []
        with mock.patch.object(export, "one", lambda b, w, o, p, final=False: made.append(p["id"]) or ""), mock.patch.object(export, "crowded", lambda *a: []), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(export.main(["--browser", "none", "--out", os.path.join(self.root, "kit")]), 0)
            parked = {p["id"] for p in channels.load(ROOT)["pieces"] if p.get("parked")}
            self.assertTrue(made and parked)
            self.assertFalse(parked & set(made))
            made.clear()
            export.main(["--browser", "none", "--out", os.path.join(self.root, "kit"), "--only", "leaflet"])
        self.assertEqual(made, ["leaflet"])

    def test_a_piece_has_the_size_of_its_entry(self):
        css = channels.css(channels.load(ROOT), tk.Tokens(TREE), build.type_parts)
        self.assertIn("@page business-card { size: 91mm 61mm; margin: 0; }", css)
        self.assertIn("#youtube-banner .side { width: 1280px; height: 720px; zoom: 2; }", css)
        self.assertIn("#business-card .safe { inset: 8mm 8mm 8mm 8mm; }", css)
        self.assertNotIn("clamp(", css)           # a piece has one size, so its type does not change with the window

    def test_television_and_paper_values(self):
        self.assertEqual([colorlab.bt709(h, 8) for h in ("#FFFFFF", "#000000")], [(235, 128, 128), (16, 128, 128)])
        self.assertEqual((colorlab.bt709("#FFFFFF", 10), colorlab.bt709("#FF0000", 8)), ((940, 512, 512), (63, 102, 240)))
        for h, want in (("#FFFFFF", (100, 0, 0)), ("#000000", (0, 0, 0)), ("#FF0000", (54.3, 80.8, 69.9))):
            for got, w in zip(colorlab.lab_d50(h), want):
                self.assertAlmostEqual(got, w, delta=0.1)

    def test_an_export_without_our_fonts_is_called_a_draft(self):
        for name in ("SpaceGrotesk[wght].ttf", "SpaceGrotesk-Italic.ttf", "Inter.woff2", "notes.txt"):
            with open(os.path.join(self.root, name), "w", encoding="utf-8"):
                pass
        self.assertEqual({k: os.path.basename(v) for k, v in export.find_fonts(self.root).items()}, {"Space Grotesk": "SpaceGrotesk[wght].ttf", "Inter": "Inter.woff2"})
        self.assertEqual(export.find_fonts(None), {})

    def test_a_piece_and_its_print_file_hold_our_fonts_only(self):
        self.assertIn(":root { --hp-font-family-ui: var(--hp-font-family-sans); }", lint.read(ROOT, "brand/dist/pieces.css"))
        ours = b"<< /BaseFont /AAAAAA+SpaceGrotesk-Light /FontName /BAAAAA+Inter-Regular >>"
        self.assertEqual(export.other_fonts(ours), [])
        packed = b"5 0 obj << >> stream\n" + zlib.compress(b"<< /BaseFont /CAAAAA+.SFNS-Bold >>") + b"\nendstream"
        self.assertEqual(export.other_fonts(ours + packed), [".SFNS-Bold"])

    def test_a_site_elsewhere_is_held_to_our_colours_fonts_and_words(self):
        site = os.path.join(self.root, "last")
        os.makedirs(os.path.join(site, "src"))
        for text, want in (("<p style={{ color: '#00B4FF' }}>Hookprobe</p>", {"D1", "V1"}), ("<p style={{ color: 'rgb(27 43 54 / 0.5)', fontFamily: 'Inter' }}>HookProbe</p>", set()), ("<p>AI-powered</p>", {"V2"}),
                           ("<p style={{ fontFamily: 'Orbitron' }}>One node's detection becomes everyone's protection</p>", {"F1", "V3"})):
            with open(os.path.join(site, "src/a.tsx"), "w", encoding="utf-8") as fh:
                fh.write(text)
            errs = lint.check_site(site, tk.Tokens(TREE), RULES)
            self.assertEqual(rules_hit(errs), want, text)
            _, counts = lint.over(errs, {})
            self.assertEqual(lint.over(errs, counts)[0], [])
            self.assertEqual(lint.over(errs, {})[0], errs)
        for extra, want in (("", set()), (".x { color: #00B4FF; }", {"D1"})):       # our own file, copied; then edited there
            with open(os.path.join(site, "src/a.tsx"), "w", encoding="utf-8") as fh, open(os.path.join(site, "src/tokens.css"), "w", encoding="utf-8", newline="\n") as copy_:
                copy_.write(lint.read(ROOT, "brand/dist/tokens.css") + extra)
            self.assertEqual(rules_hit(lint.check_site(site, tk.Tokens(TREE), RULES)), want)

    def test_a_font_is_read_in_every_form_it_is_written(self):
        t = tk.Tokens(TREE)
        for code, name, want in (("a{font-family:'Red Hat', sans-serif}", "x.css", 1), ("a{font:700 12px/1.5 'Red Hat',monospace}", "x.css", 1), ('<text font-family="Red Hat, Arial">', "x.svg", 1),
                                 ("<p style={{ fontFamily: 'Red Hat' }}>", "x.tsx", 1), ("a{font-family:Orbitron,Exo}", "x.css", 2), ("a{font-family:var(--x, Inter)}", "x.css", 0),
                                 ('<text font-family="JetBrains Mono, Consolas, monospace">', "x.svg", 0), ("a{font:inherit}b{font:700 12px/1.5 var(--hp-font-mono)}", "x.css", 0),
                                 ("a{font-family:Inter}", "x.css", 0), ("/* font-family: Orbitron */", "x.css", 0)):
            self.assertEqual(len(lint.font_findings(lint._source(code, name), t)), want, code)
        headline = lint._source("a{font-family:var(--hp-font-family-display)}b{font-family:'Space Grotesk'}", "x.css")
        self.assertEqual((len(lint.font_findings(headline, t)), len(lint.font_findings(headline, t, product=True))), (0, 2))

    def test_an_approved_line_is_written_as_it_is(self):
        for text, want in (("One node's detection. Everyone's protection.", set()), ("One node’s detection.\nEveryone’s protection.", set()), ("**One node's detection → everyone's protection**", {"V3"}),
                           ('We say "One node\'s detection is everyone\'s protection".', {"V3"}), ("Read every line, verify each and every boot.", {"V3"}), ("Read the documentation. Read every line. Verify every boot.", set()), ("One node reports a detection.", set()),
                           ("Give every network its own security operations centre, run by the people who own the network.", set()), ("Your network's own security operations center.", {"V3"}),
                           ("HookProbe OS is an AI-native security operating system.", set()), ("`One node's detection becomes everyone's protection.`", set())):
            self.assertEqual(rules_hit(lint.check_text(text, RULES, "x.md")), want, text)

    def test_a_mission_control_spec_names_no_colour_of_an_old_look(self):
        t = tk.Tokens(tk.load(self.root))
        for rel in ("docs/architecture/MissionControl.md", "docs/design/mission-control-ui-requirements.md"):
            self.assertIn(rel, lint.SHOWN_SPECS)
            os.makedirs(os.path.dirname(os.path.join(self.root, rel)), exist_ok=True)
            for row, want in (("| links | #00B4FF |", {"D1"}), ("| critical | #D33F49 |", set()), ("Emerald, issue #1386", set())):
                with open(os.path.join(self.root, rel), "w", encoding="utf-8") as fh:
                    fh.write(row + "\n")
                self.assertEqual(rules_hit(lint.check_shown_colours(self.root, t)), want, (rel, row))

    def test_a_page_the_kernel_serves_is_one_file_with_the_approved_logo(self):
        with open(os.path.join(self.root, "brand/logo/hookprobe-logo-white.svg"), encoding="utf-8") as fh:
            art = [round(float(v) * 10) for d in build.SHAPE.findall(fh.read()) for v in re.findall(r"-?[\d.]+", d)]
        for rel in build.DEVICE_PAGES:
            with open(os.path.join(self.root, rel), encoding="utf-8") as fh:
                page = fh.read()
            for outside in ("var(", "<link", "<script", "<img", "url(", "http", "@import"):
                self.assertNotIn(outside, page, rel)
            # Walk the small path: every point is the point of the artwork, to a tenth of a unit.
            walked, x, y, start = [], 0, 0, (0, 0)
            for cmd, args in re.findall(r"([mlcz])([^mlcz]*)", build.SHAPE.search(page)[1]):
                if cmd == "z":
                    x, y = start
                    continue
                n = [round(float(v) * 10) for v in re.findall(r"-?[\d.]+", args)]
                points = [v + (y if k % 2 else x) for k, v in enumerate(n)]
                walked += points
                x, y = points[-2:]
                start = (x, y) if cmd == "m" else start
            self.assertEqual(walked, art, rel)
            self.append(rel, "<!-- by hand -->")
            self.assertEqual(rules_hit(lint.check(self.root)), {"G1"}, rel)
            with open(os.path.join(self.root, rel), "w", encoding="utf-8") as fh:
                fh.write(page)

    def test_the_logo_drawn_in_the_product_is_the_approved_one(self):
        for rel in lint.LOGO_COPIES:
            path = os.path.join(self.root, rel)
            with open(path, encoding="utf-8") as fh:
                was = fh.read()
            letter = "41.4913" if "41.4913" in was else "1579.57"      # LogoMark.tsx draws the letters too
            for now in (was.replace("1579.57", "1580.57", 1), was.replace(letter, "40.5", 1), was.replace("</svg>", '<path d="M 0 0 L 10 10 L 20 20 L 30 30 Z"/></svg>'), None):
                self.assertNotEqual(now, was)
                os.remove(path)
                if now is not None:
                    with open(path, "w", encoding="utf-8") as fh:
                        fh.write(now)
                self.assertEqual(rules_hit(lint.check_logos(self.root)), {"L1"}, rel)
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(was)
            self.assertEqual(lint.check_logos(self.root), [])

    def test_a_template_may_not_read_a_name_that_is_gone(self):
        self.append("brand/templates/layout.css", ".x { color: var(--hp-color-data-series-9); }\n.y { --hp-own: 0; gap: var(--hp-own); }\n")
        self.assertEqual([e.split()[0] for e in lint.check_templates(self.root, tk.Tokens(TREE))], ["N1"])

    def test_words_and_symbols_a_stylesheet_shows(self):
        css = "os/mission-control/src/styles/shell.css"
        self.append(css, ".x::before { content: 'Hookprobe seamless'; }\n.whitelist { gap: 0; }\n")
        self.assertEqual(len(lint.ui_words(self.root, RULES)[css]), 2)          # a class name is not shown
        self.append(css, ".x::after { content: '\\2713'; }\n")
        self.assertEqual(rules_hit(lint.check(self.root)), {"W1", "E1"})

    def test_a_debt_paid_to_zero_cannot_come_back(self):
        css = "os/mission-control/src/styles/global.css"
        path, base = os.path.join(self.root, css), os.path.join(self.root, lint.BASELINE)
        with open(path, encoding="utf-8") as fh, open(base, encoding="utf-8") as was:
            clean, kept = fh.read(), json.load(was)
        kept["debt"]["S7"] = {css: 1}                                    # one removed outline is allowed ...
        with open(base, "w", encoding="utf-8") as fh:
            json.dump(kept, fh)
        self.append(css, ".x { outline: none; }\n")
        self.assertEqual(lint.check(self.root), [])
        with open(path, "w", encoding="utf-8") as fh:                    # ... and then it is paid
            fh.write(clean)
        self.assertEqual(lint.update_baseline(self.root), 0)
        with open(base, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["debt"]["S7"], {})
        self.append(css, ".x { outline: none; }\n")
        self.assertEqual(lint.update_baseline(self.root), 1)
        self.assertEqual(rules_hit(lint.check(self.root)), {"S7"})

    def test_a_paid_debt_shows_as_a_baseline_to_lower(self):
        f, base = "os/mission-control/src/styles/global.css", os.path.join(self.root, "tools/brand/baseline.json")
        self.append(f, "\n.x { color: #123456; }\n")                      # a debt of its own: the real one may be paid
        with open(base, encoding="utf-8") as fh:
            kept = json.load(fh)
        counts = lint.ui_debt(self.root, tk.Tokens(tk.load(self.root)))
        kept["debt"]["D1"] = dict(counts["D1"])
        with open(base, "w", encoding="utf-8") as fh:
            json.dump(kept, fh)
        self.assertFalse(any(line.startswith(f"D1 {f}:") for line in lint.lowerable(self.root, counts)))
        counts["D1"][f] -= 1
        self.assertTrue(any(line.startswith(f"D1 {f}:") for line in lint.lowerable(self.root, counts)))

    def test_edited_output_is_stale(self):
        self.append("brand/dist/tokens.css", "/* edit */\n")
        self.assertEqual(rules_hit(lint.check(self.root)), {"G1"})

    def test_edited_and_unapproved_logo(self):
        self.append("brand/logo/hookprobe-logo-ink.svg", " ")
        self.append("README.md", '\n<img src="assets/hookprobe-logo.svg">\n')
        self.assertEqual(rules_hit(lint.check(self.root)), {"G1", "L1"})

    def test_new_hard_coded_colour_and_ratchet(self):
        self.append("os/mission-control/src/styles/global.css", "\n.x { color: #123456; }\n")
        self.assertEqual(rules_hit(lint.check(self.root)), {"D1"})
        self.assertEqual(lint.update_baseline(self.root), 1)

    def test_new_off_scale_value_and_symbol(self):
        self.append("os/mission-control/src/styles/global.css", "\n.x { font-size: 12.5px; }\n.x::before { content: '\u2713'; }\n")
        self.assertEqual(rules_hit(lint.check(self.root)), {"S1", "E1"})

    def test_the_browser_colour_is_the_canvas(self):
        self.assertEqual(lint.check_theme_colour(tk.repo_root(), tk.Tokens(TREE)), [])
        page = "os/mission-control/src/layouts/Shell.astro"
        os.makedirs(os.path.dirname(os.path.join(self.root, page)), exist_ok=True)
        self.append(page, '<meta name="theme-color" content="#202020" />\n')
        self.assertEqual(lint.check(self.root), [])
        self.append(page, '<meta name="theme-color" content="#0d1221" />\n')
        self.assertEqual(rules_hit(lint.check(self.root)), {"D1"})

    def test_the_drift_report_survives_a_rule_with_no_debt(self):
        for rel in list(lint.ui_sources(self.root)):
            os.remove(os.path.join(self.root, rel))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(lint.drift(self.root), 0)
        self.assertIn("D1: 0\n", out.getvalue())

    def test_every_document_of_ours_is_read(self):
        ours = ("docs/design/new.md", "os/kernel/NEW.md", ".github/PULL_REQUEST_TEMPLATE.md")
        others = ("docs/adr/0001-old.md", "legacy/v1/README.md", "os/drivers/firmware/x/LICENSE.md", "os/ui/node_modules/a/README.md")
        for rel in ours + others:
            os.makedirs(os.path.dirname(os.path.join(self.root, rel)), exist_ok=True)
            self.append(rel, "Hookprobe runs on `HEQK`.\n")
        self.assertEqual(sorted(e.split(":")[0] for e in lint.check(self.root)), sorted(f"V1 {rel}" for rel in ours))

    def test_a_template_gets_no_allowance(self):
        self.append("brand/templates/layout.css", ".x { padding: 7px; color: #123456; }\n")
        self.assertEqual(rules_hit(lint.check(self.root)), {"S3", "D1"})

    def test_colour_in_a_comment_is_not_debt(self):
        self.append("os/mission-control/src/styles/global.css", "\n/* was #123456 */\n")
        self.assertEqual(lint.check(self.root), [])

    def test_new_wrong_word_in_the_interface_and_ratchet(self):
        self.append("os/mission-control/src/store/mock.ts", "\nexport const note = 'Hookprobe keeps a whitelist';\n")
        self.assertEqual(rules_hit(lint.check(self.root)), {"W1"})
        self.assertEqual(lint.update_baseline(self.root), 1)

    def test_a_word_in_an_interface_comment_is_not_debt(self):
        self.append("os/mission-control/src/store/mock.ts", "\n// the old whitelist name\n")
        self.assertEqual(lint.check(self.root), [])

    def test_a_picture_that_runs_or_loads_is_refused(self):
        for bad in ('<style>a{fill:URL(https://example.com/p)}</style>', '<style>a{background:image-set("https://example.com/p" 1x)}</style>',
                    '<style>@\\69mport "https://example.com/t.css";</style>', '<rect style="fill:u\\72l(https://example.com/p)"/>',
                    '<style>a{animation:x 1s}</style>', '<img xmlns="http://www.w3.org/1999/xhtml" src="https://example.com/a.png"/>', '<script>1</script>', '<rect onload="x()"/>', '<use href="https://example.com/a.svg#b"/>', '<rect style="fill:url(https://example.com/p)"/>',
                    '<animateTransform attributeName="transform"/>', '<style>@import url(https://example.com/t.css);</style>', '<style>a{fill:url(https://example.com/p)}</style>'):
            with open(os.path.join(self.root, "brand/logo/extra.svg"), "w", encoding="utf-8") as fh:
                fh.write(f'<svg xmlns="http://www.w3.org/2000/svg">{bad}</svg>')
            self.assertEqual(rules_hit(lint.check_pictures(self.root)), {"P1"}, bad)
        with open(os.path.join(self.root, "brand/logo/extra.svg"), "w", encoding="utf-8") as fh:
            fh.write('<svg xmlns="http://www.w3.org/2000/svg"><path marker-end="url(#a)" d="M0 0"/><use href="#b"/></svg>')
        self.assertEqual(lint.check_pictures(self.root), [])
        for before in ('<?xml-stylesheet href="https://example.com/x.css"?>', '<!DOCTYPE svg SYSTEM "https://example.com/x.dtd">',
                       '<?xml version="1.0" encoding="iso-8859-1"?>'):
            with open(os.path.join(self.root, "brand/logo/extra.svg"), "w", encoding="utf-8") as fh:
                fh.write(before + '<svg xmlns="http://www.w3.org/2000/svg"/>')
            self.assertEqual(rules_hit(lint.check_pictures(self.root)), {"P1"}, before)
        with open(os.path.join(self.root, "brand/logo/extra.svg"), "wb") as fh:
            fh.write('<svg xmlns="http://www.w3.org/2000/svg"/>'.encode("utf-16"))
        self.assertEqual(rules_hit(lint.check_pictures(self.root)), {"P1"})

    def brief(self, name, data):
        with open(os.path.join(self.root, "brand/briefs", name), "w", encoding="utf-8") as fh:
            fh.write(data if isinstance(data, str) else json.dumps(data))

    def test_a_bad_brief_is_reported_and_makes_no_picture(self):
        self.brief("a.json", {"kind": "social-card", "request": "test", "headline": "A seamless and revolutionary platform for every single network anywhere"})
        self.brief("b.json", "{not json")
        self.brief("c.json", {"kind": "poster", "request": "test"})
        errs = lint.check(self.root)
        self.assertEqual(rules_hit(errs), {"B1", "V2"})
        self.assertEqual({re.search(r"briefs/(\w)\.json", e).group(1) for e in errs if e.startswith("B1")}, {"a", "b", "c"})
        self.assertFalse([rel for rel in build.outputs(self.root) if "/made/a-" in rel or "/made/c-" in rel])

    def test_a_picture_left_behind_by_a_removed_brief_is_reported(self):
        os.remove(os.path.join(self.root, "brand/briefs/social-brand-line.json"))
        errs = lint.check(self.root)
        self.assertEqual(rules_hit(errs), {"B1"})
        self.assertEqual(len(errs), 2)          # the dark and the light picture

    def test_a_new_brief_needs_its_picture_built(self):
        self.brief("d.json", {"kind": "social-card", "request": "test", "headline": "Read every line. Verify every boot."})
        self.assertEqual(rules_hit(lint.check(self.root)), {"G1"})
        self.assertEqual(build.main(["--root", self.root]), 0)
        self.assertEqual(lint.check(self.root), [])
        with open(os.path.join(self.root, "brand/dist/made/d-light.svg"), encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn('"request": "test"', text)
        self.assertNotIn("#FFFFFF\" d=", text)         # the ink lockup on the light card


class Briefs(unittest.TestCase):
    NODES = [{"id": "a", "label": "A", "col": 0, "row": 0}, {"id": "b", "label": "B", "col": 1, "row": 1}]

    def diagram(self, **change):
        d = {"kind": "diagram", "request": "test", "title": "T", "nodes": copy.deepcopy(self.NODES), "edges": [{"from": "a", "to": "b"}]}
        d.update(change)
        return make.problems(d, "x", LIMITS)

    def test_a_good_diagram_has_no_problems(self):
        self.assertEqual(self.diagram(), [])

    def test_diagram_problems(self):
        self.assertTrue(self.diagram(edges=[{"from": "a", "to": "zz"}]))
        self.assertTrue(self.diagram(edges=[{"from": "a", "to": "a"}]))
        self.assertTrue(self.diagram(nodes=self.NODES + [{"id": "c", "label": "C", "col": 0, "row": 0}]))
        self.assertTrue(self.diagram(nodes=[dict(n, focus=True) for n in self.NODES]))
        self.assertTrue(self.diagram(nodes=[dict(self.NODES[0], label="x" * 40), self.NODES[1]]))
        self.assertTrue(self.diagram(colour="#FF0000"))        # a brief says what to show, never how it looks
        self.assertTrue(self.diagram(nodes=[dict(self.NODES[0], fill="#f00"), self.NODES[1]]))
        self.assertTrue(self.diagram(edges=[{"from": "a", "to": "b", "colour": "red"}]))

    def test_every_line_of_a_card_has_to_fit(self):
        card = {"kind": "social-card", "request": "test", "headline": "Short"}
        self.assertEqual(make.problems(dict(card, eyebrow="HookProbe OS", status="Built, not proven"), "x", LIMITS), [])
        for change in ({"eyebrow": "wide words " * 20}, {"headline": "w" * 60}, {"lead": "w" * 90}):
            self.assertTrue(any("wide" in p for p in make.problems(dict(card, **change), "x", LIMITS)), change)

    def test_a_card_carries_a_real_claim_status(self):
        card = {"kind": "social-card", "request": "test", "headline": "Short"}
        for status in LIMITS["statuses"]:
            self.assertEqual(make.problems(dict(card, status=status), "x", LIMITS), [], status)
        for status in ("Certified by everyone", "Retired", "pre-release", ""):
            self.assertTrue(make.problems(dict(card, status=status), "x", LIMITS), status)

    def test_a_wrong_kind_of_value_is_a_problem_and_never_an_error(self):
        for col in ("1", 1.5, -1, True, None):
            self.assertTrue(self.diagram(nodes=[self.NODES[0], dict(self.NODES[1], col=col)]), col)
        self.assertTrue(self.diagram(nodes=[self.NODES[0], dict(self.NODES[1], label=7)]))
        self.assertTrue(self.diagram(nodes=[self.NODES[0], dict(self.NODES[1], note=["n"])]))
        self.assertTrue(self.diagram(edges=[{"from": "a", "to": "b", "label": 3}]))
        self.assertTrue(self.diagram(nodes="a b"))
        self.assertTrue(self.diagram(title=["T"]))
        self.assertTrue(self.diagram(title="x" * 60))          # wider than a picture two columns wide
        self.assertTrue(make.problems({"kind": "social-card", "request": "test", "headline": ["Short"]}, "x", LIMITS))

    def test_card_limits(self):
        card = {"kind": "social-card", "request": "test", "headline": "one two three four five six seven eight nine"}
        self.assertTrue(any("9 words" in p for p in make.problems(card, "x", LIMITS)))
        card = {"kind": "social-card", "request": "test", "headline": "Short", "lead": " ".join(["word"] * 31)}
        self.assertTrue(any("31 words" in p for p in make.problems(card, "x", LIMITS)))
        self.assertTrue(make.problems({"kind": "social-card", "headline": "No request"}, "x", LIMITS))

    def test_an_edge_between_rows_and_columns_bends_once(self):
        d, _x, _y, _anchor = make._edge({"col": 0, "row": 0}, {"col": 1, "row": 1})
        self.assertEqual(re.sub(r"[\d. ]", "", d), "MHVH")

    def test_design_tool_script_covers_every_colour_role_in_both_themes(self):
        t = tk.Tokens(TREE)
        steps = json.loads(build.gen_figcraft(t))
        colours = [s["params"] for s in steps if s["params"].get("type") == "color"]
        self.assertEqual(len(colours), len([p for p in build.themed_paths(t, "dark") if t.type_of(p) == "color"]))
        self.assertTrue(all(set(c["values"]) == {"dark", "light"} and re.fullmatch(r"#[0-9A-F]{6}([0-9A-F]{2})?", c["values"]["dark"]) for c in colours))

    def test_design_library_has_a_component_for_every_recipe_and_only_names_what_it_makes(self):
        t = tk.Tokens(TREE)
        steps = json.loads(build.gen_figcraft_library(t))
        by = lambda command: [s["params"] for s in steps if s["command"] == command]      # noqa: E731
        variables, styles = {p["name"] for p in by("variable.create")}, {p["name"] for p in by("style.create")}
        frames = [p for p in by("frame.create")]
        self.assertEqual([p["name"] for p in frames][:len(build.recipes(t))], list(build.recipes(t)))
        used = set(re.findall(r'"\$var": "([^"]+)"', json.dumps(steps))) | {p["variable"] for p in by("variable.bind")}
        self.assertEqual(used - variables, set())
        self.assertEqual({p["style"] for p in by("style.apply")} - styles, set())
        self.assertNotIn("#", json.dumps([s for s in steps if s["command"] != "variable.create"]))      # no colour outside a variable
        self.assertEqual(len(by("instance.create")), len(build.recipes(t)) * len(build.THEMES))

    def test_design_library_numbers_layers_the_way_the_tool_does(self):
        """Layers are numbered from 2 in the order they are made. Instances come last, so nothing counts on their numbers."""
        steps, made, kinds = json.loads(build.gen_figcraft_library(tk.Tokens(TREE))), 2, {}
        for s in steps:
            c, p = s["command"], s["params"]
            for ref in [p.get("parent"), p.get("component")] + list(p.get("ids", [])):
                self.assertIn(ref, list(kinds) + [None], (c, p))
            if c == "text.create":
                self.assertEqual(kinds[p["parent"]], "frame.create")
            self.assertFalse(c in ("frame.create", "text.create") and "instance.create" in kinds.values())
            if c in ("frame.create", "text.create"):
                kinds[made] = c
                made += 1
            elif c == "instance.create":
                kinds[-len(kinds)] = c

    def test_a_state_recipe_takes_the_values_of_the_recipe_it_is_a_state_of(self):
        r = build.recipes(tk.Tokens(TREE))
        self.assertEqual(r["button-primary-hover"][1], "button-primary")
        self.assertEqual(r["button-primary-hover"][0]["rounded"], r["button-primary"][0]["rounded"])
        self.assertNotEqual(r["button-primary-hover"][0]["backgroundColor"], r["button-primary"][0]["backgroundColor"])
        self.assertIsNone(r["button-primary"][1])


class Guidance(unittest.TestCase):
    """What an agent is told: every rule has its card, the guide answers the questions, and the queue writes true issues."""

    def test_every_rule_the_code_reports_has_a_card(self):
        code = ""
        for f in ("lint.py", "tokens.py", "styles.py", "channels.py", "records.py", "pages.py", "story.py"):
            with open(os.path.join(ROOT, "tools/brand", f), encoding="utf-8") as fh:
                code += fh.read()
        self.assertEqual(sorted(c["id"] for c in RULES["checks"]), sorted(set(re.findall(r"[\"']([A-Z]\d)(?=[ \"'])", code))))
        self.assertIn("Do this instead", lint.explain(RULES, "c3"))
        self.assertEqual(lint.explain(RULES, "Z9"), "")

    def test_the_guide_answers_every_question(self):
        with open(os.path.join(ROOT, "DESIGN.md"), encoding="utf-8") as fh:
            guide = " ".join(fh.read().split()).lower()
        for q in RULES["questions"]:
            self.assertEqual([f for f in q["facts"] if f.lower() not in guide], [], q["ask"])
            self.assertEqual([f for f in q["never"] if f.lower() in guide and f not in ("HEQK",)], [], q["ask"])

    def test_the_print_inks_cover_the_palette_and_keep_text_in_one_ink(self):
        ext = tk.Tokens(TREE).ext
        inks = ext["print"]["inks"]
        self.assertEqual({i["token"] for i in inks if "token" in i}, {c["token"] for c in ext["palette"]})
        for i in inks:
            self.assertTrue(len(i["cmyk"]) == 4 and all(0 <= v <= 100 for v in i["cmyk"]), i)
            self.assertLessEqual(sum(i["cmyk"]), 300, i["name"])                    # more ink does not dry on coated paper
            if "token" not in i:
                self.assertEqual(i["cmyk"][:3], [0, 0, 0], i["name"])               # small text in four inks prints blurred

    def test_the_instructions_of_the_agents_are_checked_too(self):
        self.assertIn(".claude/agents/os-architect.md", lint.documents(ROOT))

    def test_the_guide_stays_short(self):
        size = os.path.getsize(os.path.join(ROOT, "DESIGN.md"))
        self.assertLess(size, 32 * 1024, "every agent run reads DESIGN.md: remove something before adding more")

    def suggest(self, css):
        return [name for _line, _lit, name in work.colour_work(source.Source(css, "x.css"), tk.Tokens(TREE))]

    def test_a_name_is_suggested_by_meaning_and_by_what_is_drawn(self):
        for css, name in (("a{color:#FF6B6B}", "--hp-color-status-critical-fg"), ("a{border-color:rgba(255,107,107,.4)}", "--hp-color-status-critical-border"),
                          ("a{background:rgba(255,170,0,.1)}", "--hp-color-status-attention-subtle"), ("a{background:#00FF9D}", "--hp-color-status-ok"),
                          ("a{border:1px solid rgba(0,180,255,.3)}", "--hp-color-border-accent"),
                          ("a{color:var(--hp-green);background:rgba(74,222,128,.1)}", "--hp-color-status-ok-subtle")):      # not in the old palette: the rule itself says which
            self.assertEqual(self.suggest(css), [name], css)
        for css in ("a{color:#F87171}", "a{background:rgba(255,255,255,.04)}", "a{color:var(--hp-green);border-color:rgba(255,255,255,.1)}",
                    "a{box-shadow:0 0 4px #FF6B6B}", "a{background:linear-gradient(#00B4FF, #00FF9D)}", "a{--x:#FF6B6B}",
                    "a{color:var(--hp-green);border-color:var(--hp-amber);background:rgba(74,222,128,.1)}"):
            self.assertEqual(set(self.suggest(css)), {None}, css)                   # no sure answer, so none is given

    def test_every_suggestion_is_a_name_that_exists_and_passes(self):
        t = tk.Tokens(TREE)
        known, faint = {t.css_var(p) for p in t.index}, lint.faint_names(t)
        for what in ("text", "border", "tint", "area", "shape"):
            for role in work.STATUSES + ("accent",):
                name = work.suggest(t, role, what)
                self.assertIn(name, known | {None})
                if what == "text":
                    self.assertNotIn(name, faint)

    def test_the_next_issues_name_real_lines(self):
        t = tk.Tokens(TREE)
        sources = {"a/x.css": source.Source("a{color:red}\n" + "b{color:#FF6B6B}\n" * 12, "x.css")}
        text = work.next_ui(sources, t)
        self.assertEqual(text.count("`#FF6B6B`"), work.BATCH)
        self.assertIn("lines 2 to 9", text)
        self.assertNotIn("red`", text)
        self.assertEqual(work.next_ui({"a/x.css": source.Source("a{color:red}", "x.css")}, t), "")


class Themes(unittest.TestCase):
    def test_a_role_missing_from_one_theme_is_reported(self):
        tree = copy.deepcopy(TREE)
        del tree["color"]["light"]["text"]["muted"]
        self.assertEqual(rules_hit(lint.check_themes(tk.Tokens(tree))), {"T5"})
        self.assertEqual(lint.check_themes(tk.Tokens(TREE)), [])


if __name__ == "__main__":
    unittest.main()
