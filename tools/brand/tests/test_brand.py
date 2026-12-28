# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The brand gate must fail when it should. Each test breaks one thing and expects its rule to say so."""
import copy
import json
import os
import re
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import build  # noqa: E402
import colorlab  # noqa: E402
import lint  # noqa: E402
import make  # noqa: E402
import tokens as tk  # noqa: E402

ROOT = tk.repo_root()
TREE = tk.load(ROOT)
with open(os.path.join(ROOT, "brand/rules.json"), encoding="utf-8") as _fh:
    RULES = json.load(_fh)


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
                          ("E1", "<b>\u2713</b>"), ("S1", "<p style={{ 'font-size': '13.5px', 'font-weight': 600, padding: '8px' }}>")):
            self.assertEqual(self.hit(css), [rule], css)

    def test_scale_values_pass(self):
        self.assertEqual(self.hit("a{padding:8px 16px;border-radius:50%;z-index:1;transition:color 120ms;font-size:var(--x, 9px);outline:2px solid}"), [])

    def test_every_type_class_sets_tracking(self):
        """letter-spacing inherits, so a class that leaves it out picks up its parent's."""
        css = build.gen_type_css(tk.Tokens(TREE))
        self.assertEqual(css.count("  font: "), css.count("letter-spacing: "))


class Repository(unittest.TestCase):
    """Rules that read files, on a small copy so the repository is never written to."""

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)
        for d in ("brand", "tools/brand", "os/mission-control/src/styles", "os/mission-control/src/store"):
            shutil.copytree(os.path.join(ROOT, d), os.path.join(self.root, d), ignore=shutil.ignore_patterns("__pycache__"))
        os.makedirs(os.path.join(self.root, "assets"))
        for f in ("tokens.json", "DESIGN.md", "README.md", "assets/hookprobe-logo.svg"):
            shutil.copy(os.path.join(ROOT, f), os.path.join(self.root, f))

    def append(self, rel, text):
        with open(os.path.join(self.root, rel), "a", encoding="utf-8") as fh:
            fh.write(text)

    def test_clean_copy_passes(self):
        self.assertEqual(lint.check(self.root), [])

    def test_a_name_with_no_value_or_a_retired_one_fails(self):
        self.assertEqual(lint.ui_names(self.root), ({}, {}))             # the real stylesheets, as copied
        self.append("os/mission-control/src/styles/shell.css",
                    ".x { --hp-own: 1px; margin: var(--hp-own); color: var(--hp-no-such-name); box-shadow: var(--hp-glow-purple); }\n")
        unknown, gone = lint.ui_names(self.root)
        self.assertEqual(list(unknown), ["--hp-no-such-name"])           # --hp-own is set in the file itself
        self.assertEqual(list(gone), ["--hp-glow-purple"])
        self.assertEqual(sum(e.startswith("N1 ") for e in lint.check(self.root)), 2)

    def test_a_faint_fill_as_text_fails(self):
        t = tk.Tokens(tk.load(self.root))
        faint = lint.faint_fills(t)
        self.assertIn("--hp-color-status-critical", faint)               # Raspberry is about 3:1 on a dark surface
        self.assertIn("--hp-red", faint)                                 # the old name the bridge maps to it
        self.assertNotIn("--hp-color-status-critical-fg", faint)
        self.assertNotIn("--hp-color-status-ok", faint)
        self.assertEqual(lint.check_text_colour(self.root, t), [])       # the real stylesheets, as copied
        self.append("os/mission-control/src/styles/shell.css",
                    ".x { color: var(--hp-red); border-color: var(--hp-red); background-color: var(--hp-red); }\n"
                    ".y { color: var(--hp-color-status-critical-fg); }\n")
        hits = [e for e in lint.check(self.root) if e.startswith("C3 ")]
        self.assertEqual(len(hits), 1, hits)                             # the text only: a border or a fill may take it

    def test_a_paid_debt_shows_as_a_baseline_to_lower(self):
        t = tk.Tokens(tk.load(self.root))
        counts = lint.ui_debt(self.root, t)
        f = max(counts["D1"], key=counts["D1"].get)                      # a file this small copy holds in full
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
        for bad in ('<script>1</script>', '<rect onload="x()"/>', '<use href="https://example.com/a.svg#b"/>', '<rect style="fill:url(https://example.com/p)"/>',
                    '<animateTransform attributeName="transform"/>', '<style>@import url(https://example.com/t.css);</style>', '<style>a{fill:url(https://example.com/p)}</style>'):
            with open(os.path.join(self.root, "brand/logo/extra.svg"), "w", encoding="utf-8") as fh:
                fh.write(f'<svg xmlns="http://www.w3.org/2000/svg">{bad}</svg>')
            self.assertEqual(rules_hit(lint.check_pictures(self.root)), {"P1"}, bad)
        with open(os.path.join(self.root, "brand/logo/extra.svg"), "w", encoding="utf-8") as fh:
            fh.write('<svg xmlns="http://www.w3.org/2000/svg"><path marker-end="url(#a)" d="M0 0"/><use href="#b"/></svg>')
        self.assertEqual(lint.check_pictures(self.root), [])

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
        return make.problems(d, "x")

    def test_a_good_diagram_has_no_problems(self):
        self.assertEqual(self.diagram(), [])

    def test_diagram_problems(self):
        self.assertTrue(self.diagram(edges=[{"from": "a", "to": "zz"}]))
        self.assertTrue(self.diagram(edges=[{"from": "a", "to": "a"}]))
        self.assertTrue(self.diagram(nodes=self.NODES + [{"id": "c", "label": "C", "col": 0, "row": 0}]))
        self.assertTrue(self.diagram(nodes=[dict(n, focus=True) for n in self.NODES]))
        self.assertTrue(self.diagram(nodes=[dict(self.NODES[0], label="x" * 40), self.NODES[1]]))
        self.assertTrue(self.diagram(colour="#FF0000"))        # a brief says what to show, never how it looks

    def test_a_wrong_kind_of_value_is_a_problem_and_never_an_error(self):
        for col in ("1", 1.5, -1, True, None):
            self.assertTrue(self.diagram(nodes=[self.NODES[0], dict(self.NODES[1], col=col)]), col)
        self.assertTrue(self.diagram(nodes=[self.NODES[0], dict(self.NODES[1], label=7)]))
        self.assertTrue(self.diagram(nodes=[self.NODES[0], dict(self.NODES[1], note=["n"])]))
        self.assertTrue(self.diagram(edges=[{"from": "a", "to": "b", "label": 3}]))
        self.assertTrue(self.diagram(nodes="a b"))
        self.assertTrue(self.diagram(title=["T"]))
        self.assertTrue(self.diagram(title="x" * 60))          # wider than a picture two columns wide
        self.assertTrue(make.problems({"kind": "social-card", "request": "test", "headline": ["Short"]}, "x"))

    def test_card_limits(self):
        card = {"kind": "social-card", "request": "test", "headline": "one two three four five six seven eight nine"}
        self.assertTrue(any("9 words" in p for p in make.problems(card, "x")))
        card = {"kind": "social-card", "request": "test", "headline": "Short", "lead": " ".join(["word"] * 31)}
        self.assertTrue(any("31 words" in p for p in make.problems(card, "x")))
        self.assertTrue(make.problems({"kind": "social-card", "headline": "No request"}, "x"))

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


class Themes(unittest.TestCase):
    def test_a_role_missing_from_one_theme_is_reported(self):
        tree = copy.deepcopy(TREE)
        del tree["color"]["light"]["text"]["muted"]
        self.assertEqual(rules_hit(lint.check_themes(tk.Tokens(tree))), {"T5"})
        self.assertEqual(lint.check_themes(tk.Tokens(TREE)), [])


if __name__ == "__main__":
    unittest.main()
