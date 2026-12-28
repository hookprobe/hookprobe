#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Brand gate: does the repository follow tokens.json and brand/rules.json? Rules are listed in brand/05-governance.md.

    tools/brand/lint.py                   check everything; exit 1 on any finding
    tools/brand/lint.py --text FILE...    check only the wording of the given files (any page, deck export or draft)
    tools/brand/lint.py --css FILE...     check the style values of the given files, strictly
    tools/brand/lint.py --drift           list the brand debt that is allowed today: the queue of work. Never fails
    tools/brand/lint.py --update-baseline record LOWER counts for Mission Control (it refuses to raise one)

Standard library only, no network.
"""
import argparse
import glob
import hashlib
import json
import os
import re
import sys
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import build  # noqa: E402
import colorlab  # noqa: E402
import make  # noqa: E402
import styles  # noqa: E402
import tokens as tk  # noqa: E402

PUBLIC = ("README.md", "DESIGN.md", "brand/*.md", "brand/templates/*.html", "docs/getting-started/**/*.md")
UI = "os/mission-control/src"
BASELINE = "tools/brand/baseline.json"
UI_TEXT = (".tsx", ".astro", ".ts")
RECORDS = ("docs/adr/", "docs/factory/", "docs/research/")      # dated records: they keep the words of their day
PICTURES = ("assets/*.svg", "brand/logo/*.svg", "brand/dist/**/*.svg")
SVG_ACTIVE = ("script", "foreignObject", "iframe", "image", "audio", "video", "animate", "animateTransform", "animateMotion", "set")
RAW_COLOUR = re.compile(r"#(?:[0-9a-fA-F]{8}|[0-9a-fA-F]{6}|[0-9a-fA-F]{3,4})(?![0-9a-zA-Z_-])|\b(?:rgb|hsl)a?\(\s*\d")
COMMENT = re.compile(r"/\*.*?\*/|<!--.*?-->|(?<![:\"'])//[^\n]*", re.S)
LOGO_REF = re.compile(r"[\w./-]*hookprobe-(?:logo|emblem|app-tile)[\w-]*\.(?:svg|png)")
# Text that names a thing instead of using it: generated tables, code, links, quotations, front matter.
SKIP = [re.compile(p, re.S | re.M) for p in (
    r"\A---\n.*?\n---\n", r"<!-- BEGIN GENERATED:([a-z0-9-]+) -->.*?<!-- END GENERATED:\1 -->", r"^```.*?^```", r"<!--.*?-->",
    r"`[^`\n]*`", r"\]\([^)\n]*\)", r"https?://\S+", r"\"[^\"\n]{1,200}\"", r"“[^”]{1,200}”")]


def read(root, rel):
    with open(os.path.join(root, rel), encoding="utf-8") as fh:
        return fh.read()


def blank(text: str, pattern) -> str:
    """Remove matches but keep every newline, so line numbers stay true."""
    return pattern.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)


def check_contrast(t) -> list:
    out = []
    for rule in t.ext["contrast"]:
        for theme in tk.THEMES:
            for fg in rule["foreground"]:
                for bg in rule["background"]:
                    c = colorlab.contrast(t.opaque(theme, fg), t.opaque(theme, bg))
                    if c < rule["min"]:
                        out.append(f"C1 {theme}: {fg} on {bg} is {c:.2f}:1, needs {rule['min']}:1 ({rule['why']})")
    return out


def check_separation(t) -> list:
    out = []
    for rule in t.ext["separation"]:
        # A recorded exception lowers the floor for one named pair only, and is itself a floor: the pair may not get closer.
        recorded = {}
        for e in rule.get("exceptions", []):
            pair = e.get("pair") if isinstance(e.get("pair"), list) else []
            floors = [e.get("minNormal"), e.get("minCvd")]
            if len(set(pair)) != 2 or any(p not in rule["tokens"] for p in pair):
                out.append(f"C2 exception {pair}: it must name two different tokens of the rule {rule.get('name', rule['tokens'])}")
            elif any(isinstance(f, bool) or not isinstance(f, (int, float)) or f < 0 for f in floors):
                out.append(f"C2 exception {pair}: minNormal and minCvd must both be numbers")
            elif floors[0] > rule["minNormal"] or floors[1] > rule["minCvd"]:
                out.append(f"C2 exception {pair}: an exception may only lower the rule's floors")
            elif not e.get("decided") or not e.get("why"):
                out.append(f"C2 exception {pair}: it needs who decided it and why")
            else:
                recorded[frozenset(pair)] = e
        for theme in tk.THEMES:
            for a, b, normal, cvd in build._separation(t, rule["tokens"], theme, rule["pairs"]):
                floor = recorded.get(frozenset((a, b)), rule)
                if normal < floor["minNormal"] or cvd < floor["minCvd"]:
                    out.append(f"C2 {theme}: {a} and {b} are too close ({normal:.1f} normal, {cvd:.1f} colour-blind; "
                               f"need {floor['minNormal']} and {floor['minCvd']})")
    return out


def check_recipes(t) -> list:
    out = []
    for name, props in t.ext["components"].items():
        for key, value in props.items():
            if key.startswith("$"):
                continue
            if key not in build.RECIPE_KEYS or not isinstance(value, str):
                out.append(f"R1 component {name}.{key}: " + (f"not a recipe property. Known: {', '.join(build.RECIPE_KEYS)}" if isinstance(value, str) else "the value must be text"))
                continue
            m = tk.ALIAS.match(value) if isinstance(value, str) else None
            if not m:
                if isinstance(value, str) and RAW_COLOUR.search(value):
                    out.append(f"R1 component {name}.{key}: raw colour {value}")
                continue
            path = m.group(1)
            parts = path.split(".")
            if parts[0] in tk.THEMED_ROOTS and parts[1] not in tk.THEMES + ("palette", "signal"):
                wanted = [t.themed(th, ".".join(parts[1:])) for th in tk.THEMES] if parts[0] == "color" else \
                    [".".join([parts[0], th] + parts[1:]) for th in tk.THEMES]
            else:
                wanted = [path]
            out += [f"R1 component {name}.{key}: {w} does not exist" for w in wanted if w not in t.index]
    return out


def literal(word: str) -> str:
    """The word on its own: not inside a longer word, a path or a file name."""
    return r"(?<![\w./-])" + re.escape(word) + r"(?![\w-]|[./]\w)"


def word_hits(text: str, rules: dict) -> list:
    """(rule, line, message) for every wrong name and banned word in `text`, as it stands."""
    out = []

    def hits(pattern, flags=0):
        for m in re.finditer(pattern, text, flags):
            yield text.count("\n", 0, m.start()) + 1, m.group(0)
    for term in rules["terms"]:
        for word in term["never"]:
            out += [("V1", n, f"'{w}' should be '{term['canonical']}'") for n, w in hits(literal(word))]
    for group in rules["banned"]:
        # mode "never": every example fails. mode "review": the word has honest uses, so only the group's patterns fail.
        for p in group.get("patterns", []) + ([literal(w) for w in group["examples"]] if group["mode"] == "never" else []):
            out += [("V2", n, f"'{w}'. {group['why']} Write instead: {group['instead']}") for n, w in hits(p, re.I)]
    return out


def check_text(text: str, rules: dict, where: str) -> list:
    for pattern in SKIP:
        text = blank(text, pattern)
    return [f"{rule} {where}:{n}: {msg}" for rule, n, msg in word_hits(text, rules)]


def check_themes(t) -> list:
    """Every role exists in every theme, so no screen falls back to another theme's value."""
    sets = {th: {p.split(".", 2)[2] for p in build.themed_paths(t, th)} for th in tk.THEMES}
    return [f"T5 {th}: role {rel} is missing (it exists in another theme)"
            for th in tk.THEMES for rel in sorted(set().union(*sets.values()) - sets[th])]


GREY_CHROMA = 0.02      # OKLCH chroma. The greys measure 0.013 at most; Jet Black, the least colourful brand colour, measures 0.030.


def _hexes(v):
    """Every colour written inside a resolved token value."""
    if isinstance(v, dict):
        if isinstance(v.get("hex"), str):
            yield v["hex"].upper()
        for x in v.values():
            yield from _hexes(x)
    elif isinstance(v, list):
        for x in v:
            yield from _hexes(x)


def check_palette(t) -> list:
    """The palette is the named brand colours and greys. No other token may hold a colour of its own."""
    out = []
    named = sorted(str(c.get("token")) for c in t.ext.get("palette", []))
    signals = sorted(p for p in t.index if p.startswith("color.signal."))
    if named != signals:
        out.append(f"T6 color.signal: it must hold exactly the named brand colours ({', '.join(named)}); it holds {', '.join(signals)}")
    for p in t.index:
        if p.startswith("color.palette.") and colorlab.oklch(t.hex(p))[1] > GREY_CHROMA:
            out.append(f"T6 {p}: {t.hex(p)} is not a grey. Only greys may be added to the five brand colours")
    allowed = {t.hex(p) for p in t.index if p.startswith(("color.palette.", "color.signal."))}
    exempt = []
    for e in t.ext.get("outsidePalette", []):
        if not isinstance(e, dict) or not e.get("token") or not e.get("why"):
            out.append(f"T6 outsidePalette {e}: it needs a token and why")
        else:
            exempt.append(e["token"])
    for p in t.index:
        if p.startswith(("color.palette.", "color.signal.")) or any(p == x or p.startswith(x + ".") for x in exempt):
            continue
        for hx in sorted(set(_hexes(t.resolve(p))) - allowed):
            out.append(f"T6 {p}: {hx} is not a palette colour. Use one of the five or a grey")
    return out


def check_pictures(root) -> list:
    """An SVG is shown by browsers and by GitHub, so it holds drawing only: nothing that runs, loads or moves."""
    out = []
    for g in PICTURES:
        for path in sorted(glob.glob(os.path.join(root, g), recursive=True)):
            rel = os.path.relpath(path, root)
            try:
                tree = ET.parse(path)
            except ET.ParseError as e:
                out.append(f"P1 {rel}: not well-formed XML ({e})")
                continue
            for el in tree.iter():
                tag = el.tag.rsplit("}", 1)[-1]
                if tag in SVG_ACTIVE:
                    out.append(f"P1 {rel}: <{tag}> is not allowed in a brand picture")
                if tag == "style" and ("@import" in (el.text or "") or "url(" in (el.text or "").replace("url(#", "")):
                    out.append(f"P1 {rel}: <style> loads from outside the file")
                for k, v in el.attrib.items():
                    k = k.rsplit("}", 1)[-1]
                    if k.startswith("on") or (k == "href" and not v.startswith("#")) or "url(" in v.replace("url(#", ""):
                        out.append(f"P1 {rel}: <{tag} {k}> runs code or loads from outside the file")
    return out


def check_briefs(root, rules) -> list:
    out = []
    for name, (brief, _sha) in make.load(root).items():
        rel = f"{make.BRIEFS}/{name}.json"
        if brief is None:
            out.append(f"B1 {rel}: not valid JSON")
            continue
        out += [f"B1 {make.BRIEFS}/{p}" for p in make.problems(brief, name + ".json")]
        out += check_text("\n".join(make.strings(brief)), rules, rel)
    made, wanted = os.path.join(root, make.MADE), build.outputs(root)
    for f in sorted(os.listdir(made)) if os.path.isdir(made) else []:
        if f"{make.MADE}/{f}" not in wanted:
            out.append(f"B1 {make.MADE}/{f}: no valid brief makes this picture. Delete it, or fix its brief")
    return out


def public_files(root) -> list:
    found = set()
    for g in PUBLIC:
        found.update(os.path.relpath(p, root) for p in glob.glob(os.path.join(root, g), recursive=True))
    return sorted(found)


def check_logos(root) -> list:
    assets = json.loads(read(root, "brand/assets.json"))["assets"]
    out, approved = [], {a["path"] for a in assets}
    for a in assets:
        path = os.path.join(root, a["path"])
        if not os.path.isfile(path):
            out.append(f"L1 {a['path']}: listed as an approved asset but missing")
            continue
        with open(path, "rb") as fh:
            if hashlib.sha256(fh.read()).hexdigest() != a["sha256"]:
                out.append(f"L1 {a['path']}: checksum does not match brand/assets.json")
    for rel in public_files(root):
        text = re.sub(r"`[^`\n]*`", " ", read(root, rel))
        for m in LOGO_REF.finditer(text):
            target = os.path.normpath(os.path.join(os.path.dirname(rel), m.group(0)))
            if target not in approved:
                out.append(f"L1 {rel}: uses {m.group(0)}, which is not in brand/assets.json")
    return out


def style_findings(text: str, t, expressive=False) -> list:
    """[(rule, line, message)]: hard-coded colours (D1), off-scale values (S), symbols used as icons (E1)."""
    code = blank(text, COMMENT)
    out = [("D1", code.count("\n", 0, m.start()) + 1, "hard-coded colour. Use var(--hp-...) from the tokens") for m in RAW_COLOUR.finditer(code)]
    return out + styles.scan(code, styles.scales(t, expressive))


def check_templates(root, t) -> list:
    """Templates get no allowance."""
    out = []
    for path in sorted(glob.glob(os.path.join(root, "brand/templates/*"))):
        rel = os.path.relpath(path, root)
        out += [f"{r} {rel}:{n}: {m}" for r, n, m in style_findings(read(root, rel), t, expressive=True)]
    return out


def ui_words(root, rules) -> dict:
    """Wrong names and banned words in the interface source, comments left out. Text in quotes counts: it is shown."""
    found = {}
    for dirpath, dirs, files in os.walk(os.path.join(root, UI)):
        dirs.sort()
        for f in sorted(files):
            if f.endswith(UI_TEXT):
                rel = os.path.relpath(os.path.join(dirpath, f), root)
                hits = word_hits(blank(read(root, rel), COMMENT), rules)
                if hits:
                    found[rel] = hits
    return found


def docs_words(root, rules) -> dict:
    """Report only: the documents gate g0 does not check yet, dated records left out."""
    found, gated = {}, set(public_files(root))
    for path in sorted(glob.glob(os.path.join(root, "docs/**/*.md"), recursive=True)):
        rel = os.path.relpath(path, root)
        if rel in gated or rel.startswith(RECORDS):
            continue
        hits = [e.split(" ", 1) for e in check_text(read(root, rel), rules, rel)]
        if hits:
            found[rel] = hits
    return found


def ui_debt(root, t) -> dict:
    """{rule: {file: count}} for Mission Control."""
    counts, allowed = {"D1": raw_colours(root)}, styles.scales(t)
    for dirpath, dirs, files in os.walk(os.path.join(root, UI)):
        dirs.sort()
        for f in sorted(files):
            if f.endswith((".css", ".tsx", ".ts", ".astro")):
                rel = os.path.relpath(os.path.join(dirpath, f), root)
                for rule, _, _ in styles.scan(blank(read(root, rel), COMMENT), allowed):
                    per = counts.setdefault(rule, {})
                    per[rel] = per.get(rel, 0) + 1
    words = ui_words(root, json.loads(read(root, "brand/rules.json")))
    if words:
        counts["W1"] = {f: len(h) for f, h in words.items()}
    return dict(sorted(counts.items()))


def raw_colours(root) -> dict:
    counts = {}
    for dirpath, dirs, files in os.walk(os.path.join(root, UI)):
        dirs.sort()
        for f in sorted(files):
            if f.endswith((".css", ".tsx", ".ts", ".astro")):
                rel = os.path.relpath(os.path.join(dirpath, f), root)
                n = len(RAW_COLOUR.findall(COMMENT.sub(" ", read(root, rel))))
                if n:
                    counts[rel] = n
    return counts


def check_debt(root, t, counts=None) -> list:
    """Per rule and file, so that a clean-up in one file cannot pay for new debt in another."""
    counts = ui_debt(root, t) if counts is None else counts
    base, out = json.loads(read(root, BASELINE))["debt"], []
    for rule, files in counts.items():
        for f, n in sorted(files.items()):
            allowed = base.get(rule, {}).get(f, 0)
            if n > allowed:
                hits = [f"line {ln}: {m}" for r, ln, m in style_findings(read(root, f), t) if r == rule] if os.path.isfile(os.path.join(root, f)) else []
                if rule == "W1":
                    hits = [f"line {ln}: {m.split('. ')[0]}" for _r, ln, m in ui_words(root, json.loads(read(root, "brand/rules.json"))).get(f, [])]
                out.append(f"{rule} {f}: {n} finding(s), {allowed} allowed. " + "; ".join(hits[:4]) + ("; ..." if len(hits) > 4 else ""))
    return out


def update_baseline(root) -> int:
    t = tk.Tokens(tk.load(root))
    path, now = os.path.join(root, BASELINE), ui_debt(root, t)
    if os.path.isfile(path):
        known = json.loads(read(root, BASELINE))["debt"]       # a rule the baseline has never held is recorded, not judged
        worse = check_debt(root, t, {r: f for r, f in now.items() if r in known})
        if worse:
            print("\n".join(worse) + "\nbaseline not changed: a count may only fall")
            return 1
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump({"$comment": "Brand debt left in Mission Control, per rule and file. Lower with tools/brand/lint.py --update-baseline; never raise.",
                   "debt": now}, fh, indent=2)
        fh.write("\n")
    print("baseline: " + ", ".join(f"{r} {sum(f.values())}" for r, f in now.items()))
    return 0


NAME_USE = re.compile(r"var\(\s*(--hp-[a-z0-9-]+)")
NAME_SET = re.compile(r"(--hp-[a-z0-9-]+)\s*:\s*([^;]+);")
NAME_OWN = re.compile(r"(--hp-[a-z0-9-]+)[\"']?\s*:")


def ui_texts(root) -> dict:
    """{file: its text, comments blanked} for every Mission Control source file."""
    texts = {}
    for dirpath, dirs, files in os.walk(os.path.join(root, UI)):
        dirs.sort()
        for f in sorted(files):
            if f.endswith((".css", ".tsx", ".ts", ".astro")):
                rel = os.path.relpath(os.path.join(dirpath, f), root)
                texts[rel] = blank(read(root, rel), COMMENT)
    return texts


def ui_names(root) -> tuple:
    """({name: [file]} nothing defines, {name: [file]} the bridge retires) for each --hp-* name Mission Control reads.

    The first has no value on the page, so the declaration that reads it is dropped; the second is a use to delete.
    A name Mission Control sets itself (a local variable of one component) counts as defined."""
    known, retired = set(), set()
    for rel in ("brand/dist/tokens.css", "brand/dist/legacy-bridge.css"):
        for name, value in NAME_SET.findall(read(root, rel)):
            known.add(name)
            if rel.endswith("legacy-bridge.css") and value.strip() == build.RETIRED:
                retired.add(name)
    unknown, gone, texts = {}, {}, ui_texts(root)
    for text in texts.values():
        known |= set(NAME_OWN.findall(text))
    for rel, text in texts.items():
        for name in sorted(set(NAME_USE.findall(text))):
            if name not in known:
                unknown.setdefault(name, []).append(rel)
            elif name in retired:
                gone.setdefault(name, []).append(rel)
    return dict(sorted(unknown.items())), dict(sorted(gone.items()))


def check_names(root) -> list:
    """N1: no allowance and no baseline. A name with no value fails silently in the browser, so it fails here."""
    unknown, gone = ui_names(root)
    return ([f"N1 {f}: reads {name}, which neither the tokens, the bridge nor Mission Control define. Use a name from brand/dist/tokens.css"
             for name, files in unknown.items() for f in files]
            + [f"N1 {f}: reads {name}, which is retired (the bridge sets it to none). Delete the use"
               for name, files in gone.items() for f in files])


TEXT_USE = re.compile(r"(?<![\w-])color[\"']?\s*:\s*[\"']?var\(\s*(--hp-[a-z0-9-]+)")
SURFACES = ("surface.sunken", "surface.canvas", "surface.raised", "surface.overlay")
UI_THEME, TEXT_MIN = "dark", 4.5        # Mission Control is served dark (Shell.astro); WCAG 2.2 SC 1.4.3


def faint_fills(t) -> dict:
    """{--hp-* name: contrast} for each status or severity fill too faint to be text on a Mission Control surface.

    Old names the bridge maps to such a fill are included. The fills come from the tokens, so the list follows them."""
    faint, head = {}, f"color.{UI_THEME}."
    for path in t.index:
        group, _, key = path[len(head):].partition(".")
        if (not path.startswith(head) or group not in ("status", "severity") or key.startswith("on-")
                or key.endswith(("-fg", "-subtle", "-border"))):
            continue
        c = min(colorlab.contrast(t.opaque(UI_THEME, f"{group}.{key}"), t.opaque(UI_THEME, s)) for s in SURFACES)
        if c < TEXT_MIN:
            faint[path] = c
    names = {t.css_var(path): c for path, c in faint.items()}
    names.update({old: faint[m["becomes"]] for old, m in t.ext["legacy"].items() if m["becomes"] in faint})
    return names


def check_text_colour(root, t) -> list:
    """C3: no allowance. A fill is for shapes and borders; text takes the -fg name, which rule C1 holds at 4.5:1."""
    faint, out = faint_fills(t), []
    for rel, text in ui_texts(root).items():
        for m in TEXT_USE.finditer(text):
            if m.group(1) in faint:
                out.append(f"C3 {rel}:{text.count(chr(10), 0, m.start()) + 1}: text in {m.group(1)}, a fill that is "
                           f"{faint[m.group(1)]:.2f}:1 on a dark surface (text needs {TEXT_MIN}:1). Use the -fg name of that status")
    return out


def lowerable(root, counts) -> list:
    """Baseline entries above today's count: debt that was paid and can still come back until the baseline is lowered."""
    base = json.loads(read(root, BASELINE))["debt"]
    return [f"{rule} {f}: {counts.get(rule, {}).get(f, 0)} today, {allowed} allowed"
            for rule, files in sorted(base.items()) for f, allowed in sorted(files.items()) if counts.get(rule, {}).get(f, 0) < allowed]


def drift(root) -> int:
    """The queue: what the gate tolerates today and a factory run, or a person, can pay down."""
    t, rules = tk.Tokens(tk.load(root)), json.loads(read(root, "brand/rules.json"))
    debt, ui, docs = ui_debt(root, t), ui_words(root, rules), docs_words(root, rules)
    print("# Brand drift\n\n## Mission Control, per rule (gate g0: a count per file may only fall)")
    for rule, files in debt.items():
        print(f"{rule}: {sum(files.values())} in {len(files)} files; most in {max(files, key=files.get)} ({max(files.values())})")
    low = lowerable(root, debt)
    print(f"\n## Baseline above the count: {len(low)} (lower it: python3 tools/brand/lint.py --update-baseline)")
    print("\n".join(low), end="\n" if low else "")
    print(f"\n## Words in Mission Control: {sum(map(len, ui.values()))} in {len(ui)} files (rule W1)")
    for f, hits in ui.items():
        for rule, n, msg in hits:
            print(f"{f}:{n}: {rule} {msg.split('. ')[0]}")
    print(f"\n## Words in documents: {sum(map(len, docs.values()))} in {len(docs)} files (not gated; dated records left out)")
    for f, hits in docs.items():
        for rule, rest in hits:
            print(f"{rest.split('. ')[0]} ({rule})")
    return 0


def check(root) -> list:
    t, rules = tk.Tokens(tk.load(root)), json.loads(read(root, "brand/rules.json"))
    errs = tk.validate(t)
    if errs:
        return errs         # nothing else can be trusted while the tokens do not resolve
    errs = [f"G1 {rel}: out of date. Run tools/brand/build.py and commit the result" for rel in build.stale(root)]
    errs += check_themes(t) + check_palette(t) + check_contrast(t) + check_separation(t) + check_recipes(t) + check_pictures(root) + check_briefs(root, rules)
    for rel in public_files(root):
        errs += check_text(read(root, rel), rules, rel)
    return errs + check_logos(root) + check_templates(root, t) + check_debt(root, t) + check_names(root) + check_text_colour(root, t)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root", default=None, help="repository root (default: found from this file)")
    ap.add_argument("--text", nargs="+", metavar="FILE", help="check only the wording of these files")
    ap.add_argument("--css", nargs="+", metavar="FILE", help="check only the style values of these files")
    ap.add_argument("--drift", action="store_true", help="list the brand debt that is allowed today; exit 0")
    ap.add_argument("--update-baseline", action="store_true", help="record lower counts for Mission Control")
    a = ap.parse_args(argv)
    root = os.path.abspath(a.root) if a.root else tk.repo_root()
    if a.update_baseline:
        return update_baseline(root)
    if a.drift:
        return drift(root)
    if a.css:
        t, errs = tk.Tokens(tk.load(root)), []
        for f in a.css:
            with open(f, encoding="utf-8") as fh:
                errs += [f"{r} {f}:{n}: {m}" for r, n, m in style_findings(fh.read(), t, expressive=True)]
    elif a.text:
        rules, errs = json.loads(read(root, "brand/rules.json")), []
        for f in a.text:
            with open(f, encoding="utf-8") as fh:
                errs += check_text(fh.read(), rules, f)
    else:
        errs = check(root)
    for e in errs:
        print(e)
    print(f"brand lint: {'FAIL' if errs else 'ok'} ({len(errs)} finding(s))")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
