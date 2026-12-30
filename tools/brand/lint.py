#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Brand gate: does the repository follow tokens.json and brand/rules.json? Rules are listed in brand/05-governance.md.

    tools/brand/lint.py                   check everything; exit 1 on any finding
    tools/brand/lint.py --text FILE...    check only the wording of the given files (any page, deck export or draft)
    tools/brand/lint.py --css FILE...     check the style values of the given files, strictly
    tools/brand/lint.py --explain RULE    why a rule exists, what to do instead, and an example
    tools/brand/lint.py --drift           list the brand debt that is allowed today: the queue of work. Never fails
    tools/brand/lint.py --figures         the state of the brand in numbers, for the factory's monthly report. Never fails
    tools/brand/lint.py --next            the next piece of that work, written as an issue to file
    tools/brand/lint.py --update-baseline record LOWER counts for Mission Control (it refuses to raise one)

Standard library only, no network.
"""
import argparse
import datetime
import functools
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
import channels  # noqa: E402
import colorlab  # noqa: E402
import make  # noqa: E402
import records  # noqa: E402
import source  # noqa: E402
import story  # noqa: E402
import styles  # noqa: E402
import techniques  # noqa: E402
import tokens as tk  # noqa: E402
import work  # noqa: E402

PUBLIC = ("README.md", "DESIGN.md", "brand/*.md", "brand/templates/*.html", "docs/getting-started/**/*.md")
UI = "os/mission-control/src"
BASELINE = "tools/brand/baseline.json"
UI_FILES = (".css", ".tsx", ".ts", ".astro")
DEBT_RULES = ("D1", "S1", "S2", "S3", "S4", "S5", "S6", "S7", "E1", "W1")       # counted per file; every one stays in the baseline
# Not our words of today: dated records keep the words of their day, legacy/ is frozen, the rest is copied or built.
RECORDS = ("docs/adr/", "docs/factory/", "docs/research/", "docs/design/metal-evidence/", "docs/architecture/adr-proposals/RATIFICATION")
NOT_OURS = {".git", "worktrees", "legacy", "node_modules", "target", "dist", "out", "vendor", "third_party"}
NOTICES = ("LICENSE", "NOTICE", "THIRD_PARTY")
PICTURES = ("assets/*.svg", "docs/assets/*.svg", "docs/design/images/*.svg", "brand/logo/*.svg", "brand/dist/**/*.svg")
# What others see and that carries its colours and fonts in the file: every picture, page and stylesheet we write, and these two specs.
SHOWN_FILES = (".svg", ".html", ".css")
SHOWN_SPECS = ("docs/architecture/MissionControl.md", "docs/design/mission-control-ui-requirements.md")
DATED = RECORDS + ("docs/design/heqk-status-",)
STRICTER = ("os/mission-control/src/", "brand/templates/")         # read by rules of their own, which allow no written colour at all
WRITTEN = re.compile(r"(?<!&)#(?:[0-9a-f]{6}\b|[0-9a-f]{3,8}(?=\s*[;}\"']))|\b(?:rgb|hsl)a?\([^)]*\)"
                     r"|(?<![\w.-])(?:(?:hwb|lab|lch|oklab|oklch|device-cmyk)\(\s*(?:[-+.]?\d|none\b)|color\(\s*[\w-]+\s+[-+.\d])[^)]*\)", re.I)
MIXED = re.compile(r"(?<![\w.-])color-mix\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)", re.I)
# One colour made see-through is still that colour, and where it is written it is read by itself. Any other mix is a new shade.
SHEER_MIX = re.compile(r"color-mix\(\s*in\s+[\w-]+(?:\s+\w+\s+hue)?\s*,\s*(?:var\(\s*--[\w-]+\s*\)|#[0-9a-f]{6}|\$\{[^}]*\})\s*[^,()]*(?:\([^()]*\)[^,()]*)*,\s*transparent(?:\s+[\d.]+%)?\s*\)", re.I)
LINK = re.compile(r"(?:\]\(|\b(?:src|href)=[\"']|url\([\"']?)([^)\s\"'#?]+)")      # what a page shows or leads to
SVG = "{http://www.w3.org/2000/svg}"
SVG_ACTIVE = ("script", "foreignObject", "iframe", "image", "feImage", "audio", "video", "animate", "animateTransform", "animateMotion", "set")
SVG_PROLOG = re.compile(r"<!DOCTYPE|<!ENTITY|<\?(?!xml\s)|<\?xml\s[^>]*encoding\s*=\s*[\"'](?!utf-8[\"'])|\0", re.I)
CSS_LOADS = re.compile(r"@import|@font-face|@keyframes|\banimation\b|(?:url|src|image|image-set|cross-fade)\(")
# The logo is drawn again in the product, with this many of its shapes: LogoMark.tsx takes the theme's colour and draws all
# (the emblem, then nine letters); the favicon must stand alone and is the emblem.
LOGO_COPIES = {"os/mission-control/src/components/LogoMark.tsx": 10, "os/mission-control/public/favicon.svg": 1}
DRAWN = re.compile(r"[\"'`]\s*(M\s*-?\d[-\d\s.,MLCZHVSQTAmlczhvsqta]{20,})[\"'`]")
CONTENT = re.compile(r"(?<![\w-])content\s*:\s*([^;}]+)")
LOGO_REF = re.compile(r"[\w./-]*hookprobe-(?:logo|emblem|app-tile)[\w-]*\.(?:svg|png)")
GENERIC = {"inherit", "initial", "unset", "revert", "sans-serif", "monospace", "system-ui", "ui-monospace"}
FAMILY = re.compile(r"(?<![\w-])(?:font-family|fontFamily)[\"']?\s*[:=]\s*(?:\{\s*)?(?:\"([^\"]*)\"|'([^']*)'(?=\s*[,}\n])|([^;{}<>]+))|(?<![\w-])font\s*:\s*([^;{}<>]+)")
SIZE = re.compile(r".*(?:^|\s)[\d.]+(?:px|rem|em|pt|mm|vw|%)[^\s\"']*\s+", re.S)          # in `font: 700 12px/1.5 X` the font stands after the size
# Text that names a thing instead of using it: generated tables, code, links, quotations, front matter.
SKIP = [re.compile(p, re.S | re.M) for p in (
    r"\A---\n.*?\n---\n", r"<!-- BEGIN GENERATED:([a-z0-9-]+) -->.*?<!-- END GENERATED:\1 -->", r"^```.*?^```", r"<!--.*?-->",
    r"`[^`\n]*`", r"\]\([^)\n]*\)", r"https?://\S+", r"\"[^\"\n]{1,200}\"", r"“[^”]{1,200}”")]
QUOTED = 2          # the last two of SKIP: a quoted word is only named, but a quoted line of ours must still be right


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


def check_more_contrast(t) -> list:
    """What a reader gets who asks for more contrast: never weaker than before; text you read at 7:1, a faint one at 4.5:1, a line at 3:1."""
    out = []
    for role, to in build.more_contrast(t):
        floor = 4.5 if role == "text.disabled" else 7 if role.startswith("text.") else 3
        for theme in tk.THEMES:
            for bg in ("surface.canvas", "surface.raised", "surface.sunken"):
                was, now = (colorlab.contrast(t.opaque(theme, x), t.opaque(theme, bg)) for x in (role, to))
                if now < max(floor, was):
                    out.append(f"C1 {theme}: with more contrast {role} takes {to}, {now:.2f}:1 on {bg}; it needs {max(floor, was):.2f}:1")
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
            m = tk.ALIAS.match(value)
            if not m:
                if source.RAW_COLOUR.search(value) or value.strip().lower() in source.NAMED:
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
    low = text.lower()                      # a plain search first: it is far quicker than a pattern, and most words are not there
    for term in rules["terms"]:
        for word in (w for w in term["never"] if w in text):
            out += [("V1", n, f"'{w}' should be '{term['canonical']}'") for n, w in hits(literal(word))]
    for group in rules["banned"]:
        # mode "never": every example fails. mode "review": the word has honest uses, so only the group's patterns fail.
        for p in group.get("patterns", []) + ([literal(w) for w in group["examples"] if w.lower() in low] if group["mode"] == "never" else []):
            out += [("V2", n, f"'{w}'. {group['why']} Write instead: {group['instead']}") for n, w in hits(p, re.I)]
    return out


def line_hits(text: str, rules: dict) -> list:
    """(V3, line, message) where the words of an approved line stand in their order, but not as the line is written."""
    def flat(x):
        return re.sub(r"<[^<>]+>|[\s*_>]+", " ", x.replace("’", "'")).replace("  ", " ").lower()
    lines = [x["text"] for x in rules["taglines"] if x["role"] != "Positioning sentence"]
    ours, out = flat(" | ".join(lines + [x["text"] for x in rules["descriptions"]] + [v for v in rules["foundation"].values() if isinstance(v, str)])), []
    for tag in lines:
        words = [w for w in re.findall(r"[a-z]+", flat(tag)) if len(w) > 2]
        near = r"(?:'s)?\W+(?:[\w']+\W+){0,3}?".join(words).replace("centre", "cent(?:re|er)")
        out += [("V3", text.count("\n", 0, m.start()) + 1, f"'{' '.join(m.group(0).split())}' is not our line. Write it exactly: {tag}")
                for m in re.finditer(r"\b" + near + r"\b", text.replace("’", "'"), re.I)
                if flat(m.group(0)) not in ours and flat(tag).strip(" .") not in flat(m.group(0))]          # the search may start a word too early
    return out


def check_text(text: str, rules: dict, where: str) -> list:
    for pattern in SKIP[:-QUOTED]:
        text = blank(text, pattern)
    lines = line_hits(text, rules)
    for pattern in SKIP[-QUOTED:]:
        text = blank(text, pattern)
    return [f"{rule} {where}:{n}: {msg}" for rule, n, msg in word_hits(text, rules) + lines]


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


def loads(css: str) -> bool:
    """Does this CSS, or this attribute, fetch or move something? Read as a browser reads it: escapes and case do not hide it."""
    text = re.sub(r"/\*.*?\*/", "", source.decode_css(css), flags=re.S).lower()
    return bool(CSS_LOADS.search(re.sub(r"url\(\s*[\"']?#", "", text)))


def check_pictures(root) -> list:
    """An SVG is shown by browsers and by GitHub, so it holds drawing only: nothing that runs, loads or moves."""
    out = []
    for g in PICTURES:
        for path in sorted(glob.glob(os.path.join(root, g), recursive=True)):
            rel = os.path.relpath(path, root)
            try:
                text = read(root, rel)
                tree = ET.fromstring(text.encode())
            except (ET.ParseError, UnicodeDecodeError, ValueError) as e:
                out.append(f"P1 {rel}: not well-formed XML in UTF-8 ({e})")
                continue
            if SVG_PROLOG.search(text):
                out.append(f"P1 {rel}: a stylesheet instruction, a DOCTYPE or another encoding is not allowed in a brand picture")
            for el in tree.iter():
                tag = el.tag.rsplit("}", 1)[-1]
                if tag in SVG_ACTIVE or not el.tag.startswith(SVG):
                    out.append(f"P1 {rel}: <{tag}> is not allowed in a brand picture")
                if tag == "style" and loads(el.text or ""):
                    out.append(f"P1 {rel}: <style> moves, or loads from outside the file")
                for k, v in el.attrib.items():
                    k = k.rsplit("}", 1)[-1]
                    if k.startswith("on") or (k == "href" and not v.startswith("#")) or loads(v):
                        out.append(f"P1 {rel}: <{tag} {k}> runs code or loads from outside the file")
    return out


def assets(root) -> list:
    """The records of assets that can be read."""
    return [r for r in records.load(root)[0].get("assets", {}).values() if not records.form(r, "assets")]


def links(root) -> dict:
    """{file of ours: the pages that show it or lead to it}"""
    out = {}
    for rel in our_files(root, (".md", ".html")):
        if not rel.startswith(RECORDS):
            for to in LINK.findall(read(root, rel)):
                if ":" not in to:
                    out.setdefault(os.path.normpath(os.path.join(os.path.dirname(rel), to)).replace(os.sep, "/"), set()).add(rel)
    return out


def check_assets(root) -> list:
    """Every picture and template has a record. A bitmap cannot be read here, so its record keeps the checksum of what a person looked at."""
    held, out = {}, []
    for r in assets(root):
        if r["state"] != "draft":
            held.setdefault(r["file"], []).append(r)
    files = [os.path.relpath(f, root) for f in glob.glob(os.path.join(root, "brand/templates/*.html"))]
    for top in ("assets", "docs"):
        for d, dirs, names in os.walk(os.path.join(root, top)):
            where = os.path.relpath(d, root).replace(os.sep, "/") + "/"
            dirs[:] = [x for x in dirs if not (where + x + "/").startswith(RECORDS)]
            files += [where + f for f in names if records.BITMAP.search(f) or f.endswith(".svg")]
    for f in sorted(files):
        now = records.digest(os.path.join(root, f)) if records.BITMAP.search(f) else None
        if f not in held:
            out.append(f"P2 {f}: has no record. Write {records.FOLDER}/assets/ID.json: whose it is, under which licence and where it came from" + (f", with sha256 {now}" if now else ""))
        elif now and now not in [r.get("sha256") for r in held[f]]:
            out.append(f"P2 {f}: changed since a person looked at it. Draw it as an SVG, or look at its logo, colours, names and claims, and write a new record with sha256 {now}")
    gone = {f: rs for f, rs in held.items() if not any(r["state"] in records.LIVE for r in rs)}
    shown = links(root) if gone else {}
    for f, rs in sorted(gone.items()):
        out += [f"P2 {page}: shows {f}, which is {records.standing(rs[-1])}" for page in sorted(shown.get(f, ()))]
    return out


def used(root) -> list:
    """For a person: where each asset is used, then every group of our media files with the same content."""
    shown, same = links(root), {}
    for f in our_files(root, (".svg", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf")):
        same.setdefault(records.digest(os.path.join(root, f)), []).append(f)
    return ([f"{r['id']}: {', '.join(sorted(shown.get(r['file'], set()) - {'brand/04-applications.md'})) or 'only in our own list'}" for r in assets(root)]
            + ["same content: " + ", ".join(fs) for fs in same.values() if len(fs) > 1])


def check_briefs(root, rules) -> list:
    out, limits = [], make.limits(tk.Tokens(tk.load(root)), rules, build.type_parts)
    for name, (brief, _sha) in make.load(root).items():
        rel = f"{make.BRIEFS}/{name}.json"
        if brief is None:
            out.append(f"B1 {rel}: not valid JSON")
            continue
        out += [f"B1 {make.BRIEFS}/{p}" for p in make.problems(brief, name + ".json", limits)]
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


def our_files(root, endings) -> list:
    """Every file of ours with one of these endings: not in a frozen, copied or built folder, and no licence notice."""
    found = []
    for at, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in NOT_OURS]
        found += [os.path.relpath(os.path.join(at, f), root).replace(os.sep, "/") for f in files if f.endswith(endings) and not f.startswith(NOTICES)]
    return sorted(found)


def documents(root) -> list:
    """Every document we write: all Markdown but the dated records."""
    return sorted(f for f in set(public_files(root)) | set(our_files(root, ".md")) if not f.replace(os.sep, "/").startswith(RECORDS))


def shown_files(root) -> list:
    """Every picture, page and stylesheet of ours that no stricter rule reads, and the specs that hold colours."""
    return [f for f in our_files(root, SHOWN_FILES) if not f.startswith(DATED + STRICTER)] + [f for f in SHOWN_SPECS if os.path.exists(os.path.join(root, f))]


def font_findings(src, t, product=False) -> list:
    """[(F1, line, message)] for each font named in `src` that the brand does not use; in the product also for the headline face."""
    ours = {n.lower() for x in ("sans", "display", "ui", "mono") for n in t.resolve(f"font.family.{x}")}
    if product:
        ours -= {n.lower() for n in t.resolve("font.family.display")} - {n.lower() for x in ("sans", "ui", "mono") for n in t.resolve(f"font.family.{x}")}
    out = []
    for m in FAMILY.finditer(src.code):
        value = m.group(4) if m.group(4) is not None else next(g for g in m.groups() if g is not None)
        if m.group(4) is not None:
            value = SIZE.sub("", value) if SIZE.match(value) else ""       # `font: inherit` and `font: var(--t)` name no font
        for name in re.sub(r"\bvar\((?:[^()]|\([^()]*\))*\)|\{[^}]*\}|!important", "", value).split(","):
            name = name.strip().strip("\"'\\ ").lower()
            if name and name not in ours and name not in GENERIC:
                out.append(("F1", src.line(m.start()), f"{name} is not a font of ours. Use var(--hp-font-family-...)"))
    if product:
        out += [("F1", src.line(m.start()), "the headline face is not for the product. Use var(--hp-font-family-ui)") for m in re.finditer(r"--hp-font-family-display", src.code)]
    return out


def check_fonts(root, t) -> list:
    """F1: no allowance. A foreign font changes how all of our words look."""
    read_ = {f: _source(read(root, f), f) for f in shown_files(root) if f.endswith(SHOWN_FILES)}
    read_.update((os.path.relpath(p, root), _source(read(root, os.path.relpath(p, root)), os.path.relpath(p, root))) for p in glob.glob(os.path.join(root, "brand/templates/*")))
    return ([f"{r} {f}:{n}: {m}" for f, src in sorted(read_.items()) for r, n, m in font_findings(src, t)]
            + [f"{r} {f}:{n}: {m}" for f, src in ui_sources(root).items() for r, n, m in font_findings(src, t, product=True)])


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
    shapes = ["".join(d.split()) for d in re.findall(r'<path [^>]*? d="([^"]+)"', read(root, build.LOGO_SOURCE))]
    for rel, n in LOGO_COPIES.items():
        drawn = [re.sub(r"\s+", "", d) for d in DRAWN.findall(read(root, rel))] if os.path.isfile(os.path.join(root, rel)) else []
        if drawn != shapes[:n]:
            out.append(f"L1 {rel}: must draw {'the approved emblem' if n == 1 else 'the approved logo'}, the first {n} path(s) of {build.LOGO_SOURCE}, and no other shape")
    icon, ink = "os/mission-control/public/favicon.svg", tk.Tokens(tk.load(root)).hex("logo.ink").lower()
    if os.path.isfile(os.path.join(root, icon)) and f'<rect width="32" height="32" rx="6" fill="{ink}"/>' not in read(root, icon):
        out.append(f"L1 {icon}: the tile must be {ink}, the colour of the app tile (`logo.ink`)")
    return out


def check_strays(root) -> list:
    """A file in a generated folder looks approved because of where it is, so only what the build makes may be there."""
    out, wanted = [], build.outputs(root)
    for folder, rule in (("brand/logo", "L1"), ("brand/dist", "G1")):
        for path in sorted(glob.glob(os.path.join(root, folder, "**/*"), recursive=True)):
            rel = os.path.relpath(path, root)
            if os.path.isfile(path) and rel not in wanted and not rel.startswith(make.MADE + "/"):      # rule B1 has those
                out.append(f"{rule} {rel}: the build does not make this file. Delete it, or add it to tools/brand/build.py")
    return out


def style_findings(text: str, t, name="x.css", expressive=False) -> list:
    """[(rule, line, message)]: hard-coded colours (D1), off-scale values (S), symbols used as icons (E1)."""
    src = _source(text, name)
    out = [("D1", src.line(at), "hard-coded colour. Use var(--hp-...) from the tokens") for at in src.colours()]
    return out + styles.scan(src.code, styles.scales(t, expressive), src.shown())


def check_templates(root, t) -> list:
    """Templates get no allowance."""
    out, texts = [], {}
    for path in sorted(glob.glob(os.path.join(root, "brand/templates/*"))):
        rel = os.path.relpath(path, root)
        texts[rel] = _source(read(root, rel), rel)
        out += [f"{r} {rel}:{n}: {m}" for r, n, m in style_findings(read(root, rel), t, rel, expressive=True)]
        out += [f"P1 {rel}:{texts[rel].line(m.start())}: a template loads only files of this repository, and runs nothing" for m in FOREIGN.finditer(texts[rel].code)]
    unknown, _ = unknown_names(texts, set(defined_names(root, "brand/dist/tokens.css")))
    return out + [f"N1 {f}: reads {name}, which the tokens do not define. Use a name from brand/dist/tokens.css" for name, files in unknown.items() for f in files]


@functools.lru_cache(maxsize=512)
def _source(text, name):
    return source.Source(text, name)


def ui_sources(root) -> dict:
    """{file: Source} for every Mission Control source file."""
    out = {}
    for dirpath, dirs, files in os.walk(os.path.join(root, UI)):
        dirs.sort()
        for f in sorted(files):
            if f.endswith(UI_FILES):
                rel = os.path.relpath(os.path.join(dirpath, f), root)
                out[rel] = _source(read(root, rel), rel)
    return out


def ui_words(root, rules) -> dict:
    """Wrong names and banned words in the interface source, comments left out. Text in quotes counts: it is shown.

    A stylesheet shows words only through `content`, so only those are read there."""
    found = {}
    for rel, src in ui_sources(root).items():
        text = src.shown()
        if rel.endswith(".css"):
            keep, at = [], 0
            for m in CONTENT.finditer(text):
                keep += [re.sub(r"[^\n]", " ", text[at:m.start(1)]), m.group(1)]
                at = m.end(1)
            text = "".join(keep)
        hits = word_hits(text, rules)
        if hits:
            found[rel] = hits
    return found


def ui_debt(root, t) -> dict:
    """{rule: {file: count}} for Mission Control: every rule that is counted, also at zero."""
    counts, allowed = {rule: {} for rule in DEBT_RULES}, styles.scales(t)
    for rel, src in ui_sources(root).items():
        for rule in ["D1"] * len(src.colours()) + [r for r, _, _ in styles.scan(src.code, allowed, src.shown())]:
            counts[rule][rel] = counts[rule].get(rel, 0) + 1
    counts["W1"] = {f: len(h) for f, h in ui_words(root, json.loads(read(root, "brand/rules.json"))).items()}
    return dict(sorted(counts.items()))


def check_debt(root, t, counts=None) -> list:
    """Per rule and file, so that a clean-up in one file cannot pay for new debt in another."""
    counts = ui_debt(root, t) if counts is None else counts
    base, out = json.loads(read(root, BASELINE))["debt"], []
    for rule, files in counts.items():
        for f, n in sorted(files.items()):
            allowed = base.get(rule, {}).get(f, 0)
            if n > allowed:
                hits = [f"line {ln}: {m}" for r, ln, m in style_findings(read(root, f), t, f) if r == rule]
                if rule == "W1":
                    hits = [f"line {ln}: {m.split('. ')[0]}" for _r, ln, m in ui_words(root, json.loads(read(root, "brand/rules.json"))).get(f, [])]
                out.append(f"{rule} {f}: {n} finding(s), {allowed} allowed. " + "; ".join(hits[:4]) + ("; ..." if len(hits) > 4 else ""))
    return out


def update_baseline(root) -> int:
    """Record lower counts. A rule stays in the file at zero, so a debt that was paid off cannot be recorded again."""
    t = tk.Tokens(tk.load(root))
    now, known = ui_debt(root, t), json.loads(read(root, BASELINE))["debt"]
    new = [r for r in now if r not in known]                # a rule added to DEBT_RULES by a person: its first count
    worse = check_debt(root, t, {r: f for r, f in now.items() if r in known})
    if worse:
        print("\n".join(worse) + "\nbaseline not changed: a count may only fall")
        return 1
    with open(os.path.join(root, BASELINE), "w", encoding="utf-8", newline="\n") as fh:
        json.dump({"$comment": "Brand debt left in Mission Control, per rule and file. Lower with tools/brand/lint.py --update-baseline; never raise. "
                               "A rule stays here at zero.", "debt": now}, fh, indent=2)
        fh.write("\n")
    print("baseline: " + ", ".join(f"{r} {sum(f.values())}" for r, f in now.items()) + (f". Counted for the first time: {', '.join(new)}" if new else ""))
    return 0


NAME_USE = re.compile(r"(?:var\(|getPropertyValue\()\s*[\"']?(--hp-[\w-]+)")
NAME_SET = re.compile(r"(--hp-[\w-]+)\s*:\s*([^;]+);")
NAME_OWN = re.compile(r"(--[\w-]+)[\"']?\s*:")


def defined_names(root, rel) -> dict:
    """{--hp-* name: value} of a generated stylesheet."""
    return dict(NAME_SET.findall(read(root, rel)))


def unknown_names(sources, known, retired=()) -> tuple:
    """({name: [file]} nothing defines, {name: [file]} retired) over {file: Source}. A name one of the files sets counts as defined."""
    unknown, gone, known = {}, {}, set(known)
    for src in sources.values():
        known |= set(NAME_OWN.findall(src.code))
    for rel, src in sources.items():
        for name in sorted(set(NAME_USE.findall(src.code))):
            if name not in known:
                unknown.setdefault(name, []).append(rel)
            elif name in retired:
                gone.setdefault(name, []).append(rel)
    return dict(sorted(unknown.items())), dict(sorted(gone.items()))


def ui_names(root) -> tuple:
    """({name: [file]} nothing defines, {name: [file]} the bridge retires) for each --hp-* name Mission Control reads.

    The first has no value on the page, so the declaration that reads it is dropped; the second is a use to delete."""
    bridge = defined_names(root, "brand/dist/legacy-bridge.css")
    return unknown_names(ui_sources(root), {**defined_names(root, "brand/dist/tokens.css"), **bridge},
                         {name for name, value in bridge.items() if value.strip() == build.RETIRED})


def check_names(root) -> list:
    """N1: no allowance and no baseline. A name with no value fails silently in the browser, so it fails here."""
    unknown, gone = ui_names(root)
    return ([f"N1 {f}: reads {name}, which neither the tokens, the bridge nor Mission Control define. Use a name from brand/dist/tokens.css"
             for name, files in unknown.items() for f in files]
            + [f"N1 {f}: reads {name}, which is retired (the bridge sets it to none). Delete the use"
               for name, files in gone.items() for f in files])


FOREIGN = re.compile(r"<(?:script|iframe|object|embed)\b|<(?:link|img|source|video|audio)\b[^>]*?\b(?:src|srcset|href)\s*=\s*[\"']?\s*(?:https?:)?//", re.I)
TEXT_PROP = re.compile(r"(?<![\w-])color[\"']?\s*(?P<op>:)|\.color\s*(?P<op2>=)(?!=)")
SVG_TEXT = re.compile(r"<(?:text|tspan)\b[^>]*>|(?:^|(?<=[\s,>}]))(?:text|tspan)(?![\w-])[^{};]*\{[^}]*\}", re.M)
SVG_FILL = re.compile(r"(?<![\w-])fill[\"']?\s*(?P<op>:|=(?!=))")
VAR_USE = re.compile(r"var\(\s*(--[\w-]+)")
SURFACES = ("surface.sunken", "surface.canvas", "surface.raised", "surface.overlay")
TEXT_MIN = 4.5        # WCAG 2.2 SC 1.4.3, in both themes, so that Mission Control can be shown in either


def faint_names(t) -> dict:
    """{--hp-* name: (contrast, theme)} for each colour too faint to be text on a surface of either theme, old names included.

    Left out: a surface, an `on-` name and text.inverse, which are text on a fill (rule C1 holds those pairs)."""
    faint = {}
    for theme in tk.THEMES:
        head = f"color.{theme}."
        for path in t.index:
            rel = path[len(head):]
            group, _, key = rel.partition(".")
            if not path.startswith(head) or group == "surface" or key.startswith("on-") or rel == "text.inverse":
                continue
            c = min(colorlab.contrast(t.opaque(theme, rel), t.opaque(theme, s)) for s in SURFACES)
            if c < TEXT_MIN:
                faint[t.css_var(path)] = min((c, theme), faint.get(t.css_var(path), (99, "")))
    faint.update({old: faint[t.css_var(m["becomes"])] for old, m in t.ext["legacy"].items() if m["becomes"] in t.index and t.css_var(m["becomes"]) in faint})
    return faint


def text_colours(src) -> list:
    """[(position, value)] for every place a file sets the colour of text."""
    out = [(m.start(), src.value(m.end(), m.group("op") or m.group("op2"))) for m in TEXT_PROP.finditer(src.code)]
    for box in SVG_TEXT.finditer(src.code):
        out += [(box.start() + m.start(), src.value(box.start() + m.end(), m.group("op"))) for m in SVG_FILL.finditer(box.group(0))]
    return out


def check_text_colour(root, t) -> list:
    """C3: no allowance. Follows a condition, a var() fallback, a variable of Mission Control's own and a function in the same file."""
    faint, out, sources, own = faint_names(t), [], ui_sources(root), {}
    for src in sources.values():
        for m in NAME_OWN.finditer(src.code):
            own.setdefault(m.group(1), []).append(src.value(m.end()))

    def names(value, seen):
        for n in VAR_USE.findall(value):
            if n not in seen:
                seen.add(n)
                for v in own.get(n, []) if n not in faint else []:
                    names(v, seen)
        return seen
    for rel, src in sources.items():
        for at, value in text_colours(src):
            if src.css_end(at) is None:
                value += "".join(src.definition(w) for w in set(re.findall(r"(?<![\w.\"'-])[A-Za-z_]\w*", re.sub(source.STRING, "", value))))
            elif ":disabled" in src.code[src.code.rfind("}", 0, at) + 1:at]:
                continue                                    # WCAG 2.2 SC 1.4.3 does not hold a disabled control
            for name in sorted(names(value, set()) & set(faint)):
                out.append(f"C3 {rel}:{src.line(at)}: text in {name}, which is {faint[name][0]:.2f}:1 on a {faint[name][1]} surface (text needs {TEXT_MIN}:1). "
                           "Use the -fg name of that status, or a --hp-color-text name")
    return out


def lowerable(root, counts) -> list:
    """Baseline entries above today's count: debt that was paid and can still come back until the baseline is lowered."""
    base = json.loads(read(root, BASELINE))["debt"]
    return [f"{rule} {f}: {counts.get(rule, {}).get(f, 0)} today, {allowed} allowed"
            for rule, files in sorted(base.items()) for f, allowed in sorted(files.items()) if counts.get(rule, {}).get(f, 0) < allowed]


SHEER = re.compile(r"rgba?\(\s*(\d+)[\s,]+(\d+)[\s,]+(\d+)\s*[,/]\s*[\d.]+%?\s*\)", re.I)


def _label(src, at) -> bool:
    """Whether the colour name at `at` is only a word in a list of data (`{ label: 'Approved', color: 'green' }`): in a script, a field draws
    a colour only inside `style=`."""
    prop = [m for m in source.COLOUR_PROP.finditer(src.code, 0, at)][-1:]
    if src.css_end(at) is not None or not prop or prop[0].group("op") != ":":
        return False
    depth = 0
    for i in range(at - 1, -1, -1):
        depth += (src.code[i] == "}") - (src.code[i] == "{")
        if depth < 0:
            if re.search(r"\bstyle\s*=\s*$", src.code[max(0, i - 20):i]):
                return False
            depth = 0
    return True


def foreign_colours(text, ours, sheer=False, src=None) -> list:
    """[(line, message)] for each written colour that is not in `ours`; with `sheer`, one of ours may be see-through.

    `src` is the same file as a `source.Source`: a colour written as a name is read only where a colour is expected."""
    out = [(text.count("\n", 0, m.start()) + 1, f"{m.group(0)} mixes a new shade") for m in MIXED.finditer(text) if not SHEER_MIX.fullmatch(m.group(0))]
    for at in src.colours() if src else ():
        name = source.WORD.match(src.code, at)
        if name and (name.group(0).lower() != "white" or "#ffffff" not in ours) and not _label(src, at):
            out.append((src.line(at), f"{name.group(0)} is not a colour of the palette"))
    for m in WRITTEN.finditer(text):
        rgb = re.fullmatch(r"rgb\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*\)", m.group(0), re.I)
        clear = SHEER.fullmatch(m.group(0)) if sheer else None
        if clear and ("#%02x%02x%02x" % tuple(map(int, clear.groups()))) in ours:
            continue
        if ("#%02x%02x%02x" % tuple(map(int, rgb.groups())) if rgb else m.group(0).lower()) not in ours:
            out.append((text.count("\n", 0, m.start()) + 1, f"{m.group(0)} is not a colour of the palette"))
    return out


def check_shown_colours(root, t) -> list:
    """What we draw or specify outside the product: a picture or a spec holds colours of the palette only, a script has none but its generated block."""
    ours = {t.hex(p).lower() for p in t.index if p.startswith(("color.palette.", "color.signal."))}
    out = []
    for rel in shown_files(root):
        text = read(root, rel)
        out += [f"D1 {rel}:{n}: {m}" for n, m in foreign_colours(text, ours, src=_source(text, rel) if rel.endswith(SHOWN_FILES) else None)]
    for rel in build.SCRIPTS:
        text = blank(read(root, rel), build.COLOUR_BLOCK)
        out += [f"D1 {rel}:{text.count(chr(10), 0, m.start()) + 1}: {m.group(0)} is written by hand. Name its role in SCRIPTS, tools/brand/build.py"
                for m in WRITTEN.finditer(text)]
    return out


SITE_FILES = UI_FILES + (".svg", ".html", ".md", ".mdx", ".txt", ".webmanifest")
SITE_RULES = ("D1", "F1", "V1", "V2", "V3")


def check_site(folder, t, rules) -> list:
    """What a site in another repository shows: our colours, fonts, names, words and lines. Its layout is its own affair."""
    ours, out = {t.hex(p).lower() for p in t.index if p.startswith(("color.palette.", "color.signal."))}, []
    made = [read("", f) for f in glob.glob(os.path.join(tk.repo_root(), "brand/dist/*.css"))]
    for rel in our_files(folder, SITE_FILES):
        text = read(folder, rel)
        if text in made:
            continue        # an exact copy of a file that the build makes is checked here; one that was edited is checked there
        src = _source(text, rel)
        code = src.shown() if rel.endswith(UI_FILES + (".html", ".svg")) else text
        out += [f"D1 {rel}:{n}: {m}" for n, m in foreign_colours(src.code if rel.endswith(UI_FILES) else text, ours, sheer=True, src=src if rel.endswith(UI_FILES + SHOWN_FILES) else None)]
        out += [f"{r} {rel}:{n}: {m}" for r, n, m in (font_findings(src, t) if rel.endswith(UI_FILES + SHOWN_FILES) else [])]
        out += [f"{r} {rel}:{n}: {m}" for r, n, m in word_hits(code, rules) + line_hits(code, rules)]
    return out


def over(errs, allowed, rules=SITE_RULES) -> tuple:
    """(the findings of each rule and file that has more than `allowed` says, the counts)."""
    counts, groups = {r: {} for r in rules}, {}
    for e in errs:
        rule, where = e.split(" ", 2)[:2]
        f = where.split(":")[0]
        counts[rule][f] = counts[rule].get(f, 0) + 1
        groups.setdefault((rule, f), []).append(e)
    return [e for (rule, f), es in groups.items() if len(es) > allowed.get(rule, {}).get(f, 0) for e in es], counts


def check_theme_colour(root, t) -> list:
    """The colour Mission Control gives the browser's own bars must be its canvas."""
    want = t.hex("color.dark.surface.canvas").lower()
    return [f"D1 {f}:{src.line(m.start())}: theme-color is {m.group(1)}; the canvas is {want}"
            for f, src in ui_sources(root).items() for m in source.THEME_COLOUR.finditer(src.code) if m.group(1).lower() != want]


def explain(rules, rule) -> str:
    """The card of one rule; empty when there is no such rule."""
    for c in rules["checks"]:
        if c["id"] == rule.upper():
            show = [("Fails when", "fails"), ("Why", "why"), ("Do this instead", "fix"), ("Exception", "exception"), ("Wrong", "wrong"), ("Right", "right")]
            return "\n".join([c["id"]] + [f"  {name}: {c[key]}" for name, key in show if key in c])
    return ""


def drift(root) -> int:
    """The queue: what the gate tolerates today and a factory run, or a person, can pay down."""
    t, rules = tk.Tokens(tk.load(root)), json.loads(read(root, "brand/rules.json"))
    debt, ui = ui_debt(root, t), ui_words(root, rules)
    print("# Brand drift\n\n## Mission Control, per rule (gate g0: a count per file may only fall)")
    for rule, files in debt.items():
        print(f"{rule}: {sum(files.values())}" + (f" in {len(files)} files; most in {max(files, key=files.get)} ({max(files.values())})" if files else ""))
    named, raw = work.adoption(ui_sources(root))
    print(f"Colours that come from a token: {named} of {named + raw} ({100 * named // max(1, named + raw)}%)")
    low = lowerable(root, debt)
    print(f"\n## Baseline above the count: {len(low)} (lower it: python3 tools/brand/lint.py --update-baseline)")
    print("\n".join(low), end="\n" if low else "")
    print(f"\n## Words in Mission Control: {sum(map(len, ui.values()))} in {len(ui)} files (rule W1)")
    for f, hits in ui.items():
        for rule, n, msg in hits:
            print(f"{f}:{n}: {rule} {msg.split('. ')[0]}")
    return 0


def figures(root, today) -> dict:
    """The state of the brand in numbers, for the factory's monthly report (tools/factory/metrics.py, section 10)."""
    kinds, unread = records.load(root)
    states = {kind: {} for kind in records.KINDS}
    for kind, recs in kinds.items():
        for rec in recs.values():
            states[kind][str(rec.get("state"))] = states[kind].get(str(rec.get("state")), 0) + 1
    return {"states": states, "unread": len(unread), "due": {k: [e.split(": ")[0] for e in records.due({k: kinds.get(k, {})}, today)] for k in records.KINDS},
            "drift": sum(sum(f.values()) for f in ui_debt(root, tk.Tokens(tk.load(root))).values()), "colours": work.adoption(ui_sources(root))}


def check(root) -> list:
    t, rules = tk.Tokens(tk.load(root)), json.loads(read(root, "brand/rules.json"))
    errs = tk.validate(t)
    if errs:
        return errs         # nothing else can be trusted while the tokens do not resolve
    errs = [f"G1 {rel}: out of date. Run tools/brand/build.py and commit the result" for rel in build.stale(root)]
    errs += check_strays(root) + check_themes(t) + check_palette(t) + check_contrast(t) + check_more_contrast(t) + check_separation(t) + check_recipes(t) + check_pictures(root) + check_assets(root) + check_briefs(root, rules)
    for rel in documents(root):
        errs += check_text(read(root, rel), rules, rel)
    return errs + check_logos(root) + check_templates(root, t) + check_debt(root, t) + check_theme_colour(root, t) + check_shown_colours(root, t) + check_fonts(root, t) + channels.findings(root, rules, check_text) + records.findings(root, rules, check_text) + [f"A1 {e}" for e in story.all_findings(root, lambda text: check_text(text, rules, "words"))] + [f"A2 {e}" for e in techniques.findings(root)] + check_names(root) + check_text_colour(root, t)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root", default=None, help="repository root (default: found from this file)")
    ap.add_argument("--text", nargs="+", metavar="FILE", help="check only the wording of these files")
    ap.add_argument("--css", nargs="+", metavar="FILE", help="check only the style values of these files")
    ap.add_argument("--site", metavar="DIR", help="check the colours, fonts and words of a site in another repository")
    ap.add_argument("--allow", metavar="FILE", help="with --site: the findings that are left there, per rule and file; a count may only fall")
    ap.add_argument("--explain", metavar="RULE", help="why a rule exists, what to do instead, and an example")
    ap.add_argument("--drift", action="store_true", help="list the brand debt that is allowed today; exit 0")
    ap.add_argument("--figures", action="store_true", help="the state of the brand in numbers, as JSON, for the monthly report; exit 0")
    ap.add_argument("--next", action="store_true", help="write the next piece of that work as an issue to file; exit 0")
    ap.add_argument("--update-baseline", action="store_true", help="record lower counts for Mission Control")
    a = ap.parse_args(argv)
    root = os.path.abspath(a.root) if a.root else tk.repo_root()
    if a.update_baseline and not a.site:
        return update_baseline(root)
    if a.drift:
        return drift(root)
    if a.figures:
        print(json.dumps(figures(root, datetime.date.today())))
        return 0
    rules = json.loads(read(root, "brand/rules.json"))
    if a.next:
        t = tk.Tokens(tk.load(root))
        print(work.next_ui(ui_sources(root), t) or "Nothing has a sure answer. A person decides what is left: see --drift.")
        return 0
    if a.explain:
        card = explain(rules, a.explain)
        print(card or f"no rule {a.explain}. Rules: {', '.join(c['id'] for c in rules['checks'])}")
        return 0 if card else 1
    if a.css:
        t, errs = tk.Tokens(tk.load(root)), []
        for f in a.css:
            with open(f, encoding="utf-8") as fh:
                text = fh.read()
            errs += [f"{r} {f}:{n}: {m}" for r, n, m in style_findings(text, t, f, expressive=True)]
            known = {**defined_names(root, "brand/dist/tokens.css"), **defined_names(root, "brand/dist/palette.css")}
            errs += [f"N1 {f}: reads {name}, which the tokens do not define" for name in unknown_names({f: _source(text, f)}, known)[0]]
    elif a.site:
        allowed = json.loads(read(".", a.allow)) if a.allow and os.path.isfile(a.allow) else {}
        errs, counts = over(check_site(a.site, tk.Tokens(tk.load(root)), rules), allowed)
        if a.update_baseline and (not allowed or not errs):
            with open(a.allow, "w", encoding="utf-8", newline="\n") as fh:
                json.dump({r: dict(sorted(f.items())) for r, f in counts.items()}, fh, indent=2)
                fh.write("\n")
            errs = []
        print("left: " + ", ".join(f"{r} {sum(f.values())}" for r, f in counts.items()))
    elif a.text:
        errs = []
        for f in a.text:
            with open(f, encoding="utf-8") as fh:
                errs += check_text(fh.read(), rules, f)
    else:
        errs = check(root)
    for e in errs:
        print(e)
    hit = {e.split()[0] for e in errs}
    for c in rules["checks"] if errs else []:
        if c["id"] in hit:
            print(f"  {c['id']}: {c['fix']}. Exception: {c['exception']}.")
    print(f"brand lint: {'FAIL' if errs else 'ok'} ({len(errs)} finding(s))")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
