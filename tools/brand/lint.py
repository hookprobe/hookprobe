#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Brand gate: does the repository follow tokens.json and brand/rules.json? Rules are listed in brand/05-governance.md.

    tools/brand/lint.py                   check everything; exit 1 on any finding
    tools/brand/lint.py --text FILE...    check only the wording of the given files (any page, deck export or draft)
    tools/brand/lint.py --css FILE...     check the style values of the given files, strictly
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

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import build  # noqa: E402
import colorlab  # noqa: E402
import styles  # noqa: E402
import tokens as tk  # noqa: E402

PUBLIC = ("README.md", "DESIGN.md", "brand/*.md", "brand/templates/*.html", "docs/getting-started/**/*.md")
UI = "os/mission-control/src"
BASELINE = "tools/brand/baseline.json"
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
        for theme in tk.THEMES:
            for a, b, normal, cvd in build._separation(t, rule["tokens"], theme, rule["pairs"]):
                if normal < rule["minNormal"] or cvd < rule["minCvd"]:
                    out.append(f"C2 {theme}: {a} and {b} are too close ({normal:.1f} normal, {cvd:.1f} colour-blind; "
                               f"need {rule['minNormal']} and {rule['minCvd']})")
    return out


def check_recipes(t) -> list:
    out = []
    for name, props in t.ext["components"].items():
        for key, value in props.items():
            if key.startswith("$"):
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


def check_text(text: str, rules: dict, where: str) -> list:
    for pattern in SKIP:
        text = blank(text, pattern)
    out = []

    def hits(pattern, flags=0):
        for m in re.finditer(pattern, text, flags):
            yield text.count("\n", 0, m.start()) + 1, m.group(0)
    for term in rules["terms"]:
        for word in term["never"]:
            out += [f"V1 {where}:{n}: '{w}' should be '{term['canonical']}'" for n, w in hits(literal(word))]
    for group in rules["banned"]:
        # mode "never": every example fails. mode "review": the word has honest uses, so only the group's patterns fail.
        for p in group.get("patterns", []) + ([literal(w) for w in group["examples"]] if group["mode"] == "never" else []):
            out += [f"V2 {where}:{n}: '{w}'. {group['why']} Write instead: {group['instead']}" for n, w in hits(p, re.I)]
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
                out.append(f"{rule} {f}: {n} finding(s), {allowed} allowed. " + "; ".join(hits[:4]) + ("; ..." if len(hits) > 4 else ""))
    return out


def update_baseline(root) -> int:
    t = tk.Tokens(tk.load(root))
    path, now = os.path.join(root, BASELINE), ui_debt(root, t)
    if os.path.isfile(path):
        worse = check_debt(root, t, now)
        if worse:
            print("\n".join(worse) + "\nbaseline not changed: a count may only fall")
            return 1
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump({"$comment": "Brand debt left in Mission Control, per rule and file. Lower with tools/brand/lint.py --update-baseline; never raise.",
                   "debt": now}, fh, indent=2)
        fh.write("\n")
    print("baseline: " + ", ".join(f"{r} {sum(f.values())}" for r, f in now.items()))
    return 0


def check(root) -> list:
    t, rules = tk.Tokens(tk.load(root)), json.loads(read(root, "brand/rules.json"))
    errs = tk.validate(t)
    if errs:
        return errs         # nothing else can be trusted while the tokens do not resolve
    errs = [f"G1 {rel}: out of date. Run tools/brand/build.py and commit the result" for rel in build.stale(root)]
    errs += check_contrast(t) + check_separation(t) + check_recipes(t)
    for rel in public_files(root):
        errs += check_text(read(root, rel), rules, rel)
    return errs + check_logos(root) + check_templates(root, t) + check_debt(root, t)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root", default=None, help="repository root (default: found from this file)")
    ap.add_argument("--text", nargs="+", metavar="FILE", help="check only the wording of these files")
    ap.add_argument("--css", nargs="+", metavar="FILE", help="check only the style values of these files")
    ap.add_argument("--update-baseline", action="store_true", help="record lower counts for Mission Control")
    a = ap.parse_args(argv)
    root = os.path.abspath(a.root) if a.root else tk.repo_root()
    if a.update_baseline:
        return update_baseline(root)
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
