# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The brand's queue of work: the next piece of drift, written as an issue that a person can file for the software factory.

A name is suggested by what a colour means, never by which token looks nearest: from the old palette's exact value, or from
the one status its own CSS rule already names. When neither says, there is no suggestion and a person decides.
"""
import re

import colorlab
import source

BATCH = 8               # findings in one issue: small enough to review on one screen
HEX = re.compile(r"#[0-9a-fA-F]{3,8}")
NUMBERS = re.compile(r"(?:\d*\.)?\d+%?")
STATUSES = ("ok", "attention", "critical", "ai", "info", "inactive")
ACCENT = {"text": "text.link", "border": "border.accent", "tint": "state.selected", "area": "brand.primary", "shape": "brand.primary"}
CHECK = "python3 tools/brand/lint.py"


def rgba(literal: str):
    """((r, g, b), alpha) of a hex or an rgb() literal; None for any other form."""
    if HEX.fullmatch(literal):
        h = literal[1:]
        h = "".join(c * 2 for c in h) if len(h) in (3, 4) else h
        return (colorlab.hex2rgb("#" + h[:6]), int(h[6:] or "ff", 16) / 255) if len(h) in (6, 8) else None
    n = NUMBERS.findall(literal)
    if not re.match(r"rgba?\(", literal, re.I) or len(n) not in (3, 4) or any("%" in x for x in n[:3]):
        return None
    alpha = float(n[3].rstrip("%")) / (100 if n[3].endswith("%") else 1) if len(n) == 4 else 1.0
    return tuple(int(float(x)) for x in n[:3]), alpha


def kind(prop: str, alpha: float):
    """What the property draws: text, border, area, tint (a see-through area) or shape."""
    p = re.sub(r"([A-Z])", r"-\1", prop).lower()
    if p == "color":
        return "text"
    if p.startswith(("border", "outline")):
        return "border"
    if p.startswith("background"):
        return "area" if alpha >= 1 else "tint"
    return "shape" if p in ("fill", "stroke") else None


def meanings(t) -> tuple:
    """({rgb of an old colour: role}, {--hp-* name: role}); a role is a status name or `accent`."""
    def role(path):
        rel = path.split(".", 2)[-1]
        m = re.fullmatch(r"status\.([a-z]+)(?:-(?:fg|subtle|border))?", rel)
        return m.group(1) if m and m.group(1) in STATUSES else "accent" if rel == "brand.primary" else None
    by_value, by_name = {}, {}
    for old, row in t.ext["legacy"].items():
        r = role(row["becomes"])
        if r and HEX.fullmatch(row["today"]):
            by_name[old] = by_value[colorlab.hex2rgb(row["today"])] = r
    for p in t.index:
        if p.startswith("color.dark.") and role(p):
            by_name[t.css_var(p)] = role(p)
    return by_value, by_name


def suggest(t, role, what):
    """The --hp-* name for a role and what is drawn; None when the tokens have none."""
    rel = ACCENT.get(what) if role == "accent" else "status." + role + {"text": "-fg", "border": "-border", "tint": "-subtle"}.get(what, "")
    path = f"color.dark.{rel}"
    return t.css_var(path) if rel and path in t.index else None


def colour_work(src, t) -> list:
    """[(line, literal, --hp-* name or None)] for each hard-coded colour of one file."""
    (by_value, by_name), out, props = meanings(t), [], []
    for m in source.COLOUR_PROP.finditer(src.code):
        v = src.value(m.end(), m.group("op"))
        if "gradient(" not in v:                # a pattern or a glow: whether it stays at all is a person's question
            props.append((m.end(), m.end() + len(v), re.match(r"[\w-]+", m.group(0)).group(0)))
    for at in src.colours():
        lit = re.match(r"#\w+|[\w-]+\([^()]*\)|\w+", src.code[at:]).group(0)
        prop, colour = next((p for a, b, p in props if a <= at < b), ""), rgba(lit)
        what = kind(prop, colour[1]) if colour and not prop.startswith("--") else None
        role = by_value.get(colour[0]) if colour else None
        if what and not role:
            a, b = src.code.rfind("{", 0, at), src.code.find("}", at)
            near = {by_name[n] for n in re.findall(r"--hp-[\w-]+", src.code[a:b]) if n in by_name}
            role = near.pop() if len(near) == 1 and max(colour[0]) - min(colour[0]) > 40 else None      # a grey says nothing by itself
        out.append((src.line(at), lit, suggest(t, role, what) if role and what else None))
    return out


def adoption(sources) -> tuple:
    """(colours taken from a variable, hard-coded colours) in the properties that take a colour."""
    named = sum(len(re.findall(r"var\(\s*--hp-", src.value(m.end(), m.group("op"))))
                for src in sources.values() for m in source.COLOUR_PROP.finditer(src.code) if not m.group(0).startswith("--"))
    return named, sum(len(src.colours()) for src in sources.values())


def _issue(title, label, why, head, rows, rule, after) -> str:
    table = "\n".join(f"| {n} | `{now}` | {new} |" for n, now, new in rows)
    return (f"title: {title}\nlabel: {label} (a person adds it)\n\n{why}\n\n| Line | Now | {head} |\n|---|---|---|\n{table}\n\n"
            f"Change only these lines. If one of them is wrong, leave it and say so.\n\nDone when `{CHECK}` reports no finding and {after}.\n"
            f"Rule {rule} is explained by `{CHECK} --explain {rule}`.\n")


def next_ui(sources, t) -> str:
    """The file with the most colours that have a sure answer; empty when none has one."""
    ready = {f: [w for w in colour_work(src, t) if w[2]] for f, src in sources.items()}
    f = max(ready, key=lambda f: len(ready[f]), default=None)
    if not f or not ready[f]:
        return ""
    rows, name = ready[f][:BATCH], f.rsplit("/", 1)[-1]
    return _issue(f"Mission Control: {len(rows)} hard-coded colours in {name}, lines {rows[0][0]} to {rows[-1][0]}", "factory:mc-ui-fix",
                  f"`{f}` writes these colours by hand, so they did not follow when the palette changed. Each one below has a name in "
                  "`brand/dist/tokens.css`, chosen by what the colour means.", "Use", [(n, lit, f"`var({name})`") for n, lit, name in rows], "D1",
                  f"the count for this file in rule D1 falls by {len(rows)}")


def next_doc(found: dict) -> str:
    """The document with the most wrong words. `found`: lint.docs_words()."""
    if not found:
        return ""
    f = max(sorted(found), key=lambda f: len(found[f]))
    rows = []
    for rule, rest in found[f][:BATCH]:
        m = re.match(re.escape(f) + r":(\d+): '(.*?)'(?: should be '(.*?)'|\. .*?Write instead: (.*))$", rest)
        rows.append((m.group(1), m.group(2), f"`{m.group(3)}`" if m.group(3) else m.group(4)))
    return _issue(f"docs: {len(rows)} wrong names or words in {f.rsplit('/', 1)[-1]}", "factory:docs-fix",
                  f"`{f}` uses names or words that `brand/rules.json` replaces.", "Write instead", rows, "V1" if found[f][0][0] == "V1" else "V2",
                  f"`{CHECK} --text {f}` no longer lists them")
