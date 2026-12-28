# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Off-scale values in interface source: the S rules and E1 of the brand gate. Used by lint.py."""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import build  # noqa: E402

VALUE = r"[\"']?\s*:\s*(?:\"([^\"\n]*)\"|'([^'\n]*)'|([^;}\"'`\n]+))"
SPACE = (r"(?:margin|padding|gap|row-gap|column-gap|rowGap|columnGap)"
         r"(?:-(?:top|right|bottom|left|inline|block)(?:-(?:start|end))?|Top|Right|Bottom|Left|Inline|Block)?")
RULES = {"S1": r"font-size|fontSize", "S2": r"border-(?:[a-z]+-)*radius|border(?:[A-Z][a-z]+)*Radius", "S3": SPACE, "S4": r"z-index|zIndex",
         "S5": r"(?:transition|animation)(?:-duration|-delay|Duration|Delay)?", "S6": r"font-weight|fontWeight", "S7": r"outline(?:-style|-width|-color|Style|Width|Color)?"}
RULES = {k: re.compile(r"(?<![\w-])[\"']?(?:" + v + ")" + VALUE) for k, v in RULES.items()}
FONT = re.compile(r"(?<![\w-])[\"']?font" + VALUE)       # the shorthand: weight, then size, then line height and family
PICTO = re.compile("[\u2600-\u27bf\u23e9-\u23fa\u2b50-\u2b55\U0001f300-\U0001faff]")
NAMES = {"S1": "font size", "S2": "radius", "S3": "spacing"}


def ms(value, unit) -> float:
    return round(float(value) * (1000 if unit == "s" else 1), 3)


def scales(t, expressive=False) -> dict:
    """The allowed numbers of each rule, read from the tokens."""
    def px(group):
        return {float(t.resolve(p)["value"]) for p in t.index if p.startswith(group)}
    sets = ("type.product.", "type.expressive.") if expressive else ("type.product.",)
    return {"S1": {float(build.type_parts(t, p)["size_px"]) for p in t.index if p.startswith(sets)},
            "S2": px("radius."), "S3": px("space."),
            "S4": {-1.0, 0.0, 1.0} | {float(t.resolve(p)) for p in t.index if p.startswith("layer.")},
            "S5": {0.0} | {ms(t.resolve(p)["value"], t.resolve(p)["unit"]) for p in t.index if p.startswith("motion.duration.")},
            "S6": {float(t.resolve(p)) for p in t.index if p.startswith("font.weight.")}}


def shorthand(value: str, allowed: dict) -> list:
    """[(rule, message)] for the size and the weight inside a `font:` shorthand."""
    size = re.search(r"(?<![\w.])(\d*\.?\d+)(px|rem|em|pt|%)", value)
    if not size:
        return []           # `inherit`, or a type token
    n, unit = size.groups()
    out = [] if unit == "px" and float(n) in allowed["S1"] else [("S1", f"font size {n}{unit} is off the scale" if unit == "px" else f"font size {n}{unit}: use a type token")]
    return out + [("S6", f"font weight {w} is off the scale") for w in re.findall(r"(?<![\w.])\d{1,4}(?![\w.%])", value[:size.start()]) if float(w) not in allowed["S6"]]


def scan(code: str, allowed: dict, shown: str = None) -> list:
    """[(rule, line, message)] for source text whose comments are already blanked. `shown`: the same text with escapes read."""
    out = []
    for m in FONT.finditer(code):
        v = re.sub(r"var\([^)]*\)", "", next(g for g in m.groups() if g is not None))
        out += [(rule, code.count("\n", 0, m.start()) + 1, msg) for rule, msg in shorthand(v, allowed)]
    for rule, rx in RULES.items():
        for m in rx.finditer(code):
            quoted = m.group(3) is None
            v = re.sub(r"var\([^)]*\)", "", next(g for g in m.groups() if g is not None))
            if not quoted and re.match(r"\s*[\d.]+\s*,\s*$", v):
                v = v.split(",")[0]         # { 'font-weight': 600, 'padding': ... } in a style object
            bad = []
            if rule in NAMES:
                bad = [f"{NAMES[rule]} {n}px is off the scale" for n in re.findall(r"(?<![\w.])-?(\d*\.?\d+)px", v) if float(n) not in allowed[rule]]
                if rule == "S1":
                    bad += [f"font size {n}{u}: use a type token" for n, u in re.findall(r"(?<![\w.])(\d*\.?\d+)(rem|em|pt|%)", v)]
                else:
                    bad += [f"{NAMES[rule]} {n}rem is off the scale" for n in re.findall(r"(?<![\w.])(\d*\.?\d+)rem", v) if round(float(n) * 16, 3) not in allowed[rule]]
            elif rule == "S5":
                bad = [f"duration {n}{u} is off the scale" for n, u in re.findall(r"(?<![\w.])(\d*\.?\d+)(ms|s)\b", v) if ms(n, u) not in allowed[rule]]
            elif rule == "S7":
                bad = ["outline removed: keep a visible focus ring"] if re.match(r"\s*(?:none|transparent|0(?:px)?)(?![\w.])", v) else []
            else:
                what = "z-index" if rule == "S4" else "font weight"
                bad = [f"{what} {n} is off the scale" for n in re.findall(r"-?\b\d+\b", v) if float(n) not in allowed[rule]]
            out += [(rule, code.count("\n", 0, m.start()) + 1, b) for b in bad]
    shown = code if shown is None else shown
    out += [("E1", shown.count("\n", 0, m.start()) + 1, f"text symbol U+{ord(m.group(0)):04X}: use an icon") for m in PICTO.finditer(shown)]
    return out
