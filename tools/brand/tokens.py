# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Read tokens.json (W3C Design Tokens Format Module 2025.10) and answer questions about it.

One implementation shared by the build (build.py), the gate (lint.py) and the MCP server (mcp_server.py), so the three
can never disagree about what a token resolves to. Standard library only.
"""
import collections
import json
import os
import re

import colorlab

NS = "com.hookprobe.brand"
THEMES = ("dark", "light")
THEMED_ROOTS = ("color", "shadow")          # <root>.<theme>.<...> is the theme's value of <root>.<...>
TYPES = ("color", "dimension", "fontFamily", "fontWeight", "duration", "cubicBezier", "number",
         "strokeStyle", "border", "transition", "shadow", "gradient", "typography")
ALIAS = re.compile(r"^\{([^{}]+)\}$")
NAMED_WEIGHTS = {"thin": 100, "hairline": 100, "extra-light": 200, "ultra-light": 200, "light": 300, "normal": 400,
                 "regular": 400, "book": 400, "medium": 500, "semi-bold": 600, "demi-bold": 600, "bold": 700,
                 "extra-bold": 800, "ultra-bold": 800, "black": 900, "heavy": 900, "extra-black": 950, "ultra-black": 950}


def repo_root(start: str = None) -> str:
    here = os.path.abspath(start or os.path.dirname(__file__))
    while here != os.path.dirname(here):
        if os.path.isfile(os.path.join(here, "tokens.json")) and os.path.isdir(os.path.join(here, "tools", "brand")):
            return here
        here = os.path.dirname(here)
    raise SystemExit("tokens.json not found above " + (start or __file__))


def load(root: str) -> dict:
    with open(os.path.join(root, "tokens.json"), encoding="utf-8") as fh:
        return json.load(fh, object_pairs_hook=collections.OrderedDict)


class Tokens:
    """The token tree with every token indexed by its dotted path."""

    def __init__(self, tree: dict):
        self.tree = tree
        self.ext = tree.get("$extensions", {}).get(NS, {})
        self.prefix = self.ext.get("cssPrefix", "hp")
        self.index = collections.OrderedDict()      # path -> (token dict, $type)
        self.group_desc = {}                        # group path -> $description
        self._walk(tree, (), None)

    def _walk(self, node, path, inherited):
        typ = node.get("$type", inherited)
        if "$value" in node:
            self.index[".".join(path)] = (node, typ)
            return
        if "$description" in node:
            self.group_desc[".".join(path)] = node["$description"]
        for key, child in node.items():
            if key.startswith("$"):
                continue
            if isinstance(child, dict):
                self._walk(child, path + (key,), typ)

    # ------------------------------------------------------------ resolution
    def raw(self, path: str):
        return self.index[path][0]["$value"]

    def type_of(self, path: str):
        seen = set()
        while True:
            token, typ = self.index[path]
            if typ:
                return typ
            m = ALIAS.match(token["$value"]) if isinstance(token["$value"], str) else None
            if not m or path in seen:
                return None
            seen.add(path)
            path = m.group(1)

    def resolve(self, path: str, _seen=()):
        """The value of a token with every alias followed, at any depth of a composite value."""
        if path in _seen:
            raise ValueError("alias cycle: " + " -> ".join(_seen + (path,)))
        if path not in self.index:
            raise KeyError(path)
        return self._deref(self.index[path][0]["$value"], _seen + (path,))

    def _deref(self, value, seen):
        if isinstance(value, str):
            m = ALIAS.match(value)
            return self.resolve(m.group(1), seen) if m else value
        if isinstance(value, dict):
            return collections.OrderedDict((k, self._deref(v, seen)) for k, v in value.items())
        if isinstance(value, list):
            return [self._deref(v, seen) for v in value]
        return value

    def alias_of(self, path: str):
        v = self.index[path][0]["$value"]
        m = ALIAS.match(v) if isinstance(v, str) else None
        return m.group(1) if m else None

    def description(self, path: str) -> str:
        return self.index[path][0].get("$description", "")

    def extension(self, path: str) -> dict:
        return self.index[path][0].get("$extensions", {}).get(NS, {})

    # ------------------------------------------------------------ colour helpers
    def hex(self, path: str) -> str:
        """Upper-case #RRGGBB of a colour token (alpha ignored)."""
        return self.resolve(path)["hex"].upper()

    def alpha(self, path: str) -> float:
        return float(self.resolve(path).get("alpha", 1))

    def themed(self, theme: str, rel: str) -> str:
        """'surface.canvas' in the 'dark' theme -> 'color.dark.surface.canvas'."""
        return f"color.{theme}.{rel}"

    def opaque(self, theme: str, rel: str, over: str = "surface.canvas") -> str:
        """Hex of a themed colour; a translucent one is composited over another themed colour first."""
        path = self.themed(theme, rel)
        a = self.alpha(path)
        if a >= 1:
            return self.hex(path)
        return colorlab.composite(self.hex(path), a, self.opaque(theme, over))

    # ------------------------------------------------------------ naming
    def split_theme(self, path: str):
        """('dark', 'color.surface.canvas') for a themed token, (None, path) for the rest."""
        parts = path.split(".")
        if len(parts) > 2 and parts[0] in THEMED_ROOTS and parts[1] in THEMES:
            return parts[1], ".".join([parts[0]] + parts[2:])
        return None, path

    def css_var(self, path: str) -> str:
        return f"--{self.prefix}-" + self.split_theme(path)[1].replace(".", "-")

    def find(self, query: str) -> list:
        """Paths whose dotted path, CSS variable or description contains the query (case-insensitive)."""
        q = query.lower().lstrip("-")
        out = []
        for path in self.index:
            hay = " ".join((path, self.css_var(path), self.description(path))).lower()
            if q in hay:
                out.append(path)
        return out


# ---------------------------------------------------------------- CSS rendering of one resolved value


def fmt_num(x) -> str:
    if isinstance(x, bool):
        return str(x).lower()
    if isinstance(x, int) or float(x).is_integer():
        return str(int(x))
    return ("%.4f" % x).rstrip("0").rstrip(".")


def css_color(v: dict) -> str:
    a = float(v.get("alpha", 1))
    if a >= 1:
        return v["hex"].lower()
    r, g, b = colorlab.hex2rgb(v["hex"])
    return f"rgb({r} {g} {b} / {fmt_num(a)})"


def css_dimension(v: dict) -> str:
    return "0" if v["value"] == 0 else fmt_num(v["value"]) + v["unit"]


def css_duration(v: dict) -> str:
    return fmt_num(v["value"]) + v["unit"]


def css_font_family(v) -> str:
    generic = {"serif", "sans-serif", "monospace", "cursive", "fantasy", "system-ui", "ui-serif", "ui-sans-serif",
               "ui-monospace", "ui-rounded", "math", "emoji", "fangsong", "-apple-system", "BlinkMacSystemFont"}
    names = [v] if isinstance(v, str) else v
    return ", ".join(n if n in generic else f'"{n}"' for n in names)


def css_bezier(v: list) -> str:
    if list(v) == [0, 0, 1, 1]:
        return "linear"
    return "cubic-bezier(" + ", ".join(fmt_num(x) for x in v) + ")"


def css_shadow(v) -> str:
    layers = v if isinstance(v, list) else [v]
    out = []
    for s in layers:
        parts = [css_dimension(s["offsetX"]), css_dimension(s["offsetY"]), css_dimension(s["blur"]), css_dimension(s["spread"]), css_color(s["color"])]
        out.append(("inset " if s.get("inset") else "") + " ".join(parts))
    return ", ".join(out)


def css_gradient(v: list, angle=135) -> str:
    stops = ", ".join(f"{css_color(s['color'])} {fmt_num(s['position'] * 100)}%" for s in v)
    return f"linear-gradient({fmt_num(angle)}deg, {stops})"


def css_transition(v: dict) -> str:
    out = f"{css_duration(v['duration'])} {css_bezier(v['timingFunction'])}"
    return out if v["delay"]["value"] == 0 else out + " " + css_duration(v["delay"])


def fluid_clamp(lo: float, hi: float, vmin: float, vmax: float) -> str:
    """clamp() that grows linearly from lo px at viewport vmin to hi px at vmax; rem based so user text size still applies."""
    slope = (hi - lo) / (vmax - vmin)
    intercept = lo - slope * vmin
    return f"clamp({fmt_num(lo / 16)}rem, {fmt_num(round(intercept / 16, 4))}rem + {fmt_num(round(slope * 100, 4))}vw, {fmt_num(hi / 16)}rem)"


# ---------------------------------------------------------------- validation (the T rules of the gate)

NAME_BAD = re.compile(r"[{}.]")


def validate(t: Tokens) -> list:
    """Structural problems in tokens.json. An empty list means the file is a well-formed 2025.10 token file."""
    errs = []

    def walk(node, path):
        for key, child in node.items():
            if key.startswith("$"):
                continue
            if NAME_BAD.search(key):
                errs.append(f"T1 {'.'.join(path + (key,))}: a name may not contain '{{', '}}' or '.'")
            if isinstance(child, dict):
                if "$value" in child and any(isinstance(v, dict) and not k.startswith("$") for k, v in child.items()):
                    errs.append(f"T1 {'.'.join(path + (key,))}: a token may not also be a group")
                if "$value" not in child:
                    walk(child, path + (key,))
            else:
                errs.append(f"T1 {'.'.join(path + (key,))}: expected a token or a group, found {type(child).__name__}")
    walk(t.tree, ())

    for path, (token, _) in t.index.items():
        typ = t.type_of(path)
        if typ is None:
            errs.append(f"T2 {path}: no $type on the token, on a parent group, or through its alias")
            continue
        if typ not in TYPES:
            errs.append(f"T2 {path}: unknown $type {typ!r}")
            continue
        try:
            value = t.resolve(path)
        except KeyError as e:
            errs.append(f"T3 {path}: alias to a token that does not exist: {e.args[0]}")
            continue
        except ValueError as e:
            errs.append(f"T3 {path}: {e}")
            continue
        target = t.alias_of(path)
        if target and t.type_of(target) != typ:
            errs.append(f"T3 {path}: alias to {target}, which is a {t.type_of(target)}, not a {typ}")
        errs.extend(f"T4 {path}: {m}" for m in _check_value(typ, value))
    return errs


def _is_num(x) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool)


def _check_color(v) -> list:
    if not isinstance(v, dict) or v.get("colorSpace") != "srgb":
        return ["colour must be an object with colorSpace 'srgb'"]
    comp = v.get("components")
    if not (isinstance(comp, list) and len(comp) == 3 and all(_is_num(c) and 0 <= c <= 1 for c in comp)):
        return ["components must be three numbers from 0 to 1"]
    out = []
    hx = v.get("hex")
    if not (isinstance(hx, str) and re.fullmatch(r"#[0-9a-f]{6}", hx)):
        out.append("hex must be a lower-case #rrggbb fallback")
    elif tuple(round(c * 255) for c in comp) != colorlab.hex2rgb(hx):
        out.append(f"components {comp} and hex {hx} are different colours")
    if "alpha" in v and not (_is_num(v["alpha"]) and 0 <= v["alpha"] <= 1):
        out.append("alpha must be a number from 0 to 1")
    return out


def _check_dimension(v) -> list:
    ok = isinstance(v, dict) and _is_num(v.get("value")) and v.get("unit") in ("px", "rem")
    return [] if ok else ["dimension must be {value: number, unit: 'px' | 'rem'}"]


def _check_duration(v) -> list:
    ok = isinstance(v, dict) and _is_num(v.get("value")) and v.get("unit") in ("ms", "s")
    return [] if ok else ["duration must be {value: number, unit: 'ms' | 's'}"]


def _check_bezier(v) -> list:
    ok = isinstance(v, list) and len(v) == 4 and all(_is_num(x) for x in v) and 0 <= v[0] <= 1 and 0 <= v[2] <= 1
    return [] if ok else ["cubicBezier must be [x1, y1, x2, y2] with x1 and x2 from 0 to 1"]


def _check_weight(v) -> list:
    ok = (_is_num(v) and 1 <= v <= 1000) or (isinstance(v, str) and v in NAMED_WEIGHTS)
    return [] if ok else ["fontWeight must be 1 to 1000 or a named weight"]


def _check_family(v) -> list:
    ok = (isinstance(v, str) and v) or (isinstance(v, list) and v and all(isinstance(x, str) and x for x in v))
    return [] if ok else ["fontFamily must be a name or a list of names"]


def _check_value(typ: str, v) -> list:
    if typ == "color":
        return _check_color(v)
    if typ == "dimension":
        return _check_dimension(v)
    if typ == "duration":
        return _check_duration(v)
    if typ == "cubicBezier":
        return _check_bezier(v)
    if typ == "fontWeight":
        return _check_weight(v)
    if typ == "fontFamily":
        return _check_family(v)
    if typ == "number":
        return [] if _is_num(v) else ["number must be a number"]
    if typ == "typography":
        need = ("fontFamily", "fontSize", "fontWeight", "letterSpacing", "lineHeight")
        if not isinstance(v, dict) or any(k not in v for k in need):
            return ["typography needs " + ", ".join(need)]
        return (_check_family(v["fontFamily"]) + _check_dimension(v["fontSize"]) + _check_weight(v["fontWeight"])
                + _check_dimension(v["letterSpacing"]) + ([] if _is_num(v["lineHeight"]) else ["lineHeight must be a number"]))
    if typ == "shadow":
        out = []
        for s in (v if isinstance(v, list) else [v]):
            if not isinstance(s, dict) or any(k not in s for k in ("color", "offsetX", "offsetY", "blur", "spread")):
                return ["shadow needs color, offsetX, offsetY, blur, spread"]
            out += _check_color(s["color"]) + [m for k in ("offsetX", "offsetY", "blur", "spread") for m in _check_dimension(s[k])]
        return out
    if typ == "gradient":
        if not (isinstance(v, list) and len(v) >= 2):
            return ["gradient needs at least two stops"]
        out = []
        for s in v:
            if not isinstance(s, dict) or "color" not in s or not _is_num(s.get("position")):
                return ["a gradient stop needs color and position"]
            out += _check_color(s["color"])
        return out
    if typ == "transition":
        if not isinstance(v, dict) or any(k not in v for k in ("duration", "delay", "timingFunction")):
            return ["transition needs duration, delay, timingFunction"]
        return _check_duration(v["duration"]) + _check_duration(v["delay"]) + _check_bezier(v["timingFunction"])
    return []


# ---------------------------------------------------------------- canonical formatting


def dumps(tree, width: int = 150) -> str:
    """JSON with one token per line where it fits: small enough to read whole, stable enough to diff."""
    def is_group(node):
        return isinstance(node, dict) and "$value" not in node and any(isinstance(v, dict) for v in node.values())

    def render(node, depth):
        flat = json.dumps(node, ensure_ascii=False)
        if not isinstance(node, (dict, list)) or not node:
            return flat
        if not is_group(node) and len(flat) + 2 * depth <= width:
            return flat
        pad, end = "  " * (depth + 1), "  " * depth
        if isinstance(node, dict):
            body = ",\n".join(f"{pad}{json.dumps(k, ensure_ascii=False)}: {render(v, depth + 1)}" for k, v in node.items())
            return "{\n" + body + "\n" + end + "}"
        body = ",\n".join(pad + render(v, depth + 1) for v in node)
        return "[\n" + body + "\n" + end + "]"
    return render(tree, 0) + "\n"
