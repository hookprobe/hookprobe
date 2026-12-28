# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Read interface source closely enough for the brand rules: what is a comment, what is CSS, and where a value ends.

Not a parser. Where it cannot tell, it keeps the text, so a rule sees too much and never too little. Every function keeps
the length or the line breaks of the text, so a line number stays true. Standard library only.
"""
import functools
import html
import os
import re

STRING = r"\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'"
CSS_SKIP = re.compile(r"(?P<comment>/\*.*?\*/)|" + STRING + r"|url\(\s*[^\"'\s)][^)]*\)", re.S | re.I)
# `//` starts a comment only after a space or a bracket (not in https://), and not where a tag closes behind it: that is shown text.
SCRIPT_SKIP = re.compile(r"(?P<comment>/\*.*?\*/|<!--.*?-->|(?:^|(?<=[\s;,{}()\[\]>]))//(?![^\n]*</[a-zA-Z])[^\n]*)|" + STRING + r"|`(?:\\.|[^`\\])*`",
                         re.S | re.M)
STYLE_BLOCK = re.compile(r"<style\b[^>]*>(.*?)</style>", re.S | re.I)
STYLE_ATTR = re.compile(r"\bstyle\s*=\s*(?:\"([^\"]*)\"|'([^']*)')", re.I)
ESCAPE = re.compile(r"&(?:#\d+|#[xX][0-9a-fA-F]+|[a-zA-Z][a-zA-Z0-9]*);|\\u\{([0-9a-fA-F]+)\}|\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})")
CSS_ESCAPE = re.compile(r"\\([0-9a-fA-F]{1,6})[ \t]?|\\([^\n0-9a-fA-F])")

NAMED = frozenset("""aliceblue antiquewhite aqua aquamarine azure beige bisque black blanchedalmond blue blueviolet brown burlywood cadetblue
chartreuse chocolate coral cornflowerblue cornsilk crimson cyan darkblue darkcyan darkgoldenrod darkgray darkgreen darkgrey darkkhaki
darkmagenta darkolivegreen darkorange darkorchid darkred darksalmon darkseagreen darkslateblue darkslategray darkslategrey darkturquoise
darkviolet deeppink deepskyblue dimgray dimgrey dodgerblue firebrick floralwhite forestgreen fuchsia gainsboro ghostwhite gold goldenrod
gray green greenyellow grey honeydew hotpink indianred indigo ivory khaki lavender lavenderblush lawngreen lemonchiffon lightblue
lightcoral lightcyan lightgoldenrodyellow lightgray lightgreen lightgrey lightpink lightsalmon lightseagreen lightskyblue lightslategray
lightslategrey lightsteelblue lightyellow lime limegreen linen magenta maroon mediumaquamarine mediumblue mediumorchid mediumpurple
mediumseagreen mediumslateblue mediumspringgreen mediumturquoise mediumvioletred midnightblue mintcream mistyrose moccasin navajowhite
navy oldlace olive olivedrab orange orangered orchid palegoldenrod palegreen paleturquoise palevioletred papayawhip peachpuff peru pink
plum powderblue purple rebeccapurple red rosybrown royalblue saddlebrown salmon sandybrown seagreen seashell sienna silver skyblue
slateblue slategray slategrey snow springgreen steelblue tan teal thistle tomato turquoise violet wheat white whitesmoke yellow
yellowgreen""".split())
RAW_COLOUR = re.compile(r"(?<!&)#(?:[0-9a-f]{8}|[0-9a-f]{6}|[0-9a-f]{3,4})(?![0-9a-z_-])"
                        r"|(?<![\w.-])(?:rgba?|hsla?|hwb|lab|lch|oklab|oklch|device-cmyk)\(\s*(?:[-+.]?\d|none\b)"
                        r"|(?<![\w.-])color\(\s*(?:srgb|display-p3|a98-rgb|prophoto-rgb|rec2020|xyz)", re.I)
# The properties that take a colour, in CSS, in a style object and as an SVG attribute. A variable of one's own counts as one.
THEME_COLOUR = re.compile(r"""<meta\s+name=["']theme-color["']\s+content=["']([^"']*)["']""", re.I)
COLOUR_PROP = re.compile(r"(?<![\w-])(?:(?:[a-z]+(?:-[a-z]+)*-|[a-z]+(?:[A-Z][a-z]+)*)?[cC]olor|background(?:-image|Image)?|border(?:-[a-z]+)*|border(?:[A-Z][a-z]+)*"
                         r"|outline|fill|stroke|(?:box-|text-|drop-)shadow|(?:box|text)Shadow|column-rule|text-decoration|--[\w-]+)[\"']?\s*(?P<op>:|=(?!=))")
WORD = re.compile(r"(?<![\w./#-])[a-zA-Z]+(?![\w./(-])")
COMPARED = re.compile(r"[!=]==?\s*(?:" + STRING + ")")


def decode_css(text: str) -> str:
    """CSS escapes as the characters they stand for: `\\69mport` is `import`."""
    def one(m):
        if m.group(1) is None:
            return m.group(2)
        n = int(m.group(1), 16)
        return chr(n) if 0 < n < 0x110000 and not 0xD800 <= n < 0xE000 else "\ufffd"
    return CSS_ESCAPE.sub(one, text)


def _spaces(s: str) -> str:
    return re.sub(r"[^\n]", " ", s)


def _uncomment(text: str, pattern) -> str:
    return pattern.sub(lambda m: _spaces(m.group(0)) if m.group("comment") else m.group(0), text)


class Source:
    """One file. `code` is its text with every comment blanked; `css` holds the (start, end) of each part that is CSS."""

    def __init__(self, text: str, name: str = "x.css"):
        self.name = name
        if os.path.splitext(name)[1].lower() == ".css":
            self.code, self.css = _uncomment(text, CSS_SKIP), [(0, len(text))]
            return
        out, at, self.css = [], 0, []
        for m in STYLE_BLOCK.finditer(text):
            out += [_uncomment(text[at:m.start(1)], SCRIPT_SKIP), _uncomment(m.group(1), CSS_SKIP)]
            at = m.end(1)
            self.css.append(m.span(1))
        self.code = "".join(out) + _uncomment(text[at:], SCRIPT_SKIP)
        self.css += [m.span(1) if m.group(1) is not None else m.span(2) for m in STYLE_ATTR.finditer(self.code)]

    def line(self, at: int) -> int:
        return self.code.count("\n", 0, at) + 1

    def css_end(self, at: int):
        """Where the CSS around `at` ends; None when `at` is not in CSS."""
        return next((b for a, b in self.css if a <= at < b), None)

    @functools.lru_cache(maxsize=512)
    def shown(self) -> str:
        """The text with escapes and entities as the characters a reader sees. Line numbers hold; columns do not."""
        def one(m):
            code = m.group(1) or m.group(2) or m.group(3)
            s = html.unescape(m.group(0)) if code is None else (chr(int(code, 16)) if int(code, 16) < 0x110000 else m.group(0))
            return m.group(0) if "\n" in s or "\r" in s else s
        out, at = [], 0
        for a, b in sorted(self.css):
            if a >= at:
                out += [ESCAPE.sub(one, self.code[at:a]), ESCAPE.sub(one, decode_css(self.code[a:b]))]
                at = b
        text = "".join(out) + ESCAPE.sub(one, self.code[at:])
        return text.encode("utf-16", "surrogatepass").decode("utf-16", "replace")       # two \u escapes can make one character

    def value(self, at: int, op: str = ":") -> str:
        """The value that starts at `at`, just after a property's `:` or an attribute's `=`, up to where it ends."""
        code, css = self.code, self.css_end(at)
        end, depth, i = len(code) if css is None else css, 0, at
        while i < end and code[i].isspace():
            i += 1
        first = i
        while i < end:
            c = code[i]
            if c in "\"'`":
                before = code[at:i].rstrip()
                if css is None and before and before[-1] not in "?:(,[{=|&+!<>$" and not re.search(r"\b(?:return|case)$", before):
                    break                               # the end of a string that began before the value did
                close = re.compile(r"\\.|" + re.escape(c), re.S)
                j = i + 1
                while True:
                    m = close.search(code, j, end)
                    if not m or m.group(0) == c:
                        break
                    j = m.end()
                i = m.end() if m else i + 1
                if op == "=" and not before:
                    break                               # an attribute whose value is this string
                continue
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
                if depth < 0:
                    break
                if depth == 0 and op == "=" and code[first] == "{":
                    i += 1
                    break
            elif depth == 0 and (c == ";" or (css is None and (c == "," or (op == "=" and c == "\n")))):
                break
            i += 1
        return code[at:i]

    @functools.lru_cache(maxsize=512)
    def colours(self) -> tuple:
        """Where each hard-coded colour starts: hex, a colour function, or a colour name where a colour is expected.

        Not the browser's own colour (`theme-color`): that tag cannot read a variable, so the lint compares its value."""
        out = {m.start() for m in RAW_COLOUR.finditer(self.code)}
        for m in THEME_COLOUR.finditer(self.code):
            out -= set(range(m.start(1), m.end(1)))
        for m in COLOUR_PROP.finditer(self.code):
            v, at = self.value(m.end(), m.group("op")), m.end()
            v = COMPARED.sub(lambda c: " " * len(c.group(0)), v)            # state === 'red' names a state
            if self.css_end(at) is None:
                pieces = []
                for s in re.finditer(STRING + r"|`[^`]*`", v):
                    key = re.match(r"\s*:", v[s.end():]) and v[:s.start()].rstrip()[-1:] in ("{", ",")
                    pieces += [] if key else [(s.start() + 1, s.group(0)[1:-1])]
            else:
                pieces = [(0, re.sub(STRING + r"|url\([^)]*\)", lambda s: " " * len(s.group(0)), v, flags=re.I))]
            for start, text in pieces:
                out |= {at + start + w.start() for w in WORD.finditer(text) if w.group(0).lower() in NAMED}
        return tuple(sorted(out))

    def definition(self, name: str) -> str:
        """What a script name of this file stands for (`const tone = ...`, `function tone(...) {...}`); empty when unknown."""
        m = re.search(r"\b(?:const|let|var)\s+" + re.escape(name) + r"\b[^=;\n]*=(?![=>])", self.code)
        if m:
            i, depth = m.end(), 0
            while i < len(self.code) and depth >= 0 and not (depth == 0 and self.code[i] == ";"):
                depth += (self.code[i] in "([{") - (self.code[i] in ")]}")
                i += 1
            return self.code[m.end():i]
        m = re.search(r"\bfunction\s+" + re.escape(name) + r"\b[^{]*\{", self.code)
        if not m:
            return ""
        i, depth = m.end(), 1
        while i < len(self.code) and depth:
            depth += (self.code[i] == "{") - (self.code[i] == "}")
            i += 1
        return self.code[m.end():i]
