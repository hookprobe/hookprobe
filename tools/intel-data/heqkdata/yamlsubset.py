# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""A strict, fail-closed reader for the small YAML subset that advisory databases use (PyPA, GitLab).

The tooling is stdlib-only, so there is no YAML library. This reads only:
  - block mappings with plain keys ([A-Za-z0-9_.-]+), no duplicate keys;
  - block sequences (including "- key: value" items and sequences at the parent key's indentation);
  - plain scalars (single or multi-line), double-quoted and single-quoted scalars (multi-line folding);
  - literal block scalars "|", "|-", "|+";
  - the empty flow collections "[]" and "{}"; full-line comments; one leading "---".
Every scalar is returned as a str (no int/bool/date typing); an empty value is None.

Anything else raises YamlSubsetError: anchors, aliases, tags, flow collections, folded ">" scalars,
indentation indicators, tabs in indentation, plain scalars containing ": " or " #", unknown escapes,
a second document. The caller skips and counts the file. Doc 92 amendment: a source whose reject rate is
over 5% is dropped, and this reader is not widened to win files back.
"""
import re

KEY_RE = re.compile(r"([A-Za-z0-9_.\-]+)\s*:(?:\s+(.*))?$")
ESCAPES = {"n": "\n", "t": "\t", '"': '"', "\\": "\\", "/": "/", "r": "\r", "0": "\0", " ": " "}
MAX_BYTES = 4 << 20
MAX_DEPTH = 32


class YamlSubsetError(ValueError):
    pass


def loads(text):
    if len(text) > MAX_BYTES:
        raise YamlSubsetError("document too large")
    lines = text.split("\n")
    i = _skip(lines, 0)
    if i < len(lines) and lines[i].rstrip() == "---":
        i = _skip(lines, i + 1)
    if i >= len(lines):
        return None
    value, i = _node(lines, i, _indent(lines[i]), 0)
    i = _skip(lines, i)
    if i < len(lines):
        raise YamlSubsetError(f"line {i + 1}: unexpected content after the document")
    return value


def _indent(line):
    stripped = line.lstrip(" ")
    if stripped.startswith("\t"):
        raise YamlSubsetError("tab in indentation")
    return len(line) - len(stripped)


def _blank(line):
    s = line.strip()
    return not s or s.startswith("#")


def _skip(lines, i):
    while i < len(lines) and _blank(lines[i]):
        i += 1
    return i


def _is_seq(content):
    return content == "-" or content.startswith("- ")


def _node(lines, i, ind, depth):
    if depth > MAX_DEPTH:
        raise YamlSubsetError("nesting too deep")
    content = lines[i][ind:]
    if _is_seq(content):
        return _sequence(lines, i, ind, depth)
    if KEY_RE.match(content):
        return _mapping(lines, i, ind, depth)
    return _scalar_lines(lines, i, ind, content, ind - 1)


def _mapping(lines, i, ind, depth):
    out = {}
    while True:
        i = _skip(lines, i)
        if i >= len(lines) or _indent(lines[i]) < ind:
            return out, i
        if _indent(lines[i]) > ind:
            raise YamlSubsetError(f"line {i + 1}: unexpected indentation")
        content = lines[i][ind:]
        if _is_seq(content):
            return out, i  # a sequence at this indent belongs to the caller
        m = KEY_RE.match(content)
        if not m:
            raise YamlSubsetError(f"line {i + 1}: not a 'key: value' line")
        key, rest = m.group(1), (m.group(2) or "").rstrip()
        if key in out:
            raise YamlSubsetError(f"line {i + 1}: duplicate key {key!r}")
        out[key], i = _value(lines, i, ind, rest, depth)


def _sequence(lines, i, ind, depth):
    out = []
    while True:
        i = _skip(lines, i)
        if i >= len(lines) or _indent(lines[i]) != ind or not _is_seq(lines[i][ind:]):
            if i < len(lines) and _indent(lines[i]) > ind:
                raise YamlSubsetError(f"line {i + 1}: unexpected indentation in a sequence")
            return out, i
        rest = lines[i][ind + 1:]
        if not rest.strip():
            j = _skip(lines, i + 1)
            if j < len(lines) and _indent(lines[j]) > ind:
                v, i = _node(lines, j, _indent(lines[j]), depth + 1)
            else:
                v, i = None, i + 1
            out.append(v)
            continue
        off = ind + 1 + (len(rest) - len(rest.lstrip(" ")))
        item = rest.lstrip(" ")
        if _is_seq(item):
            raise YamlSubsetError(f"line {i + 1}: nested inline sequence")
        if KEY_RE.match(item):
            work = lines[:i] + [" " * off + item] + lines[i + 1:]  # the item is a mapping at column `off`
            v, i = _mapping(work, i, off, depth + 1)
            out.append(v)
            continue
        v, i = _scalar_lines(lines, i, off, item, ind)
        out.append(v)


def _value(lines, i, ind, rest, depth):
    """Value of the key on line i (key at column ind); rest is the text after 'key:'."""
    if not rest:
        j = _skip(lines, i + 1)
        if j < len(lines):
            jind = _indent(lines[j])
            if jind > ind:
                return _node(lines, j, jind, depth + 1)
            if jind == ind and _is_seq(lines[j][ind:]):
                return _sequence(lines, j, ind, depth + 1)
        return None, i + 1
    if rest[0] in "|":
        return _literal(lines, i, ind, rest)
    return _scalar_lines(lines, i, None, rest, ind)


def _literal(lines, i, ind, header):
    if header not in ("|", "|-", "|+"):
        raise YamlSubsetError(f"line {i + 1}: unsupported block scalar header {header!r}")
    body, j, block = [], i + 1, None
    while j < len(lines):
        line = lines[j]
        if not line.strip():
            body.append("")
            j += 1
            continue
        li = _indent(line)
        if li <= ind:
            break
        if block is None:
            block = li
        if li < block:
            raise YamlSubsetError(f"line {j + 1}: less-indented line inside a block scalar")
        body.append(line[block:])
        j += 1
    core = list(body)
    while core and core[-1] == "":
        core.pop()
    trailing = len(body) - len(core)
    text = "\n".join(core)
    if header == "|-":  # strip
        return text, j
    if header == "|+":  # keep
        return (text + "\n" * (trailing + 1)) if core else "\n" * trailing, j
    return (text + "\n") if core else "", j  # clip


def _scalar_lines(lines, i, col, first, parent_ind):
    """A flow scalar that starts with `first` on line i; continuation lines must be indented past
    parent_ind. Returns (str | None, next line index)."""
    first = first.strip()
    if first.startswith('"') or first.startswith("'"):
        return _quoted(lines, i, first, parent_ind)
    if first in ("[]", "{}"):
        return ([] if first == "[]" else {}), i + 1
    if first[:1] in "&*!{[>%@`,?":
        raise YamlSubsetError(f"line {i + 1}: unsupported scalar start {first[:1]!r}")
    parts, j = [first], i + 1
    while j < len(lines):
        line = lines[j]
        if not line.strip() or _indent(line) <= parent_ind or line.strip().startswith("#"):
            break
        parts.append(line.strip())
        j += 1
    text = " ".join(parts)
    if ": " in text or text.endswith(":") or " #" in text:
        raise YamlSubsetError(f"line {i + 1}: ambiguous plain scalar")
    return (text or None), j


def _quoted(lines, i, first, parent_ind):
    q = first[0]
    buf, j, pos = [first[1:]], i, None
    while True:
        joined = buf[-1]
        pos = _close(joined, q)
        if pos is not None:
            break
        j += 1
        if j >= len(lines):
            raise YamlSubsetError(f"line {i + 1}: unterminated quoted scalar")
        nxt = lines[j]
        if nxt.strip() and _indent(nxt) <= parent_ind:
            raise YamlSubsetError(f"line {j + 1}: quoted scalar continuation not indented")
        buf.append(nxt.strip())
    tail = buf[-1][pos + 1:].strip()
    if tail and not tail.startswith("#"):
        raise YamlSubsetError(f"line {j + 1}: text after a closing quote")
    buf[-1] = buf[-1][:pos]
    # line folding: one break -> space, each empty line -> newline
    text, pending = buf[0].rstrip(" ") if len(buf) > 1 else buf[0], 0
    for part in buf[1:]:
        if part == "":
            pending += 1
            continue
        text += ("\n" * pending) if pending else " "
        text += part
        pending = 0
    if pending:
        text += "\n" * pending
    return (_unescape(text, i) if q == '"' else text.replace("''", "'")), j + 1


def _close(s, q):
    k = 0
    while k < len(s):
        c = s[k]
        if q == '"' and c == "\\":
            k += 2
            continue
        if c == q:
            if q == "'" and k + 1 < len(s) and s[k + 1] == "'":
                k += 2
                continue
            return k
        k += 1
    return None


def _unescape(s, i):
    out, k = [], 0
    while k < len(s):
        c = s[k]
        if c != "\\":
            out.append(c)
            k += 1
            continue
        if k + 1 >= len(s):
            raise YamlSubsetError(f"line {i + 1}: dangling escape")
        e = s[k + 1]
        if e in ESCAPES:
            out.append(ESCAPES[e])
            k += 2
        elif e in "uU" or e == "x":
            n = {"x": 2, "u": 4, "U": 8}[e]
            h = s[k + 2:k + 2 + n]
            if len(h) != n or not re.fullmatch(r"[0-9a-fA-F]+", h):
                raise YamlSubsetError(f"line {i + 1}: bad \\{e} escape")
            out.append(chr(int(h, 16)))
            k += 2 + n
        else:
            raise YamlSubsetError(f"line {i + 1}: unsupported escape \\{e}")
    return "".join(out)
