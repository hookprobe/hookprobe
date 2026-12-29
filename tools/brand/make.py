# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Brief -> asset. A brief is a small JSON file in brand/briefs/ that says WHAT to show; this module decides HOW it
looks, from tokens.json alone. A person or an agent writes ten lines of brief and never a colour, a font or a position.

    kind "social-card"   1200 x 630. request, headline (8 words at most); optional eyebrow, lead (30 words), status
                         (the claim status of what the card says, in the words of brand/rules.json: "Pre-release").
    kind "diagram"       parts of a system on a grid, joined by arrows. request, title,
                         nodes [{id, label (22 characters), col, row (both from 0), note? (30), focus? (one at most)}],
                         edges [{from, to (node ids), label? (16)}].

Every line is also measured against the room it has. A field that is not in this list is refused, so a brief cannot ask
for a look.

Words are drawn as written: a label keeps the case of a name such as heqk or QSecBit, even where the type token
asks for capitals.

build.py renders every brief in both themes into brand/dist/made/ (so a stale picture fails gate g0, rule G1) and
lint.py reports a brief this module refuses (rule B1). Each picture names its brief, the request behind it and the
token version it was made from. Standard library only; the same input gives the same bytes.
"""
import hashlib
import json
import os
import re
from xml.sax.saxutils import escape

import records

BRIEFS = "brand/briefs"
MADE = "brand/dist/made"
THEMES = ("dark", "light")
FIELDS = {"social-card": {"need": ("request", "headline"), "may": ("eyebrow", "lead", "status")},
          "diagram": {"need": ("request", "title", "nodes", "edges"), "may": ()}}
HEADLINE_WORDS, LEAD_WORDS = 8, 30      # brand/rules.json, context "Marketing site and campaigns"
CARD_W, CARD_H, CARD_MARGIN, CARD_SCALE = 1200, 630, 80, 1.5    # the card is read at a third of its size in a feed
CELL_W, CELL_H, GAP_X, GAP_Y, PAD = 208, 72, 88, 56, 32
LABEL_CHARS, NOTE_CHARS, EDGE_CHARS = 22, 30, 16
TITLE_CHARS, TITLE_CHARS_COLUMN = 18, 26        # the title has the picture's width: one column, and each further one
NODE_FIELDS, EDGE_FIELDS = ("id", "label", "col", "row", "note", "focus"), ("from", "to", "label")
PRE_RELEASE = "Pre-release"             # the label brand/rules.json asks for beside every availability claim
LOGO_W = 240
# Advance widths in em, rounded up from common sans faces. An estimate that errs on the wide side; the picture is still looked at.
WIDTHS = (("iljtfrI.,:;'!|()[] ", 0.36), ("mwMW@%", 0.95), ("ABCDEFGHJKLNOPQRSTUVXYZ&", 0.72))
TEXT_FIELDS = ("request", "headline", "eyebrow", "lead", "status", "title")


def _cell(x) -> bool:
    return isinstance(x, int) and not isinstance(x, bool) and x >= 0


def words(s: str) -> int:
    return len(s.split())


def width(s: str, px: float, tracking: float = 0) -> float:
    """About how wide a line is drawn, in pixels."""
    return px * sum(next((w for chars, w in WIDTHS if c in chars), 0.6) + tracking for c in s)


def limits(t, rules: dict, type_parts) -> dict:
    """What a brief is measured against: the claim statuses, and the size and tracking of each kind of line."""
    def font(path, scale=1.0):
        p = type_parts(t, path)
        return p["size_px"] * scale, float(p["tracking"][:-2]) if p["tracking"].endswith("em") else 0.0
    card = {f: font("type.expressive." + r, CARD_SCALE) for f, r in (("headline", "h1"), ("lead", "lead"), ("eyebrow", "eyebrow"), ("status", "eyebrow"))}
    return {"statuses": [PRE_RELEASE] + [c["status"] for c in rules.get("claims", []) if c["status"] not in ("Retired", records.OTHERS)],
            "fonts": {**card, "title": font("type.product.h3"), "label": font("type.product.label"), "note": font("type.product.caption")}}


def wrap(text: str, width: int) -> list:
    lines, line = [], ""
    for w in text.split():
        if line and len(line) + 1 + len(w) > width:
            lines.append(line)
            line = w
        else:
            line = (line + " " + w).strip()
    return lines + ([line] if line else [])


def strings(node) -> list:
    """Every piece of text a brief will show, for the word check."""
    if isinstance(node, str):
        return [node]
    if isinstance(node, dict):
        return [s for k, v in node.items() if k not in ("kind", "request", "id", "from", "to") for s in strings(v)]
    if isinstance(node, list):
        return [s for v in node for s in strings(v)]
    return []


def card_layout(brief: dict) -> dict:
    """Pure. Where each line of a social card sits; `fits` is False when the text would reach the logo."""
    head = wrap(brief.get("headline", ""), 23)
    lead = wrap(brief.get("lead", ""), 60)
    y = 240
    head_y = [y + 92 * i for i in range(len(head))]
    lead_y = [head_y[-1] + 72 + 50 * i for i in range(len(lead))] if head else []
    last = (lead_y or head_y or [0])[-1]
    return {"head": head, "head_y": head_y, "lead": lead, "lead_y": lead_y, "fits": last <= 470}


def problems(brief, name: str, lim: dict) -> list:
    """Pure. Why this brief cannot be rendered; empty when it can. `lim`: limits(). No wording rules here: lint.py owns those."""
    def wide(what, text, field, room):
        w = width(text, *lim["fonts"][field])
        return [f"{name}: {what} is about {w:.0f}px wide and has {room:.0f}px: '{text}'"] if w > room else []
    if not isinstance(brief, dict) or brief.get("kind") not in FIELDS:
        return [f"{name}: kind must be one of {', '.join(FIELDS)}"]
    spec, out = FIELDS[brief["kind"]], []
    out += [f"{name}: '{k}' is missing" for k in spec["need"] if not brief.get(k)]
    out += [f"{name}: '{k}' is not a field of a {brief['kind']}" for k in brief if k not in spec["need"] + spec["may"] + ("kind",)]
    out += [f"{name}: '{k}' must be text" for k in TEXT_FIELDS if k in brief and not isinstance(brief[k], str)]
    out += [f"{name}: '{k}' must be a list" for k in ("nodes", "edges") if k in brief and not isinstance(brief[k], list)]
    if out:
        return out
    if brief["kind"] == "social-card":
        if words(brief["headline"]) > HEADLINE_WORDS:
            out.append(f"{name}: the headline has {words(brief['headline'])} words; the limit is {HEADLINE_WORDS}")
        if words(brief.get("lead", "")) > LEAD_WORDS:
            out.append(f"{name}: the lead has {words(brief['lead'])} words; the limit is {LEAD_WORDS}")
        if not card_layout(brief)["fits"]:
            out.append(f"{name}: the text reaches the logo; shorten the headline or the lead")
        if "status" in brief and brief["status"] not in lim["statuses"]:
            out.append(f"{name}: '{brief['status']}' is not a claim status. Use one of: {', '.join(lim['statuses'])}")
        lay, room = card_layout(brief), CARD_W - 2 * CARD_MARGIN
        for what, field, lines in (("a headline line", "headline", lay["head"]), ("a lead line", "lead", lay["lead"]), ("the eyebrow", "eyebrow", [brief.get("eyebrow", "")])):
            out += [p for line in lines for p in wide(what, line, field, room)]
        return out + wide("the status", brief.get("status", ""), "status", room - LOGO_W - 40)
    nodes, ids, cells = brief["nodes"], set(), set()
    for n in nodes:
        if not isinstance(n, dict) or not all(k in n for k in ("id", "label", "col", "row")):
            return [f"{name}: every node needs id, label, col and row"]
        if not (isinstance(n["id"], str) and isinstance(n["label"], str) and isinstance(n.get("note", ""), str) and _cell(n["col"]) and _cell(n["row"])):
            return [f"{name}: in a node, id, label and note are text; col and row are whole numbers from 0: {json.dumps(n)}"]
        out += [f"{name}: '{k}' is not a field of a node" for k in n if k not in NODE_FIELDS]
        if n["id"] in ids:
            out.append(f"{name}: node id '{n['id']}' is used twice")
        if (n["col"], n["row"]) in cells:
            out.append(f"{name}: two nodes share column {n['col']}, row {n['row']}")
        ids.add(n["id"])
        cells.add((n["col"], n["row"]))
        if len(n["label"]) > LABEL_CHARS or len(n.get("note", "")) > NOTE_CHARS:
            out.append(f"{name}: node '{n['id']}' does not fit: label {LABEL_CHARS} characters at most, note {NOTE_CHARS}")
        else:
            out += wide("a label", n["label"], "label", CELL_W - 8) + wide("a note", n.get("note", ""), "note", CELL_W - 8)
    limit = TITLE_CHARS + TITLE_CHARS_COLUMN * max(n["col"] for n in nodes)
    if len(brief["title"]) > limit:
        out.append(f"{name}: the title has {len(brief['title'])} characters; a diagram this wide has room for {limit}")
    if sum(1 for n in nodes if n.get("focus")) > 1:
        out.append(f"{name}: at most one focus node (tokens.json, recipe diagram-node-focus)")
    for e in brief["edges"]:
        if not isinstance(e, dict) or e.get("from") not in ids or e.get("to") not in ids or e.get("from") == e.get("to"):
            out.append(f"{name}: an edge needs 'from' and 'to', two different node ids: {json.dumps(e)}")
        elif not isinstance(e.get("label", ""), str):
            out.append(f"{name}: an edge label must be text: {json.dumps(e)}")
        elif len(e.get("label", "")) > EDGE_CHARS:
            out.append(f"{name}: edge label '{e['label']}' is longer than {EDGE_CHARS} characters")
        else:
            out += [f"{name}: '{k}' is not a field of an edge" for k in e if k not in EDGE_FIELDS]
    return out


def _n(x) -> str:
    return str(int(x)) if float(x) == int(x) else f"{x:.1f}"


def _font(tp: dict) -> str:
    return escape(", ".join(tp["family_names"]), {'"': "&quot;"})


def _text(x, y, s, tp, size, fill, anchor="start") -> str:
    spacing = f' letter-spacing="{_n(round(float(tp["tracking"][:-2]) * size, 2))}"' if tp["tracking"].endswith("em") else ""
    return (f'  <text x="{_n(x)}" y="{_n(y)}" font-family="{_font(tp)}" font-size="{_n(size)}" font-weight="{tp["weight"]}"'
            f'{spacing} fill="{fill}" text-anchor="{anchor}">{escape(s)}</text>\n')


def _logo(logos: dict, theme: str, x, y, width) -> str:
    svg = logos[f"brand/logo/hookprobe-logo-{'white' if theme == 'dark' else 'ink'}.svg"]
    box = re.search(r'viewBox="([^"]+)"', svg).group(1)
    w, h = [float(v) for v in box.split()[2:]]
    return (f'  <svg x="{_n(x)}" y="{_n(y)}" width="{_n(width)}" height="{_n(round(width * h / w, 1))}" viewBox="{box}">\n'
            + "".join("  " + line + "\n" for line in svg.splitlines() if line.lstrip().startswith("<path")) + "  </svg>\n")


def _open(w, h, title, meta) -> str:
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" role="img" aria-label="{escape(title, {chr(34): "&quot;"})}">\n'
            f"  <!-- Generated by tools/brand/build.py. Do not edit: change the brief and rebuild. -->\n"
            f"  <metadata>{escape(json.dumps(meta, sort_keys=True))}</metadata>\n")


def render_card(brief, ctx) -> str:
    c, tp, lay, m = ctx["colour"], ctx["type"], card_layout(brief), CARD_MARGIN
    h1, lead, eye = tp("type.expressive.h1"), tp("type.expressive.lead"), tp("type.expressive.eyebrow")
    out = _open(CARD_W, CARD_H, brief["headline"], ctx["meta"])
    # The dark card is the signature: the brand block with one Sunlit Clay mark. On light that mark would be too pale to see.
    ground, mark, strong, quiet = (("surface.brand", "brand.accent", "text.on-brand", "text.on-brand-secondary") if ctx["theme"] == "dark" else
                                   ("surface.canvas", "brand.primary", "text.strong", "text.secondary"))
    out += f'  <rect width="{CARD_W}" height="{CARD_H}" fill="{c(ground)}"/>\n'
    out += f'  <rect x="{m}" y="{m}" width="64" height="6" fill="{c(mark)}"/>\n'
    if brief.get("eyebrow"):
        out += _text(m, 132, brief["eyebrow"], eye, eye["size_px"] * CARD_SCALE, c(quiet))
    for s, y in zip(lay["head"], lay["head_y"]):
        out += _text(m, y, s, h1, h1["size_px"] * CARD_SCALE, c(strong))
    for s, y in zip(lay["lead"], lay["lead_y"]):
        out += _text(m, y, s, lead, lead["size_px"] * CARD_SCALE, c(quiet))
    out += _logo(ctx["logos"], ctx["theme"], m, CARD_H - m - 46, LOGO_W)
    if brief.get("status"):
        out += _text(CARD_W - m, CARD_H - m - 12, brief["status"], eye, eye["size_px"] * CARD_SCALE, c(quiet), "end")
    return out + "</svg>\n"


def _edge(a, b) -> tuple:
    """Pure. The path from node a to node b on the grid, and where its label goes: (d, x, y, anchor)."""
    ax, ay = PAD + a["col"] * (CELL_W + GAP_X), a["row"] * (CELL_H + GAP_Y)
    bx, by = PAD + b["col"] * (CELL_W + GAP_X), b["row"] * (CELL_H + GAP_Y)
    acy, bcy, acx, bcx = ay + CELL_H / 2, by + CELL_H / 2, ax + CELL_W / 2, bx + CELL_W / 2
    if a["col"] == b["col"]:
        y1, y2 = (ay + CELL_H, by) if by > ay else (ay, by + CELL_H)
        return f"M{_n(acx)} {_n(y1)}V{_n(y2)}", acx + 8, (y1 + y2) / 2 + 4, "start"
    x1, x2 = (ax + CELL_W, bx) if bx > ax else (ax, bx + CELL_W)
    if a["row"] == b["row"]:
        return f"M{_n(x1)} {_n(acy)}H{_n(x2)}", (x1 + x2) / 2, acy - 8, "middle"
    mid = x1 + (GAP_X / 2 if bx > ax else -GAP_X / 2)
    return f"M{_n(x1)} {_n(acy)}H{_n(mid)}V{_n(bcy)}H{_n(x2)}", mid + 8, (acy + bcy) / 2 + 4, "start"


def render_diagram(brief, ctx) -> str:
    c, tp = ctx["colour"], ctx["type"]
    label, note, title = tp("type.product.label"), tp("type.product.caption"), tp("type.product.h3")
    nodes = {n["id"]: n for n in brief["nodes"]}
    cols, rows = 1 + max(n["col"] for n in nodes.values()), 1 + max(n["row"] for n in nodes.values())
    top = PAD + title["size_px"] + 28
    w, h = 2 * PAD + cols * CELL_W + (cols - 1) * GAP_X, top + rows * CELL_H + (rows - 1) * GAP_Y + PAD
    line, mark = c("border.strong"), f"arrow-{ctx['theme']}"
    out = _open(w, h, brief["title"], ctx["meta"])
    out += (f'  <defs><marker id="{mark}" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="8" markerHeight="8" orient="auto-start-reverse">'
            f'<path d="M0 0L8 4L0 8z" fill="{line}"/></marker></defs>\n')
    out += f'  <rect width="{w}" height="{h}" fill="{c("surface.canvas")}"/>\n'
    out += _text(PAD, PAD + title["size_px"], brief["title"], title, title["size_px"], c("text.strong"))
    out += f'  <g transform="translate(0 {top})">\n'
    for e in brief["edges"]:
        d, x, y, anchor = _edge(nodes[e["from"]], nodes[e["to"]])
        out += f'  <path d="{d}" fill="none" stroke="{line}" stroke-width="1" marker-end="url(#{mark})"/>\n'
        if e.get("label"):
            out += _text(x, y, e["label"], note, note["size_px"] - 1, c("text.secondary"), anchor)
    for n in nodes.values():
        x, y, focus = PAD + n["col"] * (CELL_W + GAP_X), n["row"] * (CELL_H + GAP_Y), bool(n.get("focus"))
        out += (f'  <rect x="{_n(x + 0.5)}" y="{_n(y + 0.5)}" width="{CELL_W - 1}" height="{CELL_H - 1}" rx="{ctx["radius"]}" fill="{c("surface.raised")}" '
                f'stroke="{c("brand.primary" if focus else "border.control")}" stroke-width="{2 if focus else 1}"/>\n')
        mid = x + CELL_W / 2
        out += _text(mid, y + (31 if n.get("note") else 40), n["label"], label, label["size_px"], c("text.strong" if focus else "text.primary"), "middle")
        if n.get("note"):
            out += _text(mid, y + 50, n["note"], note, note["size_px"], c("text.secondary"), "middle")
    return out + "  </g>\n</svg>\n"


def load(root: str) -> dict:
    """name -> (brief or None when the file is not JSON, the file's sha256)."""
    out, folder = {}, os.path.join(root, BRIEFS)
    for f in sorted(os.listdir(folder)) if os.path.isdir(folder) else []:
        if f.endswith(".json"):
            with open(os.path.join(folder, f), "rb") as fh:
                raw = fh.read()
            try:
                brief = json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                brief = None
            out[f[:-5]] = (brief, hashlib.sha256(raw).hexdigest())
    return out


def outputs(root: str, t, logos: dict, type_parts, tokens_sha: str, rules: dict) -> dict:
    """Every picture the briefs ask for -> its text. A brief with problems gives no picture; lint.py says why."""
    out, lim = {}, limits(t, rules, type_parts)
    for name, (brief, sha) in load(root).items():
        if problems(brief, name, lim):
            continue
        for theme in THEMES:
            ctx = {"theme": theme, "logos": logos, "radius": _n(t.resolve("radius.sm")["value"]),
                   "colour": lambda rel, th=theme: t.opaque(th, rel), "type": lambda p: type_parts(t, p),
                   "meta": {"brief": f"{BRIEFS}/{name}.json", "briefSha256": sha, "request": brief["request"], "tokensSha256": tokens_sha, "theme": theme}}
            out[f"{MADE}/{name}-{theme}.svg"] = (render_card if brief["kind"] == "social-card" else render_diagram)(brief, ctx)
    return out
