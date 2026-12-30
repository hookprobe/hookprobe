# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""How a film is made well, as numbers: its curves, the step between things that arrive, and the questions a film is asked before a person sees it.

The numbers are in brand/motion.json, `craft`. The operator gave them on 2026-12-30. film_moves.py stays as it is, so no film that
exists changes: a new film takes its curves from here. `judge` turns what film_review.py measured in a scene into rows of right
and wrong. Needs nothing but Python, so the tests run without Blender.
"""
import functools
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
PHONE = 390                                              # the width of a phone, in the pixels that a page counts


@functools.lru_cache(maxsize=None)
def craft(root=None):
    """The numbers, by their id."""
    with open(os.path.join(root or os.path.join(HERE, "..", ".."), "brand", "motion.json"), encoding="utf-8") as fh:
        return {r["id"]: r["value"] for r in json.load(fh)["craft"]["rules"]}


def bezier(x1, y1, x2, y2):
    """The curve that a page writes as cubic-bezier(x1, y1, x2, y2), as a function of 0 to 1. Before and after, it stands at 0 and at 1."""
    if not (0 <= x1 <= 1 and 0 <= x2 <= 1):
        raise ValueError("x1 and x2 lie between 0 and 1: otherwise the curve would go back in time")
    part = lambda a, b, s: 3 * a * s * (1 - s) ** 2 + 3 * b * s * s * (1 - s) + s ** 3

    def curve(x):
        x = float(x)
        if x <= 0 or x >= 1:                             # exactly there, not nearly
            return float(x >= 1)
        low, high = 0.0, 1.0
        for _ in range(48):                              # x only rises along the curve, so halving finds the place
            mid = (low + high) / 2
            low, high = (mid, high) if part(x1, x2, mid) < x else (low, mid)
        return part(y1, y2, (low + high) / 2)
    return curve


@functools.lru_cache(maxsize=None)
def curve(name, root=None):
    """A curve of `craft` by its name: settle, camera."""
    return bezier(*craft(root)[name])


def settle(t, at, takes=0.5):
    """Something takes its place: 0 until `at`, 1 from `takes` seconds later. Fast at first, then calm, and never past its place."""
    return curve("settle")((t - at) / takes)


def glide(t, a, b):
    """From one rest to the next, for a camera or anything heavy: 0 at a, 1 at b. It starts softly and stops softly."""
    return curve("camera")((t - a) / (b - a))


def stagger(i, fps=None, gap=None):
    """When the i-th thing of a group begins, in seconds after the first: the one that matters is number 0. With `fps` the step is a
    whole number of pictures and never none, because two things that begin in the same picture arrive at once."""
    low, high = craft()["stagger"]
    gap = (low + high) / 2000 if gap is None else gap
    if fps:
        gap = max(1, round(gap * fps)) / fps
    return i * gap


def judge(facts, numbers=None):
    """What film_review.py measured, as rows of (what, the rule, what was found, right). `right` is None where only a person can say."""
    n = numbers or craft()
    words, rows = facts.get("words") or [], []
    said = lambda found: "; ".join(found)
    m = n["margin"]
    near = [w["text"] for w in words if min(w["box"][0], w["box"][1]) < m - 1e-9 or max(w["box"][2], w["box"][3]) > 1 - m + 1e-9]
    rows.append(("Edge", f"Words keep {m:.0%} of the picture free on every side", said(near) or "all of them do", not near))
    together = lambda a, b: a["from"] < b["to"] and b["from"] < a["to"]
    cross = lambda a, b: a[0] < b[2] and b[0] < a[2] and a[1] < b[3] and b[1] < a[3]
    over = [" / ".join(pair) for pair in facts["overlaps"]] if "overlaps" in facts else [f"{a['text']} / {b['text']}" for i, a in enumerate(words) for b in words[i + 1:] if together(a, b) and cross(a["box"], b["box"])]
    rows.append(("Overlap", "No words lie on other words", said(over) or "none do", not over))
    need = lambda w: max(n["hold"], 1 + len(w["text"].split()) / 3)
    short = [f"{w['text']} ({w['to'] - w['from']:.1f} s, needs {need(w):.1f})" for w in words if w["to"] - w["from"] < need(w) - 1e-6]
    rows.append(("Time to read", f"Words stay {n['hold']} s or more, and a second and a third for each word", said(short) or "all of them do", not short))
    small = [f"{w['text']} ({w['phone']:.0f} px)" for w in words if w["phone"] < n["phone"] - 1e-6]
    rows.append(("Phone", f"Letters are {n['phone']} px high or more on a phone", said(small) or "all of them are", not small))
    cam = facts.get("camera")
    if cam:
        rows.append(("Camera", f"Its speed changes by {n['step']:.0%} of its top speed at most from one picture to the next", f"{cam['step']:.0%}, at {cam['at']:.2f} s", cam["step"] <= n["step"] + 1e-9))
        rows.append(("Last picture", f"The film ends at rest, under {n['step']:.0%} of the camera's top speed, or on a cut at {n['cut']:.0%} of it or more", "at rest" if cam["end"] <= n["step"] else f"{cam['end']:.0%} of the top speed", cam["end"] <= n["step"] or cam["end"] >= n["cut"] - 1e-9))
        slow = [f"{c['speed']:.0%} at {c['at']:.2f} s" for c in cam.get("cuts", []) if c["speed"] < n["cut"] - 1e-9]
        if cam.get("cuts"):
            rows.append(("Cut", f"A shot is cut while its camera moves, at {n['cut']:.0%} of the top speed of that shot or more", said(slow) or "every cut has that speed", not slow))
        long = [f"{a:.1f} to {b:.1f} s" for a, b in cam.get("rests", []) if b - a > n["hold"]]
        rows.append(("Hold", f"While the camera stands, something else lives, or it comes up to {n['push'] - 1:.0%} nearer", ("it stands from " + said(long) + ": look whether the picture lives") if long else "it never stands for long", None if long else True))
    if facts.get("air"):
        rows.append(("Room", f"At least {n['air']:.0%} of the picture is calm ground", ", ".join(f"{a:.0%}" for a in facts["air"]), min(facts["air"]) >= n["air"] - 1e-9))
    return rows
