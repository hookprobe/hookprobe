# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""How a film is made well, as numbers: its curves, the step between things that arrive, and the questions a film is asked before a person sees it.

The numbers are in brand/motion.json, `craft`. The operator gave them on 2026-12-30. film_moves.py stays as it is, so no film that
exists changes: a new film takes its curves from here. `judge` turns what film_review.py measured in a scene into rows of right
and wrong. Needs nothing but Python, so the tests run without Blender.

A film that is drawn in a light of brand/motion.json is asked more: the rules of the look, `look` in the same file. The operator
saw them as a proposal on 2026-12-31 and asked for them as checks. film_look.py measures, `looks` says what is right.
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


@functools.lru_cache(maxsize=None)
def look(root=None):
    """The rules of the look as they stand in brand/motion.json: `every`, and `rules` with id, name, value, says and check."""
    with open(os.path.join(root or os.path.join(HERE, "..", ".."), "brand", "motion.json"), encoding="utf-8") as fh:
        return json.load(fh)["look"]


def asked(rule):
    """What a rule of the look asks, with its numbers in it."""
    return rule["says"].format(*rule["value"])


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


def judge(facts, numbers=None, look=None):
    """What film_review.py measured, as rows of (what, the rule, what was found, right). `right` is None where only a person can say.
    With `look`, the rules of the look of brand/motion.json, a film that is drawn in a light is asked about them too."""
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
    return rows + (looks(facts["look"], look) if facts.get("look") and look else [])


def looks(f, block):
    """What film_look.py measured, as rows like those of `judge`: one for each rule of the look, in their order."""
    n, rows = {r["id"]: r["value"] for r in block["rules"]}, {}
    said = lambda found: "; ".join(found)
    span = lambda k: f"shot {k + 1} ({f['shots'][k]['from']:.1f} to {f['shots'][k]['to']:.1f} s)"
    where = lambda bad: ", ".join(span(k) for k in sorted({p["shot"] for p in bad}))
    pics = f.get("pictures")
    if pics is None:
        for k in ("subject", "dark", "warm", "top", "depth"):
            rows[k] = ("not drawn yet: the pictures are measured when the film is drawn", None)
    else:
        bad = [p for p in pics if p["away"] > n["subject"][0] + 1e-9]
        rows["subject"] = (f"{min(p['away'] for p in pics):.1%} to {max(p['away'] for p in pics):.1%}" + (", too far in " + where(bad) if bad else ""), not bad)
        bad = [p for p in pics if p["dark"] > n["dark"][1] + 1e-9]
        rows["dark"] = (f"{min(p['dark'] for p in pics):.0%} to {max(p['dark'] for p in pics):.0%}" + (", too much in " + where(bad) if bad else ""), not bad)
        hot, odd = [p for p in pics if p["warm"] > n["warm"][0] + 1e-9], [p for p in pics if p["third"] >= n["warm"][1]]
        rows["warm"] = (f"warm up to {max(p['warm'] for p in pics):.1%}, a third family up to {max(p['third'] for p in pics):.2%}" + (", too warm in " + where(hot) if hot else "")
                        + (", a third colour in " + where(odd) if odd else ""), not hot and not odd)
        tops = {k: max(p["top"] for p in pics if p["shot"] == k) for k in sorted({p["shot"] for p in pics})}
        dull, burnt = [k for k, v in tops.items() if v < n["top"][0]], [p for p in pics if p["burnt"] > n["top"][2] + 1e-9]
        rows["top"] = (f"the brightest point is {min(tops.values())} to {max(tops.values())} of 255, and up to {max(p['burnt'] for p in pics):.2%} burns out" + (", too dull in " + ", ".join(span(k) for k in dull) if dull else "")
                       + (", too much in " + where(burnt) if burnt else ""), not dull and not burnt)
        front = [p for p in pics if p["front"] >= n["depth"][2]]
        pale = [p for p in front if None not in p["lights"] and p["lights"][0] >= p["lights"][1]]
        weak = [p for p in pics if p["back"] >= n["depth"][3] and None not in p["edges"] and p["edges"][0] <= p["edges"][1]]
        found = ([f"something soft stands in front in {where(front)}"] if front else ["nothing soft stands in front, in no shot"]) + ([f"it is not darker than the sharp part in {where(pale)}"] if pale else []) \
            + ([f"what is behind has the stronger edges in {where(weak)}"] if weak else [])
        rows["depth"] = (said(found), bool(front) and not pale and not weak)
    sides = [s for s in f["shots"] if s["side"] is not None]
    bad = [k for k, s in enumerate(f["shots"]) if s["side"] is not None and s["side"] <= n["side"][0]]
    rows["side"] = ((f"{min(s['side'] for s in sides):.0f} degrees at the least" if sides else "no lamp stands above") + (", on the camera's side in " + ", ".join(span(k) for k in bad) if bad else ""), not bad)
    lost, sky = f["lamps"]["without a job"], f["lamps"]["sky"]
    rows["jobs"] = (said(([f"without a job: {', '.join(lost)}"] if lost else ["every one has a job"]) + [f"the sky gives {sky:g}"]), not lost and sky <= n["jobs"][0] + 1e-9)
    off = [f"{k}: {' by '.join(f'{v:g}' for v in s['built'])}, drawn {' by '.join(f'{v:g}' for v in s['drawn'][:len(s['built'])])}" for k, s in f["sizes"].items()
           if any(abs(b / d - 1) > n["size"][0] for b, d in zip(s["built"], s["drawn"]))]
    short = [f"{s['lens']:g} mm in {span(k)}, where the subject fills {s['fills']:.0%}" for k, s in enumerate(f["shots"]) if s["fills"] > n["size"][2] and s["lens"] < n["size"][1]]
    rows["size"] = (said(off + short) or ("the board matches its drawing" if f["sizes"] else "no real board in it") + ", lenses of " + ", ".join(f"{s['lens']:g}" for s in f["shots"]) + " mm", not off and not short)
    even = [f"{s['surface']} ({s['fills']:.0%}" + ("" if s["changes"] else ", one even shine") + (f", an edge of {s['edge']:.0f} degrees" if s["edge"] > n["surface"][1] else "") + ")"
            for s in f["surfaces"] if s["fills"] > n["surface"][0] and (not s["changes"] or s["edge"] > n["surface"][1])]
    rows["surface"] = (said(even) or "every large surface changes, and no edge is a knife", not even)
    dead = [f"{r['from']:.1f} to {r['to']:.1f} s" for r in f["rests"] if r["to"] - r["from"] > n["rest"][0] + 1e-9 and not r["lives"]]
    rows["rest"] = (("it stands from " + said(dead) + ", and nothing else changes") if dead else "it never stands for long while nothing else changes", not dead)
    done, at, (*steps, never) = f["finish"], -1, n["finish"]
    for step in steps:
        at = done.index(step, at + 1) if step in done[at + 1:] else None
        if at is None:
            break
    rows["finish"] = ((", then ".join(done) if done else "the picture goes out as it is drawn: none of the steps is there") + (f"; a {never} is in it" if never in done else ""), at is not None and never not in done)
    lengths = [s["to"] - s["from"] for s in f["shots"]]
    if len(lengths) < 2:
        rows["pace"] = ("one shot", True)
    else:
        least = min(lengths)
        shortest = [s for s, long in zip(f["shots"], lengths) if long <= least + 1 / f["fps"]]
        spread, peak = 1 - least / max(lengths), f.get("peak")
        there = peak is not None and any(s["from"] - 1e-6 <= peak <= s["to"] + 1e-6 for s in shortest)
        rows["pace"] = ("shots of " + ", ".join(f"{v:.1f}" for v in lengths) + " s" + ("; the film does not say where its peak is: look" if peak is None else f"; the peak at {peak:.1f} s is " + ("" if there else "not ") + "at a shortest shot"),
                        False if spread < n["pace"][0] - 1e-9 or (peak is not None and not there) else None if peak is None else True)
    sound = f["sound"]
    mute = [e for e in sound["events"] if e not in {c["on"] for c in sound["cues"]}]
    twice = sorted({f"{c['play']} on {c['on']}" for i, c in enumerate(sound["cues"]) if c in sound["cues"][:i]})
    loud = sound.get("peak")
    found = ([f"no sound for: {', '.join(mute)}"] if mute else []) + ([f"played twice: {', '.join(twice)}"] if twice else []) + ([f"the loudest moment is at {loud:.1f} dB"] if loud is not None else ["the sound is not made yet"])
    rows["sound"] = (said(found) + ("" if mute or twice else ". A person has to hear it"), False if mute or twice or (loud is not None and loud > n["sound"][0] + 1e-9) else None)
    return [(r["name"], asked(r), *rows[r["id"]]) for r in block["rules"]]
