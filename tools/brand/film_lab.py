# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The benchmark of the motion library, inside Blender: one brief, drawn in three ways. bench.py starts it.

    Blender -b --factory-startup -P film_lab.py -- JOB.json

The brief: a lit dot is attacked, and the audience discovers that it is a device, and that HookProbe sees the attack. The idea: the dot opens,
and what comes out are its connections. Sorted by visitor they show the attack by themselves: every visitor uses a few ports, and one tries
all of them. The detector counts the same thing, the different ports of one source (os/kernel/kernel/src/rules.rs, rule 1000003).

JOB["way"] is "a" (everything in Blender), "b" (Blender draws the place, another program draws the notes on it; the camera is calm, and
the places of all rows and columns are measured for it) or "c" (like "a", with a plate for the sky). The project is brand/films/follow-the-dot-lab.
"""
import json
import math
import os
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import film_moves as mv  # noqa: E402
from film_kit import LENS, SENSOR, Net, Stage  # noqa: E402

between, lerp, travel = mv.between, mv.lerp, mv.travel
HIT, OPENS, SORTS, SORTED, TRIES, TRIED, HOME, SEEN = 3.0, 5.0, 6.7, 8.5, 10.4, 11.9, 13.0, 15.0      # the film in eight moments
PORTS = (20, 21, 22, 23, 25, 53, 69, 79, 80, 88, 110, 111, 113, 119, 123, 135, 137, 138, 139, 143, 161, 179, 389, 427, 443, 445, 465, 500, 512, 513, 514, 515, 548, 554, 587, 631, 636, 873, 993, 995, 1080, 1194, 1433, 1521, 1701, 1723, 1883, 2049, 2375, 3128, 3306, 3389, 5060, 5432, 5900, 6379, 8080, 8443, 9100, 9200)      # more than fifty: from there on the device slows a source down (ratelimit.rs, SCAN_PORTS_RATELIMIT)
ROWS, STRANGER, WIDE, HIGH, UP = 13, 12, 0.33, 0.52, 2.6                                              # the table stands above the ground
HELD = (3.0, 0.0, 0.0)                                                                                # where the event is held at the end


def connections():
    """Made-up data: (row, column) for every connection. Twelve visitors use one to four of the usual ports, one tries all sixty."""
    rng, out = np.random.default_rng(11), []
    usual = [PORTS.index(p) for p in (443, 80, 443, 53, 993, 8443, 443, 123, 587)]
    for r in range(ROWS):
        out += [(r, c) for c in range(len(PORTS))] if r == STRANGER else [(r, c) for c in sorted(set(rng.choice(usual, int(rng.integers(2, 6))).tolist()))]
    return np.array(out)


def place(r, c):
    return np.array([(c - (len(PORTS) - 1) / 2) * WIDE, ((ROWS - 1) / 2 - r) * HIGH, UP])


def lab(s):
    way, cons = s.job["way"], connections()
    calm = way == "b"
    keys = [(0, (1.6, 1.3, 0), 64, -14, 19, 0.012), (2.2, (0.9, 0.9, 0), 60, -8, 15, 0.014), (HIT, (0.5, 0.7, 0), 56, -5, 12.5, 0.014), (OPENS, (0, 0.9, 0.4), 48, -2, 12.5, 0.016), (OPENS + 0.8, (0, 2.0, 1.2), 42, 1, 21, 0.012),
            (SORTS, (0, 1.9, 1.8), 34, 4, 23, 0.012), (SORTED + 0.3, (0, 1.0, UP), 0, 0, 31.5, 0.004), (HOME, (0, 1.0, UP), 0, 0, 30.8, 0.004), (SEEN - 0.4, (1.5, 0.7, 0), 30, 6, 14, 0.012), (17, (1.6, 0.6, 0), 0 if calm else 22, 0, 13, 0.006)]
    if calm:                                                                # the notes need a picture that stands still: it is square before the first of them
        keys = [(t, (p[0] - 0.9, *p[1:]) if SORTED < t <= HOME else (p[0], p[1] - 1.0, p[2]) if OPENS < t <= SORTS else p, lean * 0.62, turn * 0.4, away * (1.14 if SORTED < t <= HOME else 1), soft * 0.6) for t, p, lean, turn, away, soft in keys]      # and room beside the rows
    s.camera([{"t": t, "look": p, "lean": lean, "turn": turn, "away": away, "soft": soft} for t, p, lean, turn, away, soft in keys], 0.9, exact=[SORTED + 0.3, HOME])
    apart = lambda t: float(between(t, OPENS, OPENS + 0.5) * (1 - between(t, HOME + 0.75, HOME + 1.15)))      # 1 while the dot is open
    dim = lambda t: 1 - 0.55 * float(between(t, HIT, HIT + 0.5) * (1 - between(t, HOME + 0.6, SEEN)))
    if way == "c":                                                          # the plate lies far behind the field, and the field has no ground of its own
        sky = s.picture("plate", s.job["screens"]["plate"], lambda t: (0.35 + 0.65 * dim(t)) * (1 - 0.8 * float(between(t, SORTS, SORTED) * (1 - between(t, HOME, SEEN)))), (420 * SENSOR / LENS * 1.12,))
        sky.parent, sky.location = s.eye, (0, 0, -420)
        s.keys(sky, "location", lambda t: (-6 + 12 * t / 17, 4 - 6 * t / 17, -420))
    else:
        s.sheet()
    lamp = s.lamp("sky", size=34)
    s.aim(lamp, (-16, 24, 26), (1, 2, 0))
    s.keys(lamp.data, "energy", lambda t: 5200 * dim(t) * float(between(t, -0.8, 1.0)))

    # the field, and the one dot in it
    thing, _ = s.grid(40)
    net = Net(s, thing, "field")
    at = net.where()
    front = net.track(lambda t: 26 * max(0.0, t - HIT))
    hops = net.math("ABSOLUTE", net.part(at, "X")) + net.math("ABSOLUTE", net.part(at, "Y")) + net.chance(0, 1.4)
    level = s.REST * 1.25 * (1 - 0.68 * net.between(front - hops, 0.0, 3.0) * net.track(lambda t: 1 - float(between(t, HOME + 0.6, SEEN))))
    level = level * net.between(net.track(lambda t: t) - net.chance(0, 0.8), -0.1, 0.3) * (net.far(at) > 0.5) * (1 - (net.far(at, HELD) < 0.5) * net.track(lambda t: float(t > HOME)))
    level = level * net.track(lambda t: 1 - 0.93 * float(between(t, OPENS + 0.4, SORTED) * (1 - between(t, HOME, SEEN)))) * net.room(at, [(b["in"], b["out"], b["box"]) for b in s.job["boxes"]])
    if calm:                                                                # beside the ring stands who it was: no word stands on a dot
        side = net.part(at, "X") - HELD[0]
        level = level * (1 - (side > 0.5) * (side < 4.5) * (net.math("ABSOLUTE", net.part(at, "Y")) < 0.5) * net.track(lambda t: float(between(t, HOME, SEEN - 0.4))))
    net.done(net.dots(net.start, s.ball("a dot"), s.DOT * net.between(level, 0.0, 0.05), net.colour(level, s.GREY)))
    colour = lambda t: s.LIT if t > HOME else lerp(s.LIT, s.EVENT, float(between(t, HIT, HIT + 0.09)))
    alive = lambda t: float(mv.arrive(t, 0.45, 0.5)) * (1 - apart(t)) * (1 + 0.2 * float(mv.give(t, HIT, 0.06)))
    dot = s.ball("the dot", s.tinted("the dot", colour), 48, 16, hidden=False)
    s.keys(dot, "scale", lambda t: [max(1e-4, s.NODE * alive(t))] * 3)
    s.keys(dot, "location", lambda t: (-0.2 * float(mv.give(t, HIT, 0.07)), 0, 0))
    glow = s.lamp("its light", "POINT", 0.3, 1.0)
    glow.location = (0, 0, 1.1)
    s.keys(glow.data, "energy", lambda t: 28 * alive(t))
    s.keys(glow.data, "color", lambda t: s.paint(colour(t))[:3])
    # the event: a point that comes, later a point that is held
    come = lambda t: lerp(15.0, s.NODE + 0.3, float(np.clip((t - 1.0) / (HIT - 1.0), 0, 1)) ** 1.7)
    red = s.ball("the event", s.tinted("the event", lambda t: s.EVENT), 40, 14, hidden=False)
    s.keys(red, "location", lambda t: (come(t), 0, 0.05) if t < HOME else HELD)
    s.keys(red, "scale", lambda t: [max(1e-4, 0.24 * float(between(t, 1.0, 1.3) * (1 - np.clip((t - HIT) / 0.1, 0, 1))) if t < HOME else s.NODE * 0.8 * float(mv.arrive(t, HOME + 0.75, 0.4)))] * 3)
    s.ring("watching", lambda t: max(1e-3, s.RING * float(mv.arrive(t, 0.55, 0.9))), s.LINE, s.tinted("watching", lambda t: s.LIT), lambda t: 0.72 * (1 - float(between(t, OPENS - 0.3, OPENS + 0.2))))
    s.ring("decided", lambda t: s.RING + 0.05 * float(mv.give(t, SEEN, 0.1)), s.LINE * 1.2, s.tinted("decided", lambda t: s.LIT), lambda t: float(mv.latch(t, HOME + 1.0, SEEN)), (*HELD[:2], 0.03))

    # what is in the dot: its connections
    n, rng = len(cons), np.random.default_rng(5)
    k = np.arange(n) + 0.5
    a, z = math.pi * (1 + 5 ** 0.5) * k, 1 - 2 * k / n
    ball = np.c_[np.cos(a) * np.sqrt(1 - z * z), np.sin(a) * np.sqrt(1 - z * z), z]
    mix = rng.permutation(n)
    cloud = ball[mix] * rng.uniform(2.2, 5.2, (n, 1)) * [1.25, 0.62, 0.42] + [0, 0, 2.6]
    table, bad = np.array([place(r, c) for r, c in cons]), (cons[:, 0] == STRANGER).astype(float)
    order = cons[:, 1] / (len(PORTS) - 1)
    thing = s.points("connections", ball[mix] * s.NODE * 0.8, bad=bad, order=order, row=cons[:, 0] / ROWS, late=rng.random(n), **{f"c{i}": cloud[:, i] for i in range(3)}, **{f"t{i}": table[:, i] for i in range(3)})
    net = Net(s, thing, "connections")
    clock, late, start = net.track(lambda t: t), net.said("late"), net.where()
    spot = lambda who: net.node("ShaderNodeCombineXYZ", *(net.said(f"{who}{i}") for i in range(3)))
    way_ = lambda p, q, f: net.node("ShaderNodeMix", named={"Factor": f, "A": p, "B": q}, data_type="VECTOR", clamp_factor=True)
    opened = net.between(clock - late * 0.7, OPENS, OPENS + 0.9)
    lined = net.between(clock - (net.said("row") * 0.7 + late * 0.25), SORTS, SORTS + 0.85)
    back = net.between(clock - (1 - net.said("bad")) * late * 0.25 - net.said("bad") * net.said("order") * 0.3, HOME, HOME + 0.75)
    drift = net.drift(start, 6.0, net.track(lambda t: 0.25 * t), 1.6 * opened * (1 - lined))
    end = way_((0.0, 0.0, 0.1), HELD, net.said("bad"))
    now = net.node("ShaderNodeVectorMath", way_(way_(way_(start, spot("c"), opened), spot("t"), lined), end, back), drift, operation="ADD")
    known = net.said("bad") * net.between(clock - net.said("order") * (TRIED - TRIES), TRIES, TRIES + 0.18)
    flash = known * net.math("EXPONENT", net.math("MAXIMUM", clock - net.said("order") * (TRIED - TRIES) - TRIES, 0.0) * -5.0)
    weak = net.track(lambda t: 1 - 0.5 * float(between(t, TRIES, TRIED)))
    shine = net.math("MAXIMUM", known, weak * (1 - known))
    size = (0.17 - 0.05 * net.said("bad") * lined) * net.track(lambda t: float(t >= OPENS - 0.02)) * net.between(clock, OPENS - 0.05, OPENS + 0.4) * (1 + 0.55 * flash) * net.between(back, 0.80, 1.0, 1.0, 0.0)
    shape = net.node("GeometryNodeSetPosition", named={"Geometry": net.start, "Position": now})
    net.done(net.dots(shape, s.ball("a connection", segments=24, rings=10), size, net.colour(shine, net.mix(known, s.paint(s.WHITE), s.paint(s.EVENT)))))
    if not calm:                                                            # in the space itself: who it is, and how much
        shown = lambda t: float(between(t, TRIED - 0.2, TRIED + 0.2) * (1 - between(t, HOME - 0.25, HOME)))
        left, right = place(STRANGER, 0), place(STRANGER, len(PORTS) - 1)
        s.words("203.0.113.7", (left[0] - 0.1, left[1] - 0.58, UP), 0.52, s.WHITE, shown, s.job["fonts"]["ui"], "LEFT")
        s.words(f"{len(PORTS)} different ports", (right[0] + 0.1, right[1] - 0.58, UP), 0.52, s.WHITE, shown, s.job["fonts"]["ui"], "RIGHT")

    s.moment("wakes", 0.45)
    s.moment("hit", HIT)
    s.moment("opens", OPENS)
    for r in range(ROWS):
        s.moment("row", SORTS + r / ROWS * 0.7 + 0.8, place(r, 4), 1 - 0.03 * r)
    for c in range(0, len(PORTS), 6):
        s.moment("tried", TRIES + c / (len(PORTS) - 1) * (TRIED - TRIES), place(STRANGER, c))
    s.moment("one", HOME + 0.8, HELD)
    s.moment("seen", SEEN, HELD)
    if s.job.get("measured"):                                               # for the notes of "b": where rows and columns stand in each picture
        spots = {"rows": [place(r, 0) for r in range(ROWS)], "ends": [place(r, len(PORTS) - 1) for r in range(ROWS)], "columns": [place(0, c) for c in range(len(PORTS))], "held": [HELD], "edge": [(HELD[0] + s.RING, *HELD[1:])]}
        with open(s.job["measured"], "w", encoding="utf-8") as fh:
            json.dump({"size": [s.w, s.h], "fps": s.fps, "pictures": s.last, "stranger": STRANGER, "ports": PORTS, "used": [int((cons[:, 0] == r).sum()) for r in range(ROWS)],
                       "times": {"sorted": SORTED, "tries": TRIES, "tried": TRIED, "home": HOME, "seen": SEEN},
                       "places": [{name: [[round(float(v), 2) for v in s.seen(f / s.fps, p)] for p in ps] for name, ps in spots.items()} for f in range(s.last)]}, fh)


if __name__ == "__main__":
    stage = Stage(json.load(open(sys.argv[sys.argv.index("--") + 1], encoding="utf-8")))
    lab(stage)
    stage.draw()
    print("SCENE done", stage.job["way"])
