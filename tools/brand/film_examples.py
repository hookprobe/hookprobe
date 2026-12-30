# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""One small working example for each technique of the motion library, drawn by Blender without a window. library.py starts it.

    Blender -b --factory-startup -P film_examples.py -- JOB.json

Each function builds one example on a Stage (film_kit.py) and returns its sounds. To use a technique in a film, call the same parts
with the film's own places and times: an example shows how it is done and is no scene to copy. The meaning, and when not to use it,
stand in the record: brand/records/techniques/ID.json. NIGHT is one step of the dot grid for one unit, the device is in millimetres.
"""
import json
import math
import os
import sys

import numpy as np
from mathutils import Vector

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import film_moves as mv  # noqa: E402
from film_kit import Net, Stage  # noqa: E402

between, lerp, travel = mv.between, mv.lerp, mv.travel
AIR = {"play": "rush", "level": 0.10}


def night(s, power=5200, dim=lambda t: 1.0):
    """The ground, one soft light from the upper left, and the light that the lit dot throws on the ground beside it."""
    s.sheet()
    sky = s.lamp("sky", size=34)
    s.aim(sky, (-16, 24, 26), (1, 2, 0))
    s.keys(sky.data, "energy", lambda t: power * dim(t))


def lit(s, level=lambda t: 1.0, colour=None, at=lambda t: (0, 0, 0), size=None, power=26):
    """The lit dot. It has its colour from itself, and lights the ground near it. It has no halo."""
    colour = colour or (lambda t: s.LIT)
    ball = s.ball("the lit dot", s.tinted("lit", colour), 48, 16, hidden=False)
    s.keys(ball, "location", at)
    s.keys(ball, "scale", lambda t: [max(1e-4, level(t) * (size(t) if size else s.NODE))] * 3)
    glow = s.lamp("its light", "POINT", 0.3, 1.0)
    s.keys(glow, "location", lambda t: Vector(at(t)) + Vector((0, 0, 1.1)))
    s.keys(glow.data, "energy", lambda t: power * level(t))
    s.keys(glow.data, "color", lambda t: s.paint(colour(t))[:3])
    return ball


def field(s, half, level, joined=False, name="grid", z=0.0, size=None):
    """The dot grid. level(net, place) is a Field; the lit dot in the middle has no grid dot under it."""
    thing, places = s.grid(half, name, joined, z)
    net = Net(s, thing, name)
    place = net.where()
    here = level(net, place) * (net.far(place, (0, 0, z)) > 0.5)
    net.done(net.dots(net.start, s.ball(name + ", a dot"), (size(net, place) if size else s.DOT) * net.between(here, 0.0, 0.05), net.colour(here, s.GREY)))
    return net


# ── 1 to 4: the dot, what happens to it, and how something travels ────────────────────────────────────────────────────
def living_dot(s):
    """It is alive because its neighbours answer it, not because it blinks: their light rises and falls with its breath."""
    wake = 0.5
    breath = lambda t: float(mv.arrive(t, wake, 0.5)) * (1 + 0.10 * math.sin(2 * math.pi * max(0, t - wake) / 2.4) ** 2)
    s.camera([{"t": 0, "look": (1.5, 1.0, 0), "lean": 62, "turn": -16, "away": 21, "soft": 0.012}, {"t": 4, "look": (0.4, 0.3, 0), "lean": 54, "turn": -4, "away": 13, "soft": 0.018}], 1.4)
    night(s, dim=lambda t: float(between(t, -0.8, 1.2)))
    lit(s, breath)

    def level(net, place):
        near = net.math("EXPONENT", net.far(place) * -0.42)
        return net.track(lambda t: float(between(t, 0, 0.9))) * (s.REST * (0.65 + 0.7 * net.noise(place, 0.35, net.track(lambda t: 0.30 * t))) + near * net.track(lambda t: 0.75 * float(mv.arrive(t, wake + 0.15, 0.7)) * (0.7 + 0.3 * math.cos(2 * math.pi * max(0, t - wake) / 2.4))))
    field(s, 34, level)
    s.ring("ring", lambda t: max(1e-3, s.RING * float(mv.arrive(t, wake + 0.08, 0.9))), s.LINE, s.tinted("ring", lambda t: s.LIT))
    s.moment("lit", wake)
    return [{"play": "node", "on": "lit", "level": 0.2}, AIR]


def attack(s):
    """An ordinary moment, a hit, and the state that follows: red where it happened, dark around it, and a ring that closes because it was seen."""
    hit, seen = 1.75, 2.85
    gone = lambda t: float(np.clip((t - hit) / 0.1, 0, 1))
    recoil = lambda t: -0.2 * float(mv.give(t, hit, 0.07))
    from_right = lambda t: lerp(15.0, s.NODE + 0.32, float(np.clip(t / hit, 0, 1)) ** 1.7)
    s.camera([{"t": 0, "look": (3.2, 0.4, 0), "lean": 50, "turn": 10, "away": 21, "soft": 0.010}, {"t": hit, "look": (1.0, 0.1, 0), "lean": 46, "turn": 5, "away": 15.5, "soft": 0.014}, {"t": 4, "look": (0, 0, 0), "lean": 34, "turn": 0, "away": 11, "soft": 0.010}], 1.1)
    night(s, dim=lambda t: 1 - 0.55 * float(between(t, hit, hit + 0.5)))
    lit(s, lambda t: 1 + 0.2 * float(mv.give(t, hit, 0.06)), lambda t: lerp(s.LIT, s.EVENT, float(between(t, hit, hit + 0.09))), lambda t: (recoil(t), 0, 0), power=30)
    red = s.ball("the event", s.tinted("event", lambda t: s.EVENT), 40, 14, hidden=False)
    s.keys(red, "location", lambda t: (from_right(t), 0, 0.05))
    s.keys(red, "scale", lambda t: [max(1e-4, 0.24 * float(between(t, 0.0, 0.25)) * (1 - gone(t)))] * 3)

    def level(net, place):
        by = net.math("EXPONENT", net.far(place, net.node("ShaderNodeCombineXYZ", net.track(from_right), 0, 0)) * -0.9) * net.track(lambda t: 0.45 * (1 - gone(t)))
        front = net.track(lambda t: 26 * max(0.0, t - hit))                   # what it does goes outward, dot by dot
        hops = net.math("ABSOLUTE", net.part(place, "X")) + net.math("ABSOLUTE", net.part(place, "Y")) + net.chance(0, 1.4)
        return s.REST * 1.25 * (1 - 0.68 * net.between(front - hops, 0.0, 3.0)) + by
    field(s, 34, level)
    closed = lambda t: 0.72 + 0.28 * float(mv.latch(t, hit + 0.35, seen))
    s.ring("ring", lambda t: s.RING + 0.05 * float(mv.give(t, seen, 0.1)), s.LINE * 1.2, s.tinted("ring", lambda t: s.LIT), closed)
    s.moment("hit", hit)
    s.moment("seen", seen, (0, s.RING, 0))
    return [{"play": "knock", "on": "hit", "level": 0.5}, {"play": "latch", "on": "seen", "takes": 0.75, "level": 0.12}, {"play": "node", "on": "seen", "level": 0.14}, AIR]


def particle(s):
    """Many small tries become one thing that a person can follow. Each mote keeps its own delay, so the form arrives as a swarm and then travels as one.
    One mote is one door that was tried: a hundred of them, as many as make a port scan certain (SCAN_PORTS_CONFIRM in os/kernel/kernel/src/ratelimit.rs)."""
    n, whole, off = 100, 1.75, 2.0
    k = np.arange(n) + 0.5
    a, z = math.pi * (1 + 5 ** 0.5) * k, 1 - 2 * k / n
    r = np.sqrt(1 - z * z)
    s.sheet(at=(0, 0, -1.6))
    way = lambda t: 13.0 * float(travel(t, off, 5.2))
    s.camera([{"t": 0, "look": (0, 0, 0.2), "lean": 70, "turn": -24, "away": 13, "soft": 0.014}, {"t": whole, "look": (0, 0, 0.1), "lean": 74, "turn": -10, "away": 6.4, "soft": 0.02}, *({"t": t, "look": (way(t - 0.1) - 0.8 * float(between(t, 2.0, 3.2)), 0, 0.1), "lean": 73, "turn": -10 + 22 * float(between(t, 1.75, 5.2)), "away": 6.4 + 1.8 * float(between(t, 1.75, 4.0)), "soft": 0.02}
                for t in (2.2, 2.6, 3.0, 3.4, 3.8, 4.2, 4.6, 5.0))], 0.5)      # its way is longer than the film: it never stops while the ball still travels
    sky = s.lamp("sky", size=30)
    s.aim(sky, (-14, 18, 20), (2, 0, 0))
    sky.data.energy = 3000
    thing = s.points("motes", np.c_[np.cos(a) * r, np.sin(a) * r, z] * 0.52)
    net = Net(s, thing, "motes")
    place, own = net.where(), net.chance(0, 1, 3)
    come = net.between(net.track(lambda t: t) - own * 0.55, 0.25, whole - 0.55, 1.0, 0.0)

    def step(shape, state):                                                 # behind the head by its own bit: a lag that adds up, so it needs the picture before
        return shape, {"x": state["x"] + (net.track(way) - state["x"]) * net.chance(0.10, 0.85, 5)}
    still, state = net.simulate(net.start, step, x=0.0)                      # the zone keeps the shape of its first picture: what moves the shape comes after it
    moved = net.move(still, net.drift(place, 0.75, net.track(lambda t: 0.10 * t), 26.0 * come))
    away = net.node("ShaderNodeCombineXYZ", state["x"], 0, 0)
    lag = net.track(way) - state["x"]
    size = 0.098 * (0.85 + 0.3 * own) * (1 - 0.35 * come)
    net.done(net.dots(net.move(moved, away), s.ball("a mote", segments=20, rings=10), size, net.colour(1 - 0.55 * come - 0.10 * lag, net.mix(net.between(come, 0.0, 0.55), s.paint(s.EVENT), s.paint(s.GREY)))))
    s.moment("whole", whole)
    s.moment("off", off + 0.6)
    return [{"play": "latch", "on": "whole", "takes": 1.3, "level": 0.12}, {"play": "knock", "on": "whole", "level": 0.28}, AIR]


ROUTE = [(0, 0)]
for _d, _n in (((1, 0), 7), ((0, 1), 4), ((1, 0), 6), ((0, -1), 3), ((1, 0), 8)):
    ROUTE += [(ROUTE[-1][0] + _d[0] * i, ROUTE[-1][1] + _d[1] * i) for i in range(1, _n + 1)]


def signal_journey(s):
    """The light walks from neighbour to neighbour, and the camera walks with it. No dot moves: only their light does."""
    end = len(ROUTE) - 1
    head = lambda t: end * float(np.clip((t - 0.4) / 3.6, 0, 1)) ** 1.6       # slow at first, then faster, as brand/motion.json says it
    spot = lambda t: np.array([np.interp(head(t), range(end + 1), [p[i] for p in ROUTE]) for i in (0, 1)])
    smooth = mv.Glide([i / 10 for i in range(60)], [spot(i / 10) for i in range(60)], 0.75)
    s.camera([{"t": i / 4, "look": (*(float(v) for v in smooth(i / 4)), 0), "lean": 57 - 14 * between(i / 4, 2.6, 4.4), "turn": -26 + 26 * i / 19, "away": 13 + 3 * math.sin(math.pi * i / 19), "soft": 0.014} for i in range(20)], 0.5, exact=(4.75,))
    s.sheet()
    sky = s.lamp("sky", size=34)
    s.aim(sky, (0, 24, 26), (12, 2, 0))
    sky.data.energy = 5000
    lit(s, lambda t: float(mv.arrive(t, 4.0, 0.4)), at=lambda t: (*ROUTE[-1], 0))
    where = {p: i for i, p in enumerate(ROUTE)}
    thing, places = s.grid(44)
    on_way = [where.get((round(x), round(y)), 999) for x, y, _ in places]
    thing.data.attributes.new("step", "FLOAT", "POINT").data.foreach_set("value", np.asarray(on_way, np.float32))
    net = Net(s, thing, "signal")
    past = net.track(head) - net.said("step")
    goal = net.math("ABSOLUTE", net.said("step") - end) < 0.5                # the last one does not turn white: it stays grey until the amber one grows around it
    flash = net.between(past, -0.9, 0.1) * net.math("EXPONENT", net.math("MAXIMUM", past, 0.0) * -0.30) * (1 - goal)
    level = s.REST + 0.22 * net.between(past, 0.0, 1.0) + 0.75 * flash
    net.done(net.dots(net.start, s.ball("a dot"), s.DOT * (1 + 1.25 * flash), net.colour(level, net.mix(flash, s.paint(s.GREY), s.paint(s.WHITE)))))
    turns = [0, 7, 11, 17, 20, end]
    grid = np.linspace(0, 4.4, 2000)
    heads = np.array([head(t) for t in grid])
    for i in turns[1:-1]:
        s.moment("turn", float(grid[np.argmax(heads >= i)]), (*ROUTE[i], 0))
    s.moment("lit", 4.0, (*ROUTE[-1], 0))
    return [{"play": "note", "on": "turn", "steps": [12, 19], "level": 0.10, "length": 1.4}, {"play": "node", "on": "lit", "level": 0.2}, AIR]


# ── 5 to 7: from the network into the device ──────────────────────────────────────────────────────────────────────────
CHIP = (31.99, 16.975, 2.2)


def board_light(s, sky_at, sky, side, dim=lambda t: 1.0):
    """What lights the small computer: one large soft light, and a window that metal can show."""
    a, b = s.lamp("sky", size=60), s.lamp("window", size=60, spec=0.8)
    s.keys(a, "location", sky_at)
    s.aim(b, (90, -60, 50), (30, 25, 0))
    for i in range(s.last + 1):
        a.rotation_euler = (Vector((30, 22, 0)) - Vector(sky_at(i / s.fps))).to_track_quat("-Z", "Y").to_euler()
        a.keyframe_insert("rotation_euler", frame=i + 1)
    s.keys(a.data, "energy", lambda t: sky * dim(t))
    s.keys(b.data, "energy", lambda t: side * dim(t))
    s.keys(s.air.inputs[1], "default_value", lambda t: 0.9 * dim(t))


def macro_dive(s):
    """One camera, one move, two sizes: what was a dot among dots is the light on a chip. The grid goes out as the device comes up."""
    s.device()
    s.camera([{"t": 0, "look": (*CHIP[:2], 18), "lean": 0, "turn": 0, "away": 330, "soft": 0.0}, {"t": 1.6, "look": (*CHIP[:2], 18), "lean": 14, "turn": 6, "away": 170, "soft": 0.004}, {"t": 3.2, "look": (*CHIP[:2], 3.2), "lean": 48, "turn": 24, "away": 62, "soft": 0.014}, {"t": 4.8, "look": (*CHIP[:2], 2.45), "lean": 63, "turn": 34, "away": 31, "soft": 0.024}], 1.0, exact=(4.8,))
    up = lambda t: float(between(t, 1.0, 3.0))
    board_light(s, lambda t: (-40 + 30 * t / 5, 70, 80), 90000, 55000, up)
    step, size, high = 9.0, 9.0, 18.0                                        # the grid is higher than the ports, so no part of the device pokes through it
    s.veil(high - 1.5, lambda t: 1 - float(between(t, 0.9, 2.3)))
    thing = s.points("grid", [(CHIP[0] + x * step, CHIP[1] + y * step, high) for x in range(-24, 25) for y in range(-14, 15) if (x, y) != (0, 0)])
    net = Net(s, thing, "grid")
    out = net.track(lambda t: 3.2 - 5.0 * float(between(t, 1.0, 2.5)))        # the far ones go out last: the eye is in the middle
    level = s.REST * 1.2 * net.between(out + net.far(net.where(), (*CHIP[:2], high)) / 90, 0.0, 1.0)
    net.done(net.dots(net.start, s.ball("a dot"), s.DOT * size * net.between(level, 0, 0.12), net.colour(level, s.GREY)))
    lit(s, at=lambda t: (*CHIP[:2], lerp(high, CHIP[2] + 0.25, float(travel(t, 1.5, 3.4)))), size=lambda t: s.NODE * size * lerp(1.0, 0.40, float(travel(t, 1.2, 3.6))), power=60)
    s.moment("there", 3.4, CHIP)
    return [{"play": "note", "on": "there", "steps": [0, 7, 12], "gap": 0.02, "level": 0.10, "length": 3.0}, {**AIR, "level": 0.16}]


def hardware_reveal(s):
    """Light tells the form: it grazes the board from the side, and the sharp place goes from the small parts in front to the processor."""
    s.device()
    s.camera([{"t": 0, "look": (24, 12, 0.6), "lean": 73, "turn": -38, "away": 43, "soft": 0.030, "focus": -13}, {"t": 1.8, "look": (27, 14, 1.0), "lean": 71, "turn": -28, "away": 42, "soft": 0.030, "focus": -9}, {"t": 3.8, "look": (31, 17, 1.4), "lean": 66, "turn": -14, "away": 41, "soft": 0.022, "focus": 0}], 1.1, exact=(3.8,))      # from here on only the light moves
    low = s.lamp("low light", size=16, spec=1.0)
    for i in range(s.last + 1):
        x = lerp(-75, 85, float(travel(i / s.fps, -0.6, 4.8)))
        s.aim(low, (x, 62, 17), (30, 16, 0))
        low.keyframe_insert("location", frame=i + 1)
        low.keyframe_insert("rotation_euler", frame=i + 1)
    s.keys(low.data, "energy", lambda t: float(np.interp(t, (0, 1.2, 1.9, 2.4, 3.3, 5.0), (9000, 54000, 17000, 4300, 4300, 11000))))
    fill = s.lamp("fill", size=80, spec=0.3)
    s.aim(fill, (-30, -70, 70), (30, 20, 0))
    s.keys(fill.data, "energy", lambda t: 52000 * float(between(t, 1.4, 3.6)))
    s.keys(s.air.inputs[1], "default_value", lambda t: 0.12 + 0.9 * float(between(t, 1.6, 4.4)))
    s.keys(s.back.inputs[1], "default_value", lambda t: 0.10 + 0.55 * float(between(t, 0.6, 4.0)))
    s.moment("sharp", 3.7, CHIP)
    return [{"play": "note", "on": "sharp", "steps": [0, 7], "gap": 0.03, "level": 0.12, "length": 3.2}, AIR]


def ethernet_passage(s):
    """In through the door that everybody uses. Ordinary traffic flows past; one point is red, and nobody has stopped it yet."""
    d = s.device()
    wire = d["ROUNDED"]
    long = float(np.linalg.norm(np.diff(d["WIRE"], axis=0), axis=1).sum())
    along = mv.Glide([0, 1.4, 2.7, 3.8, 5.0], [36, 50, 63, 78, 97], 0.7)       # how far the red one is, in millimetres of the way: the camera looks at it all the time
    red_at = lambda t: wire(float(along(t)[0]))
    s.camera([{"t": t, "look": tuple(float(v) for v in red_at(t)), "lean": lean, "turn": 180, "away": away, "soft": 0.012}
              for t, lean, away in ((0, 82, 44), (0.7, 84, 38), (1.4, 86, 32), (2.0, 87, 28), (2.7, 84, 25), (3.2, 76, 24), (3.8, 80, 22), (4.4, 73, 22), (5.0, 62, 26))], 0.5)
    board_light(s, lambda t: (-10, 90 - 10 * t, 75), 80000, 40000, lambda t: 0.75)
    s.keys(d["OPEN"], "default_value", lambda t: float(between(t, 1.9, 2.7)))
    s.shown(d["wall"], lambda t: t < 2.7)
    many = 420
    rng = np.random.default_rng(7)
    around, wide = rng.uniform(0, 2 * math.pi, many), np.sqrt(rng.uniform(0.10, 1, many))      # evenly over a round stream, with room in the middle for the one that matters
    side, up = wide * np.cos(around), wide * np.sin(around)
    red = s.ball("the event", s.tinted("event", lambda t: s.EVENT), 40, 20, hidden=False)
    s.keys(red, "location", red_at)
    red.scale = [0.62] * 3
    thing = s.points("traffic", np.zeros((many, 3)), side=side, up=up, big=rng.uniform(0.45, 1.0, many), begin=rng.random(many), pace=0.075 * rng.uniform(0.7, 1.3, many))
    curve = s.points("the way", [wire(x) for x in np.linspace(0, long, 90)], [(i, i + 1) for i in range(89)])
    net = Net(s, thing, "traffic")
    way = net.node("GeometryNodeMeshToCurve", net.node("GeometryNodeObjectInfo", curve, out="Geometry"))
    k = net.math("FRACT", net.said("begin") + net.track(lambda t: t) * net.said("pace"))
    at = net.node("GeometryNodeSampleCurve", named={"Curves": way, "Factor": k}, mode="FACTOR", out="Position")
    wide = net.between(k, 0.0, 0.50, 9.0, 2.6)                               # a stream that has room outside, and little inside
    there = net.node("ShaderNodeVectorMath", at, net.node("ShaderNodeCombineXYZ", net.said("side") * wide, 0, net.said("up") * net.between(k, 0.0, 0.42, 7.0, 0.9)), operation="ADD")
    spread = net.node("GeometryNodeSetPosition", named={"Geometry": net.start, "Position": there})
    eye = net.node("ShaderNodeCombineXYZ", *(net.track(lambda t, i=i: s.at(t)[0][i]) for i in range(3)))
    clear = net.between(net.far(there, eye), 9.0, 22.0)                      # who comes close to the eye makes room: nothing stands between it and the red one
    level = net.between(k, 0.0, 0.08) * net.between(k, 0.93, 1.0, 1.0, 0.0) * clear
    net.done(net.dots(spread, s.ball("a visitor"), 0.21 * net.said("big") * net.between(level, 0, 0.6), net.colour(net.between(level, 0, 0.6), s.WHITE, s.GROUND * 0.2)))
    s.moment("through", 2.3, (46, 50, 4))
    return [{"play": "knock", "on": "through", "level": 0.22}, {**AIR, "level": 0.16}]


# ── 8 to 10: what the software sees, and what a person sees ───────────────────────────────────────────────────────────
def detection_layers(s):
    """One question on each floor, in the order of the code. What falls through leaves an afterglow, and the last floor holds it."""
    floors, half = (0.0, -7.0, -14.0), 13
    fall = lambda t: float(mv.fall(t, (0.2, 5.6), (3.2, floors[2]))) if t < 3.2 else floors[2]
    look = lambda z, t, lean, away: {"t": t, "look": (-3.4, 0, z), "lean": lean, "turn": 14 - 2.8 * t, "away": away, "soft": 0.011}
    s.camera([look(1.6, 0, 74, 31), look(-1.5, 1.4, 74, 28), look(-8.6, 2.7, 72, 28), look(-14, 4.0, 62, 26), look(-14, 5.0, 56, 25)], 1.0)
    passes = [mv.when(fall, z, 0.2, 3.2) if z > floors[2] else 3.2 for z in floors]
    for f, z in enumerate(floors):
        thing, _ = s.grid(half, f"floor {f + 1}", z=z)
        net = Net(s, thing, f"floor {f + 1}")
        place = net.where()
        near = net.math("EXPONENT", net.math("POWER", net.far(place, (0, 0, z)), 2.0) * -0.16)
        hit = net.track(lambda t, a=passes[f]: float(a <= t < a + 1.5 / s.fps))
        shape, state = net.simulate(net.start, lambda g, st, net=net, hit=hit, near=near: (g, {"glow": net.math("MAXIMUM", st["glow"] * 0.91, hit * near)}), glow=0.0)
        edge = net.between(net.far(place, (0, 0, z)), half - 6.0, half + 0.5, 1.0, 0.0) * net.between(net.part(place, "X"), -4.6, -2.0)      # to the left the floor ends: there is room for the question
        level = (0.24 + 0.76 * state["glow"]) * edge * net.track(lambda t, a=passes[f], last=f == 2: float(between(t, -0.4, 0.5)) * (1.0 if last else 1 - 0.75 * float(between(t, a + 0.5, a + 1.1))))
        net.done(net.dots(shape, s.ball(f"floor {f + 1}, a dot"), 0.13 * net.between(level, 0, 0.1), net.colour(level, net.mix(state["glow"], s.paint(s.GREY), s.paint(s.WHITE)))))
        s.moment("floor", passes[f], (0, 0, z))
        q = ("Broken?", "A flood?", "How many doors?")[f]
        s.words(q, (-5.6, 0, z + 0.55), 0.95, s.WHITE, lambda t, a=passes[f], last=f == 2: float(between(t, a - 0.75, a - 0.35)) * (1.0 if last else 1 - float(between(t, a + 0.4, a + 0.65))), s.job["fonts"]["ui"], "RIGHT", (math.radians(72), 0, math.radians(8)))
    red = s.ball("the event", s.tinted("event", lambda t: s.EVENT), 40, 14, hidden=False)
    s.keys(red, "location", lambda t: (0, 0, fall(t) + 0.3))
    s.keys(red, "scale", lambda t: [0.42 * max(1e-3, float(between(t, 0.1, 0.4)))] * 3)
    sky = s.lamp("sky", size=30)
    sky.data.energy = 0
    s.moment("held", 4.15, (0, 0, floors[2]))
    s.ring("ring", lambda t: 1.5 + 0.07 * float(mv.give(t, 4.15, 0.1)), 0.10, s.tinted("ring", lambda t: s.LIT), lambda t: float(mv.latch(t, 3.3, 4.15)), (0, 0, floors[2] + 0.1))
    return [{"play": "note", "on": "floor", "steps": [19, 12, 7], "level": 0.14, "length": 1.8}, {"play": "latch", "on": "held", "takes": 0.8, "level": 0.12}, {"play": "node", "on": "held", "level": 0.14}, AIR]


def line(s, name, a, b, wide, level, grown, colour):
    """A line that grows from the cause to what it caused."""
    o = s.points(name, [(0, 0, 0)])
    net = Net(s, o, name)
    a, b = np.asarray(a, float), np.asarray(b, float)
    tip = net.node("ShaderNodeCombineXYZ", *(net.track(lambda t, i=i: a[i] + (b[i] - a[i]) * max(1e-4, grown(t))) for i in range(3)))
    way = net.node("GeometryNodeCurvePrimitiveLine", named={"Start": tuple(a), "End": tip}, mode="POINTS")
    round_ = net.node("GeometryNodeCurvePrimitiveCircle", named={"Resolution": 10, "Radius": wide / 2}, mode="RADIUS")      # a thread and not a ribbon: a ribbon is gone when one looks at its edge
    net.done(net.node("GeometryNodeSetMaterial", net.node("GeometryNodeCurveToMesh", named={"Curve": way, "Profile Curve": round_}), named={"Material": s.tinted(name, lambda t: lerp(s.GROUND, colour, level(t)))}))
    s.shown(o, lambda t: grown(t) > 0.001)


def evidence_graph(s):
    """Out of many records three belong together, and the lines say how. A line grows the way its name is read. The device links these things; it does not say which came first."""
    spots = np.array([(-7.0, 0, 0), (0, 0, 0), (7.0, 0, 0)])
    s.camera([{"t": 0, "look": (0, 0.2, 0), "lean": 46, "turn": -22, "away": 36, "soft": 0.010}, {"t": 2.2, "look": (0, 0, 0), "lean": 24, "turn": -9, "away": 32, "soft": 0.006}, {"t": 4.4, "look": (0, 0, 0), "lean": 0, "turn": 0, "away": 30, "soft": 0.0}], 1.2, exact=(4.4,))
    ground = s.sheet(colour=s.GROUND)
    ground.data.materials[0] = s.tinted("plain ground", lambda t: s.GROUND)
    rng = np.random.default_rng(4)
    many = np.c_[rng.uniform(-15, 15, 210), rng.uniform(-9, 9, 210), np.zeros(210)]
    many = many[(np.abs(many[:, 1]) > 2.6) | (np.abs(many[:, 0]) > 11)]
    thing = s.points("records", many)
    net = Net(s, thing, "records")
    level = 0.42 * net.track(lambda t: float(between(t, -0.4, 0.5))) * net.between(net.track(lambda t: t) - net.chance(0, 0.7), 0.9, 1.7, 1.0, 0.30)
    net.done(net.dots(net.start, s.ball("a record"), 0.13, net.colour(level, s.GREY, s.GROUND)))
    names = ("Threat", "Device", "Connection")
    for i, p in enumerate(spots):
        up = 0.9 + 0.55 * i
        b = s.ball(names[i], s.tinted(names[i], lambda t, up=up: lerp(s.GREY * 0.5 + s.GROUND * 0.5, s.WHITE, float(between(t, up, up + 0.25)))), 48, 16, hidden=False)
        b.location = p
        s.keys(b, "scale", lambda t, up=up: [lerp(0.13, 0.55, float(mv.arrive(t, up, 0.45))) if t > up else 0.13] * 3)
        s.words(names[i], (p[0], -1.6, 0.02), 0.95, s.WHITE, lambda t, up=up: float(between(t, up + 0.15, up + 0.45)), s.job["fonts"]["ui"])
        s.moment("found", up, p)
    for i, (a, b, said) in enumerate(((0, 1, "detected on"), (1, 2, "connected to"))):
        at = 1.75 + 0.75 * i
        line(s, said, spots[a] + [0.95, 0, 0.02], spots[b] - [0.95, 0, -0.02], 0.08, lambda t: 1.0, lambda t, at=at: float(travel(t, at, at + 0.4)), s.GREY)
        s.words(said, ((spots[a][0] + spots[b][0]) / 2, 0.85, 0.02), 0.72, s.GREY, lambda t, at=at: float(between(t, at + 0.2, at + 0.5)), s.job["fonts"]["ui"])
        s.moment("tied", at + 0.4, spots[b])
    return [{"play": "note", "on": "found", "steps": [12, 24], "level": 0.10, "length": 1.6}, {"play": "note", "on": "tied", "steps": [7, 12], "level": 0.10, "length": 2.4}, AIR]


def mission_control_reveal(s):
    """The real page, unchanged. The camera finds one line in it, and goes back until the whole page stands square and can be read."""
    page, wide = s.job["screens"]["page"], 24.0                              # the file, its size, and where on it the line stands: a browser measured all three
    (w, h), (x, y, a, b) = page["size"], page["node"]
    tall = wide * h / w
    spot = ((x + a / 2) / w * wide - wide / 2, tall / 2 - (y + b / 2) / h * tall, 0)
    s.sheet(at=(0, 0, -0.4))
    s.camera([{"t": 0, "look": spot, "lean": 50, "turn": -24, "away": 9.5, "soft": 0.02}, {"t": 1.5, "look": spot, "lean": 38, "turn": -15, "away": 14, "soft": 0.012}, {"t": 3.8, "look": (0, -0.4, 0), "lean": 0, "turn": 0, "away": 41, "soft": 0.0}, {"t": 4.6, "look": (0, -0.4, 0), "lean": 0, "turn": 0, "away": 40.6, "soft": 0.0}], 1.0)
    s.picture("Mission Control", page["file"], lambda t: float(between(t, 0.1, 0.9)), (wide,))
    s.words("Mission Control with sample data", (-wide / 2, -tall / 2 - 0.62, 0.02), 0.62, s.GREY, lambda t: float(between(t, 0.3, 0.8)), s.job["fonts"]["ui"], "LEFT")
    s.moment("square", 3.6)
    return [{"play": "note", "on": "square", "steps": [12, 19], "gap": 0.03, "level": 0.10, "length": 2.6}, AIR]


# ── 11 and 12: everybody, and the end ─────────────────────────────────────────────────────────────────────────────────
def network_awakens(s):
    """What one knows, the next one hears: from neighbour to neighbour, never across and never as a circle. Each one takes its own time."""
    begin, half = 0.8, 46
    s.camera([{"t": 0, "look": (0, 0, 0), "lean": 56, "turn": -14, "away": 11, "soft": 0.018}, {"t": 1.4, "look": (0.6, 0.6, 0), "lean": 50, "turn": -9, "away": 17, "soft": 0.012}, {"t": 4.8, "look": (0, 0, 0), "lean": 0, "turn": 0, "away": 62, "soft": 0.0}], 1.3, exact=(4.8,))
    s.sheet()
    sky = s.lamp("sky", size=90)
    s.aim(sky, (-30, 45, 60), (0, 0, 0))
    s.keys(sky.data, "energy", lambda t: lerp(9000, 42000, float(between(t, 0.8, 4.5))))
    lit(s)
    s.ring("ring", lambda t: s.RING, s.LINE, s.tinted("ring", lambda t: s.LIT))
    thing, _ = s.grid(half, joined=True)
    net = Net(s, thing, "the network")
    place, clock = net.where(), net.track(lambda t: t)
    first = net.far(place) < 0.5

    def step(shape, st):
        """A dot hears it when one of its four neighbours knows it, and only with some luck in each picture: the luck grows."""
        heard = net.node("GeometryNodeBlurAttribute", st["knows"], 1, 1.0, data_type="FLOAT")
        luck = net.chance(0, 1, net.node("GeometryNodeInputSceneTime", out="Frame")) < net.track(lambda t: 0.0 if t < begin else min(0.9, 0.03 + 0.03 * (t - begin) ** 1.5))      # slow enough: the edge runs outward together with the camera, and one sees it all the time
        knows = net.math("MAXIMUM", st["knows"], net.math("MAXIMUM", (heard > 0.001) * luck, first * net.track(lambda t: float(t >= begin))))
        return shape, {"knows": knows, "since": st["since"] + (1 - st["knows"]) * knows * clock}
    shape, st = net.simulate(net.start, step, knows=0.0, since=0.0)
    flash = st["knows"] * net.math("EXPONENT", (clock - st["since"]) * -2.4)
    level = (s.REST + 0.34 * st["knows"] + 0.45 * flash) * (net.far(place) > 0.5) * net.between(net.far(place), half - 12.0, half + 8.0, 1.0, 0.0)
    net.done(net.dots(shape, s.ball("a dot", segments=12, rings=5), s.DOT * (1 + 0.55 * st["knows"] + 0.8 * flash), net.colour(level, net.mix(st["knows"], s.paint(s.GREY), s.paint(s.WHITE)))))
    for i in range(9):
        s.moment("step", begin + 3.0 * (i / 9) ** 0.75, (1.5 * i * (-1) ** i, i, 0), 1 - 0.07 * i)
    return [{"play": "note", "on": "step", "steps": [12, 14, 16, 19, 21, 24, 26, 28, 31], "level": 0.09, "length": 1.6}, AIR]


def logo_resolution(s):
    """The grid makes room, the one lit dot stays, and the logo arrives whole, in its place, as the last thing that moves."""
    arrives = 1.9
    s.camera([{"t": 0, "look": (0, 0, 0), "lean": 20, "turn": -6, "away": 32, "soft": 0.006}, {"t": 1.7, "look": (0, 0, 0), "lean": 0, "turn": 0, "away": 34, "soft": 0.0}, {"t": 4, "look": (0, 0, 0), "lean": 0, "turn": 0, "away": 34, "soft": 0.0}], 0.9, exact=[1.7])
    ground = s.sheet()
    ground.data.materials[0] = s.tinted("plain ground", lambda t: s.GROUND)
    at = (7, 1)
    thing, _ = s.grid(24)
    net = Net(s, thing, "grid")
    x = net.part(net.where(), "X")
    gone = net.between(x + net.track(lambda t: 26 - 25 * float(travel(t, 0.5, 1.7))), 0.0, 3.0, 0.0, 1.0)      # from the left the dots go dark first, so no letter ever stands on one
    level = s.REST * net.between(x, 1.0, 3.5, 0.0, 1.0) + s.REST * net.between(x, 1.0, 3.5, 1.0, 0.0) * gone
    level = level * net.track(lambda t: 1.0)
    here = (net.far(net.where(), (*at, 0)) > 0.5) * level
    net.done(net.dots(net.start, s.ball("a dot", s.own_light("flat dot", shade=1.0)), s.DOT * net.between(here, 0, 0.08), net.colour(here, s.GREY, s.GROUND)))
    dot = s.ball("the lit dot", s.tinted("lit", lambda t: s.LIT), 48, 16, hidden=False)
    dot.location, dot.scale = (*at, 0), [s.NODE] * 3
    s.ring("ring", lambda t: s.RING, s.LINE, s.tinted("ring", lambda t: s.LIT), at=(*at, 0.03))
    logo = s.picture("logo", s.job["screens"]["logo"], lambda t: float(between(t, arrives, arrives + 0.35)), (9.5,))
    rise = 12 / s.STEP
    s.keys(logo, "location", lambda t: (-5.9, -rise * (1 - float(mv.arrive(t, arrives, 0.48))), 0.05))
    s.moment("logo", arrives, (-5.9, 0, 0))
    return [{"play": "everyone", "on": "logo", "level": 0.12}]


def data_moves_it(s):
    """One minute of connections, and nothing arranged: the time says where from left to right, the port how high. A visitor comes back to the same few ports. One tries a hundred, and that is a line which everybody sees."""
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "brand", "films", "data", "connections.json"), encoding="utf-8") as fh:
        records = json.load(fh)["records"]
    first, last, begin, end = records[0][0], records[-1][0], 0.4, 3.9                                       # one minute of the data in three and a half seconds of the film
    sees = lambda sec: begin + (end - begin) * (sec - first) / (last - first)
    low, high = (math.log(f(r[2] for r in records)) for f in (min, max))
    places = np.array([((r[0] - first) / (last - first) * 21 - 10.5, (math.log(r[2]) - low) / (high - low) * 10.4 - 4.6, 0) for r in records])
    tried, sure = {}, {}                                                    # the rule of the detector, on the same records: who asks for a hundred different ports
    for sec, who, port in records:
        tried.setdefault(who, set()).add(port)
        if len(tried[who]) == 100:                                          # SCAN_PORTS_CONFIRM in os/kernel/kernel/src/ratelimit.rs
            sure[who] = sec
    turns = max(sees(max(sure.values(), default=last)), end) + 0.55         # a person finds it first, and only then it gets its colour
    s.camera([{"t": 0, "look": (0, 0.25, 0), "lean": 12, "turn": -3, "away": 46.5, "soft": 0.003}, {"t": 5.0, "look": (0, 0.25, 0), "lean": 0, "turn": 0, "away": 42, "soft": 0.0}], 1.4, exact=(5.0,))
    ground = s.sheet(colour=s.GROUND)
    ground.data.materials[0] = s.tinted("plain ground", lambda t: s.GROUND)
    thing = s.points("records", places, at=[sees(r[0]) for r in records], bad=[float(r[1] in sure) for r in records], order=[(r[0] - first) / (last - first) for r in records])
    net = Net(s, thing, "records")
    clock = net.track(lambda t: t)
    there = net.between(clock - net.said("at"), 0.0, 0.12)
    fresh = there * net.math("EXPONENT", net.math("MAXIMUM", clock - net.said("at"), 0.0) * -4.0)
    known = net.said("bad") * net.between(clock, turns, turns + 0.35)
    calm = net.track(lambda t: 1 - (0.45 if sure else 0.0) * float(between(t, turns, turns + 0.5)))      # no event, and nothing changes
    level = there * (0.62 + 0.38 * fresh) * net.math("MAXIMUM", known * 1.6, calm)
    net.done(net.dots(net.start, s.ball("a record", s.own_light("a flat record", shade=1.0)), 0.115 * there * (1 + 0.7 * fresh + 0.25 * known), net.colour(level, net.mix(known, s.paint(s.WHITE), s.paint(s.EVENT)))))
    ui, shown = s.job["fonts"]["ui"], lambda t: float(between(t, 0.05, 0.4))
    s.words("Sample data: one minute of connections", (-10.6, -6.05, 0.02), 1.06, s.GREY, shown, ui, "LEFT")
    s.words("time", (10.6, -6.05, 0.02), 1.06, s.GREY, shown, ui, "RIGHT")
    s.words("port", (-10.6, 6.6, 0.02), 1.06, s.GREY, shown, ui, "LEFT")
    scan = [i for i, r in enumerate(records) if r[1] in sure]
    for i in scan[::12]:
        s.moment("tried", sees(records[i][0]), places[i])
    if scan:
        s.moment("sure", turns, places[scan[len(scan) // 2]])
    return [{"play": "note", "on": "tried", "steps": [7, 31], "level": 0.07, "length": 0.9}, {"play": "note", "on": "sure", "steps": [0, 7], "gap": 0.03, "level": 0.12, "length": 2.6}, AIR]


def match_on_shape(s):
    """The dot on the grid, a cut, and the same dot is a light on a real board. The eye never moves, because the dot does not: it is one ball, and the world around it changes."""
    cut = 2.2
    s.camera([{"t": 0, "look": (0, 0, 0), "lean": 57, "turn": -30, "away": 12.5, "soft": 0.014}, {"t": 5.2, "look": (0, 0, 0), "lean": 50, "turn": 16, "away": 7.6, "soft": 0.016}], 1.0)      # one way, longer than the film: it does not know of the cut
    before, after = (lambda t: float(t < cut - 1e-6)), (lambda t: float(t >= cut - 1e-6))
    there = set(s.scene.objects)
    s.sheet()
    thing, _ = s.grid(30)
    net = Net(s, thing, "grid")
    level = s.REST * 1.2 * (net.far(net.where()) > 0.5)
    net.done(net.dots(net.start, s.ball("a dot"), s.DOT * net.between(level, 0.0, 0.05), net.colour(level, s.GREY)))
    for o in [o for o in s.scene.objects if o not in there and not o.hide_render]:      # what is hidden is the pattern of a dot, and stays hidden
        s.shown(o, before)
    there = set(s.scene.objects)
    s.device()
    f = s.NODE / 0.9                                                        # the light on the board is 0.9 mm: the board is made as large as the dot asks for
    hold = s.add("the board")
    hold.scale, hold.location = [f] * 3, (-CHIP[0] * f, -CHIP[1] * f, -CHIP[2] * f)
    for o in [o for o in s.scene.objects if o not in there and o is not hold]:
        if o.parent is None:
            o.parent = hold
        if not o.hide_render:
            s.shown(o, after)
    sky, side = s.lamp("sky", size=20), s.lamp("window", size=17, spec=0.8)
    s.aim(sky, (-16, 24, 26), (1, 2, 0))
    s.keys(sky.data, "energy", lambda t: lerp(5200, 6500, after(t)))
    s.aim(side, (16, -21, 14), (0, 0, 0))
    s.keys(side.data, "energy", lambda t: 4200 * after(t))
    s.keys(s.air.inputs[1], "default_value", lambda t: 0.9 * after(t))
    lit(s)
    light = s.scene.objects["its light"].data                               # metal shows every lamp: here it may not look like a halo
    s.keys(light, "energy", lambda t: lerp(26, 5, after(t)))
    s.keys(light, "specular_factor", lambda t: lerp(1.0, 0.06, after(t)))
    s.moment("same", cut)
    return [{"play": "note", "on": "same", "steps": [12], "level": 0.07, "length": 2.8}, {**AIR, "level": 0.14}]


def one_dot_is_many(s):
    """The dot opens, and what comes out are its connections: one row for each visitor. Every visitor uses a few ports. One row is full from end to end."""
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "brand", "films", "data", "connections.json"), encoding="utf-8") as fh:
        records = json.load(fh)["records"]
    who, ports = list(dict.fromkeys(r[1] for r in records)), sorted({r[2] for r in records})
    pairs = sorted({(who.index(r[1]), ports.index(r[2])) for r in records})
    used = [sum(p[0] == w for p in pairs) for w in range(len(who))]
    full = int(np.argmax(used))                                             # nobody names the row: it is the one with the most ports
    if used[full] < 100:                                                    # SCAN_PORTS_CONFIRM in os/kernel/kernel/src/ratelimit.rs
        raise SystemExit("nobody in this file tried a hundred ports: there is no event, and nobody may turn red")
    opens, sorts, read, tries, tried, home, still, seen = 1.3, 2.5, 4.1, 4.9, 6.3, 8.35, 9.45, 10.55
    wide, high, up, held = 0.205, 0.56, 2.6, (3.0, 0.0, 0.0)
    spot = lambda w, p: np.array([(p - (len(ports) - 1) / 2) * wide, ((len(who) - 1) / 2 - w) * high, up])
    s.camera([{"t": t, "look": look, "lean": lean, "turn": turn, "away": away, "soft": soft} for t, look, lean, turn, away, soft in (
        (0, (0.4, 0.3, 0), 56, -9, 12, 0.014), (opens, (0.1, 0.5, 0.3), 48, -5, 12.5, 0.014), (sorts, (0, 0.4, 1.8), 32, 2, 24, 0.010), (read, (0, -0.3, up), 0, 0, 37.4, 0.0), (home, (0, -0.3, up), 0, 0, 36.2, 0.0), (still, (1.5, 0.3, 0), 34, 5, 14, 0.010), (seen, (1.5, 0.2, 0), 40, 7, 12.6, 0.010))],
        0.9, exact=(read, home, seen))
    night(s)
    away = lambda t: float(between(t, opens + 0.3, sorts + 0.4) * (1 - between(t, home, home + 0.9)))           # while one reads the rows, the grid is gone
    thing, _ = s.grid(34)
    net = Net(s, thing, "grid")
    level = s.REST * 1.2 * (net.far(net.where()) > 0.5) * (1 - (net.far(net.where(), held) < 0.5) * net.track(lambda t: float(t > read))) * net.track(lambda t: 1 - away(t))
    net.done(net.dots(net.start, s.ball("a dot"), s.DOT * net.between(level, 0.0, 0.05), net.colour(level, s.GREY)))
    closed = lambda t: 1 - float(between(t, opens, opens + 0.45) * (1 - between(t, home + 0.65, home + 1.0)))
    lit(s, closed)
    s.ring("watching", lambda t: s.RING, s.LINE, s.tinted("watching", lambda t: s.LIT), lambda t: 1 - float(between(t, opens - 0.4, opens)))
    n, rng = len(pairs), np.random.default_rng(5)
    k = np.arange(n) + 0.5
    a, z, mixed = math.pi * (1 + 5 ** 0.5) * k, 1 - 2 * k / n, rng.permutation(n)
    ball = np.c_[np.cos(a) * np.sqrt(1 - z * z), np.sin(a) * np.sqrt(1 - z * z), z][mixed]
    cloud, table = ball * rng.uniform(2.2, 5.2, (n, 1)) * [1.25, 0.62, 0.42] + [0, 0, 2.6], np.array([spot(*p) for p in pairs])
    thing = s.points("connections", ball * s.NODE * 0.8, bad=[float(p[0] == full) for p in pairs], order=[p[1] / (len(ports) - 1) for p in pairs], row=[p[0] / len(who) for p in pairs], late=rng.random(n),
                     **{f"c{i}": cloud[:, i] for i in range(3)}, **{f"t{i}": table[:, i] for i in range(3)})
    net = Net(s, thing, "connections")
    clock, late, bad, order = net.track(lambda t: t), net.said("late"), net.said("bad"), net.said("order")
    to = lambda name: net.node("ShaderNodeCombineXYZ", *(net.said(f"{name}{i}") for i in range(3)))
    between_ = lambda p, q, f: net.node("ShaderNodeMix", named={"Factor": f, "A": p, "B": q}, data_type="VECTOR", clamp_factor=True)
    out, lined = net.between(clock - late * 0.5, opens, opens + 0.8), net.between(clock - net.said("row") * 0.6 - late * 0.2, sorts, sorts + 0.75)
    back = net.between(clock - (1 - bad) * late * 0.25 - bad * order * 0.3, home, home + 0.75)
    drift = net.drift(net.where(), 6.0, net.track(lambda t: 0.25 * t), 1.6 * out * (1 - lined))
    now = net.node("ShaderNodeVectorMath", between_(between_(between_(net.where(), to("c"), out), to("t"), lined), between_((0.0, 0.0, 0.1), held, bad), back), drift, operation="ADD")
    known = bad * net.between(clock - order * (tried - tries), tries, tries + 0.18)
    flash = known * net.math("EXPONENT", net.math("MAXIMUM", clock - order * (tried - tries) - tries, 0.0) * -5.0)
    shine = net.math("MAXIMUM", known, (1 - known) * net.track(lambda t: 1 - 0.45 * float(between(t, tries, tried))))
    size = net.between(lined, 0.0, 1.0, 0.13, 0.092) * net.between(clock, opens - 0.05, opens + 0.3) * (1 + 0.6 * flash) * net.between(back, 0.8, 1.0, 1.0, 0.0)
    net.done(net.dots(net.node("GeometryNodeSetPosition", named={"Geometry": net.start, "Position": now}), s.ball("a connection", segments=16, rings=8), size, net.colour(shine, net.mix(known, s.paint(s.WHITE), s.paint(s.EVENT)))))
    red = s.ball("the event", s.tinted("the event", lambda t: s.EVENT), 40, 14, hidden=False)
    red.location = held
    s.keys(red, "scale", lambda t: [max(1e-4, s.NODE * 0.8 * float(mv.arrive(t, home + 0.8, 0.35)))] * 3)
    s.ring("decided", lambda t: s.RING + 0.05 * float(mv.give(t, seen, 0.1)), s.LINE * 1.2, s.tinted("decided", lambda t: s.LIT), lambda t: float(mv.latch(t, seen - 0.5, seen)), (*held[:2], 0.03))
    ui, left, right = s.job["fonts"]["ui"], spot(full, 0), spot(full, len(ports) - 1)
    s.words("Sample data. One row, one visitor", (left[0] - 0.1, spot(0, 0)[1] + 1.4, up), 0.82, s.GREY, lambda t: float(between(t, read - 0.3, read) * (1 - between(t, home - 0.2, home))), ui, "LEFT")
    s.words(f"{used[full]} different ports", (right[0] + 0.1, spot(len(who) - 1, 0)[1] - 1.2, up), 0.92, s.WHITE, lambda t: float(between(t, tried - 0.1, tried + 0.2) * (1 - between(t, home - 0.2, home))), ui, "RIGHT")
    s.moment("opens", opens)
    for w in range(len(who)):
        s.moment("row", sorts + w / len(who) * 0.6 + 0.75, spot(w, 4), 1 - 0.03 * w)
    for p in range(0, len(ports), 9):
        s.moment("tried", tries + p / (len(ports) - 1) * (tried - tries), spot(full, p))
    s.moment("one", home + 0.85, held)
    s.moment("seen", seen, held)
    return [{"play": "hold", "steps": [0, 7], "at": 0, "to": seen - 1.0, "rise": 0.8, "fall": 0.08, "level": 0.05}, {"play": "note", "on": "row", "steps": [0, 24], "level": 0.05, "length": 0.8}, {"play": "note", "on": "tried", "steps": [12, 31], "level": 0.07, "length": 0.7},
            {"play": "knock", "on": "one", "level": 0.16}, {"play": "hush", "points": [[0, 1], [seen - 1.02, 1], [seen - 0.95, 0], [seen - 0.5, 0], [seen - 0.45, 1]]}, {"play": "latch", "on": "seen", "takes": 0.45, "level": 0.14}, {"play": "node", "on": "seen", "level": 0.16}, {**AIR, "level": 0.12}]


EXAMPLES = {"living-dot": living_dot, "attack": attack, "particle": particle, "signal-journey": signal_journey, "macro-dive": macro_dive, "hardware-reveal": hardware_reveal, "ethernet-passage": ethernet_passage,
            "detection-layers": detection_layers, "evidence-graph": evidence_graph, "mission-control-reveal": mission_control_reveal, "network-awakens": network_awakens, "logo-resolution": logo_resolution,
            "data-moves-it": data_moves_it, "match-on-shape": match_on_shape, "one-dot-is-many": one_dot_is_many}

if __name__ == "__main__":
    job = json.load(open(sys.argv[sys.argv.index("--") + 1], encoding="utf-8"))
    stage = Stage(job)
    cues = EXAMPLES[job["example"]](stage)
    with open(job["cues"], "w", encoding="utf-8") as fh:
        json.dump(cues, fh)
    stage.draw()
    print("SCENE done", job["example"])
