# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The sets of "Follow the Dot", drawn by Blender without a window: a network, a device, the floors of the detection, the
record, a screen, the evidence graph, the line of work, and the network again. film.py starts it.

    Blender -b --factory-startup -P film_journey.py -- JOB.json

Every dot of the film is one of the same dots: they change place, size and light. Everything is a function of the time.
There are three places: NIGHT (one step of the grid is one unit), BOARD (millimetres) and FLOOR (one dot is one unit).
The camera changes place twice, where both pictures look the same: a ring is a ring, and dark is dark.
"""
import json
import math
import os
import sys

import bpy
import numpy as np
from mathutils import Euler, Vector

job = json.load(open(sys.argv[sys.argv.index("--") + 1], encoding="utf-8"))
film, form, dots, screens = job["film"], job["film"]["formats"][job["format"]], job["dots"], job["screens"]
FPS, STEP = film["fps"], dots["step"]
W, H = form["size"]
UNIT, LONG = form["units"], max(form["size"])
LENS, SENSOR = 50.0, 36.0
FOCAL = LONG * LENS / SENSOR                             # pixels
DOT, NODE, RING, LINE = (dots[k] / STEP for k in ("dot", "node", "ring", "line"))
NIGHT, BOARD, FLOOR = (Vector((0, 0, 0)), Vector((3000, 0, 0)), Vector((6000, 0, 0)))
RING_CUT, DARK_CUT = 9.4 + 0.5 / FPS, 21.0 + 0.5 / FPS    # between two pictures


def srgb(hexed: str) -> np.ndarray:
    return np.array([int(hexed[i:i + 2], 16) / 255 for i in (1, 3, 5)])


def linear(c):
    c = np.asarray(c, dtype=float)
    return np.where(c <= 0.04045, c / 12.92, ((c + 0.055) / 1.055) ** 2.4)


GROUND, GREY, LIT, EVENT, WHITE = (srgb(job["colours"][k]) for k in ("ground", "dot", "lit", "event", "white"))


def soft(x):
    x = np.clip(x, 0, 1)
    return x * x * (3 - 2 * x)


def between(t, a, b):
    return soft((np.asarray(t, dtype=float) - a) / (b - a))


def out(x, p=3.0):
    """Fast first, then calm: the brand's enter curve, near enough for numbers."""
    return 1 - (1 - np.clip(x, 0, 1)) ** p


def lerp(a, b, k):
    return a + (b - a) * k


def flat(t):
    """1: the plain brand colours, without light and shade, for the last picture."""
    return float(between(t, 52.6, 54.2))


# ── the plan of the floor: where things lie ───────────────────────────────────────────────────────────────────────────
rng = np.random.default_rng(film["seed"])
FLOORS = (0.0, -11.0, -22.0)                             # three questions, one under the other
Z = FLOORS[2]                                            # from the hundred doors on, everything lies on this floor
DOOR = 1.35                                              # distance of two doors
doors = np.array([((k % 10) - 4.5, 4.5 - k // 10) for k in range(100)]) * DOOR
order = np.random.default_rng(5).permutation(100)        # a scanner does not try them in a row
rank = np.argsort(order)
FIRST, LAST = 24.5, 29.6                                 # the first door and the hundredth
door_time = FIRST + (LAST - FIRST) * (rank / 99) ** (1 / 2.7)      # one, another one, and then many
GROUPS = ((8, "when"), (4, "who"), (2, "which rule"), (1, "how bad"), (2, "what was done"), (1, ""), (2, "which door"), (4, "whose"))      # events.rs, Event: 24 bytes
slot_x, group_of, at = [], [], 0.0
for g, (n, _) in enumerate(GROUPS):
    for _ in range(n):
        slot_x.append(at)
        group_of.append(g)
        at += 1.0
    at += 0.9
slot_x, group_of = np.array(slot_x) - (at - 1.9) / 2, np.array(group_of)
ROW = np.array([0.0, 0.0])                               # where the record lies
SCREEN_W = 40.0
SHOT = [np.array([0.0, -34.0])] * 2                       # the middle of the two pages: the second opens where the first was
GRAPH = np.array([6.0, -34.0])
graph_at = GRAPH + np.array([[-7.5, 0.0], [0.0, 0.0], [7.5, 0.0]])       # threat, device, connection
WORK = np.array([28.0, -34.0])                          # the line of work begins here
STAGES = (0.0, 9.0, 18.0, 27.0, 36.0)
LENGTH = 40.0                                            # of the whole line, from two before the first to two after the last
ROUND = LENGTH / (2 * math.pi)                           # the ring that the line becomes
MIDDLE = np.array([WORK[0] + 18.0, WORK[1] + ROUND])     # its middle: the lit dot of the last picture
SCALE = ROUND / RING                                     # one step of the last grid
GATES = 18.0 + (np.arange(7) - 3) * 0.75                 # the seven gates of tools/ci/gates.sh


def on_screen_at(shot, rect):
    """Where a place of a screenshot lies on the floor. rect: x, y, width, height in pixels of the picture."""
    s = screens[shot]
    k = SCREEN_W / s["size"][0]
    return SHOT[shot] + np.array([(rect[0] + rect[2] / 2 - s["size"][0] / 2) * k, (s["size"][1] / 2 - rect[1] - rect[3] / 2) * k]), rect[2] * k, rect[3] * k


# ── the line of work, and how it bends ────────────────────────────────────────────────────────────────────────────────
def bend(t):
    return float(between(t, 50.2, 51.8))


def work_at(u, t):
    """A place on the line, u units from its first stage. The line bends until its ends meet."""
    s = np.asarray(u, dtype=float) - 18.0
    k = max(1e-6, bend(t)) / ROUND
    return np.stack([MIDDLE[0] + np.sin(k * s) / k, WORK[1] + (1 - np.cos(k * s)) / k], -1)


HOPS = ((42.75, -14.5), (43.7, -1.9), (44.45, -1.9), (45.05, 9.0), (45.35, 9.0), (45.8, 18.35), (46.0, 18.35), (46.5, 9.0), (46.85, 9.0), (47.55, 20.9), (47.9, 27.0), (48.25, 27.0), (48.75, 34.1), (49.35, 34.1), (49.8, 36.0), (50.0, 36.0))


def token(t):
    """How far the proposal is. It waits for a person, fails one test, goes back, and waits for a person again."""
    if t <= HOPS[0][0]:
        return HOPS[0][1]
    for (a, x), (b, y) in zip(HOPS, HOPS[1:]):
        if t < b:
            return lerp(x, y, float(soft((t - a) / (b - a))))
    return HOPS[-1][1]


PERSON_1, FAIL, PERSON_2 = 43.75, 45.8, 48.8             # a ring closes, a test fails, a ring closes


# ── the device: measured in the maker's datasheet, drawn by us ────────────────────────────────────────────────────────
HOLE = np.array([51.5, 36.5])
JACK = np.array([46.0, 47.0, -2.8])                      # the middle of its back wall, at the board
WIRE = np.array([(46.0, 110.0, 5.0), (46.0, 74.0, 3.6), (46.0, 60.0, 1.6), (46.0, 50.0, -2.3), (46.0, 42.5, -2.3), (46.4, 38.5, 0.35), (48.7, 34.0, 0.3), (48.7, 21.6, 1.75), (43.5, 18.6, 0.3), (38.0, 17.0, 0.6), (32.0, 17.0, 1.0)])
_seg = np.r_[0, np.cumsum(np.linalg.norm(np.diff(WIRE, axis=0), axis=1))]


def wire(s):
    """A place on the way from the cable to the processor, s millimetres after its beginning."""
    return np.stack([np.interp(s, _seg, WIRE[:, k]) for k in range(3)], -1)


# ── the dots ──────────────────────────────────────────────────────────────────────────────────────────────────────────
N = 80
gx, gy = np.meshgrid(np.arange(-N, N + 1), np.arange(-N, N + 1))
P = np.stack([gx.ravel(), gy.ravel()], 1).astype(float)
far, hops = np.hypot(P[:, 0], P[:, 1]), np.abs(P).sum(1)
chance = rng.random(len(P))
centre = int(np.argmin(far))
x0, y0, x1, y1 = form["rest"]["field"]
u, v = form["rest"]["lit"]
AT_REST = ((P[:, 0] * STEP + u >= x0) & (P[:, 0] * STEP + u <= x1) & (-P[:, 1] * STEP + v >= y0) & (-P[:, 1] * STEP + v <= y1)).astype(float)
OTHERS = [tuple(o) for o in form["others"]]
LAT = 13
fx, fy = np.meshgrid(np.arange(-LAT, LAT + 1), np.arange(-LAT, LAT + 1))
F = np.stack([fx.ravel(), fy.ravel()], 1).astype(float)
TRAFFIC, FALL = 90, 130
lane, start_s, red_t = rng.uniform(-1, 1, (TRAFFIC, 2)), rng.random(TRAFFIC), np.arange(TRAFFIC) % 7 == 3
fall_xy = np.r_[rng.uniform(-11, 11, (FALL, 2))]
fall_xy = np.where(np.abs(fall_xy).max(1, keepdims=True) < 7.4, fall_xy * 1.0 + np.sign(fall_xy) * 6.6 * (np.abs(fall_xy) == np.abs(fall_xy).max(1, keepdims=True)), fall_xy)
_cx, _cy, _ = form["count"]                              # none falls where the number stands
fall_xy[:, 1] = np.where((fall_xy[:, 1] < DOOR * (_cy + 2)) & (np.abs(fall_xy[:, 0] - DOOR * _cx) < 6), -fall_xy[:, 1], fall_xy[:, 1])
fall_at = 20.4 + 11.6 * (np.arange(FALL) + rng.random(FALL)) / FALL
SPEED = 13.0                                             # units a second, falling
LEAD = np.array([0.0, 0.0])
KINDS = {"night": len(P), "traffic": TRAFFIC, "floor": 2 * len(F), "fall": FALL, "door": 100, "red": 100, "graph": 3, "token": 1, "leader": 1}
edge = np.r_[0, np.cumsum(list(KINDS.values()))]
AT = {k: slice(edge[i], edge[i + 1]) for i, k in enumerate(KINDS)}
TOTAL = int(edge[-1])


def leader(t):
    """The red point that comes along a row of dots."""
    return 13.0 * (1 - float(np.clip((t - 4.9) / 3.25, 0, 1)) ** 1.35)


def night(t):
    """The grid, at the beginning and at the end: strength, size and where."""
    rest = dots["strength"]
    if t < 20:
        on = soft((t - (0.05 + 1.6 * chance + 0.03 * far)) / 0.9)
        if t < 0.4:
            on = np.maximum(on, 0.7 * (chance > 0.8) * (far < 16))
        near = np.exp(-((P[:, 0] - leader(t)) ** 2 + P[:, 1] ** 2) / 6.0) * (4.9 < t < 8.4)
        dark = 0.45 * float(between(t, 5, 8.2)) * (1 - np.exp(-far / 9))
        level = on * (rest * 1.4 * (1 - dark) + 0.25 * near) * (1 - (far < 1.2) * float(between(t, 8.6, 9.1)))
        return np.c_[P, np.zeros(len(P))] + np.array(NIGHT), level, np.full(len(P), DOT), None
    k = float(between(t, 50.9, 52.4))
    wake = soft((t - 51.0 - 0.012 * hops) / 0.5)
    keep = 1 - (1 - AT_REST) * soft((t - 52.0 - 0.018 * np.abs(P[:, 1])) / 0.5)
    level = k * wake * rest * lerp(1.3, 1.0, flat(t)) * keep
    for i, o in enumerate(OTHERS):                       # the aim: others get better too. They calm down before the last picture
        me = (P[:, 0] == o[0]) & (P[:, 1] == o[1])
        level = np.where(me, level + (1 - level) * 0.75 * float(between(t, 53.25 + 0.09 * i, 53.55 + 0.09 * i) * (1 - between(t, 56.4, 57.4))), level)
    return np.c_[MIDDLE + P * SCALE, np.full(len(P), Z)] + np.array(FLOOR), level, np.full(len(P), DOT * SCALE), None


def traffic(t):
    """What comes in through the network port: mostly ordinary, a few not."""
    s = (start_s * 1.0 + (t - 9) * 0.085) % 1.0 * (_seg[-1] + 6)
    p = wire(s)
    spread = np.interp(s, [0, 36, 60, 66, 200], [7.0, 3.2, 2.2, 1.5, 1.2])
    p[:, 0] += lane[:, 0] * spread
    p[:, 2] += lane[:, 1] * np.interp(s, [0, 36, 60, 64, 200], [5.0, 2.0, 0.4, 0.0, 0.0])
    level = soft(s / 14) * soft((_seg[-1] + 1 - s) / 3) * float(between(t, 13.8, 15.6))
    return p + np.array(BOARD), level, np.where(red_t, 0.42, 0.30), np.where(red_t[:, None], EVENT, WHITE)


def floors(t):
    """The first two floors. A dot lights up when something falls through beside it."""
    pos, level = [], []
    for k in (0, 1):
        z = FLOORS[k]
        lit = np.zeros(len(F))
        for (x, y), a in zip(np.r_[fall_xy, doors * 0.9], np.r_[fall_at, door_time - (z - Z) / SPEED - 9.0 / SPEED * 0]):
            through = t - (a + (9.0 - z) / SPEED if a in fall_at else a)
            if 0 <= through < 0.7:
                lit = np.maximum(lit, np.exp(-((F[:, 0] - x) ** 2 + (F[:, 1] - y) ** 2) / 0.9) * (1 - through / 0.7))
        gone = 1 - float(between(t, 23.6 + 0.3 * k, 24.2 + 0.35 * k))
        level.append((0.24 + 0.75 * lit) * gone * soft((LAT + 1.5 - np.hypot(F[:, 0], F[:, 1])) / 5))
        pos.append(np.c_[F, np.full(len(F), z)])
    return np.concatenate(pos) + np.array(FLOOR), np.concatenate(level) * float(between(t, 21, 21.5)), np.full(2 * len(F), 0.15), None


def falling(t):
    """Ordinary traffic: it passes every floor, before, during and after."""
    z = 9.0 - (t - fall_at) * SPEED
    level = soft((9.0 - z) / 3) * soft((z - (Z - 14)) / 8) * (1 - float(between(t, 30.9, 31.5)))
    return np.c_[fall_xy, z] + np.array(FLOOR), level * 0.9, np.full(FALL, 0.17), np.tile(WHITE, (FALL, 1))


def row_place(t):
    """The place and the size of the 24 dots: a row, then a line of the list on the screen."""
    k = float(soft((t - 35.3) / 1.1))
    where, wide, _ = on_screen_at(0, screens[0]["rect"])
    span = slot_x[-1] - slot_x[0]
    return lerp(ROW, where, k), lerp(1.0, wide * 0.92 / span, k), k


def hundred(t):
    """The doors, then the record. 24 of the hundred stay, and the others go into them."""
    slot = rank % 24
    go = soft((t - 30.9 - 0.45 * (slot_x[slot] - slot_x[0]) / 30) / 1.0)
    where, scale, k = row_place(t)
    row = np.c_[where[0] + slot_x[slot] * scale, np.full(100, where[1])]
    pos = lerp(doors, row, go[:, None])
    pos[:, 1] += np.sin(np.pi * go) * (rank // 24 - 1.5) * 0.7
    hit = np.maximum(t - door_time, -1)
    on = soft(hit / 0.10)
    level = 0.26 * float(between(t, 23.4, 24.2)) + on * (0.74 + 0.0 * on)
    size = 0.17 + on * (0.16 + 0.16 * np.exp(-np.maximum(hit, 0) / 0.25))
    keep = np.where(rank < 24, 1.0, 1 - soft((go - 0.72) / 0.28))
    white = soft((t - 32.2 - 0.3 * group_of[slot]) / 0.35)
    spare = np.where(group_of[slot] == 5, 0.35, 1.0)
    colour = lerp(EVENT, WHITE, white[:, None])
    fade = 1 - float(between(t, 36.3, 36.9))
    return np.c_[pos, np.full(100, Z + 0.05 + 0.6 * k * (1 - k))] + np.array(FLOOR), level * keep * lerp(1.0, spare, white) * fade, size * lerp(1.0, max(scale, 0.35), k), np.where(on[:, None] > 0, colour, GREY)


def reds(t):
    """The stranger's packets on their way to a door. After the hundredth they are stopped above the floor."""
    extra = rank + 0.0
    a = np.where(True, door_time, 0)
    z = Z + (a - t) * SPEED
    late = LAST + 0.12 + 1.5 * rng_late                   # the ones that come after
    z2 = Z + (late - t) * SPEED
    stop = np.maximum(z2, Z + 1.6)
    first = (z > Z) & (z < 10)
    z = np.where(first, z, stop)
    level = np.where(first, soft((10 - z) / 3), soft((10 - z) / 3) * (1 - soft((t - late + 0.1) / 0.35)) * (t > LAST) * (extra < 60))
    pos = np.c_[doors, z] + np.array(FLOOR)
    if (level > 0).any():                                # none passes in front of the number
        px, py, _ = seen_from(t, np.vstack([pos, np.array([DOOR * _cx, DOOR * (_cy - 0.5), Z]) + np.array(FLOOR)]))
        side = {"RIGHT": -1, "CENTER": 0, "LEFT": 1}[form["count"][2]] * 120
        away = np.maximum(np.abs(px[:100] - px[100] - side) - 140, np.abs(py[:100] - py[100]) - 110)
        level = level * soft((away - 10) / 60)
    return pos, level, np.full(100, 0.24), np.tile(EVENT, (100, 1))


rng_late = np.random.default_rng(8).random(100)


def graph(t):
    """Three things leave the screen and are dots again."""
    k = soft((t - 39.6 - 0.12 * np.arange(3)) / 0.95)
    start = np.array([on_screen_at(1, r)[0] for r in screens[1]["nodes"]])
    pos = lerp(start, graph_at, k[:, None])
    z = Z + 0.1 + 3.0 * np.sin(np.pi * k)
    fade = 1 - float(between(t, 44.0, 44.8))
    level = soft((t - 39.5 - 0.12 * np.arange(3)) / 0.2) * fade
    return np.c_[pos, z] + np.array(FLOOR), level, np.full(3, 0.62), np.array([WHITE, WHITE, WHITE])


def one_token(t):
    """What people make of it. At the end it goes to the middle of the ring, and is the lit dot."""
    p = work_at(token(t), t)
    level, size = float(between(t, 42.7, 42.8)), lerp(0.62, 0.42, float(between(t, 42.7, 43.4)))
    dull = float(between(t, FAIL, FAIL + 0.12) * (1 - between(t, 46.8, 47.0)))
    k = float(soft((t - 50.5) / 1.1))
    p = lerp(p, MIDDLE, k)
    return np.array([[p[0], p[1], Z + 0.1]]) + np.array(FLOOR), np.array([level * (1 - 0.5 * dull)]), np.array([lerp(size, NODE * SCALE, k)]), lerp(WHITE, LIT, float(between(t, PERSON_2 + 0.2, PERSON_2 + 0.7)))[None]


def the_leader(t):
    x = leader(t)
    return np.array([[x, 0, 0.0]]) + np.array(NIGHT), np.array([float(between(t, 4.8, 5.1) * (1 - between(t, 8.10, 8.18)))]), np.array([0.34]), EVENT[None]


# ── the camera ────────────────────────────────────────────────────────────────────────────────────────────────────────
PLACES = {"night": NIGHT, "board": BOARD, "floor": FLOOR}
RESTING = [MIDDLE[0], MIDDLE[1], Z, 0.0, 0.0, math.log(FOCAL / (STEP * UNIT) * SCALE), 0.0, u * UNIT, v * UNIT]


def row_of(key):
    if key.get("rest"):
        return RESTING
    x0, y0, x1, y1 = form["stages"][key.get("stage", "beside")]
    bw, bh = key["box"]
    away = FOCAL * max(bw / (x1 - x0), bh / (y1 - y0))
    return [*key["look"], key["lean"], key["turn"], math.log(away), key.get("blur", 0.0), (x0 + x1) / 2, (y0 + y1) / 2]


keys = {}
for one in film["camera"]:
    one = {**one, **form.get("camera", {}).get(str(one["t"]), {})}
    keys.setdefault(one["place"], []).append(one)
paths = {k: ([q["t"] for q in v], np.array([row_of(q) for q in v], dtype=float)) for k, v in keys.items()}


def place(t):
    return "night" if t < RING_CUT else "board" if t < DARK_CUT else "floor"


def camera(t):
    """Where the camera is, its direction, its distance, how soft what is not in focus gets, and where in the picture it aims."""
    name = place(t)
    times, rows = paths[name]
    m = np.zeros_like(rows)
    for i in range(1, len(times) - 1):
        a, b = (rows[i] - rows[i - 1]) / (times[i] - times[i - 1]), (rows[i + 1] - rows[i]) / (times[i + 1] - times[i])
        m[i] = np.where(a * b > 0, 2 * a * b / np.where(a + b == 0, 1, a + b), 0)
    if name != "floor":                                  # it does not stop at a cut
        m[-1] = (rows[-1] - rows[-2]) / (times[-1] - times[-2])
    if name != "night":
        m[0] = (rows[1] - rows[0]) / (times[1] - times[0])
    i = int(np.clip(np.searchsorted(times, t, side="right") - 1, 0, len(times) - 2))
    h = times[i + 1] - times[i]
    s = float(np.clip((t - times[i]) / h, 0, 1))
    r = (2 * s ** 3 - 3 * s * s + 1) * rows[i] + (s ** 3 - 2 * s * s + s) * h * m[i] + (3 * s * s - 2 * s ** 3) * rows[i + 1] + (s ** 3 - s * s) * h * m[i + 1]
    away = math.exp(r[5])
    turn = Euler((math.radians(r[3]), 0, math.radians(r[4])), "XYZ")
    return PLACES[name] + Vector(r[:3]) + turn.to_matrix() @ Vector((0, 0, away)), turn, away, max(0.0, r[6]), r[7], r[8]


def seen_from(t, points):
    """Where points stand in the picture, in pixels, and how far they are."""
    at, turn, _, _, cx, cy = camera(t)
    q = (points - np.array(at)) @ np.array(turn.to_matrix())
    z = np.where(-q[:, 2] > 1e-3, -q[:, 2], np.nan)
    return cx + q[:, 0] / z * FOCAL, cy - q[:, 1] / z * FOCAL, z


MARKS = [g["id"] for g in film["words"] if g["place"] == "mark"]


def room(t, x, y, big):
    """0 where words stand: dots go dark there, so that words always stand on the plain ground."""
    result = np.ones(len(x))
    for w in job["boxes"]:
        if w["id"] in MARKS:
            continue
        stays = w["out"] >= film["seconds"]
        pad = edge_ = dots["clear"] * UNIT if stays else form["clear"]
        k = float(min(between(t, w["in"] - 0.45, w["in"] - 0.05), 1 - between(t, w["out"], w["out"] + 0.45)))
        if k > 0:
            ax, ay, bx, by = w["box"]
            d = np.nan_to_num(np.maximum(np.maximum(ax - x, x - bx), np.maximum(ay - y, y - by)) - big, nan=9999)
            result *= 1 - k * (1 - soft((d - pad) / (edge_ if stays else 1.5 * edge_)))
    return result


# ── materials ─────────────────────────────────────────────────────────────────────────────────────────────────────────
scene = bpy.context.scene
for thing in list(bpy.data.objects):
    bpy.data.objects.remove(thing)
SHOWN = {"night": [], "board": [], "floor": []}


def add(name, data, where=None, at=(0, 0, 0)):
    o = bpy.data.objects.new(name, data)
    scene.collection.objects.link(o)
    if where:
        o.location = PLACES[where] + Vector(at)
        SHOWN[where].append(o)
    return o


def nodes_of(name):
    m = bpy.data.materials.new(name)
    m.use_nodes = True
    return m, m.node_tree.nodes, m.node_tree.links.new


def solid(name, colour, rough=0.5, metal=0.0, shine=0.5, bump=0.0):
    m, n, link = nodes_of(name)
    b = n["Principled BSDF"]
    b.inputs["Base Color"].default_value = (*linear(colour), 1)
    b.inputs["Roughness"].default_value, b.inputs["Metallic"].default_value, b.inputs["Specular IOR Level"].default_value = rough, metal, shine
    if bump:                                             # brushed or grainy
        noise, bumped = n.new("ShaderNodeTexNoise"), n.new("ShaderNodeBump")
        noise.inputs["Scale"].default_value, bumped.inputs["Strength"].default_value, bumped.inputs["Distance"].default_value = 6.0, bump, 0.05
        link(noise.outputs[0], bumped.inputs["Height"])
        link(bumped.outputs[0], b.inputs["Normal"])
    return m


def own_light(name, source, strength=1.0, shade=False):
    """A thing that has its colour from itself: exact, whatever the light does. `shade` gives it a darker side, until the end."""
    m, n, link = nodes_of(name)
    n.clear()
    o, e, c = n.new("ShaderNodeOutputMaterial"), n.new("ShaderNodeEmission"), n.new("ShaderNodeAttribute")
    c.attribute_type, c.attribute_name = source, "col"
    e.inputs["Strength"].default_value = strength
    link(c.outputs["Color"], e.inputs["Color"])
    link(e.outputs[0], o.inputs[0])
    if shade:
        g, d, r, x = n.new("ShaderNodeNewGeometry"), n.new("ShaderNodeVectorMath"), n.new("ShaderNodeMapRange"), n.new("ShaderNodeMixRGB")
        d.operation, d.inputs[1].default_value = "DOT_PRODUCT", Vector((-0.35, 0.25, 0.9)).normalized()
        r.inputs["From Min"].default_value, r.inputs["From Max"].default_value, r.name = -0.5, 0.75, "shade"
        x.blend_type, x.inputs[0].default_value = "MULTIPLY", 1.0
        link(g.outputs["Normal"], d.inputs[0])
        link(d.outputs["Value"], r.inputs["Value"])
        link(c.outputs["Color"], x.inputs[1])
        link(r.outputs[0], x.inputs[2])
        link(x.outputs[0], e.inputs["Color"])
    return m


def lit_and_flat(name, colour):
    """A lit surface that becomes the plain colour at the end."""
    m, n, link = nodes_of(name)
    body, o = n["Principled BSDF"], n["Material Output"]
    glow, mix, value = n.new("ShaderNodeEmission"), n.new("ShaderNodeMixShader"), n.new("ShaderNodeValue")
    value.name = "flat"
    glow.inputs["Color"].default_value = body.inputs["Base Color"].default_value = body.inputs["Emission Color"].default_value = (*linear(colour), 1)
    body.inputs["Emission Strength"].default_value, body.inputs["Roughness"].default_value, body.inputs["Specular IOR Level"].default_value = 0.20, 0.62, 0.22
    link(value.outputs[0], mix.inputs[0])
    link(body.outputs[0], mix.inputs[1])
    link(glow.outputs[0], mix.inputs[2])
    link(mix.outputs[0], o.inputs[0])
    return m


def sheet(name, size, material, where, at):
    m = bpy.data.meshes.new(name)
    w, h = size[0] / 2, size[1] / 2
    m.from_pydata([(-w, -h, 0), (w, -h, 0), (w, h, 0), (-w, h, 0)], [], [(0, 1, 2, 3)])
    m.uv_layers.new(name="uv").data.foreach_set("uv", [0, 0, 1, 0, 1, 1, 0, 1])
    m.materials.append(material)
    return add(name, m, where, at)


ground_look = lit_and_flat("ground", GROUND)
sheet("ground of the night", (8000, 8000), ground_look, "night", (0, 0, 0))
ground2 = sheet("ground of the floor", (3000, 3000), ground_look, "floor", (0, 0, Z - 0.02))


# ── the dots as things ────────────────────────────────────────────────────────────────────────────────────────────────
def ball(name, segments, rings, height=1.0):
    m = bpy.data.meshes.new(name)
    vs, fs = [(0, 0, height)], []
    for r in range(1, rings + 1):
        a = math.pi * r / (rings + 0.35)
        vs += [(math.sin(a) * math.cos(b), math.sin(a) * math.sin(b), height * math.cos(a)) for b in (2 * math.pi * s / segments for s in range(segments))]
    for s in range(segments):
        fs.append((0, 1 + s, 1 + (s + 1) % segments))
        fs += [(1 + r * segments + s, 1 + (r + 1) * segments + s, 1 + (r + 1) * segments + (s + 1) % segments, 1 + r * segments + (s + 1) % segments) for r in range(rings - 1)]
    m.from_pydata(vs, [], fs)
    m.shade_smooth()
    return m


dot_look = own_light("dot", "INSTANCER", shade=True)
pins = []
for name, a, b in (("near", 40, 10), ("far", 10, 2)):
    pin = ball(name, a, b)
    pin.materials.append(dot_look)
    o = add("a dot, " + name, pin)
    o.hide_render = True
    pins.append(o)
cloud = bpy.data.meshes.new("dots")
cloud.from_pydata([(0, 0, 0)] * TOTAL, [], [])
for name, kind in (("size", "FLOAT"), ("col", "FLOAT_COLOR"), ("near", "BOOLEAN"), ("far", "BOOLEAN")):
    cloud.attributes.new(name, kind, "POINT")
cloud.attributes.new("id", "INT", "POINT").data.foreach_set("value", np.arange(TOTAL, dtype=np.int32))       # motion blur follows a dot by its number
swarm = add("dots", cloud)
tree = bpy.data.node_groups.new("a dot on every point", "GeometryNodeTree")
tree.interface.new_socket("Geometry", in_out="INPUT", socket_type="NodeSocketGeometry")
tree.interface.new_socket("Geometry", in_out="OUTPUT", socket_type="NodeSocketGeometry")
begin, finish, both = (tree.nodes.new(k) for k in ("NodeGroupInput", "NodeGroupOutput", "GeometryNodeJoinGeometry"))


def named(name, kind):
    n = tree.nodes.new("GeometryNodeInputNamedAttribute")
    n.data_type, n.inputs["Name"].default_value = kind, name
    return n.outputs[0]


for pin, name in zip(pins, ("near", "far")):
    put, what = tree.nodes.new("GeometryNodeInstanceOnPoints"), tree.nodes.new("GeometryNodeObjectInfo")
    what.inputs["Object"].default_value = pin
    for a, b in ((begin.outputs[0], "Points"), (named(name, "BOOLEAN"), "Selection"), (what.outputs["Geometry"], "Instance"), (named("size", "FLOAT"), "Scale")):
        tree.links.new(a, put.inputs[b])
    tree.links.new(put.outputs[0], both.inputs[0])
tree.links.new(both.outputs[0], finish.inputs[0])
swarm.modifiers.new("dots", "NODES").node_group = tree

# ── lines and rings: one mesh of thin bands, set anew for every picture ───────────────────────────────────────────────
BANDS = 6000
bands = bpy.data.meshes.new("bands")
bands.from_pydata([(0, 0, 0)] * (4 * BANDS), [], [(4 * i, 4 * i + 1, 4 * i + 2, 4 * i + 3) for i in range(BANDS)])
bands.attributes.new("col", "FLOAT_COLOR", "POINT")
bands.materials.append(own_light("band", "GEOMETRY"))
add("bands", bands)


class Pen:
    """Draws flat lines for one moment. A line keeps its corners in the list also while nobody sees it: then it has no width.
    Otherwise the blur of the movement would draw it from wherever its corners were in the picture before."""

    def __init__(self):
        self.co, self.col = np.zeros((4 * BANDS, 3), np.float32), np.zeros((4 * BANDS, 4), np.float32)
        self.n = 0

    def path(self, points, inner, outer, colour, level, z, where):
        """A band beside a line of points: from `inner` to `outer`, measured to the left of the line."""
        p = np.asarray(points, dtype=float)
        d = np.gradient(p, axis=0)
        side = np.c_[-d[:, 1], d[:, 0]] / np.maximum(np.linalg.norm(d, axis=1), 1e-9)[:, None]
        self.band(p + side * inner, p + side * outer, colour, level, z, where)

    def band(self, a, b, colour, level, z, where):
        """A strip between two lines of points."""
        k = len(a) - 1
        if level <= 0.004:
            b = a
        i = np.arange(self.n, self.n + k) * 4
        for j, q in ((0, a[:-1]), (1, b[:-1]), (2, b[1:]), (3, a[1:])):
            self.co[i + j] = np.c_[q, np.full(k, z)] + np.array(PLACES[where])
            self.col[i + j] = [*linear(lerp(GROUND * 0.6 if where == "board" else GROUND, colour, level)), 1]
        self.n += k

    def ring(self, middle, r0, r1, colour, level, z, where, part=1.0, begin=90.0):
        """A ring from r0 to r1. `part` below 1 leaves it open."""
        a = math.radians(begin) - np.linspace(0, 2 * math.pi, 161)
        way, open_ = np.c_[np.cos(a), np.sin(a)], np.clip(part * 161 - np.arange(161), 0, 1)[:, None]      # its corners stay, and get their width one after another
        self.band(np.asarray(middle) + way * r0, np.asarray(middle) + way * (r0 + (r1 - r0) * open_), colour, level, z, where)

    def done(self):
        bands.vertices.foreach_set("co", self.co.ravel())
        bands.attributes["col"].data.foreach_set("color", self.col.ravel())
        bands.update()


# ── the device ────────────────────────────────────────────────────────────────────────────────────────────────────────
MASK = GROUND * 0.62
mask = solid("solder mask", MASK, 0.42, 0.0, 0.45)
copper = solid("copper under the mask", GROUND * 1.25, 0.38, 0.35, 0.5)
gold = solid("gold", LIT, 0.26, 1.0)
steel = solid("metal", np.array([0.72, 0.74, 0.76]), 0.34, 1.0, 0.5, 0.05)
chip = solid("chip", np.array([0.085, 0.095, 0.105]), 0.55, 0.0, 0.4, 0.04)
tin = solid("tin", np.array([0.62, 0.65, 0.68]), 0.4, 1.0)
black = solid("inside of the port", np.array([0.02, 0.025, 0.03]), 0.8, 0.0, 0.2)
part_grey = solid("part", np.array([0.30, 0.32, 0.33]), 0.6)


def block(name, x, y, z, w, d, h, material, edge=0.12, where="board"):
    """A box with soft edges. x, y: its middle; z: its underside."""
    m = bpy.data.meshes.new(name)
    a, b = w / 2, d / 2
    m.from_pydata([(-a, -b, 0), (a, -b, 0), (a, b, 0), (-a, b, 0), (-a, -b, h), (a, -b, h), (a, b, h), (-a, b, h)], [], [(3, 2, 1, 0), (4, 5, 6, 7), (0, 1, 5, 4), (1, 2, 6, 5), (2, 3, 7, 6), (3, 0, 4, 7)])
    m.materials.append(material)
    o = add(name, m, where, (x, y, z))
    if edge:
        k = o.modifiers.new("edge", "BEVEL")
        k.width, k.segments, k.limit_method = edge, 2, "NONE"
        m.shade_smooth()
        o.modifiers.new("faces", "WEIGHTED_NORMAL")
    return o


def plate(name, w, d, h, z, corner, holes, material):
    """A board with round corners and round holes, from its middle line."""
    c = bpy.data.curves.new(name, "CURVE")
    c.dimensions, c.fill_mode, c.extrude, c.bevel_depth, c.bevel_resolution = "2D", "BOTH", h / 2 - 0.06, 0.06, 2

    def loop(pts):
        s = c.splines.new("POLY")
        s.points.add(len(pts) - 1)
        s.points.foreach_set("co", np.c_[pts, np.zeros(len(pts)), np.ones(len(pts))].ravel())
        s.use_cyclic_u = True
    arc = np.radians(np.arange(0, 91, 7.5))
    loop(np.concatenate([np.array(m) + corner * np.c_[np.cos(arc + q), np.sin(arc + q)] for m, q in (((w - corner, d - corner), 0), ((corner, d - corner), math.pi / 2), ((corner, corner), math.pi), ((w - corner, corner), 1.5 * math.pi))]))
    for x, y, r in holes:
        a = np.linspace(0, 2 * math.pi, 72, endpoint=False)
        loop(np.c_[x + r * np.cos(a), y - r * np.sin(a)])
    c.materials.append(material)
    return add(name, c, "board", (0, 0, z + h / 2))


def rings_of_gold(name, spots, z):
    vs, fs = [], []
    for x, y, r0, r1 in spots:
        n, i = 72, len(vs)
        a = np.linspace(0, 2 * math.pi, n, endpoint=False)
        for r, dz in ((r0, 0.0), (r0 + 0.04, 0.045), (r1 - 0.04, 0.045), (r1, 0.0)):
            vs += [(x + r * c, y + r * s, z + dz) for c, s in zip(np.cos(a), np.sin(a))]
        fs += [(i + k * n + j, i + (k + 1) * n + j, i + (k + 1) * n + (j + 1) % n, i + k * n + (j + 1) % n) for k in range(3) for j in range(n)]
    m = bpy.data.meshes.new(name)
    m.from_pydata(vs, [], fs)
    m.shade_smooth()
    m.materials.append(gold)
    return add(name, m, "board")


def strips(name, lines, wide, z, material):
    """Copper on a board: flat bands along lines."""
    vs, fs = [], []
    for line in lines:
        p = np.asarray(line, dtype=float)
        d = np.gradient(p, axis=0)
        s = np.c_[-d[:, 1], d[:, 0]] / np.maximum(np.linalg.norm(d, axis=1), 1e-9)[:, None] * wide / 2
        i = len(vs)
        vs += [(*q, z) for q in (p + s)] + [(*q, z) for q in (p - s)]
        n = len(p)
        fs += [(i + k, i + n + k, i + n + k + 1, i + k + 1) for k in range(n - 1)]
    m = bpy.data.meshes.new(name)
    m.from_pydata(vs, [], fs)
    m.materials.append(material)
    return add(name, m, "board")


HOLES = [(3.5, 3.5), (51.5, 3.5), (3.5, 36.5), (51.5, 36.5)]
TOP, UNDER = 0.0, -2.8                                   # the top of the module, and of the board under it
plate("module", 55, 40, 1.24, -1.24, 3.0, [(x, y, 1.35) for x, y in HOLES], mask)
plate("board", 55, 68, 1.4, UNDER - 1.4, 2.0, [], mask)
vias = [(HOLE[0] + a * 2.7, HOLE[1] + b * 2.7) for a in (-1, 1) for b in (-1, 1) if HOLE[0] + a * 2.7 < 54.6 and HOLE[1] + b * 2.7 < 39.6]
rings_of_gold("gold rings", [(x, y, 1.40, 3.05) for x, y in HOLES] + [(x, y, 0.22, 0.5) for x, y in vias], 0.0)
CHIPS = [("processor", 31.99, 16.975, 17.6, 17.6, 2.2, steel, 0.5), ("memory", 32.0, 32.0, 15.0, 10.5, 1.0, chip, 0.12), ("input and output", 48.7, 21.6, 12.2, 12.2, 1.35, chip, 0.15), ("radio", 13.4, 28.4, 10.1, 13.4, 1.6, steel, 0.25),
         ("power", 9.8, 9.0, 6.0, 6.0, 0.9, chip, 0.1), ("storage", 50.9, 10.3, 7.0, 7.2, 0.9, chip, 0.1), ("crystal", 22.0, 6.0, 3.2, 2.5, 0.8, steel, 0.1)]
for name, x, y, w, d, h, m, e in CHIPS:
    block(name, x, y, TOP, w, d, h, m, e)
block("rim of the processor", 31.99, 16.975, TOP, 19.4, 19.4, 0.55, mask, 0.1)
for x in (5.4, 8.4, 11.6):
    block("coil", x, 16.2, TOP, 2.3, 2.6, 1.5, part_grey, 0.25)
taken = [(x, y, w / 2 + 0.7, d / 2 + 0.7) for _, x, y, w, d, *_ in CHIPS] + [(x, y, 3.7, 3.7) for x, y in HOLES] + [(8.4, 16.2, 5.2, 2.2), (46.5, 36.0, 3.2, 5.0), (44.5, 18.0, 3.5, 2.4), (HOLE[0], HOLE[1], 5.5, 5.5), (31.99, 16.975, 10.4, 10.4)]
small, ends = [], []
grid = np.random.default_rng(21)
for x in np.arange(1.6, 54, 1.15):
    for y in np.arange(1.2, 39.4, 1.0):
        if grid.random() < 0.44 and all(abs(x - a) > w or abs(y - b) > d for a, b, w, d in taken):
            small.append((x, y, grid.random() < 0.5))
box_v, box_f, box_m = [], [], []


def little(x, y, z, w, d, h, which):
    i = len(box_v)
    box_v.extend([(x + a * w / 2, y + b * d / 2, z + c * h) for c in (0, 1) for a, b in ((-1, -1), (1, -1), (1, 1), (-1, 1))])
    box_f.extend([(i + 4, i + 5, i + 6, i + 7), (i, i + 1, i + 5, i + 4), (i + 1, i + 2, i + 6, i + 5), (i + 2, i + 3, i + 7, i + 6), (i + 3, i, i + 4, i + 7)])
    box_m.extend([which] * 5)


for x, y, lying in small:
    a, b = (0.62, 0.32) if lying else (0.32, 0.62)
    little(x, y, 0, a, b, 0.30, 0)
    for s in (-1, 1):
        little(x + s * a * 0.42 * lying, y + s * b * 0.42 * (not lying), 0, *((0.17, 0.36) if lying else (0.36, 0.17)), 0.33, 1)
for x0 in (46.0, 29.0):                                  # the feet of the ports
    for s in (-1, 1):
        little(x0 + s * 8.2, 57, UNDER, 0.5, 3.0, 1.6, 1)
tiny = bpy.data.meshes.new("small parts")
tiny.from_pydata(box_v, [], box_f)
for m in (part_grey, tin, gold):
    tiny.materials.append(m)
tiny.polygons.foreach_set("material_index", box_m)
add("small parts", tiny, "board")

lines, low = [], []
for k in range(8):                                       # from the port to the module, to its input chip, to the processor
    d = (k - 3.5) * 0.42
    low.append([(46 + d * 2.6, 50), (46 + d * 2.6, 46.5), (46 + d, 44.0), (46 + d, 38)])
    lines.append([(46.4 + d, 39.0), (46.4 + d, 36.5 + d * 0.4), (48.7 + d, 34.0 + d * 0.4), (48.7 + d, 27)])
    lines.append([(44, 18.6 + d), (43.2, 18.6 + d), (41.8, 17.4 + d), (39, 17.4 + d)])
for k in range(16):
    x = 25.5 + k * 0.86
    lines.append([(x, 27.2), (x, 25.4)])
for k in range(12):                                      # others, so that it is a board
    y = 5.0 + k * 0.5
    lines.append([(13.2, y), (15.5 + k * 0.15, y), (18.0 + k * 0.15, y + 2.5), (21.8, y + 2.5)])
    x = 19.2 + k * 0.42
    lines.append([(x, 35.5), (x, 30 + k * 0.42), (x + 1.0, 29 + k * 0.42), (x + 1.0, 27.4)])
    y = 8.0 + k * 0.4
    lines.append([(47.2, y), (45.4, y), (43.6 - k * 0.05, y + 1.8), (41.9, y + 1.8)])
strips("copper on the module", lines, 0.17, 0.012, copper)
strips("copper on the board", low, 0.26, UNDER + 0.012, copper)


def port(x):
    """A network port: a metal shell, open to the outside, dark inside."""
    w, d, h, t, y = 15.9, 21.0, 13.4, 0.35, 57.5
    parts = [block("shell", x - w / 2 + t / 2, y, UNDER, t, d, h, steel, 0.08), block("shell", x + w / 2 - t / 2, y, UNDER, t, d, h, steel, 0.08), block("shell", x, y, UNDER + h - t, w, d, t, steel, 0.08),
             block("back", x, y - d / 2 + 0.5, UNDER, w - 0.8, 1.0, h - 0.5, black, 0),
             block("floor of the port", x, y, UNDER, w - 0.8, d - 0.6, 1.5, black, 0),
             block("side", x - 6.7, y, UNDER + 1.5, 1.7, d - 0.6, h - 2.0, black, 0), block("side", x + 6.7, y, UNDER + 1.5, 1.7, d - 0.6, h - 2.0, black, 0), block("lid", x, y, UNDER + 10.6, w - 0.8, d - 0.6, 2.3, black, 0)]
    return parts


in_the_way = port(46.0) + [block("contact", 46 - 4.45 + k * 1.27, 57.5, UNDER + 5.4, 0.5, 9.0, 0.35, gold, 0) for k in range(8)]
port(29.0)
block("power port", 9.5, 64.2, UNDER, 9.0, 7.4, 3.2, steel, 0.9)
deep = sheet("dark under the board", (4000, 4000), solid("dark", GROUND * 0.35, 0.9, 0.0, 0.1), "board", (27, 34, -40))

# ── the screens ───────────────────────────────────────────────────────────────────────────────────────────────────────
for i, s in enumerate(screens):
    m, n, link = nodes_of(f"screen {i + 1}")
    n.clear()
    o, e, mix, pic, base, much = (n.new(k) for k in ("ShaderNodeOutputMaterial", "ShaderNodeEmission", "ShaderNodeMixRGB", "ShaderNodeTexImage", "ShaderNodeRGB", "ShaderNodeValue"))
    pic.image, pic.extension = bpy.data.images.load(s["file"]), "EXTEND"
    base.outputs[0].default_value, much.name = (*linear(GROUND * 0.6), 1), "on"
    link(much.outputs[0], mix.inputs[0])
    link(base.outputs[0], mix.inputs[1])
    link(pic.outputs[0], mix.inputs[2])
    link(mix.outputs[0], e.inputs[0])
    link(e.outputs[0], o.inputs[0])
    s["thing"] = sheet(f"screen {i + 1}", (SCREEN_W, SCREEN_W * s["size"][1] / s["size"][0]), m, "floor", (*SHOT[i], Z + 0.01))
    s["on"] = much.outputs[0]

# ── labels ────────────────────────────────────────────────────────────────────────────────────────────────────────────
faces = {k: bpy.data.fonts.load(v) for k, v in job["fonts"].items()}
LABELS = []


def label(text, at, a, b, px=26, face="ui", align="LEFT", colour=GREY, up=0.0):
    """A small word that stays beside a thing. at: a place, or a function of the time. px: its height in the picture."""
    c = bpy.data.curves.new(text if isinstance(text, str) else "number", "FONT")
    c.font, c.align_x, c.align_y, c.body = faces[face], align, "CENTER", text if isinstance(text, str) else ""
    c.fill_mode = "FRONT"
    m, n, link = nodes_of("label")
    n.clear()
    o, e = n.new("ShaderNodeOutputMaterial"), n.new("ShaderNodeEmission")
    link(e.outputs[0], o.inputs[0])
    c.materials.append(m)
    LABELS.append({"thing": add("label", c), "text": text, "at": at, "in": a, "out": b, "px": px * form.get("label", 1.0), "colour": colour, "glow": e.inputs["Color"], "up": up})


for k, text in enumerate(("Is the packet sound?", "Is it a flood?", "How many doors?")):      # the order of packet.rs, classify_tiers_n
    label(text, (*form["ask"][:2], FLOORS[k]), (21.4, 22.3, 23.4)[k], (22.7, 23.7, 24.5)[k], 40, align=form["ask"][2], colour=WHITE)
count = lambda t: str(int((door_time <= t).sum()))
cx, cy, side_ = form["count"]
label(count, (DOOR * cx, DOOR * cy, Z), FIRST, 30.8, 130, "mono", side_, WHITE)
label("different doors", (DOOR * cx, DOOR * (cy - 1.75), Z), FIRST, 30.8, 30, align=side_)
for g, (n, text) in enumerate(GROUPS):
    if text:
        mine = slot_x[group_of == g]
        rows = form.get("rows", 2)                       # one below the other where the row of dots is short
        label(text, (float(mine.mean()), -1.9 - (1.3 if rows == 2 else 1.6) * ((g - (g > 5)) % rows), Z), 32.2 + 0.3 * g, 35.2, form.get("small", 26), align="CENTER", up=0)
for i, (kind, text) in enumerate((("Threat", "Port scan"), ("Device", screens[1]["who"]), ("Connection", screens[1]["where"]))):
    label(kind, (graph_at[i][0], graph_at[i][1] + 1.9, Z), 40.6 + 0.1 * i, 42.7, 26, align="CENTER")
    label(text, (graph_at[i][0], graph_at[i][1] - 1.9, Z), 40.8 + 0.1 * i, 42.7, 26, "mono", "CENTER", WHITE)
for i, text in enumerate(("detected on", "connected to")):
    label(text, (float(graph_at[i:i + 2, 0].mean()), graph_at[0][1] + 0.75, Z), 41.3 + 0.2 * i, 42.7, 22, align="CENTER")
for i, (text, a) in enumerate((("A person reports", 43.4), ("A change is proposed", 44.5), ("Tests", 45.0), ("A second look", 47.4), ("A person signs", 48.0))):
    label(text, (WORK[0] + STAGES[i], WORK[1] - 2.7, Z), a, 50.2, 28, align="CENTER", colour=WHITE if i in (0, 4) else GREY)
label("Back, with what was learned", (WORK[0] + 13.6, WORK[1] + 3.0, Z), 45.9, 48.7, 28, align="CENTER")

# ── lights and eye ────────────────────────────────────────────────────────────────────────────────────────────────────
lit_look = own_light("lit", "OBJECT")
lit_look.node_tree.nodes.clear()
_o, LIT_E = lit_look.node_tree.nodes.new("ShaderNodeOutputMaterial"), lit_look.node_tree.nodes.new("ShaderNodeEmission")
lit_look.node_tree.links.new(LIT_E.outputs[0], _o.inputs[0])
lamp_mesh = ball("lit", 72, 16)
lamp_mesh.materials.append(lit_look)
lamp = add("the lit dot", lamp_mesh)
glow = add("its light", bpy.data.lights.new("lit", "POINT"))


def area(name, size, spec):
    o = add(name, bpy.data.lights.new(name, "AREA"))
    o.data.shape, o.data.size, o.data.specular_factor = "DISK", size, spec
    return o


def aim(o, at, to):
    o.location, o.rotation_euler = at, (Vector(to) - Vector(at)).to_track_quat("-Z", "Y").to_euler()


sky, side = area("sky", 34, 0.25), area("window", 60, 1.0)
scene.world = bpy.data.worlds.new("dark")
scene.world.use_nodes = True
back = scene.world.node_tree.nodes["Background"]
back.inputs[0].default_value = (*linear(GROUND * 0.6), 1)
_w = scene.world.node_tree                               # what lights the scene, and what the eye sees behind it, are two things
seen_back, _ray, _mix = _w.nodes.new("ShaderNodeBackground"), _w.nodes.new("ShaderNodeLightPath"), _w.nodes.new("ShaderNodeMixShader")
seen_back.inputs[0].default_value = back.inputs[0].default_value
for _a, _b in ((_ray.outputs["Is Camera Ray"], _mix.inputs[0]), (back.outputs[0], _mix.inputs[1]), (seen_back.outputs[0], _mix.inputs[2]), (_mix.outputs[0], _w.nodes["World Output"].inputs[0])):
    _w.links.new(_a, _b)
eye = bpy.data.cameras.new("eye")
cam = add("eye", eye)
eye.lens, eye.sensor_width, eye.sensor_fit = LENS, SENSOR, "AUTO"
eye.clip_start, eye.clip_end = 0.5, 9000
eye.dof.use_dof = True
scene.camera = cam


def draw_lines(t):
    pen, half = Pen(), LINE / 2
    where = place(t)
    if where == "night":
        k = float(between(t, 0.6, 1.5))
        close = float(between(t, 8.45, 9.25))            # the ring becomes a band: what it always was
        colour = lerp(LIT, EVENT, float(between(t, 8.12, 8.26)) * (1 - float(between(t, 8.75, 9.3))))
        pen.ring((0, 0), lerp(RING - half, 1.40 / 2.7, close), lerp(RING + half, 3.05 / 2.7, close), colour, k, 0.03, "night")
    if where != "floor":
        pen.done()
        return
    # the hundred doors are full: a ring closes
    k, gone = out((t - LAST - 0.05) / 0.55), 1 - float(between(t, 30.7, 31.1))
    r = DOOR * 6.95
    pen.ring((0, 0), r - 0.09, r + 0.09, LIT, gone * (t > LAST), Z + 0.03, "floor", float(k))
    # the graph
    fade = 1 - float(between(t, 43.6, 44.4))
    for i, (a, b) in enumerate(((0, 1), (1, 2))):
        k = float(out((t - 41.0 - 0.25 * i) / 0.32))
        p, q = graph_at[a] + [0.95, 0], graph_at[b] - [0.95, 0]
        pen.path(np.linspace(p, lerp(p, q, k), 2), -0.05, 0.05, GREY, fade * (k > 0), Z + 0.03, "floor")
    # the line of work
    on, b = float(between(t, 43.2, 44.0)), bend(t)
    turning = float(between(t, 50.9, 51.9))
    line = np.linspace(-2.0, 38.0, 241)
    wide = lerp(0.045, LINE / 2 * SCALE, turning)
    pen.path(work_at(line, t), -wide, wide, lerp(GREY, LIT, turning), lerp(0.42, 1.0, turning) * on, Z + 0.02, "floor")
    away = 1 - float(between(t, 50.4, 51.0))
    for i, a in ((0, PERSON_1), (4, PERSON_2)):          # open until a person closes them
        part = 0.72 + 0.28 * float(out((t - a) / 0.6))
        done = float(between(t, a + 0.2, a + 0.6))
        pen.ring(work_at(STAGES[i], t), 1.45, 1.63, lerp(GREY, LIT, done), on * away, Z + 0.04, "floor", part, 90 + 180 * (i == 0) + 50)
    for i in (1, 3):
        reached = float(between(t, (45.0, 47.9)[i == 3], (45.2, 48.1)[i == 3]))
        pen.ring(work_at(STAGES[i], t), 0.95, 1.05, WHITE, on * away * lerp(0.4, 1.0, reached), Z + 0.04, "floor")
    x = token(t)
    for j, g in enumerate(GATES):
        passed = float(np.clip((x - g) * 4, 0, 1)) if t < FAIL + 0.1 or t > 46.9 else 0.0
        stopped = (j == 3) * float(between(t, FAIL, FAIL + 0.1) * (1 - between(t, 46.6, 46.9)))
        tall = 1.05 + 0.25 * stopped
        spot = work_at(g, t)
        pen.path(np.array([spot + [0, -tall], spot + [0, tall]]), -0.06 - 0.05 * stopped, 0.06 + 0.05 * stopped, WHITE, on * away * max(0.4, passed, stopped), Z + 0.05, "floor")
    # others open their rings, and calm down
    for i, o in enumerate(OTHERS):
        k = float(out((t - 53.3 - 0.09 * i) / 0.8))
        level = 0.8 * (k > 0) * (1 - float(between(t, 56.2, 57.2)))
        w = LINE / 2 * SCALE
        pen.ring(MIDDLE + np.array(o) * SCALE, max(0.0, k * RING * SCALE - w), k * RING * SCALE + w, WHITE, level, Z + 0.02, "floor")
    pen.done()


def at_time(sc, *_):
    t = (sc.frame_current_final - 1) / FPS
    where, f = place(t), flat(t)
    at, turn, away, blur, cx, cy = camera(t)
    cam.location, cam.rotation_euler = at, turn
    eye.shift_x, eye.shift_y = (W / 2 - cx) / LONG, (cy - H / 2) / LONG
    eye.dof.focus_distance = away
    eye.dof.aperture_fstop = 0.05 * LENS / SENSOR / (blur * away) if blur > 1e-4 else 1e5
    for name, things in SHOWN.items():
        for o in things:
            o.hide_render = name != where
    inside = t > 18.3 and at[1] < 66.5
    for o in in_the_way:
        o.hide_render = where != "board" or inside

    pos, size, col = np.zeros((TOTAL, 3), np.float32), np.zeros(TOTAL, np.float32), np.zeros((TOTAL, 3))
    level = np.zeros(TOTAL)
    busy = {"night": ("night", "leader"), "board": ("traffic",), "floor": ("floor", "fall", "door", "red", "graph", "token") + (("night",) if t > 50 else ())}[where]
    for kind in busy:
        p, l, s, c = {"night": night, "leader": the_leader, "traffic": traffic, "floor": floors, "fall": falling, "door": hundred, "red": reds, "graph": graph, "token": one_token}[kind](t)
        k = AT[kind]
        pos[k], level[k], size[k], col[k] = p, l, s, GREY if c is None else c
    x, y, z = seen_from(t, pos)
    big = np.nan_to_num(size * FOCAL / z)
    level *= room(t, x, y, big * (where == "board"))     # a ball near the lens is large, and its edge counts
    for kind in ("traffic", "fall", "red"):              # a ball that goes out gets smaller too: a dark one would be a speck in front of what is lit
        size[AT[kind]] *= np.sqrt(np.clip(level[AT[kind]] / 0.6, 0, 1))
    reds_out = level[AT["red"]] > 0.004                   # and a red one keeps its colour: it flies in front of other red ones
    level[AT["red"]] = np.where(reds_out, 1.0, 0.0)
    if where == "night":
        level[AT["night"].start + centre] = 0
    if where == "floor" and t > 50:
        level[AT["night"].start + centre] = 0
    pad = 60 + big + blur * LONG
    see = (level > 0.004) & np.nan_to_num((x > -pad) & (x < W + pad) & (y > -pad) & (y < H + pad), nan=0).astype(bool) & ~np.isnan(z)
    base = GROUND * (0.45 + 0.55 * f) if where != "board" else GROUND * 0.06      # there the ground is black
    rgba = np.c_[linear(base * (1 - level[:, None]) + col * level[:, None]), np.ones(TOTAL)].astype(np.float32)
    cloud.vertices.foreach_set("co", pos.ravel())
    for name, value in (("size", size), ("near", see & (big > 5)), ("far", see & (big <= 5))):
        cloud.attributes[name].data.foreach_set("value", value)
    cloud.attributes["col"].data.foreach_set("color", rgba.ravel())
    cloud.update()
    draw_lines(t)

    hit = float(between(t, 8.12, 8.26))
    colour = lerp(LIT, EVENT, hit)
    LIT_E.inputs["Color"].default_value = (*linear(colour), 1)
    k = float(between(t, 0.2, 0.9))
    if where == "night":
        lamp.location, lamp.scale, lamp.hide_render = NIGHT, [k * NODE * (1 + 0.18 * math.exp(-max(0, t - 8.15) / 0.2) * (t > 8.12))] * 3, False
        glow.location, glow.data.shadow_soft_size, glow.data.energy, glow.data.color = NIGHT + Vector((0, 0, 1.1)), 0.3, 26 * k * (1 + hit), linear(colour)
    elif where == "board":                               # the light sinks into the hole
        k = 1 - float(between(t, 9.6, 10.6))
        lamp.location, lamp.scale, lamp.hide_render = BOARD + Vector((*HOLE, -0.9 - 2.5 * (1 - k))), [1.34, 1.34, 0.5], t > 10.7
        glow.location, glow.data.energy, glow.data.color, glow.data.shadow_soft_size = BOARD + Vector((*HOLE, 1.5)), 14 * k, linear(EVENT), 0.5
    else:
        lamp.hide_render, glow.data.energy = True, 0

    sky.data.use_shadow = where != "floor"
    if where == "night":
        aim(sky, (-16, 24, 26), (1, 2, 0))
        sky.data.energy, sky.data.size, side.data.energy = 6000 * float(between(t, -1.2, 2.2)) * (1 - 0.6 * float(between(t, 5, 8))), 34, 0
        back.inputs[1].default_value = seen_back.inputs[1].default_value = 0.0
    elif where == "board":
        s = float(between(t, 9.4, 17))
        dim = 1 - float(between(t, 20.4, 20.95))
        aim(sky, BOARD + Vector((lerp(-40, 70, s), 60, 75)), BOARD + Vector((30, 25, 0)))
        aim(side, BOARD + Vector((90, -60, 50)), BOARD + Vector((30, 25, 0)))
        sky.data.size, sky.data.energy, side.data.energy, side.data.specular_factor = 60, 90000 * dim, 60000 * dim, 0.8
        back.inputs[1].default_value, seen_back.inputs[1].default_value = 0.9 * dim, 0.02      # behind the device it is as black as the table far away
    else:
        far_ = max(1.0, away / 45)
        spot = Vector((at[0], at[1], Z)) if at[2] > Z else Vector(at)
        aim(sky, spot + Vector((-20 * far_, 30 * far_, 45 * far_)), spot + Vector((0, 5, 0)))
        sky.data.size, sky.data.energy, side.data.energy = 60 * far_, 16000 * far_ ** 2 * (1 - f), 0
        back.inputs[1].default_value = seen_back.inputs[1].default_value = 0.42 * (1 - f)      # as dark as the ground is far away, so that no edge is seen
    if "flat" in ground_look.node_tree.nodes:
        ground_look.node_tree.nodes["flat"].outputs[0].default_value = f
    dot_look.node_tree.nodes["shade"].inputs["To Min"].default_value = lerp(0.28, 1.0, f)
    ground2.hide_render = where != "floor" or t < 23.4 and at[2] < Z
    screens[0]["on"].default_value = float(between(t, 35.5, 36.3)) * (t < 37.9)
    screens[1]["on"].default_value = (t >= 37.9) * (1 - float(between(t, 39.6, 40.3)))
    for s in screens:
        s["thing"].hide_render = where != "floor" or s["on"].default_value < 0.002
    for w in LABELS:
        k = float(min(between(t, w["in"], w["in"] + 0.3), 1 - between(t, w["out"] - 0.2, w["out"])))
        o = w["thing"]
        o.hide_render = k < 0.01 or where != "floor"
        if o.hide_render:
            continue
        if callable(w["text"]):
            o.data.body = w["text"](t)
        spot = np.array(w["at"](t) if callable(w["at"]) else w["at"], dtype=float) + np.array(FLOOR)
        _, _, z = seen_from(t, spot[None])
        o.location, o.rotation_euler = Vector(spot) + turn.to_matrix() @ Vector((0, 0, 0.3)), turn
        o.scale = [w["px"] / FOCAL * float(np.nan_to_num(z[0], nan=1.0))] * 3
        w["glow"].default_value = (*linear(lerp(GROUND * 0.6, w["colour"], k)), 1)


bpy.app.handlers.frame_change_pre.append(at_time)

r = scene.render
r.engine = "BLENDER_EEVEE"
r.resolution_x, r.resolution_y, r.resolution_percentage, r.fps = W, H, job.get("percent", 100), FPS
last = int(film["seconds"] * FPS)
scene.frame_start, scene.frame_end = 1, last
scene.view_settings.view_transform, scene.view_settings.look = "Standard", "None"
r.dither_intensity = 1.0
r.use_motion_blur, r.motion_blur_shutter = job.get("blur", True), 0.5
scene.eevee.taa_render_samples = job.get("samples", 32)
scene.eevee.use_raytracing = False
r.image_settings.file_format, r.image_settings.color_mode, r.image_settings.compression = "PNG", "RGB", 15

if job.get("save"):
    bpy.ops.wm.save_as_mainfile(filepath=job["save"], compress=True)
os.makedirs(job["out"], exist_ok=True)
for f in job.get("frames") or range(1, last + 1):
    path = os.path.join(job["out"], f"{f:04d}.png")
    if job.get("fresh") or not os.path.exists(path):
        scene.frame_set(f)
        r.filepath = path
        bpy.ops.render.render(write_still=True)
print("SCENE done")
