# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The sets of "Follow the Dot", drawn by Blender without a window: a network, a device, the floors of the detection, the
record, a screen, the evidence graph, the line of work, and the network again. film.py starts it.

    Blender -b --factory-startup -P film_journey.py -- JOB.json

Every dot of the film is one of the same dots: they change place, size and light. Everything is a function of the time.
There are three places: NIGHT (one step of the grid is one unit), BOARD (millimetres) and FLOOR (one dot is one unit).
The camera changes place twice, where both pictures look the same: a ring is a ring, and dark is dark.
How things move is in film_moves.py. What happens when, and where in the picture, is written down for the sound (`moments`).
"""
import json
import math
import os
import sys

import bpy
import numpy as np
from mathutils import Euler, Vector

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from film_moves import Glide, arrive, between, brake, drop_time, dropped, fall, give, latch, lerp, move, soft, travel, when  # noqa: E402

job = json.load(open(sys.argv[sys.argv.index("--") + 1], encoding="utf-8"))
film, form, dots, screens = job["film"], job["film"]["formats"][job["format"]], job["dots"], job["screens"]
FPS, STEP = film["fps"], dots["step"]
W, H = form["size"]
WIDE = W > H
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


def shrink(level, full):
    """A dot that goes out gets smaller. A dark one would say that something is wrong there."""
    return np.sqrt(np.clip(np.asarray(level) / full, 0, 1))


def flat(t):
    """1: the plain brand colours, without light and shade, for the last picture."""
    return float(between(t, 54.9, 56.9))


# ── the plan of the floor: where things lie ───────────────────────────────────────────────────────────────────────────
rng = np.random.default_rng(film["seed"])
FLOORS = (0.0, -9.0, -22.0)                              # three questions, one under the other
Z = FLOORS[2]                                            # from the hundred doors on, everything lies on this floor
DOOR = 1.35                                              # distance of two doors
doors = np.array([((k % 10) - 4.5, 4.5 - k // 10) for k in range(100)]) * DOOR
order = np.random.default_rng(5).permutation(100)        # a scanner does not try them in a row
rank = np.argsort(order)
FIRST, LAST = 24.5, 29.6                                 # the first door and the hundredth
door_time = FIRST + (LAST - FIRST) * (rank / 99) ** (1 / 2.7)      # one, another one, and then many
CONFIRMED = (LAST + 0.1, LAST + 0.34)                    # the ring around the doors closes
HOLD = 50                                                # from the fiftieth door on every further try is dropped, and at a hundred the scan is confirmed (ratelimit.rs, rules.rs)
HELD = rank >= HOLD - 1                                  # the first one has rank 0, and the device counts a door before it compares
AROUND, GROWS = DOOR * 6.95, 0.94                        # the ring around the doors. It grows with every try that it stops, and closes when the scan is confirmed
STRANGER = np.array([9.8, 10.2])                         # every try comes from this one place, beside the doors
FACING = math.atan2(STRANGER[1], STRANGER[0])
_late = rank - HOLD + 1                                  # those that are held stand in two rows, left and right of the way they came
_way = FACING + np.where(_late % 2, -1, 1) * math.radians(78) * (_late // 2 * 2 + 1) / (101 - HOLD)
outward = np.c_[np.cos(_way), np.sin(_way)]
home = np.where(HELD[:, None], outward * (AROUND + 0.55 + 0.72 * (_late // 2 % 2))[:, None], doors)      # where each try ends: at its door, or at the ring
GROUPS = ((8, "when"), (4, "who"), (2, "which rule"), (1, "how bad"), (2, "what was done"), (1, ""), (2, "which door"), (4, "whose"))      # events.rs, Event: 24 bytes
slot, group_of = [], []
for down, line_ in enumerate(((0,), (1, 2, 3), (4, 5, 6, 7))):       # in three lines, as a form: each begins with what the film names
    at = -2.6
    for g in line_:
        for _ in range(GROUPS[g][0]):
            slot.append((at, 2.6 * (1 - down)))
            group_of.append(g)
            at += 1.0
        at += 0.9
slot, group_of = np.array(slot), np.array(group_of)      # where the record lies: beside the middle of the floor
PIXEL = 0.05                                             # one pixel of a page on the floor
SAYS = {0: "when", 1: "who", 4: "done"}                  # the groups that the film names, and that a person finds again on the page
SHOT = [np.array([0.0, -24.0])] * 2                       # the middle of the two pages: the second opens where the first was
graph_at = np.array([[3.0, -24.0], [-1.0, -18.2], [7.4, -15.4]])         # threat, device, connection: as they lie on the page
WORK = np.array([20.0, -24.0])                          # the line of work begins here
STAGES = (0.0, 9.0, 18.0, 27.0, 36.0)
LENGTH = 40.0                                            # of the whole line, from two before the first to two after the last
ROUND = LENGTH / (2 * math.pi)                           # the ring that the line becomes
MIDDLE = np.array([WORK[0] + 18.0, WORK[1] + ROUND])     # its middle: the lit dot of the last picture
SCALE = ROUND / RING                                     # one step of the last grid
GATES = 18.0 + (np.arange(7) - 3) * 0.75                 # a bar for each gate that tools/ci/gates.sh knows. How many run depends on the change, so no word gives a number


def on_screen_at(shot, rect):
    """Where a place of a screenshot lies on the floor. rect: x, y, width, height in pixels of the picture."""
    s = screens[shot]
    k = PIXEL
    return SHOT[shot] + np.array([(rect[0] + rect[2] / 2 - s["size"][0] / 2) * k, (s["size"][1] / 2 - rect[1] - rect[3] / 2) * k]), rect[2] * k, rect[3] * k


# ── the line of work, and how it bends ────────────────────────────────────────────────────────────────────────────────
def bend(t):
    return float(travel(t, 50.2, WHOLE))


def work_at(u, t):
    """A place on the line, u units from its first stage. The line bends until its ends meet."""
    s = np.asarray(u, dtype=float) - 18.0
    k = max(1e-6, bend(t)) / ROUND
    return np.stack([MIDDLE[0] + np.sin(k * s) / k, WORK[1] + (1 - np.cos(k * s)) / k], -1)


THREAT = graph_at[0][0] - WORK[0]                        # where the threat stands in the graph, on the same line
FAIL, WHOLE = 45.15, 51.8                                # a test fails; the ends of the line meet
REPORT, AGAIN, SIGNED = (43.55, 43.85), (46.65, 46.95), (48.95, 49.25)      # rings close: a person reports, reports once more, and signs
LEAVES = 42.2                                            # the threat goes on its way
FIRST_RUN = Glide([43.95, 44.5, 44.85, FAIL], [0.0, 8.6, 14.5, 17.5], 0.55, exact=[43.95], through=[FAIL])          # it runs against the bar in the middle
SECOND_RUN = Glide([47.05, 47.65, 48.1, 48.5, 48.9], [-1.9, 9.6, 19.0, 27.4, 34.1], 0.6, exact=[47.05, 48.9])       # one even walk through all the gates


def token(t):
    """How far the change is. It begins when a person asks for it, fails one test, goes back to a person, and waits for one again at the end."""
    if t < 43.95:
        return 0.0
    if t < FAIL:
        return float(FIRST_RUN(t)[0])
    if t < 47.05:
        return lerp(17.5 - 0.6 * float(give(t, FAIL, 0.07)), -1.9, float(travel(t, 45.5, 46.6)))
    if t < 49.35:
        return float(SECOND_RUN(t)[0])
    return lerp(34.1, 36.0, float(travel(t, 49.35, 49.9)))


# ── the device: measured in the maker's datasheet, drawn by us ────────────────────────────────────────────────────────
HOLE = np.array([51.5, 36.5])
JACK = np.array([46.0, 47.0, -2.8])                      # the middle of its back wall, at the board
WIRE = np.array([(46.0, 110.0, 5.0), (46.0, 74.0, 4.2), (46.0, 64.0, 3.95), (46.0, 54.0, 3.9), (46.2, 47.0, 2.6), (46.4, 39.0, 0.5), (48.5, 34.0, 0.4),
                 (48.7, 30.4, 0.7), (48.7, 28.2, 1.9), (48.6, 24.6, 1.9), (47.4, 21.4, 1.9), (45.0, 19.4, 1.9), (42.6, 18.4, 1.95), (41.0, 17.9, 1.95), (32.0, 17.0, 1.95)])      # along the contacts, over the input chip, and to the edge of the processor
_seg = np.r_[0, np.cumsum(np.linalg.norm(np.diff(WIRE, axis=0), axis=1))]
ROUNDED = Glide(_seg, WIRE, 5.4, rate=8, through=[_seg[-1]])      # the same way, without corners: here the time is millimetres


def wire(s):
    """A place on the way from the cable to the processor, s millimetres after its beginning."""
    return ROUNDED(s)


# ── the dots ──────────────────────────────────────────────────────────────────────────────────────────────────────────
N = 80
gx, gy = np.meshgrid(np.arange(-N, N + 1), np.arange(-N, N + 1))
P = np.stack([gx.ravel(), gy.ravel()], 1).astype(float)
far, hops = np.hypot(P[:, 0], P[:, 1]), np.abs(P).sum(1)
chance = rng.random(len(P))
centre = int(np.argmin(far))
CORNER = (np.abs(P) == 1).all(1)
x0, y0, x1, y1 = form["rest"]["field"]
u, v = form["rest"]["lit"]
AT_REST = ((P[:, 0] * STEP + u >= x0) & (P[:, 0] * STEP + u <= x1) & (-P[:, 1] * STEP + v >= y0) & (-P[:, 1] * STEP + v <= y1)).astype(float)
OTHERS = [tuple(o) for o in form["others"]]
LAT = 13
fx, fy = np.meshgrid(np.arange(-LAT, LAT + 1), np.arange(-LAT, LAT + 1))
F = np.stack([fx.ravel(), fy.ravel()], 1).astype(float)
TRAFFIC, FALL = 90, 130
CONTACT = 46 - 4.45 + 1.27 * np.arange(8)                # the eight wires of a network cable, and the contacts that they touch
LANES = np.array([0, 1, 2, 5, 6, 7])                     # the red one has the middle for itself
red_t = np.arange(TRAFFIC) == 0                          # one red one: the event, which we follow
lane = np.arange(TRAFFIC) % len(LANES)
start_s = (np.arange(TRAFFIC) // len(LANES) + rng.uniform(-0.3, 0.3, TRAFFIC)) * len(LANES) / TRAFFIC      # one behind the other: nobody runs into anybody
pace = 0.085 * np.array([1.0, 0.86, 1.16, 0.92, 1.1, 0.8])[lane]      # and each wire has its own speed
EVENT_WAY = Glide([16.5, 17.4, 18.4, 19.0, 19.6, 20.2, 20.7, 21.1], [33, 38, 49, 58, 68.5, 81, 90.5, 97], 1.0, exact=[16.5])      # a little faster all the time
BACK = np.r_[[(*HOLE, 0.6), (49.2, 36.4, 0.8), (47.2, 37.4, 0.7)], WIRE[4:1:-1], wire(np.array([33.0]))]      # from the ring along the copper, and out through the port
_long = np.r_[0, np.cumsum(np.linalg.norm(np.diff(BACK, axis=0), axis=1))]
OUT_AGAIN = Glide(_long, BACK, 3.0, rate=8, exact=[0, _long[-1]])
RUNS_BACK = Glide([14.35, 14.95, 15.5, 16.5], [0, 9, 30, _long[-1]], 0.5, exact=[14.35, 16.5])


def event_at(t):
    """The event on the board. Its light leaves the ring and runs back to the door it came through. There we see it come in, slowly."""
    return OUT_AGAIN(RUNS_BACK(t)[0]) if t < 16.5 else wire(EVENT_WAY(t)[0])


fall_xy = np.r_[rng.uniform(-11, 11, (FALL, 2))]
fall_xy = np.where(np.abs(fall_xy).max(1, keepdims=True) < 7.4, fall_xy * 1.0 + np.sign(fall_xy) * 6.6 * (np.abs(fall_xy) == np.abs(fall_xy).max(1, keepdims=True)), fall_xy)
fall_at = 20.4 + 11.6 * (np.arange(FALL) + rng.random(FALL)) / FALL
quick = np.random.default_rng(9).uniform(0.85, 1.2, FALL)      # and nothing falls exactly as fast as the others
LEAD = np.array([0.0, 0.0])
hx, hy = np.meshgrid(np.arange(-16, 104, 2.6), np.arange(-62, 26, 2.6))
FIELD = np.stack([hx.ravel(), hy.ravel()], 1)            # the same dots, where the graph and the work are
KINDS = {"night": len(P), "traffic": TRAFFIC, "floor": 2 * len(F), "fall": FALL, "door": 100, "red": 100, "stranger": 1, "late": 1, "graph": 3, "evidence": 1, "token": 1, "leader": 1, "field": len(FIELD)}
edge = np.r_[0, np.cumsum(list(KINDS.values()))]
AT = {k: slice(edge[i], edge[i + 1]) for i, k in enumerate(KINDS)}
TOTAL = int(edge[-1])


HIT, LEADER = 8.15, 0.34
TOUCH = LEADER + NODE                                    # at the hit their edges meet, and not their middles


def recoil(t):
    """The dot is hit from the right, gives way and comes back."""
    return -0.2 * float(give(t, HIT, 0.07)) * (t < 9.39)


def inside(t):
    """0 until the hit, 1 when the red point is in the dot."""
    return float(np.clip((t - HIT) / 0.1, 0, 1))


def leader(t):
    """The red point that comes along a row of dots, faster and faster. After the hit it goes into the dot."""
    return lerp(lerp(13.0, TOUCH, float(np.clip((t - 4.9) / (HIT - 4.9), 0, 1)) ** 1.6), recoil(t), inside(t))


OTHERS_AT = 54.8                                         # the first of the others opens its ring


def night(t):
    """The grid, at the beginning and at the end: strength, size and where."""
    rest = dots["strength"]
    if t < 20:
        on = soft((t - (0.05 + 1.6 * chance + 0.03 * far)) / 0.9)
        on = np.maximum(on, 0.7 * (chance > 0.8) * (far < 16) * (1 - float(between(t, 0.4, 1.6))))      # a few are awake from the first picture
        near = np.exp(-((P[:, 0] - leader(t)) ** 2 + P[:, 1] ** 2) / 6.0) * float(between(t, 4.8, 5.2) * (1 - between(t, HIT, HIT + 0.45)))
        dark = 0.45 * float(between(t, 5, 8.2)) * (1 - np.exp(-far / 9))
        level = on * (rest * 1.4 * (1 - dark) + 0.25 * near) * (1 - (far < 1.2) * float(between(t, 8.45, 8.85)))
        k = float(between(t, 8.75, 9.3))                 # the ring and its four neighbours are left when the place changes: on the board they are gold rings at the same places
        level = level * (1 - k * ~CORNER) + 0.5 * k * CORNER
        return np.c_[P, np.zeros(len(P))] + np.array(NIGHT), level, np.where(CORNER, lerp(DOT * shrink(level, 0.28), 0.5 / 2.7, k), DOT * shrink(level, 0.28)), None
    k = float(between(t, 50.9, 52.4))
    wake = soft((t - 51.0 - 0.012 * hops) / 0.5)
    keep = 1 - (1 - AT_REST) * soft((t - 54.5 - 0.018 * np.abs(P[:, 1])) / 0.5)
    level = k * wake * rest * lerp(1.3, 1.0, flat(t)) * keep
    for i, o in enumerate(OTHERS):                       # the aim: others know it too, and stay awake
        me = (P[:, 0] == o[0]) & (P[:, 1] == o[1])
        level = np.where(me, level + (1 - level) * 0.75 * float(between(t, OTHERS_AT + 0.09 * i, OTHERS_AT + 0.3 + 0.09 * i)), level)
    return np.c_[MIDDLE + P * SCALE, np.full(len(P), Z)] + np.array(FLOOR), level, DOT * SCALE * shrink(level, 0.28), None


def traffic(t):
    """What comes in through the network port: ordinary, and one that is not. That one the camera follows, so it stays apart."""
    s = (start_s * 1.0 + (t - 9) * pace) % 1.0 * (_seg[-1] + 6)
    s[0] = EVENT_WAY(t)[0]
    p = wire(s)
    p[:, 0] += (CONTACT[LANES[lane]] - 46.0) * (~red_t) * np.interp(s, [0, 60, 68, 200], [1.0, 1.0, 0.42, 0.42])      # along its wire, over its contact, and closer together on the copper
    p[:, 2] -= (~red_t) * np.interp(s, [0, 34, 40, 58, 64, 200], [0.9, 0.9, 0.75, 0.75, 0.3, 0.3])
    level = np.where(red_t, 1, soft((s - 12.5) / 1.5)) * soft((_seg[-1] + 1 - s) / 3) * np.where(red_t, 1, float(between(t, 13.8, 15.6)) * (1 - float(between(t, 20.3, 20.7))))      # the red one is the last light
    p[0] = event_at(t)
    level[0] = float(between(t, 14.35, 14.6)) if t < 17 else level[0]
    return p + np.array(BOARD), level, np.where(red_t, 0.50, 0.19), np.where(red_t[:, None], EVENT, WHITE)


FIRST_DOWN = (21.0, 4.0), (24.5, -22.0)                  # the first red one falls beside the camera, faster and faster: time and height


PASSES = {z: when(lambda x: fall(x, *FIRST_DOWN), z, 21.0, 24.5) for z in FLOORS[:2]}


haste = np.random.default_rng(10).uniform(0.9, 1.15, 100)


def comes_by(z):
    """When one of the stranger's packets passes a floor beside our eye: only the first one does. We see the others from above, on their way to the doors."""
    return np.where(rank == 0, PASSES.get(z, 0.0), np.inf)


def floors(t):
    """The first two floors. A dot lights up when something falls through beside it."""
    pos, level = [], []
    for k in (0, 1):
        z = FLOORS[k]
        lit = np.zeros(len(F))
        for (x, y), a in zip(np.r_[fall_xy, doors], np.r_[fall_at + drop_time(9.0 - z) / quick, comes_by(z)]):
            through = t - a
            if 0 <= through < 0.7:
                lit = np.maximum(lit, np.exp(-((F[:, 0] - x) ** 2 + (F[:, 1] - y) ** 2) / 0.9) * (1 - through / 0.7))
        gone = 1 - float(between(t, 23.6 + 0.3 * k, 24.2 + 0.35 * k))
        level.append((0.32 + 0.68 * lit) * gone * soft((LAT + 1.5 - np.hypot(F[:, 0], F[:, 1])) / 5))
        pos.append(np.c_[F, np.full(len(F), z)])
    level = np.concatenate(level) * float(between(t, 21, 21.5))
    return np.concatenate(pos) + np.array(FLOOR), level, 0.17 * shrink(level, 0.32), None


def falling(t):
    """Ordinary traffic: it passes every floor, before, during and after."""
    z = 9.0 - dropped((t - fall_at) * quick)
    level = soft((9.0 - z) / 3) * soft((z - (Z - 14)) / 8) * float(between(t, 21.0, 21.5)) * (1 - float(between(t, 30.9, 31.5)))
    pos = np.c_[fall_xy, z] + np.array(FLOOR)
    return pos, level * 0.9, np.full(FALL, 0.17), np.tile(WHITE, (FALL, 1))


TO_PAGE, UNDERLINED = (34.5, 35.8), (35.85, 36.15)       # the record goes to the page, and becomes a line under the words


def on_page(g):
    """Under which words of the page the dots of a group come to lie: the two ends of the line."""
    (x, y), wide, high = on_screen_at(0, screens[0][SAYS[g]])
    return np.array([x - wide / 2, y - high * 0.62]), np.array([x + wide / 2, y - high * 0.62])


def row_place(t):
    """How far the record is on its way to the page."""
    return float(travel(t, *TO_PAGE))


WHITE_AT, WHITE_STEP = 32.7, 0.17                         # the first group of the record turns white, and then one after another
GOES = 31.55                                             # the red ones leave their places and become the record
landed = slot * 1.0
if screens:
    for g in SAYS:
        a, b = on_page(g)
        n = int((group_of == g).sum())
        landed[group_of == g] = a + (b - a) * (np.arange(n) / (n - 1))[:, None]


LIGHTS = 0.1                                             # a door that is tried lights up, and the packet stays until it does


def to_record(t):
    """Where each of the hundred is on its way into the record. 24 make it, and the others go into them."""
    mine = rank % 24
    go = move((t - GOES - 0.45 * mine / 23) / 1.15)
    k = row_place(t)
    named = np.isin(group_of[mine], list(SAYS))[:, None]
    row = np.where(named, lerp(slot, landed, k)[mine], slot[mine])
    pos = lerp(home, row, go[:, None])
    pos[:, 1] += np.sin(np.pi * go) * (rank // 24 - 1.5) * 0.7
    return pos, go, k, named[:, 0]


def hundred(t):
    """The doors, then the record."""
    pos, go, k, named = to_record(t)
    hit = np.maximum(t - door_time, -1)
    on = soft(hit / LIGHTS) * ~HELD                      # nobody gets to a door any more when the ring holds
    level = 0.26 * float(between(t, 23.4, 24.2)) + on * 0.74
    size = 0.17 + on * (0.16 - 0.06 * float(between(t, *CONFIRMED)) + 0.16 * np.exp(-np.maximum(hit, 0) / 0.25))      # these tries are over
    keep = np.where(rank < 24, 1.0, 1 - soft((go - 0.72) / 0.28)) * np.where(HELD, 1 - float(between(t, 31.3, 31.7)), 1)
    white = soft((t - WHITE_AT - WHITE_STEP * group_of[rank % 24]) / 0.3)
    colour = lerp(EVENT, lerp(GREY, WHITE, np.where(named, 1.0, 0.35)[:, None]), white[:, None])
    big = np.where(named, lerp(1.0, 0.4, k), 1 - soft(k / 0.35)) * (1 - float(between(t, *UNDERLINED)))      # on the page they become the line under the words
    pos = np.where(HELD[:, None], doors, pos)
    return np.c_[pos, np.full(100, Z + 0.05 + 2.4 * k * (1 - k))] + np.array(FLOOR), level * (keep > 0) * (big > 0), size * np.sqrt(keep) * big, np.where(on[:, None] > 0, colour, GREY)


def tried(t):
    """How many doors the stranger has tried, as a number that grows without steps."""
    return 1 + 99 * float(np.clip((t - FIRST) / (LAST - FIRST), 0, 1)) ** 2.7


def reds(t):
    """The stranger's packets, each on its way to a door. From the fiftieth on they get no further than the ring. They still count."""
    way = np.clip(1 - (door_time - t) * haste / 0.55, 0, 1)
    from_ = np.array([*STRANGER, Z + 2.4])
    pos = lerp(from_, np.c_[home, np.where(HELD, Z + 0.3, Z)], way[:, None] ** 1.2)
    if t < door_time[order[0]]:                          # the first one came down through the floors, and we came with it
        pos[order[0]] = [*doors[order[0]], fall(t, *FIRST_DOWN)]
    level = np.where(rank == 0, soft((10.0 - pos[:, 2]) / 3), soft(way / 0.1)) * (t < door_time + LIGHTS)
    to, go, _, _ = to_record(t)
    rests = np.where(go[:, None] > 0, to, home - outward * (0.2 * give(t, door_time, 0.06))[:, None])
    pos = np.where((HELD & (way >= 1))[:, None], np.c_[rests, np.full(100, Z + 0.3)], pos)
    level = np.where(HELD, soft(way / 0.1) * (go < 1), level)
    size = np.where(rank == 0, lerp(0.55, 0.36, float(between(t, 23.4, 24.4))), np.where(HELD, lerp(0.24, 0.31, way) * np.sqrt(1 - soft((go - 0.72) / 0.28)), 0.24))
    return pos + np.array(FLOOR), level, size, np.tile(EVENT, (100, 1))


def the_stranger(t):
    """Where all the tries come from. It stands outside, and goes out when its hundred tries become one record."""
    k, gone = float(arrive(t, 24.5, 0.8)), float(between(t, 31.2, 31.7))
    at = STRANGER + (1 - k) * 5.0
    return np.array([[*at, Z + 2.4]]) + np.array(FLOOR), np.array([float(between(t, 24.5, 24.7)) * (gone < 1)]), np.array([0.46 * math.sqrt(1 - gone)]), EVENT[None]


COMES, HOLDS = 51.9, 53.7                                # at the end a red one comes again, along the same row, and this time the ring holds: it is our aim


def late(t):
    """How far the one at the end is from the middle, in steps of the grid."""
    stop = RING + LINE / 2 + NODE
    if t < HOLDS:
        return lerp(3.4, stop, float(np.clip((t - COMES) / (HOLDS - COMES), 0, 1)) ** 1.3)
    return stop - 0.02 * float(give(t, HOLDS, 0.06)) - 0.012 * float(between(t, HOLDS + 0.2, HOLDS + 0.5)) + 2.2 * float(travel(t, HOLDS + 0.95, 56.3))      # it presses, and then it turns back


def the_late_one(t):
    gone = float(between(t, 55.0, 55.9))
    return np.array([[MIDDLE[0] + late(t) * SCALE, MIDDLE[1], Z + 0.1]]) + np.array(FLOOR), np.array([float(between(t, COMES, COMES + 0.2)) * (gone < 1)]), np.array([NODE * SCALE * math.sqrt(1 - gone)]), EVENT[None]


def field(t):
    """The network under everything: faint, so that one sees the ground, the depth and how far one has come."""
    look = Vector(paths["floor"](t)[:3])
    away = np.hypot(FIELD[:, 0] - look[0], FIELD[:, 1] - look[1])
    level = 0.17 * float(between(t, 40.0, 41.0) * (1 - between(t, 50.5, 51.2))) * soft((44 - away) / 26)
    return np.c_[FIELD, np.full(len(FIELD), Z)] + np.array(FLOOR), level, 0.10 * shrink(level, 0.17), None


HIGH = 1.8                                               # the gates of the work stand on the ground, and the dot goes through their middle


def height(t):
    """How high above the ground the line of work runs. At the end it lies down."""
    return HIGH * float(between(t, LEAVES, 43.4) * (1 - travel(t, 50.0, 51.0)))


def graph(t):
    """Three things leave the screen and are dots again."""
    k = move((t - 39.2 - 0.12 * np.arange(3)) / 1.15)
    tiles = [on_screen_at(1, r) for r in screens[1]["nodes"]]      # beside its tile on the page, so that no word is covered
    start = np.array([at + ((-w / 2 - 0.75, 0) if i == 0 else (0, h / 2 + 0.75)) for i, (at, w, h) in enumerate(tiles)])
    pos = lerp(start, graph_at, k[:, None])
    z = Z + 0.1 + 3.0 * np.sin(np.pi * k) + 0.6 * float(between(t, 41.4, 42.3))      # clear of the ground, before one looks at them from the side
    fade = 1 - float(between(t, 42.6, 43.2))
    level = soft((t - 38.4 - 0.12 * np.arange(3)) / 0.2) * fade      # first they mark the three things on the page
    level[0] *= t < LEAVES                           # the threat itself is what goes on: along its own relations, and out to the work
    return np.c_[pos, z] + np.array(FLOOR), level, np.full(3, 0.62), np.array([WHITE, WHITE, WHITE])


def evidence(t):
    """The threat, as it is on record. It goes to a person and stays there."""
    p = work_at(lerp(THREAT, -1.9, float(travel(t, LEAVES, 43.55))), t)
    gone = float(between(t, 44.1, 44.8))
    return np.array([[p[0], p[1], Z + 0.1 + height(t)]]) + np.array(FLOOR), np.array([float(t >= LEAVES) * (gone < 1)]), np.array([lerp(0.62, 0.5, float(between(t, 42.4, 43.4))) * math.sqrt(1 - gone)]), WHITE[None]


def one_token(t):
    """The change that a person has asked for. At the end it goes to the middle of the ring, and is the lit dot."""
    p = work_at(token(t), t)
    level, size = float(t >= REPORT[1]), 0.5 * float(arrive(t, REPORT[1], 0.3))
    dull = float(between(t, FAIL, FAIL + 0.12) * (1 - between(t, AGAIN[1], AGAIN[1] + 0.3)))
    k = float(travel(t, 50.4, WHOLE))
    p = lerp(p, MIDDLE, k)
    return np.array([[p[0], p[1], Z + 0.1 + height(t)]]) + np.array(FLOOR), np.array([level * (1 - 0.5 * dull)]), np.array([lerp(size, NODE * SCALE, k)]), lerp(WHITE, LIT, float(between(t, SIGNED[1], SIGNED[1] + 0.35)))[None]


def the_leader(t):
    x = leader(t)
    return np.array([[x, 0, 0.0]]) + np.array(NIGHT), np.array([float(between(t, 4.8, 5.1)) * (inside(t) < 1)]), np.array([lerp(LEADER, 0.8 * NODE, inside(t))]), EVENT[None]


# ── the camera ────────────────────────────────────────────────────────────────────────────────────────────────────────
PLACES = {"night": NIGHT, "board": BOARD, "floor": FLOOR}
RESTING = [MIDDLE[0], MIDDLE[1], Z, 0.0, 0.0, math.log(FOCAL / (STEP * UNIT) * SCALE), 0.0, u * UNIT, v * UNIT]


def row_of(key):
    if key.get("rest"):
        return RESTING
    x0, y0, x1, y1 = form["stages"][key.get("stage", "beside")]
    bw, bh = key.get("box", (0, 0))
    away = key.get("away") or FOCAL * max(bw / (x1 - x0), bh / (y1 - y0))
    return [*key["look"], key["lean"], key["turn"], math.log(away), key.get("blur", 0.0), (x0 + x1) / 2, (y0 + y1) / 2]


keys = {}
for one in film["camera"]:
    one = {**one, **form.get("camera", {}).get(str(one["t"]), {})}
    keys.setdefault(one["place"], []).append(one)
HEAVY, CUTS = {"night": 1.7, "board": 0.9, "floor": 1.4}, {"night": [9.4], "board": [9.4], "floor": []}
paths = {k: Glide([q["t"] for q in v], [row_of(q) for q in v], HEAVY[k], exact=CUTS[k], through=[] if k == "night" else [21.0], still=next((q["t"] for q in v if q.get("rest")), None)) for k, v in keys.items()}


def place(t):
    return "night" if t < RING_CUT else "board" if t < DARK_CUT else "floor"


def camera(t):
    """Where the camera is, its direction, its distance, how soft what is not in focus gets, and where in the picture it aims."""
    name = place(t)
    r = [float(x) for x in paths[name](t)]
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


def room(t, x, y, big, far=5.0, without=()):
    """0 where words stand: dots go dark there, so that words always stand on the plain ground. far: how wide the edge is, in clear spaces."""
    result = np.ones(len(x))

    def keep_off(box, k, pad, fade):
        ax, ay, bx, by = box
        d = np.nan_to_num(np.maximum(np.maximum(ax - x, x - bx), np.maximum(ay - y, y - by)) - big, nan=9999)
        return 1 - k * (1 - soft((d - pad) / fade))
    for w in job["boxes"]:
        stays, small = w["out"] >= film["seconds"], w["id"] in MARKS
        if w["id"] in without:
            continue
        pad = 8 if small else dots["clear"] * UNIT if stays else form["clear"]
        k = float(min(between(t, w["in"] - 0.45, w["in"] - 0.05), 1 - between(t, w["out"], w["out"] + 0.45)))
        if k > 0:
            result *= keep_off(w["box"], k, pad, 40 if small else pad if stays else far * pad)
    for w in LABELS:
        if w["now"] > 0 and not without:
            result *= keep_off(w["box"], w["now"], 6, 30)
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
    value.name, body.name = "flat", "body"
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
        inner, outer = (np.broadcast_to(q, len(p))[:, None] for q in (inner, outer))
        self.band(p + side * inner, p + side * outer, colour, level, z, where)

    def band(self, a, b, colour, level, z, where):
        """A strip between two lines of points."""
        k = len(a) - 1
        if level <= 0.004:
            b = a
        i = np.arange(self.n, self.n + k) * 4
        for j, q in ((0, a[:-1]), (1, b[:-1]), (2, b[1:]), (3, a[1:])):
            self.co[i + j] = (np.c_[q, np.full(k, z)] if q.shape[1] == 2 else q) + np.array(PLACES[where])
            self.col[i + j] = [*linear(lerp(GROUND * 0.6 if where == "board" else GROUND, colour, level)), 1]
        self.n += k

    def ring(self, middle, r0, r1, colour, level, z, where, part=1.0, begin=90.0):
        """A ring from r0 to r1. `part` below 1 leaves it open."""
        a = math.radians(begin) - np.linspace(0, 2 * math.pi, 161)
        way, open_ = np.c_[np.cos(a), np.sin(a)], np.clip(part * 161 - np.arange(161), 0, 1)[:, None]      # its corners stay, and get their width one after another
        self.band(np.asarray(middle) + way * r0, np.asarray(middle) + way * (r0 + (r1 - r0) * open_), colour, level, z, where)

    def gate(self, u, t, r0, r1, colour, level, part=1.0, begin=90.0):
        """A ring that stands across the line of work, so that the dot goes through it. At the end it lies down with the line."""
        a = math.radians(begin) - np.linspace(0, 2 * math.pi, 161)
        open_ = np.clip(part * 161 - np.arange(161), 0, 1)
        lies = math.pi / 2 * float(travel(t, 50.0, 51.0))
        x, y = work_at(u, t)
        px, py, far = seen_from(t, np.array([[x, y, Z + height(t)]]) + np.array(FLOOR))
        level *= float(room(t, px, py, r1 * FOCAL / np.maximum(far, 0.1), 0.8, MARKS)[0])      # no gate stands behind a headline
        up = np.array([math.cos(lies + math.pi / 2), 0.0, math.sin(lies + math.pi / 2)])
        at = lambda r: np.array([x, y, Z + 0.04 + height(t)]) + np.outer(np.cos(a) * r, [0, -1.0, 0]) + np.outer(np.sin(a) * r, up)
        self.band(at(r0 * np.ones(161)), at(r0 + (r1 - r0) * open_), colour, level, 0, "floor")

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


cooling = solid("gold that was red", LIT, 0.26, 1.0)       # the ring of the dot, and the ring on the board: the same thing
_n, _link = cooling.node_tree.nodes, cooling.node_tree.links.new
_hot, _mix = _n.new("ShaderNodeEmission"), _n.new("ShaderNodeMixShader")
_hot.inputs[0].default_value = (*linear(EVENT), 1)
_link(_n["Principled BSDF"].outputs[0], _mix.inputs[1])
_link(_hot.outputs[0], _mix.inputs[2])
_link(_mix.outputs[0], _n["Material Output"].inputs[0])
HOT = _mix.inputs[0]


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


def rings_of_gold(name, spots, z, material, where="board", high=0.045):
    vs, fs = [], []
    for x, y, r0, r1 in spots:
        n, i = 72, len(vs)
        a = np.linspace(0, 2 * math.pi, n, endpoint=False)
        for r, dz in ((r0, 0.0), (r0 + 0.9 * high, high), (r1 - 0.9 * high, high), (r1, 0.0)):
            vs += [(x + r * c, y + r * s, z + dz) for c, s in zip(np.cos(a), np.sin(a))]
        fs += [(i + k * n + j, i + (k + 1) * n + j, i + (k + 1) * n + (j + 1) % n, i + k * n + (j + 1) % n) for k in range(3) for j in range(n)]
    m = bpy.data.meshes.new(name)
    m.from_pydata(vs, [], fs)
    m.shade_smooth()
    m.materials.append(material)
    return add(name, m, where)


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
rings_of_gold("gold rings", [(x, y, 1.40, 3.05) for x, y in HOLES[:3]] + [(x, y, 0.22, 0.5) for x, y in vias], 0.0, gold)
rings_of_gold("the ring", [(*HOLE, 1.40, 3.05)], 0.0, cooling)
before = rings_of_gold("the ring, before the place changes", [(0, 0, 1.40 / 2.7, 3.05 / 2.7)], 0.03, cooling, "night", 0.045 / 2.7)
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


veil, _n, _link = nodes_of("back wall of the port")       # it lets the eye through when the camera comes: a film may do that, a port does not
_n["Principled BSDF"].inputs["Base Color"].default_value, _n["Principled BSDF"].inputs["Roughness"].default_value = (*linear(np.array([0.02, 0.025, 0.03])), 1), 0.8
_mix, _clear = _n.new("ShaderNodeMixShader"), _n.new("ShaderNodeBsdfTransparent")
_link(_n["Principled BSDF"].outputs[0], _mix.inputs[1])
_link(_clear.outputs[0], _mix.inputs[2])
_link(_mix.outputs[0], _n["Material Output"].inputs[0])
OPEN = _mix.inputs[0]


def port(x):
    """A network port: a metal shell, open to the outside, dark inside."""
    w, d, h, t, y = 15.9, 21.0, 13.4, 0.35, 57.5
    parts = [block("shell", x - w / 2 + t / 2, y, UNDER, t, d, h, steel, 0.08), block("shell", x + w / 2 - t / 2, y, UNDER, t, d, h, steel, 0.08), block("shell", x, y, UNDER + h - t, w, d, t, steel, 0.08),
             block("back", x, y - d / 2 + 0.5, UNDER, w - 0.8, 1.0, h - 0.5, black if x < 40 else veil, 0),
             block("floor of the port", x, y, UNDER, w - 0.8, d - 0.6, 1.5, black, 0),
             block("side", x - 6.7, y, UNDER + 1.5, 1.7, d - 0.6, h - 2.0, black, 0), block("side", x + 6.7, y, UNDER + 1.5, 1.7, d - 0.6, h - 2.0, black, 0), block("lid", x - 5.3, y, UNDER + 8.6, 4.4, d - 0.6, 4.3, black, 0), block("lid", x + 5.3, y, UNDER + 8.6, 4.4, d - 0.6, 4.3, black, 0), block("lid", x, y, UNDER + 11.2, 6.4, d - 0.6, 1.7, black, 0)]      # with the notch for the latch of the plug
    return parts


wall = port(46.0)[3]
for k in range(8):
    block("contact", 46 - 4.45 + k * 1.27, 57.5, UNDER + 5.4, 0.5, 9.0, 0.35, gold, 0)
for x in CONTACT:                                        # the wires of the cable come in from outside, one for each contact
    block("wire", x, 88.0, UNDER + 5.45, 0.24, 62.0, 0.24, steel, 0)
block("flat cable", 46.0, 143.0, UNDER + 4.6, 11.6, 90.0, 2.0, chip, 0.9)
port(29.0)
block("power port", 9.5, 64.2, UNDER, 9.0, 7.4, 3.2, steel, 0.9)

# ── the screens ───────────────────────────────────────────────────────────────────────────────────────────────────────
if screens:                                              # one sheet: the second page comes up where the first one is
    m, n, link = nodes_of("screen")
    n.clear()
    o, e, mix, turn_, base, much, which = (n.new(k) for k in ("ShaderNodeOutputMaterial", "ShaderNodeEmission", "ShaderNodeMixRGB", "ShaderNodeMixRGB", "ShaderNodeRGB", "ShaderNodeValue", "ShaderNodeValue"))
    for i, one in enumerate((screens[0], screens[-1])):
        pic = n.new("ShaderNodeTexImage")
        pic.image, pic.extension = bpy.data.images.load(one["file"]), "EXTEND"
        link(pic.outputs[0], turn_.inputs[1 + i])
    base.outputs[0].default_value = (*linear(GROUND * 0.6), 1)
    for a, b in ((which.outputs[0], turn_.inputs[0]), (much.outputs[0], mix.inputs[0]), (base.outputs[0], mix.inputs[1]), (turn_.outputs[0], mix.inputs[2]), (mix.outputs[0], e.inputs[0]), (e.outputs[0], o.inputs[0])):
        link(a, b)
    page_thing = sheet("screen", tuple(PIXEL * v for v in screens[0]["size"]), m, "floor", (*SHOT[0], Z + 0.01))
    PAGE_ON, PAGE_TURN = much.outputs[0], which.outputs[0]

# ── labels ────────────────────────────────────────────────────────────────────────────────────────────────────────────
faces = {k: bpy.data.fonts.load(v) for k, v in job["fonts"].items()}
LABELS, SAID = [], {one["id"]: one for one in film.get("labels", [])}      # their words and times are in the project, their places are here


plate_look, _n, _link = nodes_of("plate")
_n.clear()
_o, _e = _n.new("ShaderNodeOutputMaterial"), _n.new("ShaderNodeEmission")
_e.inputs[0].default_value = (*linear(GROUND), 1)
_link(_e.outputs[0], _o.inputs[0])


def label(text, at, px=36, face="ui", align="CENTER", colour=GREY, a=None, b=None, plate=False):
    """A small word that stays beside a thing. text: the id of a label, or a function of the time. at: a place on the floor, a function of the time, or two numbers: a place in the picture."""
    said = {"text": text, "in": a, "out": b} if callable(text) else SAID[text]
    c = bpy.data.curves.new("number" if callable(text) else text, "FONT")
    c.font, c.align_x, c.align_y, c.body = faces[face], align, "CENTER", "" if callable(text) else said["text"]
    c.fill_mode = "FRONT"
    m, n, link = nodes_of("label")
    n.clear()
    o, e = n.new("ShaderNodeOutputMaterial"), n.new("ShaderNodeEmission")
    link(e.outputs[0], o.inputs[0])
    c.materials.append(m)
    LABELS.append({"thing": add("label", c), "plate": sheet("plate", (1, 1), plate_look, None, (0, 0, 0)) if plate else None, "text": said["text"], "at": at, "in": said["in"], "out": said["out"], "px": px * form.get("label", 1.0), "wide": 0.6 if face == "mono" else 0.52, "align": align, "colour": colour, "glow": e.inputs["Color"], "now": 0.0, "box": (0, 0, 0, 0)})


def look_at_labels(t, where):
    """How strong each label is now, and where it stands in the picture. One that comes near the edge goes out: no word is cut."""
    for w in LABELS:
        k = float(min(between(t, w["in"], w["in"] + 0.3), 1 - between(t, w["out"] - 0.2, w["out"]))) if where == "floor" else 0.0
        if k > 0.01:
            if isinstance(w["at"], tuple) and len(w["at"]) == 2:      # a place in the picture, and not on the floor
                (x, y), (eye_, turn, z, _, cx, cy) = w["at"], camera(t)
                ray = lambda down: turn.to_matrix() @ Vector(((x - cx) / FOCAL, (cy - y - down) / FOCAL, -1))
                floor = (Z - eye_[2]) / min(-1e-6, ray(0.6 * w["px"])[2])      # where its lower edge would go into the floor
                z = min(z, floor)
                w["spot"] = np.array(eye_ + ray(0) * z)
            else:
                w["spot"] = np.array(w["at"](t) if callable(w["at"]) else w["at"], dtype=float) + np.array(FLOOR)
                x, y, z = (float(np.nan_to_num(v[0], nan=-9999)) for v in seen_from(t, w["spot"][None]))
            rows = ["000"] if callable(w["text"]) else w["text"].split("\n")
            wide, tall, w["far"] = w["wide"] * w["px"] * max(map(len, rows)), 0.5 * w["px"] * (1.1 * len(rows) - 0.1), max(z, 0.1)
            left = x - wide * {"LEFT": 0, "CENTER": 0.5, "RIGHT": 1}[w["align"]]
            w["box"] = (left, y - tall, left + wide, y + tall)
            k *= float(soft((min(left, W - left - wide, y - tall, H - y - tall) - 24) / 40))
            for h in job["boxes"]:                       # and one that comes near a headline makes room for it
                there = float(min(between(t, h["in"] - 0.3, h["in"]), 1 - between(t, h["out"], h["out"] + 0.3)))
                gap = max(h["box"][0] - left - wide, left - h["box"][2], h["box"][1] - y - tall, y - tall - h["box"][3])
                k *= 1 - there * (1 - float(soft((gap - 4) / 24)))
        w["now"] = k if k > 0.01 else 0.0


left_, down_ = form["count"]                             # under the headline, at its left edge
for k, text in enumerate(("broken", "flood")):           # the order of packet.rs, classify_tiers_n
    label(text, (*form["ask"][:2], FLOORS[k]), 56, align=form["ask"][2], colour=WHITE)
    label(text + " no", (form["ask"][0], form["ask"][1], FLOORS[k] - form["ask"][3]), 56, align=form["ask"][2], colour=GREY)      # the answer, when the packet has passed
label("doors", (left_, down_ - 105 * form.get("label", 1.0)), 40, align="LEFT", colour=WHITE)      # the question stays, and the number answers it
label(lambda t: str(int((door_time <= t).sum())), (left_, down_), 130, "mono", "LEFT", WHITE, FIRST, 30.8)
for g, text in SAYS.items():
    label(text, (float(slot[group_of == g][0, 0]) - 1.0, float(slot[group_of == g][0, 1]), Z), 44, align="RIGHT", colour=WHITE)
    if screens:                                          # the same word again, beside the words of the page
        side, along = form["said"]
        label(text + " here", (along, float(on_screen_at(0, screens[0][text])[0][1]), Z), 36, align=side, colour=WHITE, plate=True)      # ours, and not of the page: so it stands on a plate, like the other notes at the edge
for i, text in enumerate(("scan", "stranger", "door")):
    label(text, (graph_at[i][0], graph_at[i][1] + (-1.9 if text == "scan" else 1.9), Z), 44, colour=WHITE)      # clear of the lines between the dots
label("from", (STRANGER[0] + 0.5, STRANGER[1] + 2.0, Z + 2.4), 40, align="RIGHT", colour=WHITE)
label("detected", (float(graph_at[:2, 0].mean()) + 0.9, float(graph_at[:2, 1].mean()) + 0.2, Z), 34, align="LEFT")
label("connected", (float(graph_at[1:, 0].mean()) + 1.0, float(graph_at[1:, 1].mean()) - 1.5, Z), 34)
for i, text in ((0, "reports"), (1, "proposal"), (2, "tests"), (3, "second"), (4, "signed"), (0, "back"), (2, "failed")):      # some gates say something else the second time
    wide = 2.3 if i in (0, 4) else 1.8
    if form.get("gates") == "beside":                    # the line goes away from us, so the next gate stands above this one
        label(text, (WORK[0] + STAGES[i], WORK[1] + wide - 0.6 * (i == 0), Z + HIGH * (1.95 if i == 0 else 1.15)), 40, align="RIGHT", colour=WHITE)
    else:
        label(text, (WORK[0] + STAGES[i], WORK[1], Z + 2 * HIGH + (1.0 if i == 2 else 1.6)), 40, colour=WHITE)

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
HORIZON = (*linear(GROUND * 0.6) * np.array([1.10, 1.24, 1.32]), 1)      # measured: the colour that the lit ground has far away
for _a, _b in ((_ray.outputs["Is Camera Ray"], _mix.inputs[0]), (back.outputs[0], _mix.inputs[1]), (seen_back.outputs[0], _mix.inputs[2]), (_mix.outputs[0], _w.nodes["World Output"].inputs[0])):
    _w.links.new(_a, _b)
eye = bpy.data.cameras.new("eye")
cam = add("eye", eye)
eye.lens, eye.sensor_width, eye.sensor_fit = LENS, SENSOR, "AUTO"
eye.clip_start, eye.clip_end = 0.5, 9000
eye.dof.use_dof = True
scene.camera = cam


METAL = 9.1                                              # the ring has the shape that it has on the board, and is a thing from here on
AWAKE = 0.6                                              # the dot lights up, and its ring opens


def draw_lines(t):
    pen, half = Pen(), LINE / 2
    where = place(t)
    if where == "night":
        open_ = float(arrive(t, AWAKE + 0.06, 0.9))
        close = float(travel(t, 8.45, METAL))              # the ring becomes a band: what it always was
        colour = lerp(LIT, EVENT, float(between(t, HIT, HIT + 0.09)))
        pen.ring((recoil(t), 0), lerp((RING - half) * open_, 1.40 / 2.7, close), lerp((RING - half) * open_ + LINE, 3.05 / 2.7, close), colour, float(AWAKE < t < METAL), 0.03, "night")
    if where != "floor":
        pen.done()
        return
    # from the fiftieth door on a ring grows around them, first where the tries come from. At the hundredth it is almost whole. A breath, and it closes
    part = GROWS * float(np.clip((tried(t) - HOLD + 1) / (101 - HOLD), 0, 1)) * (tried(t) >= HOLD) + (1 - GROWS) * float(latch(t, *CONFIRMED))
    pen.ring((0, 0), AROUND - 0.09, AROUND + 0.09, LIT, (1 - float(between(t, 31.6, 32.1))) * (part > 0), Z + 0.03, "floor", part, math.degrees(FACING) + 180 * part)
    # the record on the page: a line under the words that it became
    if screens:
        for g in SAYS:
            a, b = on_page(g)
            pen.path(np.linspace(a, lerp(a, b, float(between(t, 35.75, 36.15))), 2), -0.045, 0.045, WHITE, float(between(t, 35.75, 35.85)) * (1 - float(between(t, 37.55, 37.75))), Z + 0.06, "floor")
    # the graph
    fade = 1 - float(between(t, 42.4, 42.9))
    for i, (a, b) in enumerate(((0, 1), (1, 2))):
        k = float(travel(t, *TIES[i]))
        p, q = graph_at[a], graph_at[b]
        gap = 0.95 * (q - p) / np.linalg.norm(q - p)
        p, q = p + gap, q - gap
        pen.path(np.linspace(p, lerp(p, q, k), 2), -0.05, 0.05, GREY, fade * (k > 0), Z + 0.03, "floor")
    # the line of work, and the gates on it
    on = float(between(t, 42.6, 43.5))
    turning = float(between(t, 50.9, WHOLE))
    x = token(t)
    behind = lambda u: 1 - float(soft((x - u - 6) / 3)) if t > 47.05 else 1.0      # what lies far behind goes out
    line = np.linspace(lerp(max(-2.0, x - 14) if t > 47.05 else -2.0, -2.0, float(travel(t, 49.9, 50.8))), 38.0, 241)      # and at the end the line goes back to where it began
    p = np.c_[work_at(line, t), np.full(241, Z + 0.02 + height(t))]
    calm = room(t, *seen_from(t, p + np.array(FLOOR))[:2], 0.0, 0.4, MARKS)      # it makes room for a headline too
    wide = lerp(0.045, LINE / 2 * SCALE, turning) * (1 + 0.6 * float(give(t, HOLDS, 0.1))) * calm      # and at the end one sees that it holds
    pen.path(work_at(line, t), -wide, wide, lerp(GREY, LIT, turning), lerp(0.42, 1.0, turning) * on, Z + 0.02 + height(t), "floor")
    up = np.outer(calm, [0, 0, 0.04])                    # seen from the side it is as thin as from above
    pen.band(p - up, p + up, GREY, 0.42 * on * (1 - turning), 0, "floor")
    away = 1 - float(between(t, 50.5, 51.1))
    for i, a in ((0, REPORT), (4, SIGNED)):              # open until a person closes them. After a failed test the first one is open again
        again = i == 0 and t > 45.6
        shut = float(latch(t, *(AGAIN if again else a))) if not again or t > AGAIN[0] else 1 - float(travel(t, 45.6, 46.2))
        closed = (AGAIN if again else a)[1]
        done = float(between(shut, 0.8, 1.0)) if t > closed or not again else float(between(shut, 0.4, 1.0))
        full = 0.12 * float(give(t, closed, 0.1))         # shut: it takes a breath
        pen.gate(STAGES[i], t, 1.55 - full, 1.78 + full, lerp(GREY, LIT, done), on * away * behind(STAGES[i]), 0.72 + 0.28 * shut, 50)
    for i in (1, 3):
        reached = float(between(t, REACHED[i] - 0.05, REACHED[i] + 0.1))
        pen.gate(STAGES[i], t, 1.30, 1.43, WHITE, on * away * behind(STAGES[i]) * lerp(0.4, 1.0, reached))
    for j, g in enumerate(GATES):
        passed = float(np.clip((token(min(t, FAIL)) - g) * 4, 0, 1)) if t < 45.4 else float(np.clip((x - g) * 4, 0, 1)) if t > 47.2 else float(1 - between(t, 45.4, 45.9)) * (j < 3)
        stopped = (j == 3) * float(between(t, FAIL - 0.12, FAIL) * (1 - between(t, 46.4, 46.8)))
        u = g + 0.25 * (j == 3) * float(give(t, FAIL, 0.05))
        if t > 47.2:                                     # the second time the light goes along with the change, and the tests behind it are quiet again: nine bright rings that sweep past would flicker
            passed *= float(1 - soft((x - g - 0.7) / 1.4))
        pen.gate(u, t, lerp(1.0, 0.02, stopped), 1.12, WHITE, on * away * behind(g) * max(0.4, passed, 0.9 * stopped))      # a test that fails is a gate that shuts
    # others open their rings. They stay thin and grey: it is an aim, and only one is lit
    for i, o in enumerate(OTHERS):
        k = float(arrive(t, OTHERS_AT + 0.09 * i, 0.9))
        w, r1 = LINE / 2 * SCALE, k * RING * SCALE
        px, py, z_ = seen_from(t, np.append(MIDDLE + np.array(o) * SCALE, Z)[None] + np.array(FLOOR))
        level = (k > 0) * lerp(0.8, 0.5, float(between(t, 57.0, 58.5))) * float(room(t, px, py, r1 * FOCAL / z_, 0.5)[0])      # none of them stands behind words
        pen.ring(MIDDLE + np.array(o) * SCALE, max(0.0, k * RING * SCALE - w), k * RING * SCALE + w, WHITE, level, Z + 0.02, "floor")
    pen.done()


TURN = (37.8, 37.83)                                      # the page changes
TIES = ((40.65, 41.05), (40.95, 41.35))                  # the relations are drawn
REACHED = {1: when(token, 9.0, 43.95, FAIL), 3: when(token, 27.0, 47.05, 49.0)}      # the proposal is made; the second look


def felt(t, dt=1 / 240):
    """How fast the picture goes past, in picture lengths a second: the middle of twelve places in it."""
    if place(t) != place(t + dt):
        return 0.0
    at, turn, away, _, cx, cy = camera(t)
    x, y = (q.ravel() for q in np.meshgrid(np.linspace(0.1, 0.9, 4) * W, np.linspace(0.15, 0.85, 3) * H))
    ray = np.c_[(x - cx) / FOCAL, (cy - y) / FOCAL, -np.ones(12)] * away
    u_, v_, _ = seen_from(t + dt, ray @ np.array(turn.to_matrix()).T + np.array(at))
    return float(np.hypot(u_ - x, v_ - y).mean() / dt / LONG)


def moments():
    """What happens when, and where in the picture it is: from -1, left, to 1, right. The sound is made from this."""
    def one(t, things=None, which=0, much=1.0):
        side = 0.0
        if things is not None:
            x = seen_from(t, np.atleast_2d(things(t)[0])[which][None])[0][0]
            side = float(np.clip(np.nan_to_num(x / W * 2 - 1), -1, 1))
        return [round(float(t), 4), round(side, 3), round(float(much), 3)]

    def gone_by(things, a, b, few, start):
        """Things that come past the eye: when each is largest in the picture."""
        times = np.arange(a, b, 1 / FPS)
        big, side = [], []
        for t in times:
            pos, level, size, _ = things(t)
            x, y, z = seen_from(t, pos)
            inside = np.nan_to_num((x > 0) & (x < W) & (y > 0) & (y < H), nan=0).astype(bool) & (level > 0.25)
            big.append(np.where(inside, np.nan_to_num(size * FOCAL / z / LONG), 0))
            side.append(np.nan_to_num(x / W * 2 - 1))
        big, side = np.array(big), np.array(side)
        found = [(big[i, k], times[i], side[i, k]) for k in range(start, big.shape[1]) for i in [int(big[:, k].argmax())] if big[i, k] > 0 and 0 < i < len(times) - 1]
        kept = []                                        # the largest first, and never two at once: that would be one louder sound
        for one_ in sorted(found, reverse=True):
            if len(kept) < few and all(abs(one_[1] - o[1]) > 0.07 for o in kept):
                kept.append(one_)
        return sorted([round(float(t), 4), round(float(np.clip(x, -1, 1)), 3), round(float(min(1, (s / kept[0][0]) ** 0.5)), 3)] for s, t, x in kept)

    in_s = lambda s: when(lambda t: EVENT_WAY(t)[0], s, 16.5, 21.1)
    event = lambda t: tuple(q[:1] for q in traffic(t))
    first = lambda t: tuple(q[order[0]:order[0] + 1] for q in reds(t))
    door = lambda k: lambda t: (np.append(home[k], Z)[None] + np.array(FLOOR),)
    stage = lambda q: lambda t: (np.append(work_at(q, t), Z)[None] + np.array(FLOOR),)
    spot = lambda where, *at: lambda t: (np.array(PLACES[where])[None] + np.array(at),)
    awake = 0.05 + 1.6 * chance + 0.03 * far + 0.25
    near = [k for k in np.argsort(awake) if far[k] < 9 and P[k, 1] > -5 and 0.1 < awake[k] < 2.6][::9]
    around = lambda i: lambda t: (np.append(MIDDLE + np.array(OTHERS[i]) * SCALE, Z)[None] + np.array(FLOOR),)
    bars = lambda a, b, n: [one(when(token, g, a, b), one_token) for g in GATES[:n]]
    return {
        "wakes": [one(awake[k], night, k) for k in near], "awake": [one(AWAKE + 0.04, spot("night", 0, 0, 0))],
        "steps": [one(when(leader, d, 4.9, HIT), the_leader, much=lerp(0.4, 1.0, 1 - d / 13)) for d in range(12, 0, -1)], "hit": [one(HIT, spot("night", 0, 0, 0))],
        "gold": [one(RING_CUT, spot("board", *HOLE, 0))], "visitors": gone_by(traffic, 14.0, 20.6, 46, 1),
        "way": [one(in_s(s), event) for s in (42.0, 62.5, _seg[8], 94.0)],      # the mouth of the port, its back wall, up on the input chip, at the edge of the processor
        "floors": [one(PASSES[z], first) for z in FLOORS[:2]], "drops": gone_by(falling, 21.2, 24.3, 14, 0),
        "doors": [one(door_time[order[k]], door(order[k]), much=0.35 + 0.65 * k / 99) for k in range(100)], "hundredth": [one(LAST, door(order[99]))], "held": [one(door_time[order[HOLD - 1]], spot("floor", 0, 0, Z))], "confirmed": [one(CONFIRMED[1], spot("floor", 0, 0, Z))],
        "groups": [one(WHITE_AT + WHITE_STEP * g + 0.12, hundred, int(np.nonzero((rank < 24) & (group_of[rank % 24] == g))[0][0])) for g in range(8) if g != 5],
        "lands": [one(when(row_place, 0.995, *TO_PAGE), hundred, order[0])], "turn": [one(sum(TURN) / 2)], "rise": [one(39.45 + 0.12 * i, graph, i) for i in range(3)], "ties": [one(b - 0.1, graph, i + 1) for i, (_, b) in enumerate(TIES)],
        "report": [one(REPORT[1], stage(0))], "proposal": [one(REACHED[1], one_token)], "tests": bars(43.95, FAIL, 3), "fail": [one(FAIL, one_token)],
        "back": [one(when(token, -1.6, 45.5, 46.6), one_token)], "again": [one(AGAIN[1], stage(0))], "tests again": bars(47.05, 48.9, 7), "second": [one(REACHED[3], one_token)], "signed": [one(SIGNED[1], stage(36.0))],
        "whole": [one(WHOLE - 0.08, spot("floor", *MIDDLE, Z))], "steps again": [one(when(late, d, COMES, HOLDS), the_late_one) for d in (3, 2)], "holds": [one(HOLDS, the_late_one)],
        "others": [one(OTHERS_AT + 0.09 * i + 0.03, around(i)) for i in range(len(OTHERS))],
        "felt": [round(felt(f / FPS), 4) for f in range(int(film["seconds"] * FPS))],
    }


if job.get("moments"):                                   # before the first picture: a sound without its moment would only be missed at the end
    seen = moments()
    named = {c["on"] for c in film["cues"] if "on" in c} | {q[0] for c in [*film["cues"], {"points": film.get("hush", [])}] for q in c.get("points", []) if isinstance(q[0], str)}
    if named - set(seen):
        raise SystemExit(f"nothing in the picture is called {', '.join(sorted(named - set(seen)))}")
    with open(job["moments"], "w", encoding="utf-8") as fh:
        json.dump(seen, fh)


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
    HOT.default_value = 1 - 0.3 * float(between(t, METAL, 9.4)) - 0.7 * float(between(t, 9.4, 10.5))      # it stays red until it is a thing, and then it cools down to gold
    before.hide_render = not METAL <= t < RING_CUT
    if WIDE:                                             # here the camera flies over the whole ring, and gold that shines and goes dark again would flicker with the balls in front of it
        quiet = float(between(t, 17.6, 18.6))
        for m in (gold, cooling):
            b = m.node_tree.nodes["Principled BSDF"].inputs
            b["Base Color"].default_value, b["Roughness"].default_value = (*linear(LIT * lerp(1.0, 0.8, quiet)), 1), lerp(0.26, 0.45, quiet)
    OPEN.default_value = float(between(t, 18.1, 18.95))
    wall.hide_render = where != "board" or OPEN.default_value >= 1

    pos, size, col = np.zeros((TOTAL, 3), np.float32), np.zeros(TOTAL, np.float32), np.zeros((TOTAL, 3))
    level = np.zeros(TOTAL)
    busy = {"night": ("night", "leader"), "board": ("traffic",), "floor": ("floor", "fall", "door", "red", "stranger", "late", "graph", "evidence", "token", "field") + (("night",) if t > 50 else ())}[where]
    for kind in busy:
        p, l, s, c = {"night": night, "leader": the_leader, "traffic": traffic, "floor": floors, "fall": falling, "door": hundred, "red": reds, "stranger": the_stranger, "late": the_late_one, "graph": graph, "evidence": evidence, "token": one_token, "field": field}[kind](t)
        k = AT[kind]
        pos[k], level[k], size[k], col[k] = p, l, s, GREY if c is None else c
    look_at_labels(t, where)
    x, y, z = seen_from(t, pos)
    big = np.nan_to_num(size * FOCAL / z)
    free = room(t, x, y, big * (where == "board"))       # a ball near the lens is large, and its edge counts
    for kind in ("door", "red", "stranger", "late", "graph", "evidence", "token"):       # what has a colour gets smaller close to words. Darker, it would look like dirt
        i = AT[kind]
        if kind in ("token", "late") and t > 51.5 or kind == "graph" and t < 40.2:      # but at the end the lit dot is what counts: its size never changes for a word. And what leaves the page goes behind the small mark, which has its own ground
            free[i] = 1
            continue
        close = room(t, x[i], y[i], 0.0, 0.6)
        size[i] *= np.sqrt(close)
        free[i] = close > 0.02
    for kind in ("floor", "field"):                      # and what is grey does both, or a dark speck would stay
        size[AT[kind]] *= np.sqrt(free[AT[kind]])
    size[AT["night"]] *= lerp(np.sqrt(free[AT["night"]]), 1.0, float(between(t, 54.7, 55.9)))      # the last picture is the approved one, dot for dot
    if where == "board":                                 # and nobody bumps into the lens
        ordinary = slice(AT["traffic"].start + 1, AT["traffic"].stop)
        close = np.where(np.arange(ordinary.stop - ordinary.start) % (4 if WIDE else 2), 22.0, 7.0)      # over the contacts most of them leave early: one white ball after another through the same place would flicker
        close = np.nan_to_num(soft((z[ordinary] - lerp(2.0, close, float(between(t, 17.9, 18.6)))) / 4.0))
        size[ordinary] *= np.sqrt(close)                 # it gets smaller and stays white: a dark one would be a speck on the gold
        free[ordinary] *= close > 0.02
    if where == "floor" and t < 24.6:                    # nobody passes in front of the one that we follow
        one, others = AT["red"].start + order[0], AT["fall"]
        free[others] *= soft((np.hypot(x - x[one], y - y[one])[others] - big[one] - big[others]) / 20)
    level *= free
    for kind in ("traffic", "fall", "red", "graph"):     # a ball that goes out gets smaller too: a dark one would be a speck in front of what is lit. The doors below, too
        size[AT[kind]] *= np.sqrt(np.clip(level[AT[kind]] / 0.6, 0, 1))
    size[AT["door"]] *= np.sqrt(np.clip(level[AT["door"]] / 0.24, 0, 1))
    reds_out = level[AT["red"]] > 0.004                   # and a red one keeps its colour: it flies in front of other red ones
    level[AT["red"]] = np.where(reds_out, 1.0, 0.0)
    if where == "night":
        level[AT["night"].start + centre] = 0
    if where == "floor" and t > 50:
        level[AT["night"].start + centre] = 0
    pad = 60 + big + blur * LONG
    see = (level > 0.004) & np.nan_to_num((x > -pad) & (x < W + pad) & (y > -pad) & (y < H + pad), nan=0).astype(bool) & ~np.isnan(z)
    base = GROUND * lerp(0.45 + 0.27 * float(between(t, 50, 51)), 1.0, f) if where != "board" else GROUND * 0.2
    rgba = np.c_[linear(base * (1 - level[:, None]) + col * level[:, None]), np.ones(TOTAL)].astype(np.float32)
    cloud.vertices.foreach_set("co", pos.ravel())
    for name, value in (("size", size), ("near", see & (big > 5)), ("far", see & (big <= 5))):
        cloud.attributes[name].data.foreach_set("value", value)
    cloud.attributes["col"].data.foreach_set("color", rgba.ravel())
    cloud.update()
    draw_lines(t)

    hit = float(between(t, HIT, HIT + 0.09))
    colour = lerp(LIT, EVENT, hit)
    LIT_E.inputs["Color"].default_value = (*linear(colour), 1)
    k = float(arrive(t, AWAKE, 0.48))
    if where == "night":
        close = float(travel(t, 8.45, METAL))              # it grows with its ring, until it is the light in the hole
        lamp.location, lamp.scale, lamp.hide_render = NIGHT + Vector((recoil(t), 0, 0)), [k * lerp(NODE, 0.80 / 2.7, close) * (1 + 0.18 * float(give(t, HIT, 0.06)))] * 3, False
        near = float(between(t, 8.6, 9.35))              # at the end as near and as strong as on the board, where one step of the grid is 2.7 mm
        glow.location, glow.data.shadow_soft_size, glow.data.energy, glow.data.color = NIGHT + Vector((0, 0, lerp(1.1, 1.5 / 2.7, near))), lerp(0.3, 0.5 / 2.7, near), lerp(26 * min(k, 1.0) * (1 + hit), 60 / 2.7 ** 2, near), linear(colour)
    elif where == "board":                               # the light sinks into the hole and glows there until the way of the event is seen
        k = 1 - 0.7 * float(between(t, 9.6, 10.6)) - 0.3 * float(between(t, 14.35, 14.8))
        lamp.location, lamp.scale, lamp.hide_render = BOARD + Vector((*HOLE, -0.9 - 0.9 * (1 - k))), [0.80, 0.80, 0.4], t > 14.8
        glow.location, glow.data.energy, glow.data.color, glow.data.shadow_soft_size = BOARD + Vector((*HOLE, 1.5)), 60 * k, linear(EVENT), 0.5
        if t > 14.35:                                    # then it goes with the event
            glow.location, glow.data.energy = BOARD + Vector(event_at(t)) + Vector((0, 0, 1.4)), lerp(18, 26, float(between(t, 14.4, 15.0))) * (1 - 0.7 * float(between(t, 16.2, 17.2)))
    else:
        lamp.hide_render, glow.data.energy = True, 0

    sky.data.use_shadow = where != "floor"
    seen_back.inputs[0].default_value = HORIZON if where == "floor" else back.inputs[0].default_value
    if where == "night":
        aim(sky, (-16, 24, 26), (1, 2, 0))
        sky.data.energy, sky.data.size, side.data.energy = 6000 * float(between(t, -1.2, 2.2)) * (1 - 0.6 * float(between(t, 5, 8))) * (1 - 0.8 * float(between(t, 8.8, 9.35))), 34, 0
        back.inputs[1].default_value = seen_back.inputs[1].default_value = 0.0
    elif where == "board":
        s = float(between(t, 9.4, 17))
        dim = (1 - float(between(t, 20.4, 20.95))) * lerp(0.55, 1.0, float(between(t, 9.42, 10.3)))      # the light comes up when the place has changed
        more = 1 + 0.9 * float(between(t, 14.2, 15.4) * (1 - between(t, 17.4, 18.4)))      # so that one sees where the network plugs in
        aim(sky, BOARD + Vector((lerp(-40, 70, s), 60, 75)), BOARD + Vector((30, 25, 0)))
        aim(side, BOARD + Vector((90, -60, 50)), BOARD + Vector((30, 25, 0)))
        sky.data.size, sky.data.energy, side.data.energy, side.data.specular_factor = 60, 90000 * dim * more, 60000 * dim * more, 0.8
        back.inputs[1].default_value, seen_back.inputs[1].default_value = 0.9 * dim, 0.40 * dim      # behind the device it is the dark of the night before
    else:
        far_ = max(1.0, away / 45)
        spot = Vector((at[0], at[1], Z)) if at[2] > Z else Vector(at)
        aim(sky, spot + Vector((-20 * far_, 30 * far_, 45 * far_)), spot + Vector((0, 5, 0)))
        sky.data.size, sky.data.energy, side.data.energy = 60 * far_, 16000 * far_ ** 2 * (1 - f) * float(between(t, 20.95, 21.7)), 0
        back.inputs[1].default_value = seen_back.inputs[1].default_value = 0.42 * (1 - f) * float(between(t, 20.95, 21.7))      # as dark as the ground is far away, so that no edge is seen
    ground_look.node_tree.nodes["flat"].outputs[0].default_value = f
    ground_look.node_tree.nodes["body"].inputs["Emission Strength"].default_value = 0.20 * (float(between(t, 20.95, 21.7)) if where == "floor" else 1)      # out of the dark, as everything there
    dot_look.node_tree.nodes["shade"].inputs["To Min"].default_value = lerp(0.28, 1.0, f)
    ground2.hide_render = where != "floor" or t < 23.4 and at[2] < Z
    if screens:
        PAGE_ON.default_value, PAGE_TURN.default_value = float(between(t, 35.25, 35.85) * (1 - between(t, 39.3, 39.75))), float(between(t, *TURN))
        page_thing.hide_render = where != "floor" or PAGE_ON.default_value < 0.002
    for w in LABELS:
        o = w["thing"]
        o.hide_render = not w["now"]
        if w["plate"]:
            w["plate"].hide_render = w["now"] < 0.5
        if o.hide_render:
            continue
        if callable(w["text"]):
            o.data.body = w["text"](t)
        o.location, o.rotation_euler = at.lerp(Vector(w["spot"]), 1 - 1.6 / w["far"]), turn      # towards the eye, in front of the floor that it stands on
        o.scale = [w["px"] / FOCAL * (w["far"] - 1.6)] * 3
        if w["plate"]:
            x0_, y0_, x1_, y1_ = w["box"]
            k = (w["far"] - 1.55) / FOCAL
            to = Vector((((x0_ + x1_) / 2 - cx) * k, (cy - (y0_ + y1_) / 2) * k, -(w["far"] - 1.55)))
            w["plate"].location, w["plate"].rotation_euler = at + turn.to_matrix() @ to, turn
            w["plate"].scale = ((x1_ - x0_ + 18) * k, (y1_ - y0_ + 18) * k, 1)
        w["glow"].default_value = (*linear(lerp(GROUND * 0.6, w["colour"], w["now"])), 1)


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
