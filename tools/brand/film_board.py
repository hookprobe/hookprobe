# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The real board, for the films that have to look real: the carrier board of our bench device, as its maker drew it.

The module, the small computer itself, is the one of film_journey.py, read through the stage: there is still one module and not two.
On the real carrier board the side with the processor faces the network ports, so the module is turned half round its processor,
and the lid stays where every camera and lamp expects it. The carrier board is built here from the maker's measured drawing and
photos (CM5-DUAL-ETH-MINI, read on 2026-12-31): one metal housing for both network ports, the two USB ports in one housing, two
buttons, two small plugs and the row of 40 pins. Our colours, no lettering and no maker's mark. A film that the operator approved
keeps the device of film_journey.py as it is.

The drawing gives the measures of the parts. How a part is shaped is read off the maker's photos by eye (`SEEN`): the lid of the
processor is stepped, the radio stands under a can, the housing of the network ports is one folded sheet whose springs bow up out of
cut-outs, the housing of the USB ports has tongues cut into its top and a window in each side, every pin stands in a collar of its
own, and the small parts are of several sizes. No number of `SEEN` is the maker's. What no photo shows is not made up: the back of the
network housing is plain metal, and the small socket for an aerial beside the radio is left out, because its place is not sure.

Its surfaces are those of things that were made and handled (`surfaces` of `look` in brand/motion.json, through the stage): the lid
of the processor is satin and a surface of its own, sheet metal has the lines of its rolling and is never quite flat, moulded parts
have a fine grain. The pins are drawn in tin: in gold they turned olive under the navy light that the device first had, a row of gold
is warm in any light, and a film has one warm thing.

    real(s)             after it the stage holds the real board. Returns the names of the device, as s.device() does
    mirror(s, card)     a card behind the camera, in the colour that the light names: what metal that faces the camera mirrors
    built()             what the drawing says and what stands in the scene, for the review

Millimetres. A place on the board is r from the edge of the network ports and q from the edge of the buttons.
"""
import math

import bmesh
import bpy
import numpy as np
from mathutils import Matrix, Vector

# what the maker's drawing says. Width and depth as r, q; heights above the carrier board
DRAWING = {"board": (68.0, 55.0), "network ports": (21.55, 32.3, 13.5), "USB ports": (17.6, 15.1, 15.6), "pins": (5.2, 51.5), "holes": ((24.3, 57.3), (3.5, 51.5), 1.35)}
PORTS = {"network ports": (-2.75, 21.3), "USB ports": (-3.0, 4.4), "pins": (61.7, 1.3)}       # where each begins: r, q. The housings stand out over the edge
MODULE = ("module", "gold rings", "the ring", "processor", "rim of the processor", "memory", "input and output", "radio", "power", "storage", "crystal", "coil", "small parts",
          "copper on the module")                        # what of film_journey.py is the module. Everything else there is its simplified carrier, and goes
# what the maker's photos show and the drawing does not say: read off the photos by eye, so that a part is shaped like the real one
SEEN = {"lid": (0.5, 1.9, 2.5, (0.5, 1.9, 1.5), 0.22),          # the lid of the processor: how high its middle stands over the flange, how far the foot and the top of that step lie in, the round corners of the three outlines, the edge
        "can": (0.14, 0.28, 0.36, (0.35, 0.5, 0.45), 0.06),       # the can over the radio, in the same order: a frame, and on it a lid that is a little smaller
        "fold": 0.55,                                            # the housing of the network ports is folded and not welded: the radius of a fold
        "spring": (1.6, 1.15, 0.15),                             # a spring on that housing: its width, how high it bows, how far its free end comes down again
        "tongue": (3.3, 6.4, 1.6, 4.8, 0.2, 14.0),               # a tongue in the top of the USB housing: from the middle, from the outer edge, its width, its length, the slit around it, its turn in degrees
        "window": (8.6, 4.2, 10.2, 2.0),                         # a window in a side of the USB housing: where it begins and ends behind the outer edge, how high it begins, how tall it is
        "collar": (0.16, 0.3),                                   # the collar of a pin: the gap to the next one, and its edge
        "parts": (5, 0.10, 0.16, 0.30, (2.4, 1.45, 1.15), (1.6, 1.0, 0.8))}      # the small parts: the seed, the shares that are large, middle, and black with tin ends; and how much a large and a middle one grow, with the room each takes
SIDES = ((3, 2, 1, 0), (4, 5, 6, 7), (0, 1, 5, 4), (1, 2, 6, 5), (2, 3, 7, 6), (3, 0, 4, 7))      # the faces of a block: under, top, r high, q low, r low, q high
FEET = 44.0                                              # behind this line the mesh of small parts holds the feet of the old ports
THICK, WALL = 1.4, 0.3                                   # the carrier board, as thick as the model before had it (the drawing does not say), and the sheet metal of a housing


def outline(a, b, r, z, n=6):
    """A rectangle with round corners, against the clock seen from above."""
    return [(cx + r * math.cos(math.radians(start + 90 * i / n)), cy + r * math.sin(math.radians(start + 90 * i / n)), z)
            for (cx, cy), start in (((a - r, b - r), 0), ((-a + r, b - r), 90), ((-a + r, -b + r), 180), ((a - r, -b + r), 270)) for i in range(n + 1)]


def stepped(o, step, foot, top, round_, edge):
    """A flat part of the module becomes a stepped one: a low flange, and a raised middle with round corners. Its outer measures and its
    height stay, so every camera, lamp and dot finds it where it was."""
    a, b, h = (max(c[k] for c in o.bound_box) for k in range(3))
    rings = [outline(a, b, round_[0], 0.0), outline(a, b, round_[0], h - step), outline(a - foot, b - foot, round_[1], h - step), outline(a - top, b - top, round_[2], h)]
    n = len(rings[0])
    m = bpy.data.meshes.new(o.name + ", stepped")
    m.from_pydata([p for ring in rings for p in ring], [],
                  [tuple(reversed(range(n)))] + [(k * n + j, k * n + (j + 1) % n, (k + 1) * n + (j + 1) % n, (k + 1) * n + j) for k in range(3) for j in range(n)] + [tuple(range(3 * n, 4 * n))])
    m.materials.append(o.data.materials[0])
    m.shade_smooth()
    o.data = m
    k = o.modifiers["edge"]                              # the round corners are in the shape now: only the edges of the step catch a line of light
    k.width, k.segments, k.limit_method, k.angle_limit = edge, 3, "ANGLE", math.radians(30)


def mixed(o, black):
    """The small parts of a real board are not all one size, and some are black with tin ends. Each part of the mesh is a body and two
    ends: 24 points. A part that grows takes the room of its neighbours, and those go."""
    seed, large, middle, dark, *grown = SEEN["parts"]
    co = np.empty(len(o.data.vertices) * 3)
    o.data.vertices.foreach_get("co", co)
    parts = co.reshape(-1, 24, 3).copy()
    mid, rng = parts[:, :8, :2].mean(axis=1), np.random.default_rng(seed)
    kind = np.zeros(len(parts), dtype=int)               # 0 as it is, 1 black with tin ends, 2 middle, 3 large, -1 gone
    for i in rng.permutation(len(parts)):
        if kind[i] != 0:
            continue
        r = rng.random()
        grow, *reach = grown[0] if r < large else grown[1] if r < large + middle else (1.0,)
        if reach:
            rx, ry = reach if np.ptp(parts[i, :8, 0]) > np.ptp(parts[i, :8, 1]) else reach[::-1]
            close = (np.abs(mid[:, 0] - mid[i, 0]) < rx) & (np.abs(mid[:, 1] - mid[i, 1]) < ry)
            close[i] = False
            if (kind[close] > 1).any():                  # a grown part stands there already
                continue
            kind[close], kind[i] = -1, 3 if grow == grown[0][0] else 2
            parts[i, :, :2] = mid[i] + (parts[i, :, :2] - mid[i]) * grow
            parts[i, :, 2] *= grow
        elif r > 1 - dark:
            kind[i] = 1
            parts[i, :8, 2] *= 0.8
    keep = np.flatnonzero(kind >= 0)
    m = bpy.data.meshes.new("small parts, mixed")
    m.from_pydata([tuple(v) for p in parts[keep] for v in p], [], [tuple(j * 24 + b * 8 + q for q in f) for j in range(len(keep)) for b in range(3) for f in SIDES[1:]])
    for material in list(o.data.materials) + [black]:
        m.materials.append(material)
    m.polygons.foreach_set("material_index", [((3 if kind[i] == 1 else 0) if b == 0 else 1) for i in keep for b in range(3) for _ in range(5)])
    o.data = m


def real(s):
    before = set(bpy.data.objects)
    space = s.device()
    mask, steel, tin, gold, chip, dark, grey, under = (space[k] for k in ("mask", "steel", "tin", "gold", "chip", "black", "part_grey", "UNDER"))
    bpy.context.view_layer.update()                      # the places of the parts are needed before they are turned
    lid = sum((bpy.data.objects["processor"].matrix_world @ Vector(c) for c in bpy.data.objects["processor"].bound_box), Vector()) / 8
    half = Matrix.Translation((lid.x, lid.y, 0)) @ Matrix.Rotation(math.pi, 4, "Z") @ Matrix.Translation((-lid.x, -lid.y, 0))
    for o in [o for o in bpy.data.objects if o not in before and o.users_scene]:       # what film_journey.py keeps for another place of its own stands in no picture
        name = o.name.split(".")[0]
        if name not in MODULE:
            bpy.data.objects.remove(o)                   # the carrier of the simplified model: two single ports, a plug for power, a cable
            continue
        if name == "small parts":
            b = bmesh.new()
            b.from_mesh(o.data)
            bmesh.ops.delete(b, geom=[v for v in b.verts if v.co.y > FEET], context="VERTS")
            b.to_mesh(o.data)
            b.free()
            mixed(o, chip)
        o.matrix_world = half @ o.matrix_world
    x0, y0 = 2 * lid.x - DRAWING["board"][1], lid.y + 37.775       # the lid of the processor lies 37.775 from the edge of the ports, and in the middle between the long edges

    def at(r, q):
        return x0 + DRAWING["board"][1] - q, y0 - r

    def span(r0, r1, q0, q1):
        (xa, ya), (xb, yb) = at(r0, q0), at(r1, q1)
        return min(xa, xb), max(xa, xb), min(ya, yb), max(ya, yb)

    def part(name):                                      # a named part of the drawing: where it begins, and how wide and deep it is
        (r, q), (deep, wide, *_) = PORTS[name], DRAWING[name]
        return span(r, r + deep, q, q + wide)

    def block(name, xa, xb, ya, yb, z, h, material, edge=0.12, without=()):
        m, a, b = bpy.data.meshes.new(name), (xb - xa) / 2, (yb - ya) / 2
        m.from_pydata([(-a, -b, 0), (a, -b, 0), (a, b, 0), (-a, b, 0), (-a, -b, h), (a, -b, h), (a, b, h), (-a, b, h)], [], [f for i, f in enumerate(SIDES) if i not in without])
        m.materials.append(material)
        o = s.add(name, m, ((xa + xb) / 2, (ya + yb) / 2, z))
        if edge:                                         # no edge of a real thing is a knife: it catches a line of light
            k = o.modifiers.new("edge", "BEVEL")
            k.width, k.segments, k.limit_method = edge, 2, "NONE"
            m.shade_smooth()
            o.modifiers.new("faces", "WEIGHTED_NORMAL")
        return o

    # the carrier board, with four holes under the holes of the module
    c = bpy.data.curves.new("board", "CURVE")
    c.dimensions, c.fill_mode, c.extrude, c.bevel_depth, c.bevel_resolution = "2D", "BOTH", THICK - 0.06, 0.06, 2

    def loop(points):
        line = c.splines.new("POLY")
        line.points.add(len(points) - 1)
        for p, (x, y) in zip(line.points, points):
            p.co = (x, y, 0, 1)
        line.use_cyclic_u = True
    xa, xb, ya, yb = span(0, DRAWING["board"][0], 0, DRAWING["board"][1])
    round_ = 3.0
    loop([(mx + round_ * math.cos(math.radians(a + turn)), my + round_ * math.sin(math.radians(a + turn)))
          for (mx, my), turn in (((xb - round_, yb - round_), 0), ((xa + round_, yb - round_), 90), ((xa + round_, ya + round_), 180), ((xb - round_, ya + round_), 270)) for a in range(0, 91, 9)])
    rows, columns, hole = DRAWING["holes"]
    for r in rows:
        for q in columns:
            hx, hy = at(r, q)
            loop([(hx + hole * math.cos(a / 36 * math.pi), hy - hole * math.sin(a / 36 * math.pi)) for a in range(72)])
    c.materials.append(mask)
    s.add("board", c, (0, 0, under - THICK))
    for r0, r1 in ((22.2, 25.6), (56.0, 59.4)):          # the two sockets that carry the module, between the boards
        block("socket", *span(r0, r1, 13.5, 36.5), under, 1.56, chip, 0.05)

    # one metal housing for both network ports: one sheet, folded over the top, the sides and the back, and open to the outside
    xa, xb, ya, yb = part("network ports")
    high, t = DRAWING["network ports"][2], WALL
    sheet = block("network ports, sheet", xa, xb, ya, yb, under, high, tin, 0, without=(0, 4))
    fold = sheet.modifiers.new("edge", "BEVEL")          # a fold is round, and wider than the edge of a block
    fold.width, fold.segments, fold.limit_method, fold.angle_limit = SEEN["fold"], 4, "ANGLE", math.radians(30)
    sheet.data.shade_smooth()
    metal = sheet.modifiers.new("sheet", "SOLIDIFY")
    metal.thickness, metal.offset = t, -1.0              # inwards: the outer measures are those of the drawing
    sheet.modifiers.new("faces", "WEIGHTED_NORMAL")
    block("network ports, wall", (xa + xb) / 2 - t / 2, (xa + xb) / 2 + t / 2, ya + 0.4, yb, under, high - 0.4, tin, 0.08)       # between the two ports, inside the sheet: no line of it shows on the back
    block("network ports, floor", xa + t, xb - t, ya + t, yb, under, 1.6, dark, 0)       # inside the sheet too: two faces in one place, and nobody can say which of them a picture shows
    block("network ports, inside", xa + t, xb - t, ya + t, yb - 12.0, under, high - t, dark, 0)
    wide, rise, tip = SEEN["spring"]
    for k in range(2):                                   # above each port the housing has a frame, and two springs that bow up out of their cut-outs
        pa = xa + t + k * ((xb - xa) / 2 - t / 2)
        pb = pa + (xb - xa) / 2 - 1.5 * t
        block("network ports, frame", pa, pb, yb - 0.5, yb, under + high - 3.4, 3.4 - t, tin, 0.08)
        for place in (0.3, 0.7):
            sx, sa, sb = pa + (pb - pa) * place, yb - 11.5, yb - 3.0
            block("network ports, cut-out", sx - 1.3, sx + 1.3, sa - 0.2, sb + 0.3, under + high - 0.02, 0.035, dark, 0)
            m, n = bpy.data.meshes.new("network ports, spring"), 20
            m.from_pydata([(side * wide / 2, (sb - sa) * (i / n - 0.5), rise * math.sin(math.pi * (i / n) ** 0.8) - tip * (i / n) ** 3) for i in range(n + 1) for side in (-1, 1)], [],
                          [(2 * i, 2 * i + 1, 2 * i + 3, 2 * i + 2) for i in range(n)])       # rooted behind, and its free end towards the outside
            m.materials.append(tin)
            m.shade_smooth()
            metal = s.add("network ports, spring", m, (sx, (sa + sb) / 2, under + high)).modifiers.new("sheet", "SOLIDIFY")
            metal.thickness, metal.offset = 0.22, -1.0

    # the two USB ports, one above the other, in one housing
    xa, xb, ya, yb = part("USB ports")
    high = DRAWING["USB ports"][2]
    block("USB ports", xa, xb, ya, yb - 0.6, under, high, steel, 0.35)
    block("USB ports, edge", xa, xb, yb - 0.9, yb, under, high, steel, 0.2)
    block("USB ports, open", xa + 1.0, xb - 1.0, yb - 0.4, yb + 0.02, under + 8.6, 5.6, dark, 0)
    block("USB ports, tongue", xa + 1.6, xb - 1.6, yb - 0.3, yb + 0.04, under + 10.3, 1.7, grey, 0)
    block("USB ports, open", (xa + xb) / 2 - 4.4, (xa + xb) / 2 + 4.4, yb - 0.4, yb + 0.02, under + 2.0, 3.1, dark, 0)
    out, back, wide, long, slit, turn = SEEN["tongue"]
    for side in (-1, 1):                                 # two tongues cut into the top, set like a V that opens to the outside: a slit on three sides of each
        tx, ty = (xa + xb) / 2 + side * out, yb - back
        for o in (block("USB ports, slit", tx - wide / 2 - slit, tx + wide / 2 + slit, ty - long / 2, ty + long / 2 + slit, under + high - 0.02, 0.03, dark, 0),
                  block("USB ports, tongue above", tx - wide / 2, tx + wide / 2, ty - long / 2 - slit, ty + long / 2, under + high - 0.04, 0.062, steel, 0)):
            o.rotation_euler[2] = -side * math.radians(turn)
    begins, ends, low, tall = SEEN["window"]
    for x, side in ((xa, -1), (xb, 1)):                  # a window in each side
        block("USB ports, window", x - (0.03 if side > 0 else 0.015), x + (0.015 if side > 0 else 0.03), yb - begins, yb - ends, under + low, tall, dark, 0)

    for r0, r1 in ((3.6, 10.2), (13.7, 19.9)):           # two buttons at the edge, pressed from the side
        xa, xb, ya, yb = span(r0, r1, 0.4, 3.5)
        block("button", xa, xb, ya, yb, under, 3.4, chip, 0.15)
        block("button, plate", xa + 0.2, xb - 0.2, ya + 0.4, yb - 0.4, under + 3.4, 0.2, steel, 0.05)
        block("button, key", xb, xb + 1.3, (ya + yb) / 2 - 1.3, (ya + yb) / 2 + 1.3, under + 0.9, 1.7, grey, 0.25)
    for q0, q1, count in ((5.5, 9.6, 2), (12.3, 18.4, 4)):          # two small plugs: for a clock battery and for a fan
        xa, xb, ya, yb = span(16.5, 20.1, q0, q1)
        block("plug", xa, xb, ya, yb, under, 4.2, grey, 0.2)
        block("plug, open", xa + 0.5, xb - 0.5, ya + 0.5, yb - 0.5, under + 4.0, 0.22, dark, 0)
        for k in range(count):
            px = xa + (xb - xa) * (k + 0.5) / count
            block("plug, pin", px - 0.15, px + 0.15, (ya + yb) / 2 - 0.15, (ya + yb) / 2 + 0.15, under + 3.2, 1.2, tin, 0)

    # the row of 40 pins: two rows of 20, and every pin in a collar of its own
    xa, xb, ya, yb = part("pins")
    (gap, edge), points, faces = SEEN["collar"], [], []
    for k in range(20):
        for row in range(2):                             # the gap lies between two collars: the outer edges are those of the drawing
            ca, cb = xa + (xb - xa) * k / 20 + gap / 2 * (k > 0), xa + (xb - xa) * (k + 1) / 20 - gap / 2 * (k < 19)
            da, db = ya + (yb - ya) * row / 2 + gap / 2 * (row > 0), ya + (yb - ya) * (row + 1) / 2 - gap / 2 * (row < 1)
            i = len(points)
            points += [(x, y, z) for z in (under, under + 2.54) for x, y in ((ca, da), (cb, da), (cb, db), (ca, db))]
            faces += [tuple(i + j for j in f) for f in SIDES[1:]]
    m = bpy.data.meshes.new("pins, collars")
    m.from_pydata(points, [], faces)
    m.materials.append(chip)
    m.shade_smooth()
    collars = s.add("pins, collars", m)
    soft = collars.modifiers.new("edge", "BEVEL")
    soft.width, soft.segments, soft.limit_method = edge, 2, "NONE"
    collars.modifiers.new("faces", "WEIGHTED_NORMAL")
    points, faces, ring = [], [], ((-1, -1), (1, -1), (1, 1), (-1, 1))
    for k in range(20):
        for row in (0.25, 0.75):
            px, py, a, low, top = xa + (xb - xa) * (k + 0.5) / 20, ya + (yb - ya) * row, 0.32, under + 2.54, under + 8.5
            i = len(points)
            points += [(px + dx * a, py + dy * a, z) for z in (low, top - 0.5) for dx, dy in ring] + [(px + dx * a * 0.45, py + dy * a * 0.45, top) for dx, dy in ring]
            faces += [(i + j, i + (j + 1) % 4, i + 4 + (j + 1) % 4, i + 4 + j) for j in range(4)] + [(i + 4 + j, i + 4 + (j + 1) % 4, i + 8 + (j + 1) % 4, i + 8 + j) for j in range(4)] + [(i + 8, i + 9, i + 10, i + 11)]
    m = bpy.data.meshes.new("pins")
    m.from_pydata(points, [], faces)
    m.materials.append(tin)
    s.add("pins", m)

    for name, shape in (("processor", "lid"), ("radio", "can")):
        stepped(bpy.data.objects[name], *SEEN[shape])
    satin = steel.copy()                                 # the lid of the processor is satin, not rolled sheet: a surface of its own
    satin.name = "lid"
    bpy.data.objects["processor"].data.materials[0] = satin
    for m in (satin, steel, tin, gold, chip, mask, dark, grey, space["copper"]):
        s.worn(m, m.name)
    return space


def mirror(s, card):
    """A card behind the camera. A lamp it is not: it lights nothing, and only what mirrors shows it. Without it, metal that faces
    the camera mirrors the black behind us, and no lamp changes a mirror image of nothing. The light says its colour: our ground,
    or our grey where metal has to look like metal and not like the room."""
    m, n, link = s.nodes_of("the near dark")
    n.clear()
    out, glow = n.new("ShaderNodeOutputMaterial"), n.new("ShaderNodeEmission")
    glow.inputs["Color"].default_value, glow.inputs["Strength"].default_value = s.paint({"ground": s.GROUND, "grey": s.GREY}[card.get("colour", "ground")]), card["level"]
    link(glow.outputs[0], out.inputs[0])
    d, w, away, up = bpy.data.meshes.new("card"), card["width"] / 2, -card["away"], card["height"]
    d.from_pydata([(-w, away, 0), (w, away, 0), (w, away, up), (-w, away, up)], [], [(3, 2, 1, 0)])
    d.materials.append(m)
    o = s.add("card", d)
    o.visible_shadow = o.visible_diffuse = False
    return o


def built():
    """The parts that the drawing names, as (what the drawing says, what stands in the scene): width and depth, and the height where it has one.
    Nothing, where the scene has no real board."""
    if "board" not in bpy.data.objects:
        return {}
    bpy.context.view_layer.update()

    def size(names):
        corners = [o.matrix_world @ Vector(c) for o in bpy.data.objects if o.name.split(".")[0] in names for c in o.bound_box]
        return [max(getattr(v, k) for v in corners) - min(getattr(v, k) for v in corners) for k in "yxz"]
    found = {"board": size(("board",))[:2], "network ports": size(("network ports, sheet",)), "USB ports": size(("USB ports", "USB ports, edge")),
             "pins": size(("pins, collars",))[:2]}
    return {k: {"drawn": [float(v) for v in DRAWING[k]], "built": [round(float(v), 3) for v in found[k]]} for k in found}
