# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The real board, for the films that have to look real: the carrier board of our bench device, as its maker drew it.

The module, the small computer itself, is the one of film_journey.py, read through the stage: there is still one module and not two.
On the real carrier board the side with the processor faces the network ports, so the module is turned half round its processor,
and the lid stays where every camera and lamp expects it. The carrier board is built here from the maker's measured drawing and
photos (CM5-DUAL-ETH-MINI, read on 2026-12-31): one metal housing for both network ports, the two USB ports in one housing, two
buttons, two small plugs and the row of 40 pins. Our colours, no lettering and no maker's mark. The back of the network housing is
plain metal: the maker's photos do not show it. A film that the operator approved keeps the device of film_journey.py as it is.

Its surfaces are those of things that were made and handled (`surfaces` of `look` in brand/motion.json, through the stage): the lid
of the processor is satin and a surface of its own, sheet metal has the lines of its rolling, moulded parts a fine grain. The pins
are drawn in tin: in gold they turn olive under a navy light, and a film has one warm thing.

    real(s)             after it the stage holds the real board. Returns the names of the device, as s.device() does
    mirror(s, card)     a navy card behind the camera: what metal that faces the camera mirrors
    built()             what the drawing says and what stands in the scene, for the review

Millimetres. A place on the board is r from the edge of the network ports and q from the edge of the buttons.
"""
import math

import bmesh
import bpy
from mathutils import Matrix, Vector

# what the maker's drawing says. Width and depth as r, q; heights above the carrier board
DRAWING = {"board": (68.0, 55.0), "network ports": (21.55, 32.3, 13.5), "USB ports": (17.6, 15.1, 15.6), "pins": (5.2, 51.5), "holes": ((24.3, 57.3), (3.5, 51.5), 1.35)}
PORTS = {"network ports": (-2.75, 21.3), "USB ports": (-3.0, 4.4), "pins": (61.7, 1.3)}       # where each begins: r, q. The housings stand out over the edge
MODULE = ("module", "gold rings", "the ring", "processor", "rim of the processor", "memory", "input and output", "radio", "power", "storage", "crystal", "coil", "small parts",
          "copper on the module")                        # what of film_journey.py is the module. Everything else there is its simplified carrier, and goes
FEET = 44.0                                              # behind this line the mesh of small parts holds the feet of the old ports
THICK, WALL = 1.4, 0.3                                   # the carrier board, as thick as the model before had it (the drawing does not say), and the sheet metal of a housing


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

    def block(name, xa, xb, ya, yb, z, h, material, edge=0.12):
        m, a, b = bpy.data.meshes.new(name), (xb - xa) / 2, (yb - ya) / 2
        m.from_pydata([(-a, -b, 0), (a, -b, 0), (a, b, 0), (-a, b, 0), (-a, -b, h), (a, -b, h), (a, b, h), (-a, b, h)], [], [(3, 2, 1, 0), (4, 5, 6, 7), (0, 1, 5, 4), (1, 2, 6, 5), (2, 3, 7, 6), (3, 0, 4, 7)])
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

    # one metal housing for both network ports: closed above, at the sides and behind, open to the outside
    xa, xb, ya, yb = part("network ports")
    high, t = DRAWING["network ports"][2], WALL
    block("network ports, rear", xa, xb, ya, ya + t, under, high, tin, 0.1)
    block("network ports, top", xa, xb, ya, yb, under + high - t, t, tin, 0.1)
    for x in (xa, (xa + xb) / 2 - t / 2, xb - t):
        block("network ports, wall", x, x + t, ya, yb, under, high, tin, 0.08)
    block("network ports, floor", xa, xb, ya, yb, under, 1.6, dark, 0)
    block("network ports, inside", xa + t, xb - t, ya + t, yb - 12.0, under, high - t, dark, 0)
    for k in range(2):                                   # above each port the housing has a frame and two springs
        pa = xa + t + k * ((xb - xa) / 2 - t / 2)
        pb = pa + (xb - xa) / 2 - 1.5 * t
        block("network ports, frame", pa, pb, yb - 0.5, yb, under + high - 3.4, 3.4 - t, tin, 0.08)
        for share in (0.3, 0.7):
            sx = pa + (pb - pa) * share
            block("network ports, spring", sx - 1.0, sx + 1.0, yb - 11.5, yb - 3.0, under + high, 0.22, tin, 0.08)
            for side in (-1.25, 1.25):
                block("network ports, slot", sx + side - 0.14, sx + side + 0.14, yb - 11.5, yb - 3.0, under + high - 0.02, 0.05, dark, 0)

    # the two USB ports, one above the other, in one housing
    xa, xb, ya, yb = part("USB ports")
    high = DRAWING["USB ports"][2]
    block("USB ports", xa, xb, ya, yb - 0.6, under, high, steel, 0.35)
    block("USB ports, edge", xa, xb, yb - 0.9, yb, under, high, steel, 0.2)
    block("USB ports, open", xa + 1.0, xb - 1.0, yb - 0.4, yb + 0.02, under + 8.6, 5.6, dark, 0)
    block("USB ports, tongue", xa + 1.6, xb - 1.6, yb - 0.3, yb + 0.04, under + 10.3, 1.7, grey, 0)
    block("USB ports, open", (xa + xb) / 2 - 4.4, (xa + xb) / 2 + 4.4, yb - 0.4, yb + 0.02, under + 2.0, 3.1, dark, 0)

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

    # the row of 40 pins: two rows of 20, on one foot
    xa, xb, ya, yb = part("pins")
    block("pins, foot", xa, xb, ya, yb, under, 2.54, chip, 0.2)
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

    satin = steel.copy()                                 # the lid of the processor is satin, not rolled sheet: a surface of its own
    satin.name = "lid"
    bpy.data.objects["processor"].data.materials[0] = satin
    for m in (satin, steel, tin, gold, chip, mask, dark, grey, space["copper"]):
        s.worn(m, m.name)
    return space


def mirror(s, card):
    """A navy card behind the camera. A lamp it is not: it lights nothing, and only what mirrors shows it. Without it, metal that faces
    the camera mirrors the black behind us, and no lamp changes a mirror image of nothing."""
    m, n, link = s.nodes_of("the near dark")
    n.clear()
    out, glow = n.new("ShaderNodeOutputMaterial"), n.new("ShaderNodeEmission")
    glow.inputs["Color"].default_value, glow.inputs["Strength"].default_value = s.paint(s.GROUND), card["level"]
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
    housing = ("network ports, rear", "network ports, top", "network ports, wall", "network ports, floor")
    found = {"board": size(("board",))[:2], "network ports": size(housing), "USB ports": size(("USB ports", "USB ports, edge")), "pins": size(("pins, foot",))[:2]}
    return {k: {"drawn": [float(v) for v in DRAWING[k]], "built": [round(float(v), 3) for v in found[k]]} for k in found}
