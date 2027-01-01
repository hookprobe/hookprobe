# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Measure what the rules of the look ask of a film that is drawn in a light of brand/motion.json.

film_review.py builds the scene and calls `look`. What can be read from the scene is read there: the lamps and their side, the sizes
of the real board, the surfaces, the finishing, the rests, the pace and the sound. What only a drawn picture shows is read from the
pictures of the job, where it names their folder: the brightest part, the dark, the colours, the top of the scale and the depth.
film_craft.looks says what is right about these facts, with the numbers of `look` in brand/motion.json. Nothing is drawn or changed.
"""
import math
import os

import bmesh
import bpy
import numpy as np
from mathutils import Vector

from film_kit import SENSOR

GRID = 64                                                # rays across a picture: enough to say what fills a twentieth of it
LUMA = np.array([0.2126, 0.7152, 0.0722], np.float32)


def frames(s, every):
    """Every `every`-th picture, and the first and the last one of each shot."""
    cuts = [round(c * s.fps) + 1 for c in getattr(s, "cuts", ())]
    return sorted({*range(1, s.last + 1, every), 1, s.last, *cuts, *(c - 1 for c in cuts)})


def subject(s, t):
    """What the film watches at a time, and how wide it is. A film says it as `subject`; where it does not, it is the lit dot."""
    if getattr(s, "subject", None):
        point, wide = s.subject(t)
        return Vector(point), float(wide)
    o = bpy.data.objects.get("the lit one")
    return (o.matrix_world.translation.copy(), float(o.dimensions.x)) if o else (Vector(s.at(t)[3]["sharp"]), 0.0)


def there(o):
    """A thing is in the picture that is set now."""
    return not o.hide_render


def lamps(s, job):
    """Every lamp, wall and card of the light has a job in its data, and every lamp of the scene is one of them."""
    lights, named, missing = [job["light"], *([job["then"]] if job.get("then") else [])], {"its light"}, []
    for light in lights:
        for lamp in light["lamps"]:
            named.add(lamp["id"])
            missing += [] if lamp.get("job", "").strip() else [lamp["id"]]
        missing += [k for k in ("horizon", "ground", "things", "lit", "card") if k in light and not light[k].get("job", "").strip()]
    strangers = sorted({o.name for o in bpy.data.objects if o.type == "LIGHT" and o.name.split(".")[0] not in named})
    return {"without a job": sorted(set(missing)) + strangers, "sky": round(float(s.air.inputs[1].default_value), 4)}


def shots(s):
    """Each shot: how long it is, its lens, how much of the picture its subject fills, and on which side of the subject its lamps stand."""
    out, ends = [], [*getattr(s, "cuts", ()), s.seconds]
    for shot, end in zip(s.shots, ends):
        sides, fills = [], []
        for t in (shot["from"], end - 1 / s.fps):
            s.scene.frame_set(round(t * s.fps) + 1)
            bpy.context.view_layer.update()
            place, _, _, _ = s.at(t)
            point, wide = subject(s, t)
            fills.append(wide / max(1e-9, (point - place).length * SENSOR / shot["lens"]))
            eye = Vector(((place - point).x, (place - point).y))
            for o in bpy.data.objects:
                if o.type == "LIGHT" and o.data.type in ("AREA", "SPOT") and there(o):
                    lamp = Vector(((o.matrix_world.translation - point).x, (o.matrix_world.translation - point).y))
                    if eye.length > 1e-6 and lamp.length > 1e-6:
                        sides.append(round(math.degrees(eye.angle(lamp)), 1))
        out.append({"from": round(float(shot["from"]), 3), "to": round(float(end), 3), "lens": float(shot["lens"]), "fills": round(max(fills), 3), "side": min(sides) if sides else None})
    return out


def lives(s, a, b):
    """While the camera stands from a to b, something else changes: any number with keys, but not where the camera is."""
    first, last = int(a * s.fps) + 1, min(s.last, int(b * s.fps) + 1)
    own = getattr(s.eye.animation_data, "action", None)
    for action in bpy.data.actions:
        if action == own:
            continue
        for layer in action.layers:
            for strip in layer.strips:
                for bag in strip.channelbags:
                    for c in bag.fcurves:
                        if c.data_path != "hide_render":
                            v = [c.evaluate(f) for f in range(first, last + 1)]
                            if max(v) - min(v) > 1e-4 * max(1.0, abs(v[0])):
                                return True
    return False


def finish(scene):
    """The steps between the drawn picture and the file, in their order, by the names of their nodes. None: the picture goes out as it is drawn."""
    tree = getattr(scene, "compositing_node_group", None) or getattr(scene, "node_tree", None)
    if not tree:
        return []
    node, names = next((n for n in tree.nodes if n.type in ("GROUP_OUTPUT", "COMPOSITE")), None), []
    while node:
        link = next((link for i in node.inputs for link in i.links), None)
        node = link.from_node if link else None
        if node and node.type not in ("R_LAYERS", "GROUP_INPUT"):
            names.append(node.label or node.name)
    return names[::-1]


def edge(o, graph):
    """The sharpest edge of a thing as it is drawn, in degrees: 90 is the edge of a box, a rounded edge has a few small ones."""
    try:
        body = o.evaluated_get(graph)
        mesh = body.to_mesh()
    except RuntimeError:
        return 0.0
    b = bmesh.new()
    b.from_mesh(mesh)
    worst = max((e.calc_face_angle(0.0) for e in b.edges if len(e.link_faces) == 2), default=0.0)
    b.free()
    body.to_mesh_clear()
    return round(math.degrees(worst), 1)


def skin(o, index):
    """The name of the surface that a ray met. A thing that only sets copies of another one on its points has the surface of that one."""
    slot = o.data.polygons[index].material_index if o.type == "MESH" and not o.modifiers and index < len(o.data.polygons) else 0
    if slot < len(o.material_slots) and o.material_slots[slot].material:
        return o.material_slots[slot].material.name
    for m in o.modifiers:
        for n in m.node_group.nodes if m.type == "NODES" and m.node_group else ():
            copy = n.inputs[0].default_value if n.type == "OBJECT_INFO" else None
            if copy and copy.material_slots and copy.material_slots[0].material:
                return copy.material_slots[0].material.name
    return "none"


def cast(s, f):
    """Rays through one picture: for each, how far away the first thing is, how soft the lens draws it there, and its surface."""
    t = (f - 1) / s.fps
    s.scene.frame_set(f)
    hidden = {o: o.hide_viewport for o in bpy.data.objects}
    for o in bpy.data.objects:                           # a ray meets what the eye of the workshop sees: let it see what the film shows
        o.hide_viewport = o.hide_render
    bpy.context.view_layer.update()
    graph = bpy.context.evaluated_depsgraph_get()
    place, turn, _, shot = s.at(t)
    turn, down = turn.to_matrix(), round(GRID * s.h / s.w)
    lens, sharp, stop = shot["lens"] / 1000, float(s.eye.data.dof.focus_distance), float(s.eye.data.dof.aperture_fstop)
    far, soft, skins = np.full((down, GRID), np.inf), np.zeros((down, GRID)), np.empty((down, GRID), object)
    for j in range(down):
        for i in range(GRID):
            way = (turn @ Vector((((i + 0.5) / GRID - 0.5) * SENSOR / shot["lens"], (0.5 - (j + 0.5) / down) * SENSOR / shot["lens"] * s.h / s.w, -1.0))).normalized()
            hit, at, _, index, o, _ = s.scene.ray_cast(graph, place, way, distance=9000)
            skins[j, i] = None
            if hit:
                far[j, i] = (at - place).dot(turn @ Vector((0, 0, -1)))
                skins[j, i] = (o.name, skin(o, index))
    with np.errstate(divide="ignore", invalid="ignore"):   # how wide the lens draws a point that is not at the sharp distance, as a part of the picture's width
        soft = lens / stop * lens * np.abs(1 - sharp / far) / max(1e-9, sharp - lens) / (SENSOR / 1000)
    for o, was in hidden.items():
        o.hide_viewport = was
    return far, soft, skins, sharp, graph


def surfaces(s, pictures):
    """The surfaces that fill a part of a picture: how much at most, whether their shine changes across them, and their sharpest edge."""
    most, things = {}, {}
    for f in pictures:
        _, _, skins, _, graph = cast(s, f)
        flat = [x for x in skins.ravel() if x]
        for name in {x[1] for x in flat}:
            share = sum(1 for x in flat if x[1] == name) / skins.size
            if share > most.get(name, 0):
                most[name] = share
                owners = [x[0] for x in flat if x[1] == name]
                things[name] = (max(set(owners), key=owners.count), f)
    out = []
    for name, share in sorted(most.items(), key=lambda kv: -kv[1]):
        m = bpy.data.materials.get(name)
        skin = next((n for n in m.node_tree.nodes if n.type == "BSDF_PRINCIPLED"), None) if m and m.node_tree else None
        if not skin or any(n.type == "EMISSION" for n in m.node_tree.nodes):
            continue                                     # a light or a dark wall is no surface
        o, f = things[name]
        s.scene.frame_set(f)
        bpy.context.view_layer.update()
        rounded = any(n.type == "BEVEL" and n.outputs[0].links for n in m.node_tree.nodes)
        out.append({"surface": name, "fills": round(share, 3), "changes": bool(skin.inputs["Roughness"].links), "edge": 0.0 if rounded else edge(bpy.data.objects[o], bpy.context.evaluated_depsgraph_get())})
    return out


def read(path):
    i = bpy.data.images.load(path)
    i.colorspace_settings.name = "Non-Color"
    w, h = i.size
    px = np.empty(w * h * 4, np.float32)
    i.pixels.foreach_get(px)
    bpy.data.images.remove(i)
    return px.reshape(h, w, 4)[::-1, :, :3]


def hue(colour):
    r, g, b = (float(v) for v in colour)
    return (math.degrees(math.atan2(math.sqrt(3) * (g - b), 2 * r - g - b)) + 360) % 360


def picture(s, f, path, n):
    """One drawn picture, in the numbers that the rules ask for."""
    t, a = (f - 1) / s.fps, read(path)
    h, w = a.shape[:2]
    point, _ = subject(s, t)
    s.scene.frame_set(f)
    x, y = s.seen(t, point)
    light = a @ LUMA
    ys, xs = np.nonzero(light >= np.quantile(light, 0.98))
    top, low = a.max(2), a.min(2)
    k = int(n["top"][3])                                 # the brightest point is a block of points: grain lifts a single one, and that is no light
    held = np.cumsum(np.cumsum(np.pad(top, ((1, 0), (1, 0))), 0), 1)
    most = float(((held[k:, k:] - held[:-k, k:] - held[k:, :-k] + held[:-k, :-k]) / (k * k)).max())
    coloured = (np.where(top > 0, (top - low) / np.maximum(top, 1e-6), 0) > 0.25) & (top > n["dark"][0] / 255)
    turn = (np.degrees(np.arctan2(math.sqrt(3) * (a[..., 1] - a[..., 2]), 2 * a[..., 0] - a[..., 1] - a[..., 2])) + 360) % 360
    near = lambda to, by: np.abs((turn - to + 180) % 360 - 180) <= by
    warm, cool = coloured & near(hue(s.LIT), n["warm"][2]), coloured & near(hue(s.GROUND), n["warm"][3])
    out = {"picture": f, "away": round(float(math.hypot(xs.mean() - x * w / s.w, ys.mean() - y * h / s.h)) / w, 4), "dark": round(float((top < n["dark"][0] / 255).mean()), 4),
           "warm": round(float(warm.mean()), 4), "third": round(float((coloured & ~warm & ~cool).mean()), 4), "top": math.floor(most * 255 + 1e-4), "burnt": round(float((low > n["top"][1] / 255).mean()), 4)}
    far, soft, _, sharp, _ = cast(s, f)
    down = far.shape[0]
    cell = lambda v: v[:h // down * down, :w // GRID * GRID].reshape(down, h // down, GRID, w // GRID)
    edges = np.zeros_like(light)
    edges[:-1, :-1] = np.abs(np.diff(light, axis=1))[:-1] + np.abs(np.diff(light, axis=0))[:, :-1]
    edges, lights = cell(edges).mean((1, 3)), cell(light).mean((1, 3))
    front, back, clear = (soft >= n["depth"][0]) & (far < sharp), (soft >= n["depth"][0]) & (far > sharp), soft <= n["depth"][1]
    mean = lambda v, where: round(float(v[where].mean()) * 255, 2) if where.any() else None
    out.update(front=round(float(front.mean()), 3), back=round(float(back.mean()), 3), sharp=round(float(clear.mean()), 3),
               edges=[mean(edges, clear), mean(edges, back)], lights=[mean(lights, front), mean(lights, clear)])
    return out


def look(s, job, cues, camera, n):
    """All the facts. `n` are the numbers of `look` in brand/motion.json, `camera` what film_review.py measured of the camera."""
    import film_board
    at = frames(s, int(n["every"]))
    facts = {"fps": s.fps, "lamps": lamps(s, job), "shots": shots(s), "sizes": film_board.built(), "surfaces": surfaces(s, at[::3] + [at[-1]]), "finish": finish(s.scene),
             "rests": [{"from": a, "to": b, "lives": lives(s, a, b)} for a, b in (camera or {}).get("rests", [])], "peak": getattr(s, "peak", None),
             "sound": {"events": sorted(k for k in s.moments if k != "felt"), "cues": [{"play": c.get("play"), "on": c.get("on")} for c in cues or []]}}
    folder = job.get("pictures")
    if folder:
        files = {f: os.path.join(folder, f"{f:04d}.png") for f in at}
        facts["pictures"] = [picture(s, f, path, n) for f, path in files.items() if os.path.isfile(path)]
        for p in facts["pictures"]:
            p["shot"] = max(k for k, shot in enumerate(s.shots) if shot["from"] <= (p["picture"] - 1) / s.fps + 1e-9 or k == 0)
    return facts

