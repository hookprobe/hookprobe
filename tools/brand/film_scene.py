# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The moving dot grid of a film, drawn by Blender without a window. film.py starts it; it needs nothing but Blender.

    Blender -b --factory-startup -P film_scene.py -- JOB.json

JOB names the film, the format, the colours, where the words stand, and which frames to draw. One dot step is one unit of
length. Everything is a function of the time, so the same job gives the same pictures.
"""
import json
import math
import os
import sys

import bpy
import numpy as np
from mathutils import Euler, Vector

job = json.load(open(sys.argv[sys.argv.index("--") + 1], encoding="utf-8"))
film, form, dots = job["film"], job["film"]["formats"][job["format"]], job["dots"]
beat, FPS, STEP = film["beats"], film["fps"], dots["step"]
W, H = form["size"]
UNIT = form["units"]                                     # pixels in one unit of the drawing area
WIDE = W / UNIT / STEP                                   # steps across the frame when the film comes to rest
LENS, SENSOR = 50.0, 36.0


def srgb(hexed: str) -> np.ndarray:
    return np.array([int(hexed[i:i + 2], 16) / 255 for i in (1, 3, 5)])


def linear(c):
    c = np.asarray(c, dtype=float)
    return np.where(c <= 0.04045, c / 12.92, ((c + 0.055) / 1.055) ** 2.4)


GROUND, DOT, LIT = (srgb(job["colours"][k]) for k in ("ground", "dot", "lit"))


def ease(x, x1=0.2, y1=0.0, x2=0.0, y2=1.0):
    """The brand's standard curve, cubic-bezier(0.2, 0, 0, 1), for numbers and arrays."""
    x = np.clip(np.asarray(x, dtype=float), 0, 1)
    lo, hi = np.zeros_like(x), np.ones_like(x)
    for _ in range(24):
        s = (lo + hi) / 2
        at = 3 * (1 - s) ** 2 * s * x1 + 3 * (1 - s) * s * s * x2 + s ** 3
        lo, hi = np.where(at < x, s, lo), np.where(at < x, hi, s)
    s = (lo + hi) / 2
    return 3 * (1 - s) ** 2 * s * y1 + 3 * (1 - s) * s * s * y2 + s ** 3


def soft(x):
    x = np.clip(x, 0, 1)
    return x * x * (3 - 2 * x)


def between(t, a, b):
    return soft((t - a) / (b - a))


# ── the grid ──────────────────────────────────────────────────────────────────────────────────────────────────────────
rng = np.random.default_rng(film["seed"])
N = 110
gx, gy = np.meshgrid(np.arange(-N, N + 1), np.arange(-N, N + 1))
P = np.stack([gx.ravel(), gy.ravel()], 1).astype(float)      # the lit dot stands at 0, 0
far = np.hypot(P[:, 0], P[:, 1])
hops = np.abs(P).sum(1)
chance, chance2 = rng.random(len(P)), rng.random(len(P))
node = int(np.argmin(far))
x0, y0, x1, y1 = form["rest"]["field"]
u, v = form["rest"]["lit"]
AT_REST = ((P[:, 0] * STEP + u >= x0) & (P[:, 0] * STEP + u <= x1) & (-P[:, 1] * STEP + v >= y0) & (-P[:, 1] * STEP + v <= y1)).astype(float)
SPEED = film["signal"]["hops"] / film["signal"]["seconds"] ** 2


def arrival():
    """When the signal reaches a dot: from neighbour to neighbour, slowly first, then faster."""
    return beat["signal"] + np.sqrt(hops / SPEED) + 0.05 * chance


ARRIVES = arrival()


def shadow_at(t):
    """Where the shadow is, and how large. It crosses the grid, and halts when it is seen."""
    a, b = beat["shadow"], beat["lit"]
    k = 1 - (1 - np.clip((t - a) / (b - a), 0, 1)) ** 1.6
    start, stop = np.array(film["shadow"]["from"], dtype=float), np.array(film["shadow"]["to"], dtype=float)
    creep = np.clip((t - b) / 8, 0, 1)
    return start + (stop - start) * k - np.array([1.5, 0.6]) * creep, film["shadow"]["size"] * (0.75 + 0.25 * k)


def shadow(t):
    c, size = shadow_at(t)
    d = P - c
    turn = np.arctan2(d[:, 1], d[:, 0])
    edge = 1 + 0.10 * np.sin(3 * turn + 0.7 * t) + 0.07 * np.sin(5 * turn - 1.1 * t)
    return soft((1.12 - np.hypot(d[:, 0], d[:, 1] * 1.25) / (size * edge)) / 0.30)


def state(t):
    """Strength (0 to 1) and size of each dot at a moment."""
    rest = dots["strength"]
    on = soft((t - (0.05 + 1.7 * chance + 0.045 * far)) / 0.9) if t < 9 else 1.0
    if t < 0.4:                                          # the first picture is not empty: it is what a phone shows before it plays
        on = np.maximum(on, 0.7 * (chance2 > 0.8) * (far < 16))
    after = t - ARRIVES
    known = soft(after / 0.12)
    flash = known * np.exp(-np.maximum(after, 0) / 0.55)
    hold = known * (1 - between(t, *beat["settle"]))
    dark = shadow(t) * (1 - known) * (1 - between(t, beat["signal"] + 2.2, beat["signal"] + 3.2))
    level = on * (rest * (1 + 0.35 * (1 - flat(t))) + 0.30 * hold + 0.55 * flash) * (1 - dark)
    size = 1 + 0.30 * hold + 0.45 * flash - 0.45 * dark
    keep = 1 - (1 - AT_REST) * soft((t - beat["clear"] - 0.018 * np.abs(P[:, 1]) - 0.010 * np.abs(P[:, 0])) / 0.45)
    return level * keep, size * (0.35 + 0.65 * keep)


def flat(t):
    """0: a lit surface, seen by a camera. 1: the plain brand colours, exactly."""
    return float(between(t, *beat["flat"]))


# ── the camera ────────────────────────────────────────────────────────────────────────────────────────────────────────
keys = form["camera"]


def camera(t):
    """Where the camera looks (steps from the lit dot), how much it leans, turns, how wide it sees, and its opening."""
    times = [k["t"] for k in keys]
    rest = [((W / UNIT / 2) - u) / STEP, -((H / UNIT / 2) - v) / STEP, 0.0, 0.0, math.log(WIDE), 1.0]
    rows = np.array([[k["look"][0], k["look"][1], k["lean"], k["turn"], math.log(k["wide"]), k["blur"]] if "look" in k else rest[:5] + [0.0] for k in keys])
    m = np.zeros_like(rows)                              # smooth through every key, and at a stand at the first and the last
    for i in range(1, len(keys) - 1):
        a, b = (rows[i] - rows[i - 1]) / (times[i] - times[i - 1]), (rows[i + 1] - rows[i]) / (times[i + 1] - times[i])
        m[i] = np.where(a * b > 0, 2 * a * b / np.where(a + b == 0, 1, a + b), 0)
    i = int(np.clip(np.searchsorted(times, t, side="right") - 1, 0, len(keys) - 2))
    h = times[i + 1] - times[i]
    s = float(np.clip((t - times[i]) / h, 0, 1))
    r = (2 * s ** 3 - 3 * s * s + 1) * rows[i] + (s ** 3 - 2 * s * s + s) * h * m[i] + (3 * s * s - 2 * s ** 3) * rows[i + 1] + (s ** 3 - s * s) * h * m[i + 1]
    wide = math.exp(r[4])
    away = wide * LENS / SENSOR * (1 if W >= H else H / W)
    turn = Euler((math.radians(r[2]), 0, math.radians(r[3])), "XYZ")
    return Vector((r[0], r[1], 0)) + turn.to_matrix() @ Vector((0, 0, away)), turn, away, max(0.0, r[5])


def on_screen(t):
    """Where each dot stands in the picture, in pixels, and how far it is."""
    at, turn, _, _ = camera(t)
    q = (np.c_[P, np.zeros(len(P))] - np.array(at)) @ np.array(turn.to_matrix())
    z = np.maximum(-q[:, 2], 1e-3)
    k = max(W, H) * LENS / SENSOR
    return W / 2 + q[:, 0] / z * k, H / 2 - q[:, 1] / z * k, z


def room(t):
    """0 where words stand: the grid goes dark there, so that words always stand on the plain ground."""
    out = np.ones(len(P))
    x, y, _ = on_screen(t)
    for w in job["boxes"]:
        stays = w["out"] >= film["seconds"]              # the last words stand still beside the grid, at the brand's own distance
        pad, edge = (dots["clear"] * UNIT, dots["clear"] * UNIT) if stays else (form["clear"], 1.5 * form["clear"])
        k = min(between(t, w["in"] - 0.45, w["in"] - 0.05), 1 - between(t, w["out"], w["out"] + 0.45))
        if k > 0:
            ax, ay, bx, by = w["box"]
            d = np.maximum(np.maximum(ax - x, x - bx), np.maximum(ay - y, y - by))
            out *= 1 - k * (1 - soft((d - pad) / edge))
    return out


# ── the things in the scene ───────────────────────────────────────────────────────────────────────────────────────────
scene = bpy.context.scene
for thing in list(bpy.data.objects):
    bpy.data.objects.remove(thing)


def add(name, data):
    o = bpy.data.objects.new(name, data)
    scene.collection.objects.link(o)
    return o


def material(name, colour_from, gloss):
    """Flat colour and lit surface in one, mixed by the value `flat`."""
    m = bpy.data.materials.new(name)
    m.use_nodes = True
    n, link = m.node_tree.nodes, m.node_tree.links.new
    n.clear()
    out, mix, glow, body, value = (n.new(k) for k in ("ShaderNodeOutputMaterial", "ShaderNodeMixShader", "ShaderNodeEmission", "ShaderNodeBsdfPrincipled", "ShaderNodeValue"))
    value.label = value.name = "flat"
    colour = colour_from(n, link)
    link(colour, glow.inputs["Color"])
    link(colour, body.inputs["Base Color"])
    body.inputs["Roughness"].default_value = gloss["rough"]
    body.inputs["Specular IOR Level"].default_value = gloss["shine"]
    if gloss["glow"]:
        link(colour, body.inputs["Emission Color"])
        body.inputs["Emission Strength"].default_value = gloss["glow"]
    link(value.outputs[0], mix.inputs[0])
    link(body.outputs[0], mix.inputs[1])
    link(glow.outputs[0], mix.inputs[2])
    link(mix.outputs[0], out.inputs[0])
    return m


def plain(colour):
    def make(n, _):
        rgb = n.new("ShaderNodeRGB")
        rgb.outputs[0].default_value = (*linear(colour), 1)
        return rgb.outputs[0]
    return make


def by_dot(n, _):
    a = n.new("ShaderNodeAttribute")
    a.attribute_type, a.attribute_name = "INSTANCER", "col"
    return a.outputs["Color"]


ground = bpy.data.meshes.new("ground")
G = 4000.0
ground.from_pydata([(-G, -G, 0), (G, -G, 0), (G, G, 0), (-G, G, 0)], [], [(0, 1, 2, 3)])
add("ground", ground)
ground.materials.append(material("ground", plain(GROUND), {"rough": 0.62, "shine": 0.22, "glow": 0.20}))


def dome(name, segments=24, rings=6, height=0.75):
    m = bpy.data.meshes.new(name)
    vs, fs = [(0, 0, height)], []
    for r in range(1, rings + 1):
        a = math.pi / 2 * r / rings
        vs += [(math.sin(a) * math.cos(b), math.sin(a) * math.sin(b), height * math.cos(a)) for b in (2 * math.pi * s / segments for s in range(segments))]
    for s in range(segments):
        fs.append((0, 1 + s, 1 + (s + 1) % segments))
        fs += [(1 + r * segments + s, 1 + (r + 1) * segments + s, 1 + (r + 1) * segments + (s + 1) % segments, 1 + r * segments + (s + 1) % segments) for r in range(rings - 1)]
    m.from_pydata(vs, [], fs)
    m.shade_smooth()
    return m


pins = [dome("a pin near by"), dome("a pin far away", 10, 2)]
pin_look = material("dot", by_dot, {"rough": 0.35, "shine": 0.5, "glow": 0.85})
for i, pin in enumerate(pins):
    pin.materials.append(pin_look)
    pins[i] = add(pin.name, pin)
    pins[i].hide_render = pins[i].hide_viewport = True

points = bpy.data.meshes.new("grid")
points.from_pydata([(x, y, 0) for x, y in P], [], [])
for name, kind in (("size", "FLOAT"), ("col", "FLOAT_COLOR"), ("near", "BOOLEAN"), ("far", "BOOLEAN")):
    points.attributes.new(name, kind, "POINT")
points.attributes.new("id", "INT", "POINT").data.foreach_set("value", np.arange(len(P), dtype=np.int32))      # motion blur follows a dot by its number
grid = add("grid", points)
tree = bpy.data.node_groups.new("a pin on every point", "GeometryNodeTree")
tree.interface.new_socket("Geometry", in_out="INPUT", socket_type="NodeSocketGeometry")
tree.interface.new_socket("Geometry", in_out="OUTPUT", socket_type="NodeSocketGeometry")
start, end, both = (tree.nodes.new(k) for k in ("NodeGroupInput", "NodeGroupOutput", "GeometryNodeJoinGeometry"))


def said(name, kind):
    n = tree.nodes.new("GeometryNodeInputNamedAttribute")
    n.data_type, n.inputs["Name"].default_value = kind, name
    return n.outputs[0]


for pin, name in zip(pins, ("near", "far")):              # only what the camera sees is drawn, and what is small is drawn simply
    put, what = tree.nodes.new("GeometryNodeInstanceOnPoints"), tree.nodes.new("GeometryNodeObjectInfo")
    what.inputs["Object"].default_value = pin
    for a, b in ((start.outputs[0], "Points"), (said(name, "BOOLEAN"), "Selection"), (what.outputs["Geometry"], "Instance"), (said("size", "FLOAT"), "Scale")):
        tree.links.new(a, put.inputs[b])
    tree.links.new(put.outputs[0], both.inputs[0])
tree.links.new(both.outputs[0], end.inputs[0])
grid.modifiers.new("pins", "NODES").node_group = tree

lit_look = {"rough": 0.4, "shine": 0.3, "glow": 1.0}
lamp_mesh = dome("lit", 64, 14)
lamp_mesh.materials.append(material("lit", plain(LIT), lit_look))
lamp = add("lit", lamp_mesh)
RING = 160
ring_mesh = bpy.data.meshes.new("ring")
ring_mesh.from_pydata([(0, 0, 0)] * (2 * RING), [], [(2 * i, 2 * i + 1, 2 * ((i + 1) % RING) + 1, 2 * ((i + 1) % RING)) for i in range(RING)])
ring_mesh.materials.append(lamp_mesh.materials[0])
ring = add("ring", ring_mesh)
around = np.array([(math.cos(2 * math.pi * i / RING), math.sin(2 * math.pi * i / RING)) for i in range(RING)])

glow = add("light of the lit dot", bpy.data.lights.new("lit", "POINT"))
glow.data.color, glow.data.shadow_soft_size, glow.location = linear(LIT), 0.3, (0, 0, 1.1)
sky = add("sky", bpy.data.lights.new("sky", "AREA"))
sky.data.shape, sky.data.size, sky.data.specular_factor = "DISK", 34, 0.25
sky.location = (-16, 24, 26)
sky.rotation_euler = (Vector((1, 2, 0)) - sky.location).to_track_quat("-Z", "Y").to_euler()
scene.world = bpy.data.worlds.new("night")
scene.world.use_nodes = True
scene.world.node_tree.nodes["Background"].inputs[1].default_value = 0.0

eye = bpy.data.cameras.new("eye")
cam = add("eye", eye)
eye.lens, eye.sensor_width, eye.sensor_fit = LENS, SENSOR, "AUTO"
eye.clip_end = 9000
eye.dof.use_dof = True
scene.camera = cam

last = int(film["seconds"] * FPS)
for f in range(last + 1):
    at, turn, away, blur = camera(f / FPS)
    cam.location, cam.rotation_euler = at, turn
    eye.dof.focus_distance = away
    eye.dof.aperture_fstop = 0.11 * (8 / away) ** 0.5 / max(blur, 1e-3) if blur > 0.004 else 500
    for thing, path in ((cam, "location"), (cam, "rotation_euler"), (eye.dof, "focus_distance"), (eye.dof, "aperture_fstop")):
        thing.keyframe_insert(path, frame=f + 1)


def at_time(sc, *_):
    """Set everything that is not the camera."""
    t = (sc.frame_current_final - 1) / FPS
    f = flat(t)
    level, size = state(t)
    level = level * room(t)
    level[node] *= 1 - between(t, beat["lit"], beat["lit"] + 0.3)
    colour = GROUND * (0.45 + 0.55 * f) * (1 - level[:, None]) + DOT * level[:, None]
    rgba = np.c_[linear(colour), np.ones(len(P))].astype(np.float32)
    points.attributes["col"].data.foreach_set("color", rgba.ravel())
    x, y, z = on_screen(t)
    wide = size * dots["dot"] / STEP
    big = wide * max(W, H) * LENS / SENSOR / z            # half the width of a dot, in pixels
    blur = 40 + big
    seen = (level > 0.004) & (z > 0.05) & (x > -blur) & (x < W + blur) & (y > -blur) & (y < H + blur)
    points.attributes["size"].data.foreach_set("value", wide.astype(np.float32))
    points.attributes["near"].data.foreach_set("value", seen & (big > 5))
    points.attributes["far"].data.foreach_set("value", seen & (big <= 5))
    points.update_tag()
    k = float(ease((t - beat["lit"]) / 0.48))
    r = float(ease((t - beat["lit"] - 0.10) / 0.9))
    lamp.scale = [max(1e-4, k * dots["node"] / STEP)] * 3
    lamp.hide_render = ring.hide_render = t < beat["lit"]
    half = dots["line"] / 2 / STEP
    outer, inner = r * dots["ring"] / STEP + half, max(0.0, r * dots["ring"] / STEP - half)
    co = np.empty((2 * RING, 3), dtype=np.float32)
    co[0::2, :2], co[1::2, :2], co[:, 2] = around * outer, around * inner, 0.012
    ring_mesh.vertices.foreach_set("co", co.ravel())
    ring_mesh.update()
    glow.data.energy = 26 * k * (1 + 0.5 * math.exp(-max(0, t - beat["lit"]) / 0.4)) * (1 - f)
    sky.data.energy = film["light"] * float(between(t, -1.2, 2.6)) * (1 - 0.45 * float(between(t, beat["shadow"], beat["lit"]))) * (1 + 0.6 * float(between(t, beat["signal"], beat["signal"] + 2.5)))
    sky.data.use_shadow = t < beat["signal"] + 0.8       # seen from far above, the light would leave a dark spot under itself
    for m in bpy.data.materials:
        if m.node_tree and "flat" in m.node_tree.nodes:
            m.node_tree.nodes["flat"].outputs[0].default_value = f


bpy.app.handlers.frame_change_pre.append(at_time)

r = scene.render
r.engine = "BLENDER_EEVEE"
r.resolution_x, r.resolution_y, r.resolution_percentage, r.fps = W, H, job.get("percent", 100), FPS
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
