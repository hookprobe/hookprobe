# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The parts that the techniques of the motion library are built from, inside Blender: fields, clouds of dots, a camera with weight.

Nothing is drawn here. film_examples.py and film_lab.py import it; brand/11-motion-library.md says which technique uses what.
Every movement is a key frame or a node, so the saved .blend plays in Blender without this file. A Simulation Zone remembers the picture
before, so `Stage.draw` calculates all of it first and draws afterwards: then a picture is the same, whichever others are drawn.
"""
import json
import math
import os
import sys

import bpy
import numpy as np
from mathutils import Euler, Vector

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import film_moves as mv  # noqa: E402
import techniques  # noqa: E402

LENS, SENSOR = 50.0, 36.0


def srgb(hexed):
    return np.array([int(hexed[i:i + 2], 16) / 255 for i in (1, 3, 5)])


def linear(c):
    c = np.asarray(c, dtype=float)
    return np.where(c <= 0.04045, c / 12.92, ((c + 0.055) / 1.055) ** 2.4)


# ── fields: Geometry Nodes, written as sums ───────────────────────────────────────────────────────────────────────────
class Field:
    """A value that every point has its own of. `a * 2 + b` builds the nodes for it."""

    def __init__(self, net, socket):
        self.net, self.socket = net, socket

    def _do(self, op, other, turned=False):
        return self.net.math(op, *((other, self) if turned else (self, other)))
    __add__, __radd__ = (lambda s, o: s._do("ADD", o)), (lambda s, o: s._do("ADD", o))
    __mul__, __rmul__ = (lambda s, o: s._do("MULTIPLY", o)), (lambda s, o: s._do("MULTIPLY", o))
    __sub__, __rsub__ = (lambda s, o: s._do("SUBTRACT", o)), (lambda s, o: s._do("SUBTRACT", o, True))
    __truediv__, __pow__ = (lambda s, o: s._do("DIVIDE", o)), (lambda s, o: s._do("POWER", o))
    __gt__, __lt__ = (lambda s, o: s._do("GREATER_THAN", o)), (lambda s, o: s._do("LESS_THAN", o))


class Net:
    """One tree of Geometry Nodes on one object."""

    def __init__(self, stage, thing, name):
        self.stage, self.tree = stage, bpy.data.node_groups.new(name, "GeometryNodeTree")
        for way in ("INPUT", "OUTPUT"):
            self.tree.interface.new_socket("Geometry", in_out=way, socket_type="NodeSocketGeometry")
        self.start = self.tree.nodes.new("NodeGroupInput").outputs[0]
        self.end = self.tree.nodes.new("NodeGroupOutput").inputs[0]
        thing.modifiers.new(name, "NODES").node_group = self.tree

    def put(self, value, socket):
        if isinstance(value, Field):
            value = value.socket
        if isinstance(value, bpy.types.NodeSocket):
            self.tree.links.new(value, socket)
        elif value is not None:
            socket.default_value = value

    def node(self, kind, *inputs, out=0, named=None, **props):
        """A node with its settings (`props`), its inputs in order, or by name (`named`)."""
        n = self.tree.nodes.new(kind)
        for k, v in props.items():
            setattr(n, k, v)
        live = [s for s in n.inputs if s.enabled]
        for v, s in zip(inputs, live):
            self.put(v, s)
        for k, v in (named or {}).items():
            self.put(v, next(s for s in live if s.name == k))
        got = [s for s in n.outputs if s.enabled]
        return Field(self, got[out] if isinstance(out, int) else next(s for s in got if s.name == out))

    def math(self, op, *a, clamp=False):
        return self.node("ShaderNodeMath", *a, operation=op, use_clamp=clamp)

    def track(self, f, name="track"):
        """A number that changes with the time: any function of the second, as key frames."""
        n = self.tree.nodes.new("ShaderNodeValue")
        n.label = name
        self.stage.keys(n.outputs[0], "default_value", f)
        return Field(self, n.outputs[0])

    def said(self, name, kind="FLOAT"):
        return self.node("GeometryNodeInputNamedAttribute", name, data_type=kind)

    def keep(self, geometry, name, value, kind="FLOAT", domain="POINT"):
        return self.node("GeometryNodeStoreNamedAttribute", named={"Geometry": geometry, "Name": name, "Value": value}, data_type=kind, domain=domain)

    def between(self, x, a, b, c=0.0, d=1.0):
        """From a to b, soft at both ends, as c to d."""
        return self.node("ShaderNodeMapRange", x, a, b, c, d, interpolation_type="SMOOTHSTEP")

    def noise(self, at, scale, time=0.0, detail=1.0):
        """From 0 to 1, soft in place and time, and always the same for the same place and time."""
        return self.node("ShaderNodeTexNoise", named={"Vector": at, "W": time, "Scale": scale, "Detail": detail}, noise_dimensions="4D")

    def drift(self, at, scale, time, much):
        """A push in some direction from noise: its middle is nowhere."""
        away = self.node("ShaderNodeVectorMath", self.node("ShaderNodeTexNoise", named={"Vector": at, "W": time, "Scale": scale, "Detail": 1.0}, noise_dimensions="4D", out="Color"), (0.5, 0.5, 0.5), operation="SUBTRACT")
        return self.node("ShaderNodeVectorMath", away, named={"Scale": much}, operation="SCALE")

    def chance(self, a=0.0, b=1.0, seed=0):
        return self.node("FunctionNodeRandomValue", named={"Min": a, "Max": b, "Seed": seed}, data_type="FLOAT")

    def where(self):
        return self.node("GeometryNodeInputPosition")

    def part(self, vector, axis):
        return self.node("ShaderNodeSeparateXYZ", vector, out=axis)

    def far(self, a, b=(0, 0, 0)):
        return self.node("ShaderNodeVectorMath", a, b, operation="DISTANCE", out="Value")

    def room(self, place, boxes, soft=0.035):
        """1, and 0 where a word stands in the picture: the dots make room for what must be read, wherever the camera is.
        `boxes` are (from, to, [left, top, right, bottom]) in seconds and pixels. Nothing moves away: the dots there go dark."""
        s, k = self.stage, max(self.stage.w, self.stage.h) * LENS / SENSOR
        axis = lambda i: self.node("ShaderNodeCombineXYZ", *(self.track(lambda t, i=i, j=j: s.at(t)[1].to_matrix()[j][i]) for j in range(3)))
        eye = self.node("ShaderNodeCombineXYZ", *(self.track(lambda t, j=j: s.at(t)[0][j]) for j in range(3)))
        off = self.node("ShaderNodeVectorMath", place, eye, operation="SUBTRACT")
        x, y, z = (self.node("ShaderNodeVectorMath", off, axis(i), operation="DOT_PRODUCT", out="Value") for i in range(3))
        x, y, clear, edge = x / z * -k + s.w / 2, y / z * k + s.h / 2, None, soft * s.w
        for a, b, (left, top, right, bottom) in boxes:
            away = self.math("MAXIMUM", self.math("MAXIMUM", left - x, x - right), self.math("MAXIMUM", top - y, y - bottom))
            here = 1 - (1 - self.between(away, 0.3 * edge, edge)) * self.track(lambda t, a=a, b=b: float(mv.between(t, a - 0.5, a) * (1 - mv.between(t, b, b + 0.5))))
            clear = here if clear is None else clear * here
        return 1.0 if clear is None else clear

    def move(self, geometry, by):
        return self.node("GeometryNodeSetPosition", named={"Geometry": geometry, "Offset": by})

    def mix(self, k, a, b):
        return self.node("ShaderNodeMix", named={"Factor": k, "A": a, "B": b}, data_type="RGBA", clamp_factor=True)

    def colour(self, level, colour, ground=None):
        """A dot that is off has the colour of the ground, so it is never a dark speck."""
        return self.mix(level, self.stage.paint(self.stage.GROUND * 0.6 if ground is None else ground), colour if isinstance(colour, Field) else self.stage.paint(colour))

    def simulate(self, geometry, step, **state):
        """A Simulation Zone. `state` names the fields that it remembers; `step(geometry, fields)` returns the next (geometry, fields)."""
        a, b = self.tree.nodes.new("GeometryNodeSimulationInput"), self.tree.nodes.new("GeometryNodeSimulationOutput")
        a.pair_with_output(b)
        for k in state:
            b.state_items.new("FLOAT", k)
            b.state_items[k].attribute_domain = "POINT"
        self.put(geometry, a.inputs["Geometry"])
        for k, v in state.items():
            self.put(v, a.inputs[k])
        shape, now = step(Field(self, a.outputs["Geometry"]), {k: Field(self, a.outputs[k]) for k in state})
        self.put(shape, b.inputs["Geometry"])
        for k, v in now.items():
            self.put(v, b.inputs[k])
        return Field(self, b.outputs["Geometry"]), {k: Field(self, b.outputs[k]) for k in state}

    def dots(self, points, shape, size, colour):
        """A dot on every point that has a size. The colour is each dot's own."""
        kept = self.keep(self.keep(points, "col", colour, "FLOAT_COLOR"), "size", size)
        kept = self.node("GeometryNodeSetID", named={"Geometry": kept, "ID": self.node("GeometryNodeInputIndex")})      # a number that stays, or the motion blur joins one dot to another when a third one goes
        what = self.node("GeometryNodeObjectInfo", shape, out="Geometry")
        return self.node("GeometryNodeInstanceOnPoints", named={"Points": kept, "Selection": self.said("size") > 0.0005, "Instance": what, "Scale": self.said("size")})

    def done(self, *shapes):
        self.put(shapes[0] if len(shapes) == 1 else self.join(shapes), self.end)

    def join(self, shapes):
        n = self.tree.nodes.new("GeometryNodeJoinGeometry")
        for s in shapes:
            self.tree.links.new(s.socket, n.inputs[0])
        return Field(self, n.outputs[0])


# ── the stage: colours, things, light, eye ────────────────────────────────────────────────────────────────────────────
class Stage:
    def __init__(self, job):
        self.job, self.fps, self.seconds = job, job["fps"], job["seconds"]
        (self.w, self.h), self.last = job["size"], int(round(job["seconds"] * job["fps"]))
        self.GROUND, self.GREY, self.LIT, self.EVENT, self.WHITE = (srgb(job["colours"][k]) for k in ("ground", "dot", "lit", "event", "white"))
        d = job["dots"]
        self.STEP = d["step"]
        self.DOT, self.NODE, self.RING, self.LINE, self.REST = (*(d[k] / d["step"] for k in ("dot", "node", "ring", "line")), d["strength"])
        self.scene, self.moments, self.eye = bpy.context.scene, {}, None
        for thing in list(bpy.data.objects):
            bpy.data.objects.remove(thing)
        self.scene.frame_start, self.scene.frame_end, self.scene.render.fps = 1, self.last, self.fps
        self.world = bpy.data.worlds.new("dark")
        self.scene.world = self.world
        self.world.use_nodes = True
        n, link = self.world.node_tree.nodes, self.world.node_tree.links.new
        self.air, self.back, eye, both = n["Background"], n.new("ShaderNodeBackground"), n.new("ShaderNodeLightPath"), n.new("ShaderNodeMixShader")
        for one, level in ((self.air, 0.0), (self.back, 1.0)):               # `air` lights the things, `back` is what the eye sees behind them
            one.inputs[0].default_value, one.inputs[1].default_value = self.paint(self.GROUND * 0.6), level
        for a, b in ((eye.outputs["Is Camera Ray"], both.inputs[0]), (self.air.outputs[0], both.inputs[1]), (self.back.outputs[0], both.inputs[2]), (both.outputs[0], n["World Output"].inputs[0])):
            link(a, b)

    @staticmethod
    def paint(colour):
        return (*(float(x) for x in linear(colour)), 1.0)

    def add(self, name, data=None, at=(0, 0, 0)):
        o = bpy.data.objects.new(name, data)
        self.scene.collection.objects.link(o)
        o.location = at
        return o

    def keys(self, owner, path, f, index=-1):
        """Any function of the second as key frames, straight from one picture to the next. What does not change gets one key."""
        values = [f(i / self.fps) for i in range(self.last + 1)]
        same = all(np.allclose(v, values[0]) for v in values)
        for i, v in enumerate(values[:1] if same else values):
            if index < 0:
                setattr(owner, path, tuple(map(float, v)) if np.ndim(v) else float(v))
            else:
                getattr(owner, path)[index] = float(v)
            owner.keyframe_insert(path, index=index, frame=i + 1)

    def shown(self, thing, f):
        """A thing is there while f(t) is true."""
        before = None
        for i in range(self.last + 1):
            now = not f(i / self.fps)
            if now != before:
                thing.hide_render = before = now
                thing.keyframe_insert("hide_render", frame=i + 1)

    # materials
    def nodes_of(self, name):
        m = bpy.data.materials.new(name)
        m.use_nodes = True
        return m, m.node_tree.nodes, m.node_tree.links.new

    def solid(self, name, colour, rough=0.5, metal=0.0, shine=0.5, glow=0.0):
        m, n, _ = self.nodes_of(name)
        b = n["Principled BSDF"]
        b.inputs["Base Color"].default_value = b.inputs["Emission Color"].default_value = self.paint(colour)
        for k, v in (("Roughness", rough), ("Metallic", metal), ("Specular IOR Level", shine), ("Emission Strength", glow)):
            b.inputs[k].default_value = v
        return m

    def own_light(self, name, source="INSTANCER", shade=0.35):
        """A thing with a colour of its own, exact whatever the light does. `shade` is how dark its far side gets: 1 is flat."""
        m, n, link = self.nodes_of(name)
        n.clear()
        o, e, c = n.new("ShaderNodeOutputMaterial"), n.new("ShaderNodeEmission"), n.new("ShaderNodeAttribute")
        c.attribute_type, c.attribute_name = source, "col"
        link(e.outputs[0], o.inputs[0])
        g, d, r, x = n.new("ShaderNodeNewGeometry"), n.new("ShaderNodeVectorMath"), n.new("ShaderNodeMapRange"), n.new("ShaderNodeMixRGB")
        d.operation, d.inputs[1].default_value = "DOT_PRODUCT", Vector((-0.45, 0.6, 0.66)).normalized()
        r.inputs["From Min"].default_value, r.inputs["To Min"].default_value = -0.35, shade
        x.blend_type, x.inputs[0].default_value = "MULTIPLY", 1.0
        for a, b in ((g.outputs["Normal"], d.inputs[0]), (d.outputs["Value"], r.inputs["Value"]), (c.outputs["Color"], x.inputs[1]), (r.outputs[0], x.inputs[2]), (x.outputs[0], e.inputs["Color"])):
            link(a, b)
        return m

    def tinted(self, name, f, strength=1.0):
        """A light colour that changes with the time: f(t) is an sRGB colour."""
        m, n, link = self.nodes_of(name)
        n.clear()
        o, e = n.new("ShaderNodeOutputMaterial"), n.new("ShaderNodeEmission")
        e.inputs["Strength"].default_value = strength
        link(e.outputs[0], o.inputs[0])
        self.keys(e.inputs["Color"], "default_value", lambda t: self.paint(f(t)))
        return m

    def picture(self, name, path, level, size, at=(0, 0, 0)):
        """A flat picture with its own colours, for a real screen or the logo. level(t) from 0 to 1 is how much of it is there."""
        m, n, link = self.nodes_of(name)
        n.clear()
        o, e, i, mix, clear, k = (n.new("ShaderNode" + x) for x in ("OutputMaterial", "Emission", "TexImage", "MixShader", "BsdfTransparent", "Math"))
        i.image, k.operation = bpy.data.images.load(path), "MULTIPLY"
        for a, b in ((i.outputs["Color"], e.inputs["Color"]), (i.outputs["Alpha"], k.inputs[0]), (k.outputs[0], mix.inputs[0]), (clear.outputs[0], mix.inputs[1]), (e.outputs[0], mix.inputs[2]), (mix.outputs[0], o.inputs[0])):
            link(a, b)
        self.keys(k.inputs[1], "default_value", level)
        m.surface_render_method = "BLENDED"
        w, h = size[0] / 2, size[0] * i.image.size[1] / i.image.size[0] / 2
        s = bpy.data.meshes.new(name)
        s.from_pydata([(-w, -h, 0), (w, -h, 0), (w, h, 0), (-w, h, 0)], [], [(0, 1, 2, 3)])
        s.uv_layers.new(name="uv").data.foreach_set("uv", [0, 0, 1, 0, 1, 1, 0, 1])
        s.materials.append(m)
        return self.add(name, s, at)

    def veil(self, z, level, colour=None, half=4000.0, at=(0, 0)):
        """The dark itself as a thin sheet over what is not yet known. level(t) from 1, nothing is seen through it, to 0, it is gone."""
        m, n, link = self.nodes_of("veil")
        n.clear()
        o, e, mix, clear = (n.new("ShaderNode" + x) for x in ("OutputMaterial", "Emission", "MixShader", "BsdfTransparent"))
        e.inputs["Color"].default_value = self.paint(self.GROUND * 0.6 if colour is None else colour)
        for a, b in ((clear.outputs[0], mix.inputs[1]), (e.outputs[0], mix.inputs[2]), (mix.outputs[0], o.inputs[0])):
            link(a, b)
        self.keys(mix.inputs[0], "default_value", level)
        m.surface_render_method = "BLENDED"
        d = bpy.data.meshes.new("veil")
        d.from_pydata([(-half, -half, 0), (half, -half, 0), (half, half, 0), (-half, half, 0)], [], [(0, 1, 2, 3)])
        d.materials.append(m)
        thing = self.add("veil", d, (*at, z))
        thing.visible_shadow = False
        self.shown(thing, lambda t: level(t) > 0.002)
        return thing

    # things
    def sheet(self, name="ground", half=4000.0, at=(0, 0, 0), colour=None, glow=0.20):
        m = bpy.data.meshes.new(name)
        m.from_pydata([(-half, -half, 0), (half, -half, 0), (half, half, 0), (-half, half, 0)], [], [(0, 1, 2, 3)])
        m.materials.append(self.solid(name, self.GROUND if colour is None else colour, 0.62, 0, 0.22, glow))
        return self.add(name, m, at)

    def ball(self, name="a dot", material=None, segments=20, rings=8, hidden=True):
        m = bpy.data.meshes.new(name)
        vs, fs = [(0, 0, 1)], []
        for r in range(1, rings + 1):
            a = math.pi * r / (rings + 0.35)
            vs += [(math.sin(a) * math.cos(b), math.sin(a) * math.sin(b), math.cos(a)) for b in (2 * math.pi * s / segments for s in range(segments))]
        for s in range(segments):
            fs.append((0, 1 + s, 1 + (s + 1) % segments))
            fs += [(1 + r * segments + s, 1 + (r + 1) * segments + s, 1 + (r + 1) * segments + (s + 1) % segments, 1 + r * segments + (s + 1) % segments) for r in range(rings - 1)]
        m.from_pydata(vs, [], fs)
        m.shade_smooth()
        m.materials.append(material or self.own_light(name))
        o = self.add(name, m)
        o.hide_render = hidden
        return o

    def points(self, name, places, edges=(), **fields):
        """Points with numbers of their own, for a Net to read."""
        m = bpy.data.meshes.new(name)
        m.from_pydata([tuple(map(float, p)) for p in places], list(edges), [])
        for k, v in fields.items():
            m.attributes.new(k, "FLOAT", "POINT").data.foreach_set("value", np.asarray(v, dtype=np.float32))
        return self.add(name, m)

    def grid(self, half=40, name="grid", joined=False, z=0.0):
        """The dot grid, one step apart, the middle one at 0, 0. `joined` gives it edges, so that a signal can walk from neighbour to neighbour; nobody sees them."""
        n, side = 2 * half + 1, np.arange(-half, half + 1)
        gx, gy = np.meshgrid(side, side)
        places = np.c_[gx.ravel(), gy.ravel(), np.full(n * n, z)]
        i = np.arange(n * n).reshape(n, n)
        edges = [*zip(i[:, :-1].ravel().tolist(), i[:, 1:].ravel().tolist()), *zip(i[:-1].ravel().tolist(), i[1:].ravel().tolist())] if joined else ()
        return self.points(name, places, edges), places

    def ring(self, name, radius, line, material, part=lambda t: 1.0, at=(0, 0, 0.03), corners=160):
        """A flat ring. radius(t) opens it, part(t) below 1 leaves it open: it closes clockwise from the top."""
        o = self.points(name, [(0, 0, 0)])
        o.location = at
        net = Net(self, o, name)
        circle = net.node("GeometryNodeCurveArc", named={"Resolution": corners, "Radius": net.track(radius), "Start Angle": math.pi / 2, "Sweep Angle": net.track(lambda t: -2 * math.pi * min(0.99999, max(1e-4, part(t))))}, mode="RADIUS")
        flat = net.node("GeometryNodeCurvePrimitiveLine", named={"Start": (0, -line / 2, 0), "End": (0, line / 2, 0)}, mode="POINTS")
        band = net.node("GeometryNodeCurveToMesh", named={"Curve": circle, "Profile Curve": flat})
        net.done(net.node("GeometryNodeSetMaterial", band, named={"Material": material}))
        return o

    def words(self, text, at, height, colour, level, font=None, align="CENTER", turn=(0, 0, 0)):
        """Words that stand in the space, in our own letters. level(t) from 0 to 1."""
        c = bpy.data.curves.new(text, "FONT")
        c.body, c.align_x, c.align_y, c.size = text, align, "CENTER", height
        if font:
            c.font = bpy.data.fonts.load(font, check_existing=True)
        c.materials.append(self.tinted(text, lambda t: mv.lerp(self.GROUND, colour, level(t))))
        o = self.add(text, c, at)
        o.rotation_euler = turn
        self.shown(o, lambda t: level(t) > 0.01)
        return o

    def lamp(self, name, kind="AREA", size=30.0, spec=0.25, colour=None):
        d = bpy.data.lights.new(name, kind)
        if kind == "AREA":
            d.shape, d.size = "DISK", size
        elif kind == "POINT":
            d.shadow_soft_size = size
        d.specular_factor = spec
        if colour is not None:
            d.color = tuple(float(x) for x in linear(colour))
        return self.add(name, d)

    @staticmethod
    def aim(thing, at, to):
        thing.location, thing.rotation_euler = at, (Vector(to) - Vector(at)).to_track_quat("-Z", "Y").to_euler()

    def device(self):
        """The small computer of "Follow the Dot": measured in the maker's datasheet and built once, in film_journey.py. It is read from
        there, so there is one device and not two. Millimetres; returns its named places."""
        with open(os.path.join(HERE, "film_journey.py"), encoding="utf-8") as fh:
            text = fh.read()

        def add(name, data, where=None, at=(0, 0, 0)):                  # that film has more places than the board: what belongs there stays out of our picture
            return self.add(name, data, at) if where in (None, "board") else bpy.data.objects.new(name, data)
        space = {"bpy": bpy, "np": np, "math": math, "Vector": Vector, "Glide": mv.Glide, "lerp": mv.lerp, "linear": linear, "GROUND": self.GROUND, "LIT": self.LIT, "EVENT": self.EVENT,
                 "nodes_of": self.nodes_of, "add": add, "solid": lambda name, colour, rough=0.5, metal=0.0, shine=0.5, bump=0.0: self.solid(name, colour, rough, metal, shine)}
        exec(compile(techniques.device_source(text, space), "film_journey.py, the device", "exec"), space)  # noqa: S102  our own file, beside this one
        if "HOT" in space:                                              # its ring can be red for a while. Here it is gold
            space["HOT"].default_value = 0.0
        return space

    # the eye
    def camera(self, keys, heavy=1.2, exact=(), lens=LENS):
        """The camera as something heavy: it rounds the way between its points and never goes past them (film_moves.Glide).
        A key has t, look (x, y, z), lean, turn (degrees), away, and soft: how large a point at twice the distance gets, as a part of the picture."""
        rows = [[*k["look"], k.get("lean", 0), k.get("turn", 0), math.log(k["away"]), k.get("soft", 0), k.get("focus", 0)] for k in keys]
        path = mv.Glide([k["t"] for k in keys], rows, heavy, exact=exact)
        data = bpy.data.cameras.new("eye")
        self.eye = self.add("eye", data)
        self.scene.camera, data.lens, data.sensor_width, data.sensor_fit, data.clip_start, data.clip_end = self.eye, lens, SENSOR, "AUTO", 0.05, 9000
        data.dof.use_dof = True

        def at(t):
            r = [float(x) for x in path(min(t, keys[-1]["t"]))]
            turn, away = Euler((math.radians(r[3]), 0, math.radians(r[4])), "XYZ"), math.exp(r[5])
            return Vector(r[:3]) + turn.to_matrix() @ Vector((0, 0, away)), turn, away, max(0.0, r[6]), r[7]
        self.at = at
        self.keys(self.eye, "location", lambda t: at(t)[0])
        self.keys(self.eye, "rotation_euler", lambda t: at(t)[1])
        self.keys(data.dof, "focus_distance", lambda t: max(0.1, at(t)[2] + at(t)[4]))      # `focus` moves the sharp place away from what the camera looks at
        self.keys(data.dof, "aperture_fstop", lambda t: 0.05 * lens / SENSOR / (at(t)[3] * at(t)[2]) if at(t)[3] > 1e-4 else 1e5)
        return at

    def seen(self, t, point, lens=LENS):
        """Where a place stands in the picture, in pixels from the upper left."""
        at, turn, *_ = self.at(t)
        q = turn.to_matrix().transposed() @ (Vector(point) - at)
        k = max(self.w, self.h) * lens / SENSOR
        return self.w / 2 + q.x / -q.z * k, self.h / 2 - q.y / -q.z * k

    def felt(self, t, dt=1 / 240):
        """How fast the picture goes past, for the sound of moving air: picture lengths a second, at the place that the camera looks at."""
        a, turn, away, *_ = self.at(max(0, t - dt))
        b, turn2, *_ = self.at(t + dt)
        focus = a + turn.to_matrix() @ Vector((0, 0, -away))
        p = turn2.to_matrix().transposed() @ (focus - b)
        side = math.hypot(p.x, p.y) / max(1e-6, -p.z) * LENS / SENSOR
        return min(1.0, (side + abs(math.log(max(1e-6, -p.z) / away)) * 0.5) / (2 * dt))

    def moment(self, name, t, point=(0, 0, 0), much=1.0):
        """What happens when, and where in the picture: the sound of it starts there."""
        self.moments.setdefault(name, []).append([float(t), float(np.clip(self.seen(t, point)[0] / self.w * 2 - 1, -1, 1)), float(much)])

    # drawing
    def draw(self):
        job, r, e = self.job, self.scene.render, self.scene.eevee
        r.engine, r.resolution_x, r.resolution_y, r.resolution_percentage = "BLENDER_EEVEE", self.w, self.h, job.get("percent", 100)
        self.scene.view_settings.view_transform, self.scene.view_settings.look, r.dither_intensity = "Standard", "None", 1.0
        r.use_motion_blur, r.motion_blur_shutter = job.get("blur", True), 0.5
        e.taa_render_samples, e.use_raytracing = job.get("samples", 16), job.get("mirror", False)
        r.film_transparent = job.get("clear", False)
        r.image_settings.file_format, r.image_settings.color_mode, r.image_settings.compression = "PNG", "RGBA" if job.get("clear") else "RGB", 15
        if job.get("moments"):
            with open(job["moments"], "w", encoding="utf-8") as fh:
                json.dump({**self.moments, "felt": [self.felt(i / self.fps) for i in range(self.last + 1)]}, fh)
        if job.get("save"):
            bpy.ops.wm.save_as_mainfile(filepath=job["save"], compress=True)
        remember = [o for o in bpy.data.objects if any(m.type == "NODES" and len(m.bakes) for m in o.modifiers)]
        if remember:
            bpy.context.view_layer.objects.active = remember[0]
            bpy.ops.object.simulation_nodes_cache_bake(selected=False)      # first remember, then draw: the open shutter looks between two pictures, and would push a Simulation Zone on by itself
        os.makedirs(job["out"], exist_ok=True)
        wanted = set(job.get("frames") or range(1, self.last + 1))
        for f in sorted(wanted):
            r.filepath = os.path.join(job["out"], f"{f:04d}.png")
            if not os.path.exists(r.filepath):           # what is there already stays: Blender may have broken off
                self.scene.frame_set(f)
                bpy.ops.render.render(write_still=True)
