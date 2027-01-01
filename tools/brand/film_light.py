# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Light for a film, as a part of its own: a scene at night with one light that matters.

    Blender -b --factory-startup -P film_light.py -- job.json        `library.py render ID` does this for an example that names a `light`

What stands here was learned from films that look real (docs/research/motion-design-library-2026-12.md, part 7). None of them lights
its subject from the front, and none of them is evenly bright. So:

    every lamp has one job, and the job is written beside its numbers in `light` of brand/motion.json
    the lamp that shows the shapes stands above and behind them: an edge of light, and the side to the camera stays dark
    most of the picture is dark, and the dark has the colour of our ground, never grey and never black
    the one warm light is our amber, and it is exact on the screen. Its neighbours and the ground answer it
    the ground mirrors, and a mirror image is never brighter than the thing
    the camera is low and its lens is open: something soft in front, the subject sharp, soft lights behind
    when something happens, the light answers
    no surface is even and no edge is a knife: `surfaces` of `look` in the same file says how much each kind changes
    a picture is finished as a lens and a sensor would: the corners a little darker, then grain. Nothing gets a glow

`Night` is the stage of film_kit.py with this light. It changes nothing in that file and nothing in film_examples.py: an example
that the operator approved is drawn as before. Light is followed where it goes (Cycles), on the graphics chip only.
"""
import json
import math
import os
import sys
import time

import bmesh
import bpy
import numpy as np
from mathutils import Vector

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import film_craft as craft  # noqa: E402
import film_moves as mv  # noqa: E402
from film_kit import SENSOR, Net, Stage, linear  # noqa: E402


def white(path):
    """The share of a drawn picture that is plain white: an area in which nothing can be seen any more."""
    i = bpy.data.images.load(path)
    px = np.empty(i.size[0] * i.size[1] * 4, np.float32)
    i.pixels.foreach_get(px)
    bpy.data.images.remove(i)
    return round(float((px.reshape(-1, 4)[:, :3].min(axis=1) >= 0.955).mean()), 4)     # 250 of 255 on the screen


class Night(Stage):
    """The stage, at night. Lengths are steps of the dot grid, as everywhere in the kit; `step` of the light says how long one is for the lens."""

    def __init__(self, job):
        super().__init__(job)
        self.L, self.shots = job["light"], []
        ground = linear(self.GROUND)
        self.dark = [float(v) / float(max(ground)) for v in ground]      # the colour of our ground as a colour of light
        for one in (self.air, self.back):                # the stage lets the eye see a brighter dark than the things get. At night there is one dark
            one.inputs[0].default_value, one.inputs[1].default_value = self.paint(self.GROUND), self.L["air"]
        self.things, self.floor = bpy.data.collections.new("what the lamp behind lights"), bpy.data.collections.new("what the lamp on the floor lights")
        self.lamps, self.flags = {}, []
        self.ground()
        self.horizon()
        for lamp in self.L["lamps"]:
            self.above(lamp)
        self.finish()

    def cool(self, share):
        """White light that goes towards the colour of our ground: at 1 the shadows and the edges are navy."""
        return [1 + (v - 1) * share for v in self.dark]

    def thing(self, o):
        """A thing that the lamp behind may light. The ground is not one: it mirrors, and would show that lamp as a white sheet.
        A lamp with a flag lights it too, unless the flag names it."""
        self.things.objects.link(o)
        for off, some in self.flags:
            if not o.name.startswith(off):
                some.objects.link(o)
        return o

    # what stands there
    def ground(self):
        g = self.L["ground"]
        m, n, link = self.nodes_of("the ground mirrors")
        b, where, noise, to = n["Principled BSDF"], n.new("ShaderNodeTexCoord"), n.new("ShaderNodeTexNoise"), n.new("ShaderNodeMapRange")
        b.inputs["Base Color"].default_value = self.paint(self.GROUND)
        noise.inputs["Scale"].default_value, noise.inputs["Detail"].default_value = 3.0, 4.0
        to.inputs["To Min"].default_value, to.inputs["To Max"].default_value = g["rough"]
        for a, z in ((where.outputs["Generated"], noise.inputs["Vector"]), (noise.outputs["Fac"], to.inputs["Value"]), (to.outputs["Result"], b.inputs["Roughness"])):
            link(a, z)                                   # not even: a mirror image is not a copy
        d, half = bpy.data.meshes.new("ground"), g["half"]
        d.from_pydata([(-half, -half, 0), (half, -half, 0), (half, half, 0), (-half, half, 0)], [], [(0, 1, 2, 3)])
        d.materials.append(m)
        self.floor.objects.link(self.add("ground", d))

    def horizon(self):
        h = self.L["horizon"]
        m, n, link = self.nodes_of("the far dark")
        n.clear()
        o, e = n.new("ShaderNodeOutputMaterial"), n.new("ShaderNodeEmission")
        e.inputs["Color"].default_value, e.inputs["Strength"].default_value = self.paint(self.GROUND), h["level"]
        link(e.outputs[0], o.inputs[0])
        d, w, up = bpy.data.meshes.new("horizon"), h["width"] / 2, h["height"]
        d.from_pydata([(-w, h["away"], 0), (w, h["away"], 0), (w, h["away"], up), (-w, h["away"], up)], [], [(0, 1, 2, 3)])
        d.materials.append(m)
        self.add("horizon", d).visible_shadow = False

    def above(self, lamp):
        spot = lamp.get("kind") == "spot"
        d = bpy.data.lights.new(lamp["id"], "SPOT" if spot else "AREA")
        d.energy, d.color = lamp["watts"], self.cool(lamp["cool"])
        if spot:                                         # near and narrow: strongest on one thing, and it falls off around it
            d.spot_size, d.spot_blend, d.shadow_soft_size = math.radians(lamp["cone"]), lamp["blend"], lamp["size"]
        else:                                            # large and soft, as through a diffuser
            d.shape, d.size, d.spread = "DISK", lamp["size"], math.radians(lamp["cone"])
        o = self.add(lamp["id"], d)
        self.aim(o, lamp["at"], lamp["to"])
        lit = {"things": self.things, "ground": self.floor}[lamp["on"]]
        if lamp.get("off"):                              # a flag, as on a set: this lamp lights the things, but not the ones that its flag names
            off, lit = tuple(lamp["off"]), bpy.data.collections.new("what the lamp " + lamp["id"] + " lights")
            for x in self.things.objects:
                if not x.name.startswith(off):
                    lit.objects.link(x)
            self.flags.append((off, lit))
        o.light_linking.receiver_collection = lit
        self.lamps[lamp["id"]] = d
        return o

    def answer(self, f):
        """The light answers what happens: f(t) from 0 to 1 takes the lamps above from their own strength to `answer` times as much."""
        more = self.L["answer"] - 1
        for d in self.lamps.values():
            self.keys(d, "energy", lambda t, watts=d.energy: watts * (1 + more * float(f(t))))

    def shade(self):
        """Our dot grey, darker: at night a dot is seen by the light on its edge, not by a colour of its own."""
        return (*(float(v) * self.L["things"]["shade"] for v in linear(self.GREY)), 1.0)

    def satin(self, name="a dot"):
        m, n, _ = self.nodes_of(name)
        n["Principled BSDF"].inputs["Base Color"].default_value, n["Principled BSDF"].inputs["Roughness"].default_value = self.shade(), self.L["things"]["rough"]
        return self.worn(m, "a dot", 1 / (self.L["things"]["dot"] * self.L["step"] * 1000))

    def worn(self, m, kind, mm=1.0):
        """No surface of a real thing is even. `surfaces` of `look` in brand/motion.json says how much a kind of surface changes: its shine
        swings softly, as a hand or a cloth leaves it; rolled sheet has fine lines along one direction; a moulded part and a satin lid
        have a fine grain; an edge is round, never a knife; and a sheet is never flat, so what it mirrors bends a little.
        `mm` is how long a millimetre is in the thing's own measure."""
        S = craft.look()["surfaces"]
        skin, (n, link) = S["skins"].get(kind), (m.node_tree.nodes, m.node_tree.links.new)
        b = next((x for x in n if x.type == "BSDF_PRINCIPLED"), None)
        if not skin or b is None or b.inputs["Roughness"].links:
            return m
        base, where, (less, more), (low, high) = b.inputs["Roughness"].default_value, n.new("ShaderNodeTexCoord"), S["share"], S["within"]
        big, to = n.new("ShaderNodeTexNoise"), n.new("ShaderNodeMapRange")                # smudges: large and soft
        big.inputs["Scale"].default_value, big.inputs["Detail"].default_value, big.inputs["Roughness"].default_value = 1 / (S["across"] * mm), 3.0, 0.55
        to.inputs["To Min"].default_value, to.inputs["To Max"].default_value = max(low, base - skin["smudge"] * less), min(high, base + skin["smudge"] * more)
        link(where.outputs["Object"], big.inputs["Vector"])
        link(big.outputs[0], to.inputs["Value"])
        if skin.get("each"):                             # copies of one thing: each has a smudge of its own
            own, far = n.new("ShaderNodeObjectInfo"), n.new("ShaderNodeMath")
            big.noise_dimensions, far.operation, far.inputs[1].default_value = "4D", "MULTIPLY", 100.0
            link(own.outputs["Random"], far.inputs[0])
            link(far.outputs[0], big.inputs["W"])
        rough, height = to.outputs["Result"], None
        if skin.get("lines"):                            # fine lines along one direction, as a rolled sheet has them
            stretch, fine, swing, add = n.new("ShaderNodeMapping"), n.new("ShaderNodeTexNoise"), n.new("ShaderNodeMapRange"), n.new("ShaderNodeMath")
            stretch.inputs["Scale"].default_value = (1 / (S["line"][0] * mm), 1 / (S["line"][1] * mm), 1 / (S["line"][1] * mm))
            fine.inputs["Scale"].default_value, fine.inputs["Detail"].default_value = 1.0, 2.0
            swing.inputs["To Min"].default_value, swing.inputs["To Max"].default_value = -skin["lines"] / 2, skin["lines"] / 2
            add.operation, add.use_clamp = "ADD", True
            for a, z in ((where.outputs["Object"], stretch.inputs["Vector"]), (stretch.outputs[0], fine.inputs["Vector"]), (fine.outputs[0], swing.inputs["Value"]),
                         (rough, add.inputs[0]), (swing.outputs["Result"], add.inputs[1])):
                link(a, z)
            rough, height = add.outputs[0], (fine.outputs[0], skin["relief"])
        elif skin.get("grain"):                          # a fine grain, as a moulded part has it
            small = n.new("ShaderNodeTexNoise")
            small.inputs["Scale"].default_value, small.inputs["Detail"].default_value = 1 / (skin.get("fine", S["fine"]) * mm), 2.0
            link(where.outputs["Object"], small.inputs["Vector"])
            height = (small.outputs[0], skin["grain"])
        link(rough, b.inputs["Roughness"])
        normal = None
        if skin.get("edge"):                             # the edge is rounded in the light, not in the shape: the shape keeps its measure
            round_ = n.new("ShaderNodeBevel")
            round_.samples, round_.inputs["Radius"].default_value = 6, skin["edge"] * mm
            normal = round_.outputs[0]
        if height:
            bump = n.new("ShaderNodeBump")
            bump.inputs["Strength"].default_value, bump.inputs["Distance"].default_value = height[1], S["deep"] * mm
            link(height[0], bump.inputs["Height"])
            if normal is not None:
                link(normal, bump.inputs["Normal"])
            normal = bump.outputs[0]
        if skin.get("wave"):                             # no sheet is flat: wide and shallow waves, which only a mirror image shows
            wide, swell = n.new("ShaderNodeTexNoise"), n.new("ShaderNodeBump")
            wide.inputs["Scale"].default_value, wide.inputs["Detail"].default_value, wide.inputs["Roughness"].default_value = 1 / (S["wide"] * mm), 1.5, 0.5
            swell.inputs["Strength"].default_value, swell.inputs["Distance"].default_value = skin["wave"], S["swell"] * mm
            link(where.outputs["Object"], wide.inputs["Vector"])
            link(wide.outputs[0], swell.inputs["Height"])
            if normal is not None:
                link(normal, swell.inputs["Normal"])
            normal = swell.outputs[0]
        if normal is not None:
            link(normal, b.inputs["Normal"])
        return m

    def dome(self, name, material, segments=48, rings=24):
        """A round thing that is a little flat: it has an edge that catches light. Half of it is under the ground."""
        b = bmesh.new()
        bmesh.ops.create_uvsphere(b, u_segments=segments, v_segments=rings, radius=1.0)
        for v in b.verts:
            v.co.z *= self.L["things"]["flat"]
        d = bpy.data.meshes.new(name)
        b.to_mesh(d)
        b.free()
        d.shade_smooth()
        d.materials.append(material)
        return self.add(name, d)

    def field(self, across, deep, without=((0, 0),)):
        """The dot grid as domes: one thing with a dome on every place, so that ten thousand cost as much as one."""
        t = self.L["things"]
        o = self.points("dots", [(i, j, t["up"]) for i in range(across[0], across[1] + 1) for j in range(deep[0], deep[1] + 1) if (i, j) not in without])
        one, net = self.dome("a dot", self.satin()), Net(self, o, "dots")
        one.hide_render = True
        net.done(net.node("GeometryNodeInstanceOnPoints", named={"Points": net.start, "Instance": net.node("GeometryNodeObjectInfo", one, out="Geometry"), "Scale": (t["dot"],) * 3}))
        return self.thing(o)

    def glowing(self, at, level, reach=None):
        """The one that is watched. level(t) from 0 to 1 takes it from a dot like the others to our amber, exact on the screen where it
        faces us and a little darker at its edge: a body, not a paper disc. reach(t) is its light on the ground and on its neighbours."""
        t, g = self.L["things"], self.L["lit"]
        m, n, link = self.nodes_of("lit")
        was, lit, both, k, face, fall, strong = n["Principled BSDF"], n.new("ShaderNodeBsdfPrincipled"), n.new("ShaderNodeMixShader"), n.new("ShaderNodeValue"), n.new("ShaderNodeLayerWeight"), n.new("ShaderNodeMapRange"), n.new("ShaderNodeMath")
        was.inputs["Base Color"].default_value, was.inputs["Roughness"].default_value = self.shade(), t["rough"]
        self.worn(m, "a dot", 1 / (t["dot"] * self.L["step"] * 1000))                    # before it is lit it is a dot like the others
        lit.inputs["Base Color"].default_value, lit.inputs["Emission Color"].default_value = (0, 0, 0, 1), self.paint(self.LIT)
        lit.inputs["Roughness"].default_value, lit.inputs["Specular IOR Level"].default_value = 0.5, 0.0
        face.inputs["Blend"].default_value, strong.operation = 0.5, "MULTIPLY"
        fall.inputs["To Min"].default_value, fall.inputs["To Max"].default_value = 1.0, g["edge"]
        self.keys(k.outputs[0], "default_value", lambda s: float(level(s)))
        for a, z in ((face.outputs["Facing"], fall.inputs["Value"]), (fall.outputs["Result"], lit.inputs["Emission Strength"]), (k.outputs[0], both.inputs[0]),
                     (was.outputs[0], both.inputs[1]), (lit.outputs[0], both.inputs[2]), (both.outputs[0], n["Material Output"].inputs["Surface"])):
            link(a, z)
        o = self.thing(self.dome("the lit one", m, 64, 32))
        o.location = (*at, g["up"])
        self.keys(o, "scale", lambda s: [mv.lerp(t["dot"], g["size"], float(level(s)))] * 3)
        d = bpy.data.lights.new("its light", "POINT")    # no camera and no mirror sees this lamp: they see the dot
        d.color, d.shadow_soft_size = [float(x) for x in linear(self.LIT)], g["soft"]
        self.add("its light", d, (*at, g["lamp"])).visible_glossy = False
        self.keys(d, "energy", lambda s: g["watts"] * float((reach or level)(s)))
        return o

    # the eye
    def watch(self, shots):
        """The camera, shot by shot. A shot has from (the second it begins), eye, aim, lens, f, sharp (the place that is sharp) and
        glide (a, b): between these seconds the camera comes `push` of brand/motion.json nearer to the sharp place, on the camera curve.
        A shot that is cut while the camera moves has a `glide` that ends after the cut."""
        self.shots = sorted(shots, key=lambda s: s["from"])
        self.cuts = [s["from"] for s in self.shots[1:]]
        push, ends = craft.craft()["push"] - 1, [s["from"] for s in self.shots[1:]] + [self.seconds]

        def at(t):
            i = max(k for k, s in enumerate(self.shots) if s["from"] <= t or k == 0)
            s, a, b = self.shots[i], *self.shots[i]["glide"]
            g0, g1 = craft.glide(s["from"], a, b), craft.glide(ends[i], a, b)
            near = 1 + push * (craft.glide(t, a, b) - g0) / max(1e-9, g1 - g0)
            sharp = Vector(s["sharp"])
            place = sharp + (Vector(s["eye"]) - sharp) / near
            return place, (Vector(s["aim"]) - place).to_track_quat("-Z", "Y").to_euler(), (sharp - place).length, s
        self.at = at
        d = bpy.data.cameras.new("eye")
        self.eye = self.scene.camera = self.add("eye", d)
        d.sensor_width, d.sensor_fit, d.clip_start, d.clip_end, d.dof.use_dof, d.dof.aperture_blades = SENSOR, "AUTO", 0.05, 9000, True, 0
        self.keys(self.eye, "location", lambda t: at(t)[0])
        self.keys(self.eye, "rotation_euler", lambda t: at(t)[1])
        self.keys(d, "lens", lambda t: at(t)[3]["lens"])
        self.keys(d.dof, "focus_distance", lambda t: at(t)[2])
        self.keys(d.dof, "aperture_fstop", lambda t: at(t)[3]["f"] * self.L["step"])      # the lens is as wide as on a real camera that looks at dots 5 cm apart
        return at

    def seen(self, t, point, lens=None):
        """Where a place stands in the picture, in pixels from the upper left."""
        place, turn, _, shot = self.at(t)
        q = turn.to_matrix().transposed() @ (Vector(point) - place)
        k = max(self.w, self.h) * shot["lens"] / SENSOR
        return self.w / 2 + q.x / -q.z * k, self.h / 2 - q.y / -q.z * k

    def felt(self, t, dt=1 / 240):
        """How fast the picture goes past, in picture lengths a second. Never across a cut: a cut is not a movement."""
        shot = self.at(t)[3]
        low, high = (x if self.at(x)[3] is shot else t for x in (max(0.0, t - dt), t + dt))
        if high <= low:
            return 0.0
        a, turn, away, _ = self.at(low)
        b, turn2, *_ = self.at(high)
        p = turn2.to_matrix().transposed() @ (a + turn.to_matrix() @ Vector((0, 0, -away)) - b)
        side = math.hypot(p.x, p.y) / max(1e-6, -p.z) * shot["lens"] / SENSOR
        return min(1.0, (side + abs(math.log(max(1e-6, -p.z) / away)) * 0.5) / (high - low))

    # drawing
    def finish(self):
        """What a lens and a sensor do to a drawn picture, from `finishing` of `look` in brand/motion.json: the corners a little darker,
        then grain, last and new in every picture. Nothing adds light and nothing gets a glow. A step is named by its node: the review
        reads the names, in their order."""
        F = craft.look()["finishing"]
        g = bpy.data.node_groups.new("finishing", "CompositorNodeTree")
        g.interface.new_socket("Image", in_out="OUTPUT", socket_type="NodeSocketColor")
        new, link = g.nodes.new, g.links.new
        drawn, out, place = new("CompositorNodeRLayers"), new("NodeGroupOutput"), new("CompositorNodeImageCoordinates")
        link(drawn.outputs["Image"], place.inputs["Image"])

        def step(name, how, image, value):               # the picture and a value for each of its points
            mix = new("ShaderNodeMix")
            mix.data_type, mix.blend_type, mix.name, mix.label = "RGBA", how, name, name
            mix.inputs["Factor"].default_value = 1.0
            link(image, mix.inputs["A"])
            link(value, mix.inputs["B"])
            return mix.outputs["Result"]

        def between(value, low, high, a=0.0, b=1.0, soft=False):
            to = new("ShaderNodeMapRange")
            to.interpolation_type = "SMOOTHSTEP" if soft else "LINEAR"
            for k, v in (("From Min", a), ("From Max", b), ("To Min", low), ("To Max", high)):
                to.inputs[k].default_value = v
            link(value, to.inputs["Value"])
            return to.outputs["Result"]
        c, far = F["corners"], new("ShaderNodeVectorMath")
        far.operation = "LENGTH"
        link(place.outputs["Uniform"], far.inputs[0])
        image = step("corners", "MULTIPLY", drawn.outputs["Image"], between(far.outputs["Value"], 1.0, 1.0 - c["less"], c["from"], c["to"], soft=True))
        k, when, noise = F["grain"], new("CompositorNodeSceneTime"), new("ShaderNodeTexWhiteNoise")
        noise.noise_dimensions = "4D"                    # a number for every point of every picture, and the same one whenever it is drawn again
        link(place.outputs["Pixel"], noise.inputs["Vector"])
        link(when.outputs["Frame"], noise.inputs["W"])
        image = step("grain", "MULTIPLY", image, between(noise.outputs["Value"], 1 - k["swing"] / 2, 1 + k["swing"] / 2))
        image = step("grain of the dark", "ADD", image, between(noise.outputs["Value"], -k["floor"] / 2, k["floor"] / 2))
        link(image, out.inputs[0])
        self.scene.compositing_node_group, self.scene.render.use_compositing = g, True

    def draw(self):
        job, look, r, c = self.job, self.L, self.scene.render, self.scene.cycles
        r.engine = "CYCLES"
        chips = bpy.context.preferences.addons["cycles"].preferences
        for kind in ("METAL", "OPTIX", "CUDA", "HIP", "ONEAPI"):
            try:
                chips.compute_device_type = kind
            except TypeError:                            # this computer has no such chip
                continue
            chips.get_devices()
            found = [d for d in chips.devices if d.type != "CPU"]
            if found:
                for d in chips.devices:                  # the graphics chip alone: with the processor beside it the whole computer waits
                    d.use = d.type != "CPU"
                break
        else:
            found = []
        c.device = "GPU" if found else "CPU"
        c.samples, c.use_adaptive_sampling, c.adaptive_threshold, c.use_denoising, c.denoiser = look["samples"], True, look["noise"], True, "OPENIMAGEDENOISE"
        c.max_bounces, c.glossy_bounces = look["bounces"]
        c.sample_clamp_indirect, c.caustics_reflective, c.caustics_refractive, c.use_animated_seed = look["clamp"], False, False, False
        self.scene.view_settings.view_transform, self.scene.view_settings.look, self.scene.view_settings.exposure = look["view"], "None", 0.0
        r.resolution_x, r.resolution_y, r.resolution_percentage, r.dither_intensity = self.w, self.h, 100, 1.0
        r.use_motion_blur, r.use_persistent_data, r.film_transparent = False, True, False       # nothing here moves fast, and a cut would smear
        r.image_settings.file_format, r.image_settings.color_mode, r.image_settings.compression = "PNG", "RGB", 15
        if job.get("moments"):
            with open(job["moments"], "w", encoding="utf-8") as fh:
                json.dump({**self.moments, "felt": [self.felt(i / self.fps) for i in range(self.last + 1)]}, fh)
        if job.get("save"):
            bpy.ops.wm.save_as_mainfile(filepath=job["save"], compress=True)
        os.makedirs(job["out"], exist_ok=True)
        took, burnt = [], []
        for f in sorted(set(job.get("frames") or range(1, self.last + 1))):
            r.filepath = os.path.join(job["out"], f"{f:04d}.png")
            if not os.path.exists(r.filepath):           # what is there already stays: Blender may have broken off
                began = time.time()
                self.scene.frame_set(f)
                bpy.ops.render.render(write_still=True)
                took.append(round(time.time() - began, 1))
                burnt.append(white(r.filepath))
        return took, burnt


def one_light(s):
    """Our dot field at night, and one dot that becomes a light. No word in it.

    0.0  low over the field, most of the picture dark. The camera already comes nearer, and is in the middle of its way at the cut
    1.5  one dot warms to amber and grows to a node: fast at first, then calm. A picture later its light is on the ground and on its neighbours
    3.0  it waits while the camera comes nearer; no light pulses. A soft dome in front, the lit one sharp, soft lanes of dots behind
    5.85 the ring begins to close (the movement "Seen"), and on that first movement the film cuts
    6.0  from further away and higher: the field, the pool of light, the ring that closes
    6.55 the ring is closed. The light answers: the lamp behind gives more, and the field around the event stands in it
    10.0 the camera is still coming nearer, slowly, and the film ends on that movement: a camera that stands while nothing else changes is a still"""
    wake, closes, cut, takes = 1.5, 5.85, 6.0, 0.7
    here, closed = (0.0, 0.0), closes + takes
    level = lambda t: craft.settle(t, wake, 1.5)
    s.field((-60, 60), (-34, 160))
    s.glowing(here, level, lambda t: craft.settle(t, wake + craft.stagger(1, s.fps), 1.5))
    ring = s.ring("seen", lambda t: s.RING, s.LINE, s.tinted("seen", lambda t: s.LIT), lambda t: float(mv.latch(t, closes, closed)), (*here, 0.03))
    s.shown(ring, lambda t: t >= closes)                 # before it begins there is no ring, not a speck of one
    s.answer(lambda t: craft.settle(t, closed, 0.8))
    sharp = (*here, 0.16)
    s.watch([{"from": 0, "eye": (-4.0, -9.6, 0.9), "aim": (0.9, 0.4, 0.4), "lens": 85, "f": 3.4, "sharp": sharp, "glide": (-6.0, cut + 6.0)},
             {"from": cut, "eye": (-4.4, -12.8, 4.4), "aim": (3.6, 3.2, 0.0), "lens": 40, "f": 2.0, "sharp": sharp, "glide": (cut - 2.8, s.seconds + 3.6)}])
    s.moment("lit", wake, sharp)
    s.moment("seen", closed, sharp)
    return [{"play": "node", "on": "lit", "level": 0.2}, {"play": "latch", "on": "seen", "takes": takes, "level": 0.12}]


def device_at_night(s):
    """The device on a table at night, and the one place on it that is watched. No word in it.
    The amber dot is our sign for that place. The device has no such lamp: on a screen this film says "Illustration".
    The device is the real board of film_board.py, and metal that faces the camera mirrors the grey card of the light.

    0.0  very near and low, most of the picture dark. The near corner of the processor is sharp, with a line of light on its edge;
         the rest of the lid is soft. The camera already comes nearer, and is in the middle of its way at the cut
    1.0  the sharp place travels along the lid, from its corner to its middle. The camera does not turn
    2.4  it is there. A picture later the dot arrives on the lid and warms to amber: fast at first, then calm. The lid mirrors it
    2.9  its light reaches the parts beside it, and the light answers: every lamp gives half as much again
    4.4  cut, while the camera moves. From further away: the lid among its neighbours, the pins of the board soft in front, the housing of
         the network ports soft behind, and the dot on the same spot of the picture
    7.0  the camera is still coming nearer, slowly, and the film ends on that movement. Nothing pulses"""
    import film_board as board                           # here and not above: a film without a device keeps the code that was tested
    L, travels, arrives, cut = s.L, 1.0, 2.4, 4.4
    bpy.data.objects["ground"].location.z = -L["ground"]["under"]       # the table lies under the board
    board.real(s)
    bpy.context.view_layer.update()
    for o in bpy.data.objects:                           # the lamps light the device and never the table: that one mirrors
        if o.type in ("MESH", "CURVE") and o.name not in ("ground", "horizon"):
            s.thing(o)
    board.mirror(s, L["card"])

    def box(name):                                       # the corners of a part, from the device itself: no measure is written twice
        return [bpy.data.objects[name].matrix_world @ Vector(c) for c in bpy.data.objects[name].bound_box]

    def top(name):
        return sum(v.x for v in box(name)) / 8, sum(v.y for v in box(name)) / 8, max(v.z for v in box(name))
    lid = top("processor")
    L["lit"] = {**L["lit"], "up": lid[2] + L["lit"]["up"], "lamp": lid[2] + L["lit"]["lamp"]}      # in the data both are heights above the lid
    wake = arrives + craft.stagger(1, s.fps)
    s.glowing(lid[:2], lambda t: craft.settle(t, wake, 1.2), lambda t: craft.settle(t, wake + 0.4, 1.0))       # its light comes when it is amber: before, it would whiten the dot itself
    s.answer(lambda t: craft.settle(t, wake + 0.5, 1.0))
    sharp, eye = (lid[0], lid[1], lid[2] + 0.5), (-1.8, -22.5, 8.0)
    first = min((v for v in box("processor") if v.z >= lid[2] - 1e-6), key=lambda v: (v - Vector(eye)).length)      # the corner of the lid that is nearest
    s.watch([{"from": 0, "eye": eye, "aim": (36.0, 18.0, 3.6), "lens": 85, "f": 14, "sharp": sharp, "glide": (-cut, 2 * cut)},
             {"from": cut, "eye": (-24.2, -48.5, 12.4), "aim": (37.5, 17.5, 4.2), "lens": 95, "f": 24, "sharp": sharp, "glide": (cut - 2.0, s.seconds + 2.6)}])
    watched = lambda t: first + (Vector(sharp) - first) * craft.glide(t, travels, arrives)
    s.keys(s.eye.data.dof, "focus_distance", lambda t: (watched(t) - s.at(t)[0]).length)
    s.subject = lambda t: (watched(t), max(v.x for v in box("processor")) - min(v.x for v in box("processor")))      # what the film watches, and how wide it is: the review asks
    s.moment("lit", wake, sharp)
    return [{"play": "node", "on": "lit", "level": 0.2}]


def map_to_table(s):
    """One dot of the field lights up, the camera goes to it, and after a cut the dot stands where it stood: on the lid of the device.
    Two lights in one film. The field stands in the light of the job, the device in the light that the job names as `then`, and at the
    match cut one stage is taken away and the other is there. No word in it.
    The amber dot on the device is our sign and no lamp of the device: on a screen this film says "Illustration".
    The device is the real board of film_board.py. Both views of it look down at its table, so the far wall is the tall one of the
    light and the table is navy and not black, and metal that faces the camera mirrors the grey card of the light.

    0.0  the dot field at night from a little above, most of the picture dark. The camera already comes nearer
    0.5  one dot warms to amber and grows to a node: fast at first, then calm. A picture later its light lies on the ground and on its neighbours
    2.6  cut while the camera moves: the same dot, low and near. A soft dome in front, soft lanes of dots behind
    4.8  the match cut. The dot has not moved and has not changed its size: around it is the lid of the processor, seen from above its
         near corner, soft as the field was
    5.1  the lens closes, slowly at first: the lid, its near corner and the small parts of the board come out sharp. It is closed at 6.5
    5.3  the light answers: every lamp gives more, and the edges of the parts come out of the dark
    7.0  cut while the camera moves: the whole device on its table from higher up, small, with the dot at the same place of the picture
    10.0 the camera is still coming nearer, slowly, and the film ends on that movement"""
    import film_board as board                           # here and not above: a film without a device keeps the code that was tested
    wake, near, match, far = 0.5, 2.6, 4.8, 7.0
    field, bench, push = s.L, s.job["then"], craft.craft()["push"] - 1

    # the field, in the light that the stage was built with
    here, r1 = (0.0, 0.0), field["lit"]["size"]
    s.field((-60, 60), (-34, 160))
    s.glowing(here, lambda t: craft.settle(t, wake, 1.5), lambda t: craft.settle(t, wake + craft.stagger(1, s.fps), 1.5))
    first = list(bpy.data.objects)

    # the device, in the second light: its own table, far wall and lamp, built by the same stage
    lamps, s.lamps = s.lamps, {}
    s.L = {**bench, "horizon": {**bench["horizon"], "height": bench["horizon"]["tall"]}}       # both views look down at the table: it mirrors the tall wall, or it is black
    s.ground()
    s.horizon()
    for lamp in bench["lamps"]:
        s.above(lamp)
    table = next(o for o in bpy.data.objects if o not in first and o.name.startswith("ground"))
    table.location.z = -bench["ground"]["under"]
    s.L = bench
    board.mirror(s, bench["card"])
    stage = list(bpy.data.objects)
    board.real(s)
    bpy.context.view_layer.update()
    for o in bpy.data.objects:
        if o not in stage and o.type in ("MESH", "CURVE"):
            s.thing(o)

    def box(name):                                       # the corners of a part, from the device itself: no measure is written twice
        return [bpy.data.objects[name].matrix_world @ Vector(c) for c in bpy.data.objects[name].bound_box]

    lid, r2 = (sum(v.x for v in box("processor")) / 8, sum(v.y for v in box("processor")) / 8, max(v.z for v in box("processor"))), bench["lit"]["size"]
    s.L = {**bench, "lit": {**bench["lit"], "up": lid[2] + bench["lit"]["up"], "lamp": lid[2] + bench["lit"]["lamp"]}}      # heights of the dot are above the lid
    s.glowing(lid[:2], lambda t: 1.0)                    # on the device the dot is lit from its first picture
    s.answer(lambda t: craft.settle(t, match + 0.5, 1.0))
    middle = ((*here, field["lit"]["up"] + r1 * field["things"]["flat"] / 2), (lid[0], lid[1], s.L["lit"]["up"] + r2 * bench["things"]["flat"] / 2))
    s.L, s.lamps = field, {**lamps, **{"device, " + k: d for k, d in s.lamps.items()}}
    for o in bpy.data.objects:                           # one stage at a time: what is taken away mirrors nothing and lights nothing
        if not o.hide_render:
            s.shown(o, (lambda t: t < match) if o in first else (lambda t: t >= match))

    def stands(shot, last, point):
        """The camera of a shot at its first moment, or at its last one: where it is, how it is turned, where a place then stands in the
        picture, and how wide one length is there. The last two are shares of the picture."""
        sharp = Vector(shot["sharp"])
        place = sharp + (Vector(shot["eye"]) - sharp) / (1 + push * last)
        turn = (Vector(shot["aim"]) - place).to_track_quat("-Z", "Y").to_matrix()
        q, k = turn.transposed() @ (Vector(point) - place), max(s.w, s.h) * shot["lens"] / SENSOR
        return place, turn, ((s.w / 2 + q.x / -q.z * k) / s.w, (s.h / 2 - q.y / -q.z * k) / s.h), k / -q.z / s.w

    def meet(shot, last, point, want, wide=None):
        """Turn the camera of a shot, and move it along its own line, until a place stands at `want` and one length is `wide` there."""
        shot = dict(shot)
        for _ in range(40):
            if wide:
                sharp = Vector(shot["sharp"])
                shot["eye"] = tuple(sharp + (Vector(shot["eye"]) - sharp) * (stands(shot, last, point)[3] / wide))
            place, turn, at, _ = stands(shot, last, point)
            reach = (Vector(shot["aim"]) - place).length * SENSOR / shot["lens"] / max(s.w, s.h)
            shot["aim"] = tuple(Vector(shot["aim"]) + turn @ Vector(((at[0] - want[0]) * s.w * reach, (want[1] - at[1]) * s.h * reach, 0)))
        return shot

    sharp, stop = ((*here, 0.16), (lid[0], lid[1], lid[2] + 0.5)), bench["step"] / field["step"]      # the lens is measured in the steps of the stage
    behind = Vector(sharp[1]) - Vector(bench["lamps"][0]["at"])
    behind = Vector((behind.x, behind.y, 0)).normalized()               # from the lamp over the dot and on: there the camera stands when it is far away
    shots = [{"from": 0, "eye": (-4.4, -12.8, 4.4), "aim": (3.6, 3.2, 0.0), "lens": 40, "f": 2.0, "sharp": sharp[0], "glide": (-near, 2 * near)},
             {"from": near, "eye": (-4.0, -9.6, 1.18), "aim": (0.9, 0.4, 0.4), "lens": 85, "f": 3.4, "sharp": sharp[0], "glide": (2 * near - match, 2 * match - near)},
             {"from": match, "eye": (-6.0, -27.0, 16.0), "aim": (36.0, 18.0, 3.7), "lens": 85, "f": 14 * stop, "sharp": sharp[1], "glide": (2 * match - far, 2 * far - match)},
             {"from": far, "eye": tuple(Vector(sharp[1]) + behind * 380 * math.cos(math.radians(16)) + Vector((0, 0, 380 * math.sin(math.radians(16))))), "aim": sharp[1],
              "lens": 105, "f": 24 * stop, "sharp": sharp[1], "glide": (far - 2.0, s.seconds + 3.0)}]
    given = stands(shots[2], 0, middle[1])               # the near view of the device is the tested one. The field comes to it, and not the other way round
    shots[1] = meet(shots[1], 1, middle[0], given[2], given[3] * r2 / r1)
    shots[0] = meet(shots[0], 1, middle[0], stands(shots[1], 0, middle[0])[2])
    shots[3] = meet(shots[3], 0, middle[1], stands(shots[2], 1, middle[1])[2])
    s.watch(shots)
    wide, closed, closes = shots[2]["f"], 64 * stop, (match + 0.3, match + 1.7)       # at the cut the lid is as soft as the field was. Then the lens closes, and it is a device
    s.keys(s.eye.data.dof, "aperture_fstop", lambda t: (wide * (closed / wide) ** craft.glide(t, *closes) if match <= t < far else s.at(t)[3]["f"]) * s.L["step"])
    across = max(v.x for v in box("processor")) - min(v.x for v in box("processor"))
    s.subject, s.peak = (lambda t: (middle[0], 2 * r1) if t < match else (middle[1], across)), match       # what the film watches and how wide it is, and its peak: the review asks
    s.moment("lit", wake, middle[0])
    return [{"play": "node", "on": "lit", "level": 0.2}]


EXAMPLES = {"one-light-at-night": one_light, "device-at-night": device_at_night, "map-to-table": map_to_table}
STAGE = Night                                            # film_review.py builds the scene on this stage

if __name__ == "__main__":
    job = json.load(open(sys.argv[sys.argv.index("--") + 1], encoding="utf-8"))
    stage = STAGE(job)
    cues = EXAMPLES[job["example"]](stage)
    with open(job["cues"], "w", encoding="utf-8") as fh:
        json.dump(cues, fh)
    took, burnt = stage.draw()
    note = os.path.join(os.path.dirname(job["out"]), "light.json")
    before = json.load(open(note, encoding="utf-8")) if os.path.isfile(note) else {"seconds": [], "white": []}      # Blender may have broken off and gone on
    with open(note, "w", encoding="utf-8") as fh:
        json.dump({"seconds": before["seconds"] + took, "white": before["white"] + burnt}, fh)
    print("SCENE done", job["example"], f"at night: {len(took)} pictures, {sum(took) / max(1, len(took)):.1f} s each")       # film.py waits for this word
