# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Draw an example of the motion library the way a camera would see it.

    Blender -b --factory-startup -P film_real.py -- job.json        `library.py render ID --finish real` does this

The scene is the one of the example: the same things, the same lamps, the same camera, the same times. Two things change. Light is
followed where it goes, so a thing mirrors its neighbour and stands in a shadow of its own. And a surface gets what a real one has and
a drawn one lacks: an edge that is round, a skin that is not even, and on a circuit board its lacquer. Every number is in
`finish` of brand/motion.json.

It is a look that the operator has not approved. Its film is NAME-real.mp4 beside the film of the example, and it cannot be recorded:
an entry is tested and approved with the picture that `film_kit.Stage.draw` makes.
"""
import json
import os
import sys
import time

import bpy

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import film_examples as fe  # noqa: E402
from film_kit import Stage  # noqa: E402


def surface(m, bevel=0.0, grain=None, blotch=0.0, coat=None, rough=None, brushed=0.0, unit=1.0):
    """A material becomes a surface. bevel: the radius of its edges. grain: (how fine, how strong) for a skin that is not flat.
    blotch: how much its roughness differs from place to place. coat: (weight, roughness) of a lacquer. brushed: the lines of worked metal."""
    n, link = m.node_tree.nodes, m.node_tree.links.new
    b = n.get("Principled BSDF")
    if b is None:
        return False
    where = n.new("ShaderNodeTexCoord")
    normal = None
    if bevel:
        edge = n.new("ShaderNodeBevel")                  # the edge is round for the light only: the thing keeps its shape, and its size
        edge.samples, edge.inputs["Radius"].default_value = 3, bevel * unit
        normal = edge.outputs["Normal"]
    if grain:
        size, much = grain
        t, bump = n.new("ShaderNodeTexNoise"), n.new("ShaderNodeBump")
        t.inputs["Scale"].default_value, t.inputs["Detail"].default_value, bump.inputs["Strength"].default_value, bump.inputs["Distance"].default_value = size / unit, 4.0, much, 0.02 * unit
        link(where.outputs["Object"], t.inputs["Vector"])
        link(t.outputs["Fac"], bump.inputs["Height"])
        if normal:
            link(normal, bump.inputs["Normal"])
        normal = bump.outputs["Normal"]
    if normal:
        link(normal, b.inputs["Normal"])
    if rough is not None:
        b.inputs["Roughness"].default_value = rough
    if brushed:
        b.inputs["Anisotropic"].default_value, b.inputs["Anisotropic Rotation"].default_value = brushed, 0.25
    if blotch:
        t, r = n.new("ShaderNodeTexNoise"), n.new("ShaderNodeMapRange")
        t.inputs["Scale"].default_value, t.inputs["Detail"].default_value = 1.4 / unit, 8.0
        base = b.inputs["Roughness"].default_value
        r.inputs["From Min"].default_value, r.inputs["From Max"].default_value, r.inputs["To Min"].default_value, r.inputs["To Max"].default_value = 0.3, 0.7, max(0.02, base - blotch), min(1.0, base + blotch)
        link(where.outputs["Object"], t.inputs["Vector"])
        link(t.outputs["Fac"], r.inputs["Value"])
        link(r.outputs[0], b.inputs["Roughness"])
    if coat:
        b.inputs["Coat Weight"].default_value, b.inputs["Coat Roughness"].default_value = coat
        if normal:
            link(normal, b.inputs["Coat Normal"])
    return True


def finish(stage, real):
    """How the pictures are drawn, and what the surfaces are made of. -> the names of the materials that became surfaces."""
    sc, r = stage.scene, stage.scene.render
    r.engine = "CYCLES"
    c = sc.cycles
    c.device = "CPU"
    try:
        p = bpy.context.preferences.addons["cycles"].preferences
        for kind in ("METAL", "OPTIX", "CUDA", "HIP", "ONEAPI"):
            try:
                p.compute_device_type = kind
            except TypeError:
                continue
            p.get_devices()
            chips = [d for d in p.devices if d.type != "CPU"]
            if chips:
                for d in p.devices:
                    d.use = d.type != "CPU"              # the graphics chip alone: with the processor beside it, nobody else can work on this computer
                c.device = "GPU"
                break
    except (KeyError, AttributeError) as why:            # no such chip: the processor draws it, only slower
        print("REAL without a graphics chip:", why)
    c.samples, c.use_adaptive_sampling, c.adaptive_threshold, c.adaptive_min_samples = real["samples"], True, real["noise"], 12
    c.use_denoising, c.denoiser, c.denoising_prefilter = True, "OPENIMAGEDENOISE", "ACCURATE"
    c.max_bounces, c.diffuse_bounces, c.glossy_bounces = real["bounces"]
    c.sample_clamp_indirect, c.blur_glossy, c.caustics_reflective, c.caustics_refractive = real["clamp"], 0.6, False, False
    c.seed, c.use_animated_seed = 0, True                # the same pictures every time, and noise that does not stand still
    r.resolution_x, r.resolution_y, r.resolution_percentage = stage.w, stage.h, round(100 * real["size"][0] / stage.w)
    sc.view_settings.view_transform, sc.view_settings.look, sc.view_settings.exposure = real["view"], real.get("look", "None"), real.get("exposure", 0.0)
    made = []
    for m in bpy.data.materials:
        how = real["surfaces"].get(m.name.split(".")[0], real["surfaces"].get("*")) if m.use_nodes else None
        if how and surface(m, unit=real.get("unit", 1.0), **{k: tuple(v) if isinstance(v, list) else v for k, v in how.items()}):
            made.append(m.name)
    return made


def draw(stage, real):
    """The steps of `Stage.draw`, with this finish in place of its own."""
    job, r = stage.job, stage.scene.render
    made = finish(stage, real)
    r.use_motion_blur, r.motion_blur_shutter, r.dither_intensity, r.film_transparent = job.get("blur", True), 0.5, 1.0, False
    r.image_settings.file_format, r.image_settings.color_mode, r.image_settings.compression = "PNG", "RGB", 15
    if job.get("moments"):
        with open(job["moments"], "w", encoding="utf-8") as fh:
            json.dump({**stage.moments, "felt": [stage.felt(i / stage.fps) for i in range(stage.last + 1)]}, fh)
    remember = [o for o in bpy.data.objects if any(m.type == "NODES" and len(m.bakes) for m in o.modifiers)]
    if remember:
        bpy.context.view_layer.objects.active = remember[0]
        bpy.ops.object.simulation_nodes_cache_bake(selected=False)
    os.makedirs(job["out"], exist_ok=True)
    took = []
    for f in sorted(set(job.get("frames") or range(1, stage.last + 1))):
        r.filepath = os.path.join(job["out"], f"{f:04d}.png")
        if not os.path.exists(r.filepath):
            began = time.time()
            stage.scene.frame_set(f)
            bpy.ops.render.render(write_still=True)
            took.append(round(time.time() - began, 1))
    return made, took


if __name__ == "__main__":
    job = json.load(open(sys.argv[sys.argv.index("--") + 1], encoding="utf-8"))
    stage = Stage(job)
    cues = fe.EXAMPLES[job["example"]](stage)
    with open(job["cues"], "w", encoding="utf-8") as fh:
        json.dump(cues, fh)
    made, took = draw(stage, job["real"])
    with open(os.path.join(os.path.dirname(job["out"]), "real.json"), "w", encoding="utf-8") as fh:
        json.dump({"surfaces": made, "seconds": took}, fh)
    print("REAL done", job["example"], f"{len(took)} pictures, {sum(took) / max(1, len(took)):.1f} s each;", len(made), "surfaces")
