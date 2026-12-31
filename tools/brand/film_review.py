# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Measure an example of the motion library without drawing it: where its words stand and for how long, and how its camera moves.

    Blender -b --factory-startup -P film_review.py -- job.json        `library.py review` does this

The job is the one of the example's own file (`script`; film_examples.py where none is named), with `result` (where the facts go)
and `strip` (the four pictures on file, or nothing). A file that has a stage of its own names it as `STAGE`.
A film that is drawn in a light is asked about its look too (film_look.py), and where the job names the folder of its drawn
`pictures`, these are measured. film_craft.judge says what is right about the facts. Nothing is drawn, nothing is changed.
"""
import importlib
import json
import math
import os
import sys

import bpy
import numpy as np
from mathutils import Vector

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import film_craft  # noqa: E402
from film_kit import Stage  # noqa: E402

SUB = 4                                                  # the camera is asked four times in a picture


def shown(thing, last):
    """The pictures in which a thing is there, from its keys on hide_render."""
    keys, a = [], thing.animation_data
    if a and a.action:
        for c in a.action.layers[0].strips[0].channelbag(a.action_slot).fcurves:
            if c.data_path == "hide_render":
                keys = sorted((int(k.co.x), k.co.y) for k in c.keyframe_points)
    state = lambda f: ([v for at, v in keys if at <= f] or [float(thing.hide_render)])[-1]
    return [f for f in range(1, last + 2) if state(f) < 0.5]


def box(s, thing, t):
    """Where a thing stands in the picture at a time, as parts of its width and height: left, top, right, bottom."""
    c = [s.seen(t, thing.matrix_world @ Vector(v)) for v in thing.bound_box]
    return [min(p[0] for p in c) / s.w, min(p[1] for p in c) / s.h, max(p[0] for p in c) / s.w, max(p[1] for p in c) / s.h]


def words(s):
    out, things = [], []
    for o in [o for o in bpy.data.objects if o.type == "FONT" and o.data.body.strip()]:
        on = shown(o, s.last)
        if not on:
            continue
        a, b = (on[0] - 1) / s.fps, min(s.seconds, on[-1] / s.fps)
        bpy.context.scene.frame_set(on[len(on) // 2])
        bpy.context.view_layer.update()
        mid = (a + b) / 2
        at, up = o.matrix_world.translation, o.matrix_world.to_3x3() @ Vector((0, o.data.size, 0))
        p, q = s.seen(mid, at), s.seen(mid, at + up)
        boxes = [box(s, o, t) for t in np.linspace(a, max(a, b - 1 / s.fps), 5)]
        out.append({"text": " ".join(o.data.body.split()), "from": round(a, 3), "to": round(b, 3), "phone": round(math.hypot(p[0] - q[0], p[1] - q[1]) / s.w * film_craft.PHONE, 2),
                    "box": [round(f(v[i] for v in boxes), 4) for i, f in enumerate((min, min, max, max))]})
        things.append(o)
    over = []
    for i, a in enumerate(out):
        for j in range(i + 1, len(out)):
            b = out[j]
            if a["from"] < b["to"] and b["from"] < a["to"]:
                t = (max(a["from"], b["from"]) + min(a["to"], b["to"])) / 2
                p, q = box(s, things[i], t), box(s, things[j], t)
                if p[0] < q[2] and q[0] < p[2] and p[1] < q[3] and q[1] < p[3]:
                    over.append([a["text"], b["text"]])
    return out, over


def camera(s):
    """How fast the picture goes past, four times in a picture: the largest change within one picture, the end, and where it stands."""
    if not getattr(s, "at", None):
        return None
    times = np.arange(0.05, s.seconds - 0.02, 1 / (s.fps * SUB))
    f = np.array([s.felt(t) for t in times])
    peak = float(f.max())
    if peak < 1e-4:
        return {"peak": 0.0, "step": 0.0, "at": 0.0, "end": 0.0, "rests": [[0.0, float(s.seconds)]]}
    jump, cuts, since = np.abs(f[SUB:] - f[:-SUB]), [], 0.0
    for c in getattr(s, "cuts", ()):                     # a cut is not a movement: the camera is another one after it
        jump[(times[:-SUB] < c) & (times[SUB:] >= c)] = 0.0
        shot = f[(times >= since) & (times < c)]
        cuts.append({"at": round(float(c), 2), "speed": round(float(shot[-SUB:].mean()) / max(1e-9, float(shot.max())), 4)})
        since = c
    still, rests, began = f < 0.002, [], None
    for t, quiet in zip(times, still):
        if quiet and began is None:
            began = t
        if not quiet and began is not None:
            rests, began = rests + [[round(float(began), 2), round(float(t), 2)]], None
    if began is not None:
        rests.append([round(float(began), 2), round(float(s.seconds), 2)])
    return {"peak": round(peak, 4), "step": round(float(jump.max()) / peak, 4), "at": round(float(times[int(jump.argmax())]), 2), "end": round(float(f[-SUB:].mean()) / peak, 4),
            "rests": [r for r in rests if r[1] - r[0] >= 0.2], "cuts": cuts}


def air(path, parts=4, edge=4 / 255):
    """How much of each picture of the strip is calm: no edge to the right of a pixel and none under it."""
    if not path or not os.path.isfile(path):
        return None
    i = bpy.data.images.load(path)
    i.colorspace_settings.name = "Non-Color"
    w, h = i.size
    px = np.empty(w * h * 4, np.float32)
    i.pixels.foreach_get(px)
    grey = px.reshape(h, w, 4)[:, :, :3] @ np.array([0.2126, 0.7152, 0.0722], np.float32)
    out = []
    for k in range(parts):
        g = grey[:, k * w // parts:(k + 1) * w // parts]
        calm = (np.abs(np.diff(g, axis=1))[:-1] < edge) & (np.abs(np.diff(g, axis=0))[:, :-1] < edge)
        out.append(round(float(calm.mean()), 3))
    return out


if __name__ == "__main__":
    job = json.load(open(sys.argv[sys.argv.index("--") + 1], encoding="utf-8"))
    made = importlib.import_module(os.path.splitext(job.get("script") or "film_examples.py")[0])
    stage = getattr(made, "STAGE", Stage)(job)
    cues = made.EXAMPLES[job["example"]](stage)
    said, over = words(stage)
    facts = {"example": job["example"], "seconds": stage.seconds, "words": said, "overlaps": over, "camera": camera(stage), "air": air(job.get("strip"))}
    if job.get("light"):
        import film_look
        rules = film_craft.look()
        facts["look"] = film_look.look(stage, job, cues, facts["camera"], {**{r["id"]: r["value"] for r in rules["rules"]}, "every": rules["every"]})
    with open(job["result"], "w", encoding="utf-8") as fh:
        json.dump(facts, fh, indent=1)
    print("MEASURED", job["example"])
