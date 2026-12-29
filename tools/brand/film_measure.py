# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Measure a finished film: its pictures, its last picture and its sound. film.py check starts it inside Blender.

    Blender -b --factory-startup -P film_measure.py -- JOB.json

It decodes the MP4 as a viewer's program does, so it sees what the encoder made and not what we wanted. The result goes to
JOB["result"] as JSON; film_check.py judges it.
"""
import glob
import json
import os
import sys

import aud
import bpy
import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from film_tape import RATE, loudness, peak  # noqa: E402

job = json.load(open(sys.argv[sys.argv.index("--") + 1], encoding="utf-8"))
s, r = bpy.context.scene, bpy.context.scene.render
W, H = job["size"]


def pixels(path):
    """A picture as numbers from 0 to 1, top row first."""
    i = bpy.data.images.load(path)
    i.colorspace_settings.name = "Non-Color"
    a = np.empty(len(i.pixels), np.float32)
    i.pixels.foreach_get(a)
    a = a.reshape(i.size[1], i.size[0], -1)[::-1, :, :3]
    bpy.data.images.remove(i)
    return a


def cells(light, n):
    """The mean light of squares of n points: a fine pattern that moves is not a flash (WCAG 2.2, general flash)."""
    h, w = (v // n * n for v in light.shape)
    return light[:h, :w].reshape(h // n, n, w // n, n).mean((1, 3))


def decode(first, last, percent, folder):
    r.resolution_percentage, s.frame_start, s.frame_end = percent, first, last
    r.filepath = os.path.join(folder, "####.png")
    bpy.ops.render.render(animation=True)
    return sorted(glob.glob(os.path.join(folder, "*.png")))


s.view_settings.view_transform, s.view_settings.look = "Standard", "None"
r.use_sequencer, r.fps, r.dither_intensity, r.resolution_x, r.resolution_y = True, job["fps"], 0, W, H
strip = s.sequence_editor_create().strips.new_movie("film", job["film"], 1, 1, fit_method="FIT")
r.image_settings.file_format, r.image_settings.color_mode, r.image_settings.compression = "PNG", "RGB", 0
count = strip.frame_final_duration
out = {"pictures": count}

files = decode(1, count, job["percent"], os.path.join(job["work"], "small"))
light, change, words = [], [0.0], []
before, extreme, way = None, None, None
turns = []                                               # where the light of a place turned, and by enough to be seen as a flash
for n, f in enumerate(files):
    p = pixels(f)
    lin = np.where(p <= 0.04045, p / 12.92, ((p + 0.055) / 1.055) ** 2.4) @ np.array([0.2126, 0.7152, 0.0722])
    light.append(float(lin.mean()))
    if before is not None:
        change.append(float(np.abs(p - before).mean()))
    before = p
    # flashes, WCAG 2.2: the light goes up or down by a tenth of white, where the darker state is below 0.8, and back again
    here = cells(lin, max(2, round(min(lin.shape) / 40)))
    if extreme is None:
        extreme, way = here.copy(), np.zeros(here.shape, np.int8)
    step = here - extreme
    up, down = (step >= 0.1) & (extreme < 0.8), (step <= -0.1) & (here < 0.8)
    turned = (up & (way < 0)) | (down & (way > 0))
    turns.append(turned)
    way = np.where(up, 1, np.where(down, -1, way)).astype(np.int8)
    follow = up | down | ((way > 0) & (here > extreme)) | ((way < 0) & (here < extreme)) | (way == 0) & (np.abs(step) < 0.02)
    extreme = np.where(follow, here, extreme)
    for w in job["words"]:                               # the contrast of the words, in the middle of their time
        if n == int((w["in"] + w["out"]) / 2 * job["fps"]):
            k = job["percent"] / 100
            x0, y0, x1, y1 = (int(v * k) for v in w["box"])
            box = lin[max(0, y0):y1 + 1, max(0, x0):x1 + 1]
            words.append({"id": w["id"], "contrast": float((np.percentile(box, 99.5) + 0.05) / (np.median(box) + 0.05))})
# how often the same place flashes within one second; two turns are one flash. It counts where a quarter of a field flashes, and a field
# is a third of the picture wide and high (WCAG 2.2: 341 by 256 points of a screen of 1024 by 768)
run = np.cumsum(np.concatenate([np.zeros((1, *turns[0].shape), np.int32), np.array(turns)]), 0)
fh, fw = (max(1, round(v / 3)) for v in turns[0].shape)


def seen(often):
    """The largest number of flashes that a quarter of some field shows."""
    n = 0
    while n < often.max():
        total = np.pad(np.cumsum(np.cumsum(often > n, 0), 1), ((1, 0), (1, 0)))
        if (total[fh:, fw:] - total[:-fh, fw:] - total[fh:, :-fw] + total[:-fh, :-fw]).max() < fh * fw / 4:
            break
        n += 1
    return n


flashes = [seen((run[min(count - 1, i + job["fps"])] - run[i]) // 2) for i in range(count - 1)]
out.update(light=light, change=change, flashes=max(flashes), flash_at=int(np.argmax(flashes)) / job["fps"], words=words)

last = pixels(decode(count, count, 100, os.path.join(job["work"], "last"))[-1])
flat = (last * 255).round().astype(int).reshape(-1, 3)
out["ground"] = np.median(flat, 0).astype(int).tolist()
out["near"] = {name: int((np.abs(flat - np.array(c)).max(1) <= 6).sum()) for name, c in job["colours"].items()}
out["warm"] = [int(v) for v in np.median(flat[(flat[:, 0] - flat[:, 2]) > 70], 0)] if ((flat[:, 0] - flat[:, 2]) > 70).any() else None

sound = aud.Sound(job["film"])
data = np.asarray(sound.data(), dtype=np.float64)
out["sound"] = {"rate": sound.specs[0], "lufs": round(loudness(data), 2) if sound.specs[0] == RATE else None, "peak": round(peak(data), 2), "seconds": len(data) / sound.specs[0],
                "quiet": float(np.abs(data).max(1).reshape(-1)[: RATE // 100].max())}
json.dump(out, open(job["result"], "w"))
print("MEASURED", count)
