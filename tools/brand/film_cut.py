# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Lay pictures, words and sound on one timeline and encode them, or take a finished film apart to check it.

    Blender -b --factory-startup -P film_cut.py -- JOB.json

JOB says `do`: "cut" (pictures + words + sound -> an MP4, and the timeline as a .blend that opens in Blender) or "look"
(an MP4 -> one small picture for each frame, which film.py measures). film.py starts it.
"""
import json
import os
import sys

import bpy

job = json.load(open(sys.argv[sys.argv.index("--") + 1], encoding="utf-8"))
s, r = bpy.context.scene, bpy.context.scene.render
strips = s.sequence_editor_create().strips
s.view_settings.view_transform, s.view_settings.look = "Standard", "None"
r.use_sequencer, r.fps, r.resolution_percentage, r.dither_intensity = True, job["fps"], 100, 0
r.resolution_x, r.resolution_y = job["size"]


def row(name, folder, files, channel, start):
    """A run of pictures as one strip."""
    strip = strips.new_image(name, os.path.join(folder, files[0]), channel, start, fit_method="FIT")
    for f in files[1:]:
        strip.elements.append(f)
    strip.right_handle = start + len(files)
    strip.colorspace_settings.name = "sRGB"
    return strip


if job["do"] == "cut":
    pictures = sorted(f for f in os.listdir(job["pictures"]) if f.endswith(".png"))
    row("grid", job["pictures"], pictures, 1, 1)
    for i, w in enumerate(job.get("words", [])):
        strip = row(w["id"], w["folder"], w["files"], 2 + i, w["start"])
        strip.blend_type, strip.alpha_mode = "ALPHA_OVER", "STRAIGHT"
    s.frame_start, s.frame_end = 1, len(pictures)
    ff = r.ffmpeg
    if job.get("sound"):
        strips.new_sound("sound", job["sound"], 9, 1)
        r.ffmpeg.audio_codec, ff.audio_bitrate, ff.audio_mixrate, ff.audio_channels = "AAC", job["audio"], 48000, "STEREO"
    r.image_settings.media_type = "VIDEO"
    ff.format, ff.codec, ff.constant_rate_factor, ff.ffmpeg_preset = "MPEG4", "H264", "NONE", "BEST" if job.get("best") else "GOOD"
    ff.video_bitrate, ff.maxrate, ff.minrate, ff.buffersize = job["video"], int(job["video"] * 1.5), 0, job["video"] * 2
    ff.gopsize, ff.use_max_b_frames, ff.max_b_frames = job["fps"] // 2, True, 0
    r.filepath = job["out"]
    if job.get("save"):
        bpy.ops.wm.save_as_mainfile(filepath=job["save"], compress=True)
        bpy.ops.file.make_paths_relative()
        bpy.ops.wm.save_mainfile(compress=True)
        r.filepath = job["out"]
else:
    strip = strips.new_movie("film", job["film"], 1, 1, fit_method="FIT")
    s.frame_start, s.frame_end = job.get("from", 1), job.get("to", strip.frame_final_duration)
    r.resolution_percentage = job["percent"]
    r.image_settings.file_format, r.image_settings.color_mode = "PNG", "RGB"
    r.filepath = os.path.join(job["out"], "####.png")
bpy.ops.render.render(animation=True)
print("CUT done", s.frame_end)
