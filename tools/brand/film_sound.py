# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The sound of a film, made from numbers: no recording, no library, no voice, so nobody else has a right in it.

    Blender -b --factory-startup -P film_sound.py -- JOB.json        Blender brings Python with numpy; nothing is drawn

One node is one note. Everyone is the same note with its chord. The rest is quiet. The brand's words for it are in
brand/10-motion.md, the voices in film_tape.py. A film brings a list of `cues`; "One node" has its own score below.
"""
import json
import os
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from film_tape import Tape, note, struck  # noqa: E402

CHORD = (12, 19, 24, 28, 31, 36)


def everyone(tape, at, level=0.17, until=None):
    """The note with its chord: the brand line, and nowhere else."""
    tape.lay(struck(note(-12) * 2, 2.8, 0.2, 0.01), at, 2 * level, 0, 0.3)
    for i, steps in enumerate(CHORD):
        tape.lay(struck(note(steps), 4.6, 0.6, 0.008), at + 0.012 * i, level, (-1) ** i * 0.12 * i, 0.55)
        tape.pad(steps, at, until or tape.seconds + 0.6, 0.5, 2.6, 0.026, 0.8)


def one_node(tape, film):
    beat, rng = film["beats"], tape.rng
    lit, signal, rest = beat["lit"], beat["signal"], film["words"][-2]["in"]
    two, end = rest + film["words"][-2]["parts"][1]["after"], film["seconds"]
    # the bed: D and A, low; it darkens while the shadow crosses and opens when the signal goes out
    for steps, level in ((0, 0.10), (7, 0.055), (12, 0.05)):
        tape.pad(steps, 0, end + 1, 2.5, 3.0, level, 0.4)
    tape.lay(tape.band(180, 1400, 3) * tape.curve((0, 0), (2, 0.05), (beat["shadow"], 0.05), (lit - 0.2, 0.16), (lit + 0.1, 0.015), (signal, 0.03), (signal + 3, 0.10), (rest, 0.03), (end, 0)), 0, 1, 0, 0.5)
    tape.rub(tape.curve((0, 0), (beat["shadow"], 0), (lit - 0.5, 0.14), (lit, 0.10), (lit + 0.35, 0.02), (signal, 0.02), (signal + 2.4, 0), (end, 0)))
    for k in range(26):                                  # dots wake: a few small ticks
        at = 0.15 + 2.6 * rng.random() ** 1.3
        tape.lay(struck(note(48 + rng.choice([0, 2, 7, 12, 14])), 0.25, 0.4, 0.001), at, 0.018 + 0.02 * rng.random(), rng.uniform(-0.9, 0.9), 0.7)
    tape.lay(struck(note(36), 3.2, 0.9), lit, 0.34, 0.12, 0.45)              # one node sees it: one note
    tape.lay(struck(note(24), 2.4, 0.3), lit, 0.16, 0.12, 0.4)
    # the signal: one step for each hop, from neighbour to neighbour, slower first
    speed = film["signal"]["hops"] / film["signal"]["seconds"] ** 2
    scale = [36, 38, 43, 45, 48, 50, 55, 57]
    for h in range(1, film["signal"]["hops"], 1):
        side = 0.85 * np.sin(h * 2.4) * min(1, h / 12)
        tape.lay(struck(note(scale[h % 8] if h > 3 else 36), 0.5 if h < 12 else 0.22, 0.6, 0.002), signal + (h / speed) ** 0.5, 0.15 / (1 + 0.16 * h), side, 0.55)
    for steps, level in ((12, 0.05), (19, 0.045), (26, 0.035)):
        tape.pad(steps, signal, rest + 1.0, 3.0, 1.6, level, 0.8)
    tape.lay(struck(note(36), 3.5, 0.8), rest, 0.26, 0.0, 0.5)                # the brand line: the note, then everyone
    everyone(tape, two)


def cues(tape, film):
    """A score as data. Every cue says what plays (`play`), and when (`at`)."""
    rng = tape.rng
    for c in film["cues"]:
        play, at, level, side = c["play"], c.get("at", 0), c.get("level", 0.1), c.get("side", 0.0)
        if play == "note":                               # one or more struck notes
            for i, steps in enumerate(c["steps"]):
                tape.lay(struck(note(steps), c.get("length", 2.4), c.get("bright", 0.6), c.get("soft", 0.003)), at + i * c.get("gap", 0), level, side + i * c.get("walk", 0), c.get("room", 0.45))
        elif play == "node":                             # the one note of this brand
            tape.lay(struck(note(36), 3.2, 0.9), at, level, side, 0.45)
            tape.lay(struck(note(24), 2.4, 0.3), at, level * 0.47, side, 0.4)
        elif play == "hold":
            for steps in c["steps"]:
                tape.pad(steps, at, c["to"], c.get("rise", 2.0), c.get("fall", 2.0), level, c.get("wide", 0.5))
        elif play == "air":
            tape.lay(tape.band(c["low"], c["high"], c.get("seed", 3)) * tape.curve(*c["points"]), 0, 1, side, c.get("room", 0.5))
        elif play == "rub":
            tape.rub(tape.curve(*c["points"]))
        elif play == "ticks":                            # many small ones, in no order
            for _ in range(c["count"]):
                tape.lay(struck(note(48 + rng.choice([0, 2, 7, 12, 14])), 0.25, 0.4, 0.001), at + (c["to"] - at) * rng.random() ** c.get("power", 1.0), level * (0.5 + 0.5 * rng.random()), rng.uniform(-0.9, 0.9), 0.7)
        elif play == "run":                              # faster and faster, and a little higher
            for k in range(c["count"]):
                x = k / (c["count"] - 1)
                tape.lay(struck(note(c["steps"][0] + round((c["steps"][-1] - c["steps"][0]) * x)), 0.16, 0.5, 0.0015), at + (c["to"] - at) * x ** (1 / c["power"]), level * (0.45 + 0.55 * x) * (0.85 + 0.3 * rng.random()), rng.uniform(-0.6, 0.6), 0.25)
        elif play == "everyone":
            everyone(tape, at, level)
        else:
            raise SystemExit(f"no voice plays {play}")
    return tape.curve(*film["hush"]) if film.get("hush") else None


if __name__ == "__main__":
    job = json.load(open(sys.argv[sys.argv.index("--") + 1], encoding="utf-8"))
    film, mix = job["film"], job["sound"]
    tape = Tape(film["seconds"], film["seed"])
    gain = cues(tape, film) if film.get("cues") else one_node(tape, film)
    print("SOUND {:.1f} LUFS, peak {:.1f} dB".format(*tape.save(job["out"], mix["lufs"], mix["peak"], mix.get("early", 0), gain)))
