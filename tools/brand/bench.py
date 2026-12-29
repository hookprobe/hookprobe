#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The benchmark of the motion library: one brief, three ways to make it, side by side for a person to judge.

    tools/brand/bench.py make a b c --fonts DIR      draw them, in 1280 by 720: out/films/follow-the-dot-lab/WAY.mp4
                         --notes DIR                 for "b": lay these pictures over it (from another program) in place of notes.html
                         --plate FILE                for "c": the sky. Without it, a stand-in is calculated here, and nothing is asked of a model
    tools/brand/bench.py page                        the comparison: out/films/follow-the-dot-lab/index.html

It is a rough film and stays one: the final film of a project is made by film.py after the operator said yes. A plate that a model made is
refused until its file FILE.json names the model, its licence, the words it was given, the cost, and the pull request in which the operator
approved it (ADR 0096, D4).
"""
import argparse
import datetime
import json
import os
import pathlib
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import channels  # noqa: E402
import export  # noqa: E402
import film as studio  # noqa: E402
import library  # noqa: E402
import records  # noqa: E402
import story  # noqa: E402
import tokens as tk  # noqa: E402

PROJECT, WAYS = "brand/films/follow-the-dot-lab", {"a": "A. Everything in Blender", "b": "B. Blender, and notes drawn over it", "c": "C. Blender, and a plate for the sky"}
PLATE = ("model", "licence", "words", "day", "cost")      # what somebody must be able to look up about a picture that a model made


def plate_findings(path) -> list:
    """What is missing before a plate that is not ours may stand in a film of ours."""
    try:
        said = studio.read(path + ".json")
    except (OSError, ValueError):
        return [f"{path}.json does not say where this picture comes from"]
    if said.get("made") == "code":
        return [] if said.get("by") else ["it says that our own code made it, and not which (`by`)"]
    out = [f"it does not say: {k}" for k in PLATE if not str(said.get(k, "")).strip()]
    if not records.PULL.fullmatch(str(said.get("approval", ""))):
        out.append("the operator has not approved this model, its terms and its cost (`approval`, a pull request of ours)")
    if said.get("sha256") != studio.digest(path):
        out.append("the picture is not the one that was approved (`sha256`)")
    return out


def stand_in(root, browser, path):
    """A soft sky of our own colours, always the same: it stands where a picture from a model would stand, so that the way can be tried."""
    t = tk.Tokens(tk.load(root))
    ink, deep = t.hex("color.dark.surface.brand"), t.hex("color.dark.surface.canvas")
    page = pathlib.Path(path + ".html")
    page.write_text(f"""<style>html,body{{margin:0;background:{ink}}}svg{{display:block}}</style><svg width="1920" height="1080" xmlns="http://www.w3.org/2000/svg"><defs>
<filter id="f" x="0" y="0" width="100%" height="100%"><feTurbulence type="fractalNoise" baseFrequency="0.0016 0.0042" numOctaves="4" seed="11"/><feColorMatrix values="0 0 0 0 0.5  0 0 0 0 0.6  0 0 0 0 0.66  1.9 0 0 0 -0.72"/></filter>
<linearGradient id="g" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="{deep}"/><stop offset="0.55" stop-color="{deep}" stop-opacity="0.15"/><stop offset="1" stop-color="{deep}"/></linearGradient></defs>
<rect width="1920" height="1080" fill="{ink}"/><rect width="1920" height="1080" filter="url(#f)" opacity="0.34"/><rect width="1920" height="1080" fill="url(#g)"/></svg>""", encoding="utf-8")
    b = studio.Browser(browser, (1920, 1080))
    try:
        b.open(page.as_uri())
        b.picture(path)
    finally:
        b.close()
    with open(path + ".json", "w", encoding="utf-8") as fh:
        json.dump({"made": "code", "by": "tools/brand/bench.py, stand_in: noise in our own colours. No model"}, fh, indent=1)
    return path


def notes(root, browser, work, fonts, measured, seconds, fps):
    """Draw notes.html over the measured places, one clear picture for each different moment. Returns a strip for the cut."""
    folder = os.path.join(work, "notes")
    os.makedirs(folder, exist_ok=True)
    text = pathlib.Path(root, PROJECT, "notes.html").read_text(encoding="utf-8")
    face = f"@font-face{{font-family:'JetBrains Mono';src:url('{pathlib.Path(fonts['JetBrains Mono']).resolve().as_uri()}');font-weight:100 900}}"
    css = pathlib.Path(root, "brand", "dist", "tokens.css").read_text(encoding="utf-8")
    page = pathlib.Path(folder, "notes.html")
    page.write_text(text.replace("<style>", f"<style>{css}{face}", 1).replace('<html lang="en">', '<html lang="en" data-theme="dark">').replace("/*MEASURED*/null", json.dumps(measured)), encoding="utf-8")
    b, files, seen = studio.Browser(browser, measured["size"]), [], {}
    try:
        b.open(page.as_uri())
        first, last = int((measured["times"]["sorted"]) * fps), int(seconds * fps)
        for f in range(first, last):
            key = b.js(f"at({f / fps:.5f}), document.getElementById('s').innerHTML")
            if key not in seen:
                seen[key] = f"{f:04d}.png"
                b.picture(os.path.join(folder, seen[key]), clear=True)
            files.append(seen[key])
    finally:
        b.close()
    return {"id": "notes", "folder": folder, "files": files, "start": first + 1}


def make(a, root):
    film = studio.read(os.path.join(root, PROJECT, "film.json"))
    lacks = story.findings(root, film)
    if lacks:
        raise SystemExit("nothing is drawn yet:\n  " + "\n  ".join(lacks))
    browser, blend = studio.tools(a)
    fonts, t, motion = export.find_fonts(a.fonts), tk.Tokens(tk.load(root)), studio.read(os.path.join(root, "brand", "motion.json"))
    if len(fonts) < 3:
        raise SystemExit("it needs our own letters: name their folder with --fonts")
    form, fps, seconds, out = film["formats"]["16x9"], film["fps"], film["seconds"], os.path.join(root, "out", "films", film["id"])
    for way in a.ways:
        began, name = datetime.datetime.now(), way + (a.tag and "-" + a.tag)
        work = os.path.join(out, "work", name + began.strftime("-%H%M%S"))
        os.makedirs(work)
        boxes, strips = studio.words(browser, work, film, "16x9", motion, t, fonts, fps)
        job = {"way": way, "seconds": seconds, "fps": fps, "size": form["size"], "colours": library.paint(root), "dots": channels.load(root)["dots"], "samples": a.samples, "blur": True, "out": os.path.join(work, "pictures"),
               "moments": os.path.join(work, "moments.json"), "measured": os.path.join(work, "measured.json"), "boxes": boxes, "fonts": {"ui": os.path.abspath(fonts["Inter"])}, "save": os.path.join(out, name + ".blend"), "screens": {}}
        if way == "c":
            plate = os.path.abspath(a.plate) if a.plate else stand_in(root, browser, os.path.join(work, "plate.png"))
            wrong = plate_findings(plate)
            if wrong:
                raise SystemExit("this plate may not be used:\n  " + "\n  ".join(wrong))
            job["screens"]["plate"] = plate
        words_ = datetime.datetime.now()
        studio.blender(blend, "film_lab.py", job, work, "scene")
        drawn = datetime.datetime.now()
        if way == "b":
            if a.notes:
                files = sorted(f for f in os.listdir(a.notes) if f.endswith(".png"))
                strips.append({"id": "notes", "folder": os.path.abspath(a.notes), "files": files, "start": int(re.sub(r"\D", "", files[0])) + 1})
            else:
                strips.append(notes(root, browser, work, fonts, studio.read(job["measured"]), seconds, fps))
        noted = datetime.datetime.now()
        sound, dest = os.path.join(work, "sound.wav"), os.path.join(out, name + ".mp4")
        studio.blender(blend, "film_sound.py", {"film": film, "sound": {**motion["sound"]["mix"], "early": studio.ENCODER_LEAD}, "out": sound, "moments": job["moments"]}, work, "sound")
        studio.blender(blend, "film_cut.py", {"do": "cut", "fps": fps, "size": form["size"], "pictures": job["out"], "words": strips, "sound": sound, "out": dest, "video": 8000, "audio": 192}, work, "cut")
        studio.tidy(dest)
        end = datetime.datetime.now()
        took = {k: round((y - x).total_seconds(), 1) for k, x, y in (("words", began, words_), ("scene", words_, drawn), ("notes", drawn, noted), ("sound and cut", noted, end), ("all", began, end))}
        with open(dest[:-4] + ".json", "w", encoding="utf-8") as fh:
            json.dump({"way": way, "seconds": took, "megabytes": round(os.path.getsize(dest) / 1e6, 1), "samples": a.samples, "plate": studio.read(job["screens"]["plate"] + ".json") if way == "c" else None, "notes": a.notes and "from another program" or way == "b" and "notes.html" or None, "work": os.path.relpath(work, root)}, fh, indent=1)
        print(f"{name}: {os.path.relpath(dest, root)}, {took}", flush=True)
    return 0


ASKED = ("Visual quality", "Originality", "Storytelling", "Brand consistency", "Technical accuracy")
PAGE = """<!doctype html><html lang="en" data-theme="dark"><meta charset="utf-8"><title>Three ways to make one film</title><link rel="stylesheet" href="{dist}/tokens.css"><link rel="stylesheet" href="{dist}/type.css">
<style>body{{margin:0;padding:var(--hp-space-8);background:var(--hp-color-surface-canvas);color:var(--hp-color-text-primary);font:16px/1.5 var(--hp-font-family-ui,sans-serif)}}main{{display:grid;grid-template-columns:repeat(auto-fit,minmax(560px,1fr));gap:var(--hp-space-6)}}
video{{width:100%;display:block}}table{{border-collapse:collapse;width:100%}}td,th{{text-align:left;padding:var(--hp-space-1) var(--hp-space-2) var(--hp-space-1) 0;border-bottom:1px solid var(--hp-color-border-default);font-weight:400}}p{{max-width:70ch}}</style>
<h1 class="hp-type-heading-lg">Three ways to make one film</h1><p>{takeaway}</p><p>Look at each one twice: first without sound. Then ask which one makes you understand, and which one only looks good. The times are measured on one computer, one after the other or side by side, so they compare roughly.</p>
<p><button onclick="document.querySelectorAll('video').forEach(v=>{{v.currentTime=0;v.muted=true;v.play()}})">Play all together, without sound</button></p><main>{cards}</main></html>"""


def page(a, root):
    film, out = studio.read(os.path.join(root, PROJECT, "film.json")), os.path.join(root, "out", "films", "follow-the-dot-lab")
    cards = []
    for f in sorted(pathlib.Path(out).glob("*.mp4")):
        said = studio.read(str(f)[:-4] + ".json")
        rows = [("Time to draw it", f"{said['seconds']['all']} s, of which the scene {said['seconds']['scene']} s"), ("Size", f"{said['megabytes']} MB")]
        rows += [("Notes", said["notes"])] if said.get("notes") else []
        rows += [("The plate", said["plate"].get("by") or said["plate"].get("model"))] if said.get("plate") else []
        rows += [(q, "1  2  3  4  5") for q in ASKED]
        cards.append(f'<section><h2 class="hp-type-heading-sm">{WAYS[said["way"]]} <small>({f.stem})</small></h2><video src="{f.name}" controls></video><table>' + "".join(f"<tr><th>{q}</th><td>{v}</td></tr>" for q, v in rows) + "</table></section>")
    path = pathlib.Path(out, "index.html")
    path.write_text(PAGE.format(dist=os.path.relpath(os.path.join(root, "brand", "dist"), out), takeaway=film["story"]["takeaway"], cards="".join(cards)), encoding="utf-8")
    print(path)
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="do", required=True)
    p = sub.add_parser("make")
    p.add_argument("ways", nargs="+", choices=tuple(WAYS))
    p.add_argument("--fonts", default="")
    p.add_argument("--notes")
    p.add_argument("--plate")
    p.add_argument("--tag", default="", help="a word for the name of the file, to keep two tries of the same way")
    p.add_argument("--samples", type=int, default=16)
    p.add_argument("--browser")
    sub.add_parser("page")
    a = ap.parse_args(argv)
    return {"make": make, "page": page}[a.do](a, tk.repo_root())


if __name__ == "__main__":
    sys.exit(main())
