#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The motion library: find a technique for a story, see it, draw it again, and look whether a film repeats an older one.

    tools/brand/library.py find WORDS ...        the entries that fit: what they say, when to use them, when not
    tools/brand/library.py show ID               one entry in full
    tools/brand/library.py render ID ...         draw the example of an entry: a short film and a strip of four pictures, in out/motion-library/
    tools/brand/library.py record ID --seen "what you saw"     after you looked at that film: write its picture and the day into the entry, as tested
    tools/brand/library.py review ID ...         ask an example the questions of brand/motion.json, `craft`: its words, its camera, its room. Nothing is drawn.
                                                 A film in a light is asked the rules of `look` too. --draw draws the pictures that they read: minutes, not the film
    tools/brand/library.py board                 a page with all entries and their films, for this computer: out/motion-library/index.html
    tools/brand/library.py repeats FILM          which techniques a film shares with our other films, and in the same order
    tools/brand/library.py study FILE.mp4        measure a reference film that is on this computer: its cuts, its pauses, its light, a sheet of pictures

The rules are in techniques.py, the words in brand/11-motion-library.md. It starts Blender and Chromium as film.py does, sends nothing
anywhere, loads nothing from the network, and approves nothing: only the operator does that, in a pull request.
"""
import argparse
import base64
import datetime
import html
import json
import math
import os
import pathlib
import re
import shutil
import sys
import wave

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import channels  # noqa: E402
import export  # noqa: E402
import film as studio  # noqa: E402
import film_craft  # noqa: E402
import records  # noqa: E402
import story  # noqa: E402
import techniques as te  # noqa: E402
import tokens as tk  # noqa: E402

OUT, SIZE, FPS, STRIP = os.path.join("out", "motion-library"), (960, 540), 30, (480, 270)
SAME = 2.0                                               # of 255: a picture that differs less than this from the one on file is the same picture
DRAWN = ("size", "view", "samples", "noise", "bounces", "clamp", "white", "air")      # how a picture is drawn. Two lights of one film agree on these


def entries(root):
    return te.load(root)


def one(root, name):
    recs = entries(root)
    if name not in recs:
        raise SystemExit(f"there is no entry {name}. There are: {', '.join(recs)}")
    return recs[name]


# ── find and show ─────────────────────────────────────────────────────────────────────────────────────────────────────
def stems(text):
    """The words of a text without their endings, so that "connected" finds "connection"."""
    return {re.sub(r"(ions?|ings?|ed|es|s|e)$", "", w) if len(w) > 4 else w for w in re.findall(r"[a-z0-9]+", text.lower())}


def rank(words, recs):
    """The entries that fit, best first. A word that stands in few entries says more than one that stands in most of them ("is", "to"), and a
    word in the name or the purpose counts three times."""
    asked = stems(" ".join(words))
    near = {k: stems(" ".join([r["id"], r["name"], r["purpose"], *r["also"]])) for k, r in recs.items()}
    far = {k: stems(" ".join([r["feels"], r["use"], r["looks"], r["behaves"], te.CATEGORIES[r["category"]]])) for k, r in recs.items()}
    rare = {w: math.log((len(recs) + 1) / (1 + sum(w in near[k] or w in far[k] for k in recs))) for w in asked}
    score = {k: sum(rare[w] * (3 * (w in near[k]) + (w in far[k])) for w in asked) for k in recs}
    least = 0.35 * max(score.values(), default=0)
    return [k for k in sorted(score, key=lambda k: (-score[k], k)) if score[k] > max(1.0, least)]


def find(a, root):
    recs = {k: r for k, r in entries(root).items() if r["state"] != "deprecated"}
    got = rank(a.words, recs)
    for r in (recs[k] for k in got[: a.most]):
        print(f"{r['id']}  ({te.CATEGORIES[r['category']]}, {r['state']})\n  says   {r['purpose']}\n  use    {r['use']}\n  avoid  {r['avoid']}\n")
    if not got:
        print("Nothing fits. Say what the audience should understand, or look at them all: tools/brand/library.py board")
    return 0


def show(a, root):
    r, refs = one(root, a.id), te.load(root, "references")
    print(f"{r['name']}  {r['id']} {r['version']}, {r['state']}, {te.CATEGORIES[r['category']]}\n")
    for k, t in te.TECHNIQUE.items():
        if k not in ("id", "state", "version", "name", "category", "references") and r[k]:
            print(f"{k:>10}  " + (r[k] if t is str else ("; " if k == "checks" else ", ").join(r[k])))
    for x in r["references"]:
        print(f"{'learned':>10}  {refs[x]['title']}, {refs[x]['creator']}. {refs[x]['link']}")
    if r.get("example"):
        print(f"\n  The code: {r['example']['file']}, `{r['example']['name']}`. Draw it: tools/brand/library.py render {r['id']}")
    if r["state"] != "approved":
        print("  It is not approved. It may be used in a draft, and the film's own approval decides whether it stays.")
    return 0


# ── draw an example ───────────────────────────────────────────────────────────────────────────────────────────────────
def paint(root):
    t = tk.Tokens(tk.load(root))
    names = {"ground": "color.dark.surface.brand", "dot": "color.dark.text.on-brand-secondary", "lit": "color.dark.brand.accent", "white": "color.dark.text.on-brand", "event": "color.signal.raspberry"}
    return {k: t.hex(v).lower() for k, v in names.items()}


def logo(root, browser, path):
    """The white logo as a picture with nothing behind it."""
    svg = pathlib.Path(root, "brand", "logo", "hookprobe-logo-white.svg").read_text(encoding="utf-8")
    w, h = (float(v) for v in svg.split('viewBox="')[1].split('"')[0].split()[2:])
    size = (1400, round(1400 * h / w))
    page = pathlib.Path(path + ".html")
    page.write_text(f"<style>html,body{{margin:0}}svg{{display:block;width:{size[0]}px;height:{size[1]}px}}</style>{svg[svg.index('<svg'):]}", encoding="utf-8")
    b = studio.Browser(browser, size)
    try:
        b.open(page.as_uri())
        b.picture(path, clear=True)
    finally:
        b.close()
    return path


def strip(browser, files, dest, old=None):
    """Four pictures of an example side by side. Returns how far it is from the one on file, as the mean of all differences, from 0 to 255."""
    w, h = STRIP
    data = lambda p, kind: f"data:image/{kind};base64," + base64.b64encode(pathlib.Path(p).read_bytes()).decode()
    page = pathlib.Path(dest + ".html")
    page.write_text(f"<style>html,body{{margin:0}}body{{display:flex;width:{4 * w}px}}img{{width:{w}px;height:{h}px;display:block}}</style>" + "".join(f'<img src="{data(f, "png")}">' for f in files), encoding="utf-8")
    b = studio.Browser(browser, (4 * w, h))
    try:
        b.open(page.as_uri())
        got = b("Page.captureScreenshot", format="jpeg", quality=82)["data"]
        pathlib.Path(dest).write_bytes(base64.b64decode(got))
        if not old or not os.path.isfile(old):
            return None
        return b.js(f"""(async () => {{ const read = async (s) => {{ const i = new Image(); i.src = s; await i.decode(); const c = document.createElement('canvas'); c.width = {4 * w}; c.height = {h};
          const x = c.getContext('2d'); x.drawImage(i, 0, 0); return x.getImageData(0, 0, {4 * w}, {h}).data; }};
          const [p, q] = [await read('{data(dest, "jpeg")}'), await read('{data(old, "jpeg")}')]; let n = 0; for (let i = 0; i < p.length; i++) n += Math.abs(p[i] - q[i]); return n / p.length; }})()""")
    finally:
        b.close()
        page.unlink()


def lights(root, ex):
    """The light of an example, and the light that the film is cut into, where the example names one as `then`.
    A picture is drawn in one way all through a film, so the two agree on DRAWN."""
    every = studio.read(os.path.join(root, "brand", "motion.json"))["light"]
    look, then = every[ex["light"]], every[ex["then"]] if ex.get("then") else None
    differ = [k for k in DRAWN if then and then[k] != look[k]]
    if differ:
        raise SystemExit(f"{ex['name']}: the lights {ex['light']} and {ex['then']} of brand/motion.json do not draw a picture in the same way: {', '.join(differ)}")
    return look, then


def task(root, name, ex, browser, fonts, work):
    """What Blender is told about an example: its length, the colours, the dots, the letters, and the pictures of our logo and of a page."""
    job = {"example": name, "seconds": ex["seconds"], "fps": FPS, "size": SIZE, "colours": paint(root), "dots": channels.load(root)["dots"], "samples": 16, "blur": True, "out": os.path.join(work, "pictures"),
           "cues": os.path.join(work, "cues.json"), "moments": os.path.join(work, "moments.json"), "fonts": {"ui": os.path.abspath(fonts["Inter"])},
           "screens": {"logo": logo(root, browser, os.path.join(work, "logo.png"))}}
    if ex.get("screens"):
        job["screens"]["page"] = studio.photograph(browser, root, ex, work)[0]
    if ex.get("light"):                                  # drawn in a light of motion.json, at the size that the light says
        look, then = lights(root, ex)
        job.update(light=look, size=look["size"], **({"then": then} if then else {}))
    job["script"] = os.path.basename(ex["file"])
    return job


def measure(blend, job, work, **more):
    """What film_review.py finds in the scene of a job. With `pictures`, the folder of its drawn pictures, these are measured too."""
    job = {**job, **more, "result": os.path.join(work, "facts.json")}
    studio.blender(blend, "film_review.py", job, work, "review")
    return studio.read(job["result"])


def loud(path):
    """The loudest moment of a finished sound, in dB under full. Only whole numbers of 16 bits are read: that is what film_sound.py writes."""
    with wave.open(path, "rb") as fh:
        if fh.getsampwidth() != 2:
            return None
        data = memoryview(fh.readframes(fh.getnframes())).cast("h")
    top = max(max(data, default=0), -min(data, default=0))
    return round(20 * math.log10(top / 32768), 2) if top else -120.0


def read(root, ex, shots):
    """The pictures that the rules of the look read, from what a scene says about its shots: every `every`-th, and the first and the last of each shot."""
    every, last = film_craft.look(root)["every"], round(ex["seconds"] * FPS)
    cuts = [round(s["from"] * FPS) + 1 for s in shots[1:]]
    return sorted({*range(1, last + 1, every), 1, last, *cuts, *(c - 1 for c in cuts)})


def unmet(root, facts):
    """The rules of the look that a film breaks, as lines to print. None of a film that is not drawn in a light."""
    if not facts or not facts.get("look"):
        return []
    return [f"{what}: {rule}. Found: {found}" for what, rule, found, good in film_craft.looks(facts["look"], film_craft.look(root)) if good is False]


def begin(work, code, go_on):
    """Make the work folder of a drawing ready. Going on keeps the pictures of a run that broke off, and only when the code that drew them is
    today's: the checksum of a run lies in its folder. -> False: the pictures there are of other code, or nobody knows of which. Nothing is touched then."""
    mark = os.path.join(work, "code.txt")
    if go_on and os.path.isdir(work):
        if not os.path.isfile(mark) or pathlib.Path(mark).read_text(encoding="utf-8") != str(code):
            return False
    else:
        shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work, exist_ok=True)
    pathlib.Path(mark).write_text(str(code), encoding="utf-8")
    return True


def draw(root, name, ex, browser, blend, fonts, go_on=False, at=None):
    """-> the film, seconds of drawing, how far its strip is from the one on file, and what was measured of its look. With `at`, only the pictures
    at these seconds, side by side. An example that names a `light` of motion.json is drawn in that light, at the size that the light says. It may
    be cut into a second one, `then`. Such a film is measured against the rules of `look` while its pictures are there."""
    out = os.path.join(root, OUT)
    work = os.path.join(out, "work", name)
    if not begin(work, te.code(root, ex), go_on):
        raise SystemExit(f"{name}: the pictures in {os.path.relpath(work, root)} were drawn by other code than today's, or nobody knows by which. Draw the film from its start, without --go-on")
    job = task(root, name, ex, browser, fonts, work)
    job.update(save=os.path.join(out, name + ".blend"))
    mix = studio.read(os.path.join(root, "brand", "motion.json"))
    look = job.get("light")
    size, rate = (tuple(look["size"]), 12000) if look else (SIZE, 5000)
    began = datetime.datetime.now()
    if at:
        job.update(frames=[min(round(ex["seconds"] * FPS), int(t * FPS) + 1) for t in at], save=None)
    studio.blender(blend, job["script"], job, work, "scene")
    if look:
        note = studio.read(os.path.join(work, "light.json"))
        each, burnt = note["seconds"], max(note["white"], default=0)
        print(f"{name}: {len(each)} pictures of {size[0]} x {size[1]}, {sum(each) / max(1, len(each)):.1f} s each", flush=True)
        if burnt > look["white"]:
            print(f"{name}: {burnt:.1%} of a picture is plain white. Nothing can be seen there: give the scene less light", flush=True)
    if at:
        picture = os.path.join(out, name + "-try.jpg")
        strip(browser, sorted(pathlib.Path(job["out"]).glob("*.png"))[:4], picture)
        shutil.rmtree(work)
        return picture, (datetime.datetime.now() - began).total_seconds(), None, None
    took = (datetime.datetime.now() - began).total_seconds()
    cues = studio.read(job["cues"])
    film = {"id": name, "seconds": ex["seconds"], "fps": FPS, "seed": 7, "cues": [c for c in cues if c["play"] != "hush"], "hush": next((c["points"] for c in cues if c["play"] == "hush"), None)}      # where a film holds its breath
    sound, dest = os.path.join(work, "sound.wav"), os.path.join(out, name + ".mp4")
    studio.blender(blend, "film_sound.py", {"film": film, "sound": {**mix["sound"]["mix"], "early": studio.ENCODER_LEAD}, "out": sound, "moments": job["moments"]}, work, "sound")
    studio.blender(blend, "film_cut.py", {"do": "cut", "fps": FPS, "size": size, "pictures": job["out"], "sound": sound, "out": dest, "video": rate, "audio": 160}, work, "cut")
    studio.tidy(dest)
    drawn = sorted(pathlib.Path(job["out"]).glob("*.png"))
    at = ex.get("at") or [0.16, 0.42, 0.68, 0.96]
    picture = os.path.join(out, name + ".jpg")
    far = strip(browser, [drawn[min(len(drawn) - 1, int(k * len(drawn)))] for k in at], picture, os.path.join(root, te.PICTURES, name + ".jpg"))
    facts = None
    if look:                                             # a film in a light: its look is measured now, while the pictures are there
        facts = measure(blend, {**job, "save": None}, work, pictures=job["out"])
        facts["look"]["sound"]["peak"] = loud(sound)
    shutil.rmtree(work)
    return dest, took, far, facts


def record(a, root):
    """Somebody looked at the film. Its picture and the day go into every entry that this example shows. A picture that is still the same keeps its file, so an approval holds."""
    ex = one(root, a.id).get("example")
    made = os.path.join(root, OUT, (ex or {}).get("name", "none") + ".json")
    if not ex or not os.path.isfile(made):
        raise SystemExit(f"nothing was drawn yet: tools/brand/library.py render {a.id}")
    made, name = studio.read(made), ex["name"]
    if made["code"] != te.code(root, ex):
        raise SystemExit(f"the code has changed since it was drawn. Draw it again, and look: tools/brand/library.py render {a.id}")
    if ex.get("light"):                                  # a film that has to look real is tested when it breaks no rule of the look
        if not made.get("facts"):
            raise SystemExit(f"its look was not measured when it was drawn. Draw it again: tools/brand/library.py render {a.id}")
        broken = unmet(root, made["facts"])
        if broken:
            raise SystemExit(f"{a.id} breaks {len(broken)} of the rules of the look, and is not tested until it meets them:\n  " + "\n  ".join(broken))
    kept, far = os.path.join(te.PICTURES, name + ".jpg"), made["far"]
    shows = [r for r in entries(root).values() if (r.get("example") or {}).get("name") == name and r["state"] != "deprecated"]
    for r in shows:
        if r["state"] == "approved" and far is not None and far > SAME:
            raise SystemExit(f"{r['id']} is approved, and its picture is not the same any more ({far:.1f} of 255). Take the change back, or write a new entry for the operator to approve")
    os.makedirs(os.path.join(root, te.PICTURES), exist_ok=True)
    if far is None or far > SAME:
        shutil.copy(os.path.join(root, OUT, name + ".jpg"), os.path.join(root, kept))
    shows = [r for r in shows if r["category"] != "sound" or a.heard]
    for r in shows:
        r["preview"] = {"file": kept, "sha256": studio.digest(os.path.join(root, kept))}
        r["tested"] = {"day": made["day"], "with": made["with"], "code": made["code"], "seen": a.heard if r["category"] == "sound" else a.seen}
        r["state"] = "tested" if r["state"] == "proposed" else r["state"]
        write(root, "techniques", r)
    print(f"{kept} is in " + ", ".join(r["id"] for r in shows))
    return 0


def write(root, kind, rec):
    with open(os.path.join(root, records.FOLDER, kind, rec["id"] + ".json"), "w", encoding="utf-8") as fh:
        json.dump(rec, fh, indent=2, ensure_ascii=False)
        fh.write("\n")


def render(a, root):
    recs = entries(root)
    names = [r["id"] for r in recs.values() if (r.get("example") or {}).get("name") == r["id"]] if a.all else a.ids
    browser, blend = studio.tools(a)
    fonts = export.find_fonts(a.fonts)
    if "Inter" not in fonts:
        raise SystemExit("the words in an example need our own letters: name their folder with --fonts")
    version = studio.subprocess.run([blend, "--version"], capture_output=True, text=True).stdout.splitlines()[0]
    for n in names:
        ex = one(root, n).get("example")
        if not ex:
            print(f"{n}: it has no example yet. It is an idea, and somebody has to build it: brand/11-motion-library.md")
            continue
        code = te.code(root, ex)
        if a.at:
            dest, took, *_ = draw(root, ex["name"], ex, browser, blend, fonts, at=[float(t) for t in a.at.split(",")][:4])
            print(f"{n}: {os.path.relpath(dest, root)}, drawn in {took:.0f} s. Only a try: it cannot be recorded", flush=True)
            continue
        dest, took, far, facts = draw(root, ex["name"], ex, browser, blend, fonts, a.go_on)
        with open(dest[:-4] + ".json", "w", encoding="utf-8") as fh:
            json.dump({"example": ex["name"], "day": datetime.date.today().isoformat(), "with": version, "code": code, "far": far, "seconds": round(took, 1), "film": studio.digest(dest),
                       **({"facts": facts} if facts else {})}, fh, indent=1)
        said = "no picture on file yet" if far is None else f"the same picture as on file ({far:.2f})" if far <= SAME else f"NOT the picture on file: it differs by {far:.1f} of 255"
        print(f"{n}: {os.path.relpath(dest, root)}, drawn in {took:.0f} s. {said}", flush=True)
        for line in unmet(root, facts):
            print(f"  WRONG  {line}", flush=True)
    return 0


def review(a, root):
    """The questions that a film is asked before a person looks at it. The scene is built and measured, not drawn. An approved film is asked too, and stays as it is."""
    browser, blend = studio.tools(a)
    fonts = export.find_fonts(a.fonts)
    if "Inter" not in fonts:
        raise SystemExit("the words in an example need our own letters: name their folder with --fonts")
    recs, wrong = entries(root), 0
    for n in ([r["id"] for r in recs.values() if (r.get("example") or {}).get("name") == r["id"]] if a.all else a.ids):
        ex = one(root, n).get("example")
        if not ex:
            print(f"{n}: it has no example yet")
            continue
        work = os.path.join(root, OUT, "work", ex["name"] + "-review")
        shutil.rmtree(work, ignore_errors=True)
        os.makedirs(work)
        job = task(root, ex["name"], ex, browser, fonts, work)
        kept = [p for p in (os.path.join(root, folder, ex["name"] + ".jpg") for folder in (te.PICTURES, OUT)) if os.path.isfile(p)]      # the strip on file, or the one of the last drawing
        kept = kept[0] if kept else None
        facts = measure(blend, job, work, strip=kept)
        if facts.get("look"):                            # what only a drawn picture shows: from the film as it was drawn, or from pictures drawn now
            made = os.path.join(root, OUT, ex["name"] + ".json")
            made = studio.read(made) if os.path.isfile(made) else {}
            if a.draw:
                job.update(frames=read(root, ex, facts["look"]["shots"]), save=None, moments=None)
                studio.blender(blend, job["script"], job, work, "scene")
                facts = measure(blend, job, work, strip=kept, pictures=job["out"])
            elif made.get("code") == te.code(root, ex) and made.get("facts"):
                facts["look"].update(pictures=made["facts"]["look"]["pictures"], sound=made["facts"]["look"]["sound"])
        rows = film_craft.judge(facts, film_craft.craft(root), film_craft.look(root))
        shutil.rmtree(work)
        bad = [r for r in rows if r[3] is False]
        wrong += len(bad)
        state = recs[n]["state"]
        print(f"{n} ({state}): " + ("right" if not bad else f"{len(bad)} to change" + (". It is approved, and stays as it is until the operator decides" if state == "approved" else "")), flush=True)
        for what, rule, found, good in rows:
            if good is not True:
                print(f"  {'look' if good is None else 'WRONG'}  {what}: {rule}. Found: {found}")
        if a.numbers:
            for w in facts["words"]:
                print(f"  words {w['text']!r}: {w['from']:.2f} to {w['to']:.2f} s, {w['phone']:.1f} px on a phone, left {w['box'][0]:.1%}, top {w['box'][1]:.1%}, right {w['box'][2]:.1%}, bottom {w['box'][3]:.1%}")
            print(f"  camera {facts['camera']}, calm ground {facts['air']}")
            for k, v in (facts.get("look") or {}).items():
                for row in v if k == "pictures" else [v]:
                    print(f"  {k} {row}")
    return 1 if wrong else 0


# ── a page to look at ─────────────────────────────────────────────────────────────────────────────────────────────────
CARD = """<article class="hp-card" data-k="{category}" data-s="{state}"><div class="see">{see}</div><h2 class="hp-type-heading-sm">{name}</h2>
<p class="meta"><code>{id}</code> {state} {version}</p><p><b>It says:</b> {purpose}</p><p><b>One should feel:</b> {feels}</p><p><b>Use it</b> {use}</p><p><b>Not</b> {avoid}</p></article>"""
PAGE = """<!doctype html><html lang="en" data-theme="dark"><meta charset="utf-8"><title>Motion library</title><meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="stylesheet" href="{dist}/tokens.css"><link rel="stylesheet" href="{dist}/type.css"><link rel="stylesheet" href="{dist}/components.css">
<style>body{{margin:0;padding:var(--hp-space-8);background:var(--hp-color-surface-canvas);color:var(--hp-color-text-primary);font:16px/1.5 var(--hp-font-family-ui, sans-serif)}}
main{{display:grid;grid-template-columns:repeat(auto-fill,minmax(420px,1fr));gap:var(--hp-space-6)}}video,.see img{{width:100%;display:block;aspect-ratio:16/9;object-fit:cover;object-position:100% 0}}
.meta{{color:var(--hp-color-text-secondary)}}p{{margin:var(--hp-space-2) 0}}nav{{display:flex;gap:var(--hp-space-2);flex-wrap:wrap;margin:var(--hp-space-4) 0 var(--hp-space-6)}}.none{{aspect-ratio:16/9;display:grid;place-items:center;color:var(--hp-color-text-secondary);border:1px dashed var(--hp-color-border-default)}}
[hidden]{{display:none}}</style><h1 class="hp-type-heading-lg">Motion library</h1><p>{count}. A film starts with its story: choose a technique because it says what the scene has to say. Sound is on when you press play.</p>
<nav>{buttons}</nav><main>{cards}</main>
<script>document.querySelector('nav').onclick = (e) => {{ const k = e.target.dataset.k; if (k === undefined) return;
 for (const b of document.querySelectorAll('nav button')) b.setAttribute('aria-pressed', b === e.target); for (const c of document.querySelectorAll('article')) c.hidden = k && c.dataset.k !== k && c.dataset.s !== k; }}</script></html>"""


def board(a, root):
    out, recs, cards = os.path.join(root, OUT), entries(root), []
    os.makedirs(out, exist_ok=True)
    for r in sorted(recs.values(), key=lambda r: (list(te.CATEGORIES).index(r["category"]), r["state"] == "proposed", r["name"])):
        name, pic = (r.get("example") or {}).get("name"), (r.get("preview") or {}).get("file")
        still = os.path.relpath(os.path.join(root, pic), out) if pic else ""
        see = f'<video src="{name}.mp4" controls preload="metadata"></video>' if name and os.path.isfile(os.path.join(out, name + ".mp4")) else f'<img src="{still}" alt="">' if pic else '<div class="none">An idea. Nobody has built it yet</div>'
        cards.append(CARD.format(see=see, **{k: html.escape(r[k]) for k in ("category", "state", "name", "id", "version", "purpose", "feels", "use", "avoid")}))
    kinds = [("", "All"), *te.CATEGORIES.items(), *((s, s.capitalize()) for s in te.STATES if any(r["state"] == s for r in recs.values()))]
    buttons = "".join(f'<button class="hp-button-secondary" data-k="{k}" aria-pressed="{"false" if k else "true"}">{v}</button>' for k, v in kinds)
    states = ", ".join(f"{sum(r['state'] == s for r in recs.values())} {s}" for s in te.STATES if any(r["state"] == s for r in recs.values()))
    path = pathlib.Path(out, "index.html")
    path.write_text(PAGE.format(dist=os.path.relpath(os.path.join(root, "brand", "dist"), out), count=f"{len(recs)} entries: {states}", buttons=buttons, cards="\n".join(cards)), encoding="utf-8")
    print(path)
    return 0


# ── does a film repeat an older one? ──────────────────────────────────────────────────────────────────────────────────
def order(film):
    """What a film does, scene by scene: its techniques, or its movements where nobody named techniques."""
    return [x for s in film.get("scenes") or [] for x in (s.get("techniques") or s.get("moves") or [])]


def run(a, b):
    """The longest row that both have, in the same order and with nothing between."""
    best, ends = [], {}
    for i, x in enumerate(a):
        now = {}
        for j, y in enumerate(b):
            if x == y:
                now[j] = ends.get(j - 1, 0) + 1
                if now[j] > len(best):
                    best = a[i - now[j] + 1:i + 1]
        ends = now
    return best


def compare(film, others):
    """-> [(other film, the share of this film's techniques that the other has too, the longest same row)], the nearest first."""
    mine, out = order(film), []
    for o in others:
        theirs = order(o)
        if o.get("id") != film.get("id") and theirs and mine:
            out.append((o["id"], len(set(mine) & set(theirs)) / len(set(mine)), run(mine, theirs)))
    return sorted(out, key=lambda x: (-x[1], -len(x[2])))


def repeats(a, root):
    films = [f for _, f in story.films(root)]
    film = next((f for f in films if f["id"] == a.film), None)
    if not film:
        raise SystemExit(f"there is no film {a.film}. There are: {', '.join(f['id'] for f in films)}")
    if not order(film):
        print("It names no techniques in its scenes, so nothing can be compared. Add `techniques` to each scene of film.json")
    for name, share, row in compare(film, films):
        print(f"{name}: has {share:.0%} of its techniques" + (f", and {len(row)} in the same order: {', '.join(row)}" if len(row) > 1 else ""))
        if share > 0.6 or len(row) > 3:
            print("  That is much. The same techniques may tell another story; the same row of them is a template. Say in `story.why` what is new here")
    return 0


# ── a reference film ──────────────────────────────────────────────────────────────────────────────────────────────────
def shots(change, fps):
    """Where a film cuts: one picture is far from the one before, and its neighbours are not."""
    cuts = []
    for i, c in enumerate(change):
        near = sorted(change[max(0, i - 6):i] + change[i + 1:i + 7])
        if c > 0.06 and near and c > 4 * (near[len(near) // 2] + 0.004) and (not cuts or i - cuts[-1] > fps // 6):
            cuts.append(i)
    return cuts


def pauses(change, fps, still=0.0016, least=0.4):
    """Where nothing moves for a while, as (from, to) in seconds."""
    out, begin = [], None
    for i, c in enumerate([*change[1:], 1.0], 1):
        if c <= still and begin is None:
            begin = i
        elif c > still and begin is not None:
            if (i - begin) / fps >= least:
                out.append((round(begin / fps, 2), round(i / fps, 2)))
            begin = None
    return out


def study(a, root):
    """Numbers and small pictures of a film that somebody may look at. They stay in out/: a picture from it is never ours."""
    path = os.path.abspath(a.file)
    browser, blend = studio.tools(a)
    fact = studio.facts(path)
    size, fps, name = fact["size"], round(fact["fps"]), pathlib.Path(path).stem
    out = os.path.join(root, OUT, "study", name)
    shutil.rmtree(out, ignore_errors=True)
    os.makedirs(out)
    job = {"film": path, "size": size, "fps": fps, "percent": max(10, round(48000 / size[0])), "work": out, "words": [], "colours": {}, "result": os.path.join(out, "measured.json")}
    studio.blender(blend, "film_measure.py", job, out, "measure")
    m = studio.read(job["result"])
    cuts, still = shots(m["change"], fps), pauses(m["change"], fps)
    ends = [0, *cuts, m["pictures"]]
    long = [(b - a_) / fps for a_, b in zip(ends, ends[1:])]
    small = sorted(pathlib.Path(out, "small").glob("*.png"))
    marks = [small[min(len(small) - 1, (a_ + b) // 2)] for a_, b in zip(ends, ends[1:])] if cuts else [small[int(i * (len(small) - 1) / 11)] for i in range(12)]
    page = pathlib.Path(out, "sheet.html")
    page.write_text("<style>body{margin:0;display:grid;grid-template-columns:repeat(4,1fr)}img{width:100%;display:block}</style>" + "".join(f'<img src="small/{p.name}">' for p in marks), encoding="utf-8")
    b = studio.Browser(browser, (1600, round(400 * size[1] / size[0]) * -(-len(marks) // 4)))
    try:
        b.open(page.as_uri())
        b.picture(os.path.join(out, "sheet.png"))
    finally:
        b.close()
    result = {"seconds": round(m["pictures"] / fps, 2), "shots": len(long), "shortest": round(min(long), 2), "longest": round(max(long), 2), "cuts": [round(c / fps, 2) for c in cuts], "still": still,
              "moving": [round(sum(m["change"][i:i + fps]) / fps * 100, 2) for i in range(0, len(m["change"]), fps)], "light": [round(sum(m["light"][i:i + fps]) / len(m["light"][i:i + fps]), 3) for i in range(0, len(m["light"]), fps)]}
    pathlib.Path(out, "study.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
    shutil.rmtree(os.path.join(out, "last"), ignore_errors=True)
    print(json.dumps(result, indent=1) + f"\nThe pictures: {os.path.relpath(out, root)}/sheet.png. Look at them, then write brand/records/references/ID.json with the state studied")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root", default=None, help="repository root (default: found from this file)")
    sub = ap.add_subparsers(dest="do", required=True)
    p = sub.add_parser("find")
    p.add_argument("words", nargs="+")
    p.add_argument("--most", type=int, default=5)
    sub.add_parser("show").add_argument("id")
    p = sub.add_parser("render")
    p.add_argument("ids", nargs="*")
    p.add_argument("--all", action="store_true")
    p.add_argument("--fonts", default="", help="the folder with Inter, Space Grotesk and JetBrains Mono")
    p.add_argument("--go-on", action="store_true", help="keep the pictures that are drawn already")
    p.add_argument("--at", help="only try it: up to four pictures, at these seconds, for example 0.5,2,3.5")
    p.add_argument("--browser")
    p = sub.add_parser("record")
    p.add_argument("id")
    p.add_argument("--seen", required=True, help="what you saw when you looked at the film")
    p.add_argument("--heard", help="what a person heard. Without it, the entries about sound stay as they are: a program cannot listen")
    p = sub.add_parser("review")
    p.add_argument("ids", nargs="*")
    p.add_argument("--all", action="store_true")
    p.add_argument("--fonts", default="", help="the folder with Inter, Space Grotesk and JetBrains Mono")
    p.add_argument("--browser")
    p.add_argument("--numbers", action="store_true", help="say what was measured, too")
    p.add_argument("--draw", action="store_true", help="for a film in a light: draw the pictures that the rules of the look read, and measure them")
    sub.add_parser("board")
    sub.add_parser("repeats").add_argument("film")
    p = sub.add_parser("study")
    p.add_argument("file")
    p.add_argument("--browser")
    a = ap.parse_args(argv)
    root = os.path.abspath(a.root) if a.root else tk.repo_root()
    return {"find": find, "show": show, "render": render, "review": review, "record": record, "board": board, "repeats": repeats, "study": study}[a.do](a, root)


if __name__ == "__main__":
    sys.exit(main())
