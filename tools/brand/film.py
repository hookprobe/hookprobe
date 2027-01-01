# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Films and moving pictures from a project in brand/films/: the same project gives the same film.

    python3 tools/brand/film.py make  brand/films/one-node --fonts DIR [--only 9x16 ...] [--draft]
    python3 tools/brand/film.py check brand/films/one-node [--only 9x16 ...]
    python3 tools/brand/film.py screen brand/films/open-an-alert --fonts DIR [--site DIR]

make    words (Chromium), the moving grid, the sound and the cut (Blender) -> out/films/ID/: an MP4 for each format, its
        captions, its first picture and the timeline as a .blend. --draft is the animatic: half the size, half the pictures.
check   measures the finished files and writes report.md beside the project. It ends with 1 when something is wrong.
screen  opens a real page on this computer, does the steps of the project in it and makes an MP4, a GIF and a still picture.

It needs a Chromium browser and Blender, and nothing from the network. DIR holds the brand fonts, as for export.py.
What a film may look and sound like stands in brand/10-motion.md; the numbers are in brand/motion.json.
"""
import argparse
import base64
import hashlib
import html
import json
import os
import pathlib
import re
import shutil
import struct
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import channels  # noqa: E402
import export  # noqa: E402
import film_check  # noqa: E402
import film_page  # noqa: E402
import film_screen  # noqa: E402
import story  # noqa: E402
import tokens as tk  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
BLENDERS = ("blender", "/Applications/Blender.app/Contents/MacOS/Blender")
ENCODER_LEAD = 1024                                      # empty samples an AAC encoder puts in front


def read(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


# ── the browser ───────────────────────────────────────────────────────────────────────────────────────────────────────
class Browser:
    """A Chromium without a window, spoken to over two pipes: one page, one question at a time."""

    def __init__(self, path, size, scale=1):
        (r_in, self.to), (self.back, w_out) = os.pipe(), os.pipe()

        def wire():
            a, b = os.dup(r_in), os.dup(w_out)           # they may be 3 and 4 already, in the wrong order
            os.dup2(a, 3)
            os.dup2(b, 4)
        self.home = subprocess.run(["mktemp", "-d"], capture_output=True, text=True, check=True).stdout.strip()
        self.run = subprocess.Popen([path, "--headless", "--remote-debugging-pipe", "--hide-scrollbars", "--force-color-profile=srgb", "--no-first-run", "--allow-file-access-from-files",
                                     f"--user-data-dir={self.home}", "about:blank"], preexec_fn=wire, close_fds=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        os.close(r_in)
        os.close(w_out)
        self.rest, self.count, self.session, self.events = b"", 0, None, []
        target = next(t for t in self("Target.getTargets")["targetInfos"] if t["type"] == "page")["targetId"]
        self.session = self("Target.attachToTarget", targetId=target, flatten=True)["sessionId"]
        self("Page.enable")
        self("Emulation.setDeviceMetricsOverride", width=size[0], height=size[1], deviceScaleFactor=scale, mobile=False)

    def __call__(self, method, **params):
        self.count += 1
        ask = {"id": self.count, "method": method, "params": params, **({"sessionId": self.session} if self.session else {})}
        os.write(self.to, json.dumps(ask).encode() + b"\0")
        while True:
            answer = self._next()
            if answer.get("id") == self.count:
                if "error" in answer:
                    raise RuntimeError(f"{method}: {answer['error']['message']}")
                return answer["result"]
            self.events.append(answer.get("method"))

    def _next(self):
        while b"\0" not in self.rest:
            more = os.read(self.back, 1 << 20)
            if not more:
                raise RuntimeError("the browser stopped")
            self.rest += more
        one, self.rest = self.rest.split(b"\0", 1)
        return json.loads(one)

    def open(self, url):
        self.events.clear()
        self("Page.navigate", url=url)
        while "Page.loadEventFired" not in self.events:
            self.events.append(self._next().get("method"))
        self.js("document.fonts.ready.then(() => 1)")

    def js(self, code):
        r = self("Runtime.evaluate", expression=code, awaitPromise=True, returnByValue=True)
        if "exceptionDetails" in r:
            raise RuntimeError(r["exceptionDetails"].get("exception", {}).get("description", "the page failed"))
        return r["result"].get("value")

    def picture(self, path, clear=False):
        if clear:
            self("Emulation.setDefaultBackgroundColorOverride", color={"r": 0, "g": 0, "b": 0, "a": 0})
        data = self("Page.captureScreenshot", format="png", optimizeForSpeed=True)["data"]
        with open(path, "wb") as fh:
            fh.write(base64.b64decode(data))

    def close(self):
        try:
            self.session = None
            self("Browser.close")
        except (RuntimeError, OSError):
            pass
        self.run.wait(timeout=20)
        os.close(self.to)
        os.close(self.back)
        shutil.rmtree(self.home, ignore_errors=True)


# ── the words ─────────────────────────────────────────────────────────────────────────────────────────────────────────
WORDS = """<!doctype html><html lang="en" data-theme="dark"><meta charset="utf-8">
<link rel="stylesheet" href="dist/tokens.css"><link rel="stylesheet" href="dist/type.css"><link rel="stylesheet" href="dist/pieces.css">
<style>html,body{margin:0;background:none}.piece{position:relative;width:%(w)spx;height:%(h)spx;zoom:%(units)s;overflow:hidden;color:var(--hp-color-text-on-brand)}
.words{position:absolute;left:%(left)spx;width:%(wide)spx;display:grid;gap:var(--hp-space-16)}.head{top:%(top)spx}.foot{bottom:%(bottom)spx}.mark{bottom:%(bottom)spx}
.part{display:block;margin:0}.line{display:block;white-space:nowrap;opacity:0}.row{display:flex;align-items:center;justify-content:%(row)s;flex-wrap:wrap;gap:var(--hp-space-8) var(--hp-space-32)}
.hp-type-expressive-lead,.label{color:var(--hp-color-text-on-brand-secondary)}.label{font:var(--hp-type-product-label);font-size:%(label)spx;line-height:1.4}.mark .line{width:max-content;margin-left:-8px;padding:2px 8px;background:color-mix(in srgb,var(--hp-color-surface-brand) 80%%,transparent)}.row .hp-type-expressive-lead{color:inherit}img{display:block;width:200px}</style><main class="piece">%(groups)s</main>
<script>const M=%(motion)s, G=%(data)s, all=[];
const span=(el,a,b,after)=>{all.push(el.animate([{opacity:0,transform:`translateY(${M.rise}px)`},{opacity:1,transform:'none'}],{delay:a*1000+after,duration:M.enter,easing:M.easeIn,fill:'both'}));
 if(b<G.end) all.push(el.animate([{opacity:1},{opacity:0}],{delay:b*1000,duration:M.exit,easing:M.easeOut,fill:'forwards'}));};
const width=n=>{const r=document.createRange();r.selectNodeContents(n);return r.getBoundingClientRect().width};
const wrap=(el,room)=>{const out=[];for(const row of el.dataset.text.split('\\n')){let line;for(const w of row.split(' ')){
  if(line){const was=line.textContent;line.textContent=was+' '+w;if(width(line)<=room)continue;line.textContent=was}
  line=document.createElement('span');line.className='line';line.textContent=w;el.append(line);out.push(line)}}return out};
document.fonts.ready.then(()=>{for(const g of G.words){const box=document.getElementById(g.id),room=box.getBoundingClientRect().width;
 for(const el of box.querySelectorAll('[data-after]'))(el.dataset.text?wrap(el,room):[el]).forEach((l,i)=>span(l,g.in,g.out,+el.dataset.after*1000+i*M.step))}
 all.forEach(a=>a.pause());document.documentElement.dataset.ready=1});
const at=s=>{for(const a of all)a.currentTime=s*1000;return all.map(a=>Math.round((a.effect.getComputedTiming().progress??0)*1e4)).join()+'|'+G.words.map(g=>+(s>=g.in&&s<g.out+M.exit/1000)).join()};
const boxes=()=>G.words.map(g=>{const r=[...document.getElementById(g.id).querySelectorAll('.line,img')].map(l=>{const n=document.createRange();n.selectNodeContents(l);return (l.tagName=='IMG'?l:n).getBoundingClientRect()});
 return {id:g.id,in:g.in,out:g.out,lines:r.length,box:[Math.min(...r.map(x=>x.left)),Math.min(...r.map(x=>x.top)),Math.max(...r.map(x=>x.right)),Math.max(...r.map(x=>x.bottom))]}})</script></html>"""


def words_page(film, form, motion, t):
    """The page that holds every word of a film, for one format. The browser moves it to any moment."""
    w, h = (x / form["units"] for x in form["size"])
    top, right, bottom, left = (x / form["units"] for x in form["safe"])
    groups = []
    for g in film["words"]:
        out, row = [], []
        for p in g["parts"]:
            style = form.get("head", "h1") if p["style"] == "head" else p["style"]
            if p["style"] == "logo":
                row.append(f'<img class="line" data-after="{p["after"]}" src="logo/hookprobe-logo-white.svg" alt="HookProbe">')
            elif p["style"] == "link":
                row.append(f'<span class="line hp-type-expressive-lead" data-after="{p["after"]}">{html.escape(p["text"])}</span>')
            else:
                out.append(f'<p class="part {"label" if style == "label" else "hp-type-expressive-" + style}" data-after="{p["after"]}" data-text="{html.escape(p["text"])}"></p>')
        look = ["gap:0"] if g["place"] == "head" else []
        look += [f"width:{form['narrow'][g['id']]}px"] if g["id"] in form.get("narrow", {}) else []      # beside a grid that needs the room
        look += [f"top:{form['at'][g['id']][0]}px;bottom:auto"] if g["id"] in form.get("at", {}) else []       # a mark that would stand on the picture
        gap = f' style="{";".join(look)}"' if look else ""
        groups.append(f'<div class="words {g["place"]}" id="{g["id"]}"{gap}>{"".join(out)}{"<div class=row>" + "".join(row) + "</div>" if row else ""}</div>')
    m = motion["words"]
    value = {"enter": ms(t, m["enter"]), "exit": ms(t, m["exit"]), "easeIn": bezier(t, m["easeIn"]), "easeOut": bezier(t, m["easeOut"]), "rise": m["rise"], "step": m["step"]}
    return WORDS % {"w": w, "h": h, "units": form["units"], "left": left, "wide": form.get("wide", w - left - right), "row": form.get("row", "space-between"), "top": top, "bottom": bottom, "label": form.get("mark", 13), "groups": "".join(groups),
                    "motion": json.dumps(value), "data": json.dumps({"end": film["seconds"], "words": [{k: g[k] for k in ("id", "in", "out")} for g in film["words"]]})}


def ms(t, name):
    return t.resolve(f"motion.duration.{name}")["value"]


def bezier(t, name):
    return "cubic-bezier({}, {}, {}, {})".format(*t.resolve(f"motion.easing.{name}"))


def words(browser, work, film, name, motion, t, fonts, fps):
    """Draw every word on its own clear picture. Returns where the words stand, and the strips for the cut."""
    form, folder = film["formats"][name], os.path.join(work, "words")
    shutil.rmtree(folder, ignore_errors=True)
    os.makedirs(folder)
    for d in ("dist", "logo"):
        shutil.copytree(os.path.join(tk.repo_root(), "brand", d), os.path.join(folder, d))
    with open(os.path.join(folder, "dist", "pieces.css"), "a", encoding="utf-8") as fh:
        for family, path in fonts.items():
            shutil.copy(path, os.path.join(folder, "dist"))
            fh.write(f"@font-face {{ font-family: '{family}'; src: url('{os.path.basename(path)}'); font-weight: 100 900; }}\n")
    page = pathlib.Path(folder, "words.html")
    page.write_text(words_page(film, form, motion, t), encoding="utf-8")
    b = Browser(browser, form["size"])
    try:
        b.open(page.resolve().as_uri())
        b.js("new Promise(r => { const f = () => document.documentElement.dataset.ready ? r(1) : setTimeout(f, 10); f(); })")
        boxes, strips, seen = b.js(f"at({film['seconds']}), boxes()"), {}, {}
        for i, g in enumerate(film["words"]):
            b.js(f"document.querySelectorAll('.words').forEach(w => w.style.display = w.id === '{g['id']}' ? '' : 'none')")
            first, end = int(g["in"] * fps), min(int(film["seconds"] * fps), int((g["out"] + 0.4) * fps))
            files = []
            for f in range(first, end):
                key = g["id"] + b.js(f"at({f / fps:.5f})")
                if key not in seen:
                    seen[key] = f"{g['id']}-{f:04d}.png"
                    b.picture(os.path.join(folder, seen[key]), clear=True)
                files.append(seen[key])
            strips[g["id"]] = {"id": g["id"], "folder": folder, "files": files, "start": first + 1}
    finally:
        b.close()
    return boxes, list(strips.values())


# ── Blender ───────────────────────────────────────────────────────────────────────────────────────────────────────────
def blender(path, script, job, work, name):
    """Run one of the scripts beside this file inside Blender. Drawing goes on where it stopped: Blender may break off on a long run."""
    where, folder = os.path.join(work, name + ".json"), job.get("out") if name == "scene" else None
    with open(where, "w", encoding="utf-8") as fh:
        json.dump(job, fh)
    done = -1
    while True:
        r = subprocess.run(["nice", "-n", "10", path, "-b", "--factory-startup", "--python-exit-code", "3", "-P", os.path.join(HERE, script), "--", where], capture_output=True, text=True)
        said = [line for line in r.stdout.splitlines() if line.startswith(("SCENE", "SOUND", "CUT", "MEASURED"))]
        if said and not r.returncode:
            return said[-1]
        drawn = sorted(pathlib.Path(folder).glob("*.png"), key=os.path.getmtime) if folder else []
        if r.returncode == 3 or len(drawn) <= max(done, 1):
            raise SystemExit(f"{script} did not finish:\n" + "\n".join(line for line in (r.stdout + r.stderr).splitlines() if "Saved:" not in line)[-3000:])
        done = len(drawn) - 1
        drawn[-1].unlink()                               # the last one may be half a picture
        print(f"  Blender broke off after {done} pictures and goes on", flush=True)


# ── the file ──────────────────────────────────────────────────────────────────────────────────────────────────────────
def atoms(data, a=0, b=None):
    """The boxes of an MP4 between two places: (name, start, header, end)."""
    b = len(data) if b is None else b
    while a + 8 <= b:
        size, name, head = struct.unpack(">I", data[a:a + 4])[0], data[a + 4:a + 8].decode("latin-1"), 8
        if size == 1:
            size, head = struct.unpack(">Q", data[a + 8:a + 16])[0], 16
        size = size or b - a
        yield name, a, head, a + size
        a += size


INSIDE = ("moov", "trak", "mdia", "minf", "stbl", "edts")


def find(data, want, a=0, b=None):
    for name, start, head, end in atoms(data, a, b):
        if name == want:
            yield start, head, end
        if name in INSIDE:
            yield from find(data, want, start + head, end)


def tidy(path):
    """What the platforms ask for: the index in front of the pictures, and no edit list."""
    data = bytearray(pathlib.Path(path).read_bytes())
    for start, _, _ in find(data, "edts"):
        data[start + 4:start + 8] = b"free"
    top = {n: (a, e) for n, a, _, e in atoms(data)}
    (ma, me), (da, _) = top["moov"], top["mdat"]
    if ma > da:
        moov = bytearray(data[ma:me])
        for name, size in (("stco", 4), ("co64", 8)):
            for start, head, _ in find(moov, name):
                n = struct.unpack(">I", moov[start + 12:start + 16])[0]
                for i in range(n):
                    p = start + 16 + i * size
                    moov[p:p + size] = (int.from_bytes(moov[p:p + size], "big") + len(moov)).to_bytes(size, "big")
        data = data[:da] + moov + data[da:ma] + data[me:]
    pathlib.Path(path).write_bytes(data)


def facts(path):
    """What an MP4 says about itself."""
    data = pathlib.Path(path).read_bytes()
    order = [n for n, *_ in atoms(data)]
    out = {"bytes": len(data), "index first": order.index("moov") < order.index("mdat"), "edit list": any(True for _ in find(data, "edts"))}
    for start, head, end in find(data, "trak"):
        kind = next(data[a + h + 8:a + h + 12] for a, h, _ in find(data, "hdlr", start + head, end)).decode()
        a, h, _ = next(find(data, "mdhd", start + head, end))
        scale, length = struct.unpack(">II", data[a + h + 12:a + h + 20]) if data[a + h] == 0 else struct.unpack(">IQ", data[a + h + 20:a + h + 32])
        a, h, e = next(find(data, "stsd", start + head, end))
        body = data[a + h + 8:e]
        codec = body[4:8].decode()
        a, h, _ = next(find(data, "stsz", start + head, end))
        count = struct.unpack(">I", data[a + h + 8:a + h + 12])[0]
        if kind == "vide":
            c = body.find(b"avcC")
            out.update(video=codec, size=list(struct.unpack(">HH", body[32:36])), seconds=length / scale, pictures=count, fps=round(count * scale / length, 3), profile=body[c + 5] if c > 0 else None)
        elif kind == "soun":
            out.update(audio=codec, channels=struct.unpack(">H", body[24:26])[0], rate=struct.unpack(">I", body[32:36])[0] >> 16, audio_seconds=length / scale)
    return out


def stamp(s):
    n = round(s * 1000)
    return f"{n // 3600000:02d}:{n // 60000 % 60:02d}:{n // 1000 % 60:02d},{n % 1000:03d}"


def captions(film):
    """Everything there is to read or to hear, as a caption file. One caption at a time: two that overlap are a riddle for most players."""
    text = lambda g: " ".join(p["text"].replace("\n", " ") for p in g["parts"] if p.get("text"))
    rows = [(g["in"], min(g["out"], g["in"] + 3) if g.get("place") == "mark" else g["out"], text(g)) for g in film["words"] if text(g)] + [(c["in"], c["out"], f"[{c['sound']}]") for c in film.get("sounds", [])]
    beside = film.get("labels", [])                      # small words beside things: they come and go together, scene by scene
    groups = [[w for w in beside if s["from"] <= w["in"] < s["to"]] for s in film.get("scenes", [])]
    edges, cues, early = sorted({t for a, b, _ in rows for t in (a, b)} | {f(w[k] for w in g) for g in groups if g for f, k in ((min, "in"), (max, "out"))}), [], None
    for a, b in zip(edges, edges[1:]):
        now = [t for i, o, t in rows if i <= a and o >= b and t[0] != "["]
        now += ["(" + ", ".join(names) + ")" for names in [[w["text"] for w in beside if w["in"] < b and w["out"] > a]] if names]
        now += [t for i, o, t in rows if i <= a and o >= b and t[0] == "["]
        before = "\n".join(cues[-1][2]) if cues and cues[-1][1] == a and not early else None
        if before is not None and (cues[-1][2] == now or b - a < 0.7 and all(name in before for t in now for name in t.strip("()").split(", "))):
            cues[-1][1] = b                              # nothing new
        elif now and b - a < 0.7 and b < edges[-1]:      # a blink is no caption: it begins the next one
            early = early or [a, []]
            early[1] += [t for t in now if t not in early[1]]
        elif now:
            here = "\n".join(now)
            cues.append([early[0], b, now + [t for t in early[1] if not all(name in here for name in t.strip("()").split(", "))]] if early else [a, b, now])
            early = None
        elif early:                                      # nothing follows it: it stands by itself, and a second if there is room
            cues.append([early[0], min(b, max(a, early[0] + 1)), early[1]])
            early = None
    return "".join(f"{i}\n{stamp(a)} --> {stamp(b)}\n" + "\n".join(t) + "\n\n" for i, (a, b, t) in enumerate(cues, 1))


def photograph(browser, root, film, work):
    """The real pages that a film shows, and where the things on them are that it needs."""
    page, out = film["page"], []
    site, b = film_page.Site(os.path.join(root, page["site"]), film_page.answers(root, page)), Browser(browser, page["size"], page["scale"])
    try:
        film_page.ready(b, page)
        for i, s in enumerate(film["screens"]):
            b.open(site.url + s["open"])
            for step in s.get("steps", []):
                film_page.wait(b, step["until"]) if "until" in step else b.js(step["do"])
            b.js("new Promise(r => setTimeout(r, 900))")
            path = os.path.abspath(os.path.join(work, f"screen-{i + 1}.png"))
            b.picture(path)
            places = {k: [film_page.find(b, w) for w in v] if isinstance(v, list) else film_page.find(b, v) for k, v in s.get("find", {}).items()}
            out.append({"file": path, "size": page["size"], **places, **s.get("say", {})})
    finally:
        b.close()
        site.close()
    return out


# ── the commands ──────────────────────────────────────────────────────────────────────────────────────────────────────
def tools(a, need_browser=True, need_blender=True):
    browser = a.browser or next((b for b in map(shutil.which, export.BROWSERS) if b), None)
    blend = next((b for b in map(shutil.which, BLENDERS) if b), None)
    if need_browser and not browser:
        raise SystemExit("no Chromium browser found: name one with --browser")
    if need_blender and not blend:
        raise SystemExit("Blender was not found")
    return browser, blend


def letters(folder):
    """Our own letters, all of them. Without this a film is drawn with a font of the computer, and nobody is told."""
    fonts = export.find_fonts(folder)
    missing = [f for f, _ in export.FACES if f not in fonts]
    if missing:
        raise SystemExit("a film leaves this computer, so it needs our own letters: name their folder with --fonts. Missing: " + ", ".join(missing))
    return fonts


def drawn_from(root, film, job, version):
    """Everything that the pictures of the grid depend on, by its content."""
    code = sorted(f for f in os.listdir(HERE) if re.fullmatch(r"film_\w+\.py", f) and f not in ("film_check.py", "film_measure.py", "film_flash.py", "film_sound.py", "film_tape.py", "film_cut.py"))
    files = {**{f: os.path.join(HERE, f) for f in code}, **{f: os.path.join(root, f) for f in ("brand/motion.json", "tokens.json")},
             **{f"the letters {k}": f for k, f in job.get("fonts", {}).items()}, **{f"screen {i + 1}": s["file"] for i, s in enumerate(job.get("screens", []))}}
    rest = {"film.json": story.drawn(film), "Blender": version, "how it is drawn": hashlib.sha256(json.dumps({k: job[k] for k in ("format", "boxes", "colours", "dots", "samples", "percent", "blur")}, sort_keys=True).encode()).hexdigest()}
    return {**{k: digest(f) for k, f in files.items()}, **rest}


def begin(pictures, note, now, go_on):
    """The pictures of a broken-off run may stay only when nothing changed that they were drawn from: one film, one version."""
    if go_on and os.path.isdir(pictures) and os.listdir(pictures):
        was = read(note) if os.path.exists(note) else {}
        other = sorted(k for k in {*was, *now} if was.get(k) != now.get(k))
        if other:
            raise SystemExit("--go-on would mix two versions in one film. Changed since the pictures were begun: " + (", ".join(other) if was else "unknown, that run left no note") + ". Start again without --go-on")
    else:
        shutil.rmtree(pictures, ignore_errors=True)
    with open(note, "w", encoding="utf-8") as fh:
        json.dump(now, fh, indent=1)


def make(a):
    root, film = tk.repo_root(), read(os.path.join(a.project, "film.json"))
    t, motion, dots = tk.Tokens(tk.load(root)), read(os.path.join(root, "brand", "motion.json")), channels.load(root)["dots"]
    lacks = story.findings(root, film)
    if film.get("stage") == "planning":
        lacks.append(f"{film['id']}: it is still in planning. The storyboard comes first")
    lacks += [] if a.draft else story.ready(film)
    if lacks:                                            # the idea comes before the animation (ADR 0096, D1 and D6)
        raise SystemExit("nothing is drawn yet:\n  " + "\n  ".join(lacks))
    browser, blend = tools(a)
    fonts = letters(a.fonts)
    colour = {k: t.hex(f"color.dark.{v}").lower() for k, v in (("ground", "surface.brand"), ("dot", "text.on-brand-secondary"), ("lit", "brand.accent"), ("white", "text.on-brand"))}
    colour["event"] = t.hex("color.signal.raspberry").lower()
    out = os.path.join(root, "out", "films", film["id"])
    os.makedirs(out, exist_ok=True)
    version = subprocess.run([blend, "--version"], capture_output=True, text=True).stdout.splitlines()[0]
    fps = film["fps"]
    for name in a.only or film["formats"]:
        form, work = film["formats"][name], os.path.join(out, *(("work", name + "-draft") if a.draft else ("project", name)))      # the project of the final film stays: its timeline needs it
        os.makedirs(work, exist_ok=True)
        boxes, strips = words(browser, work, film, name, motion, t, fonts, fps)
        pictures = os.path.join(work, "grid")
        job = {"film": film, "format": name, "colours": colour, "dots": dots, "boxes": boxes, "out": pictures, "samples": 8 if a.draft else 24, "percent": 50 if a.draft else 100, "blur": not a.draft}
        if film.get("screens"):
            job["screens"] = photograph(browser, root, film, work)
        if film.get("scene"):
            job["fonts"] = {"ui": os.path.abspath(fonts["Inter"]), "mono": os.path.abspath(fonts["JetBrains Mono"])}
            job["moments"] = os.path.join(work, "moments.json")      # what happens when: the picture says it, and the sound follows
        if a.draft:
            job["frames"] = list(range(1, int(film["seconds"] * fps) + 1, 2))
        else:
            job["save"] = os.path.join(out, f"{film['id']}-{name}-grid.blend")
        begin(pictures, os.path.join(work, "grid.json"), drawn_from(root, film, job, version), a.go_on)
        print(name, blender(blend, film.get("scene", "film_scene.py"), job, work, "scene"), flush=True)
        if a.draft:                                      # every second picture stands for two
            for f in job["frames"]:
                if f < int(film["seconds"] * fps):
                    shutil.copy(os.path.join(pictures, f"{f:04d}.png"), os.path.join(pictures, f"{f + 1:04d}.png"))
        sound = os.path.join(out, f"{film['id']}-{name}{'-draft' if a.draft else ''}.wav")      # each format has its own: a sound comes from the side where one sees it
        print(name, blender(blend, "film_sound.py", {"film": film, "sound": {**motion["sound"]["mix"], "early": ENCODER_LEAD}, "out": sound, "moments": job.get("moments")}, work, "sound"), flush=True)
        dest = os.path.join(out, f"{film['id']}-{name}{'-draft' if a.draft else ''}.mp4")
        cut = {"do": "cut", "fps": fps, "size": form["size"], "pictures": pictures, "words": strips, "sound": sound, "out": dest, "video": motion["file"]["video"], "audio": motion["file"]["audio"]}
        if not a.draft:
            cut["save"] = os.path.join(out, f"{film['id']}-{name}.blend")
        print(name, blender(blend, "film_cut.py", cut, work, "cut"), flush=True)
        tidy(dest)
        with open(os.path.join(out, f"{film['id']}.srt"), "w", encoding="utf-8") as fh:
            fh.write(captions(film))
        if not a.draft:
            finish(blend, film, name, motion, cut, dest, work)
        shown = {f"screen {i + 1}": digest(s["file"]) for i, s in enumerate(job.get("screens", []))}
        sources = [film.get("page", {}).get("answers"), "brand/motion.json", "tokens.json", *(os.path.join(HERE, f) for f in ("film.py", "film_page.py", film.get("scene", "film_scene.py"), "film_sound.py", "film_tape.py", "film_moves.py", "film_cut.py"))]
        with open(dest + ".json", "w", encoding="utf-8") as fh:
            json.dump({"film": film["id"], "format": name, "draft": a.draft, "made with": [version, "Chromium", f"Python {sys.version.split()[0]}"], "sources": {os.path.relpath(os.path.join(root, p), root): digest(os.path.join(root, p)) for p in sources if p},
                       "drawn": story.drawn(film), "samples": job["samples"], "percent": job["percent"], "photographed": shown,
                       "file": digest(dest), "words": boxes, "state": film["state"]}, fh, indent=1)
        if not a.keep:
            shutil.rmtree(work if a.draft else pictures)      # the pictures of the grid are the large part. NAME-grid.blend draws them again into the same folder
    return 0


def guide(root, film, states, work, dest):
    """The same steps as single small pictures with their times, for a page where the reader plays, stops or chooses a step."""
    page, files = film["page"], [f"{i}.webp" for i in range(len(states))]
    first = {}                                                               # a picture -> the step that showed it, and the moment it was taken
    for n, step in enumerate(film["guide"], 1):
        at = max((i for i, s in enumerate(states) if s["at"] <= step["see"]), default=0)
        with open(os.path.join(work, states[at]["file"]), "rb") as fh:
            earlier, moment = first.setdefault(fh.read(), (n, at))
        if moment != at:                                                     # the screen went back: the window of this step is closed again
            raise SystemExit(f"step {n} of the guide shows the same screen as step {earlier}: `see` is too late or too early")
    shutil.rmtree(dest, ignore_errors=True)
    os.makedirs(dest)
    job = os.path.join(work, "guide.json")
    with open(job, "w", encoding="utf-8") as fh:
        json.dump({"packages": os.path.join(root, "os", "mission-control", "package.json"), "out": dest,
                   "stills": [{"from": os.path.join(work, s["file"]), "to": name} for s, name in zip(states, files)]}, fh)
    print("guide:", subprocess.run(["node", os.path.join(HERE, "film_gif.mjs"), job], capture_output=True, text=True, check=True).stdout.strip())
    w, h = page["size"]
    rows = [{"at": s["at"], "file": name, **({"press": [s["hand"]["at"], *(round(100 * v / full, 1) for v, full in zip(s["hand"]["to"], (w, h)))]} if s.get("hand") else {})}
            for s, name in zip(states, files)]
    with open(os.path.join(dest, "guide.json"), "w", encoding="utf-8") as fh:
        fh.write(json.dumps({"id": film["id"], "size": page["size"], "seconds": film["seconds"], "steps": film["guide"], "states": rows}, indent=1, ensure_ascii=False) + "\n")


def screen(a):
    """A moving picture of a real page: MP4, GIF, and the picture for people who want no movement."""
    root, film = tk.repo_root(), read(os.path.join(a.project, "film.json"))
    t, motion, page = tk.Tokens(tk.load(root)), read(os.path.join(root, "brand", "motion.json")), film["page"]
    lacks = story.findings(root, film)
    if lacks:
        raise SystemExit("nothing is made before these are answered:\n  " + "\n  ".join(lacks))
    browser, blend = tools(a)
    fonts, out = letters(a.fonts), os.path.join(root, "out", "films", film["id"])
    work = os.path.join(out, "work")
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(os.path.join(work, "pictures"))
    shutil.copytree(os.path.join(root, "brand", "dist"), os.path.join(work, "dist"))
    with open(os.path.join(work, "dist", "pieces.css"), "a", encoding="utf-8") as fh:
        for family, path in fonts.items():
            shutil.copy(path, os.path.join(work, "dist"))
            fh.write(f"@font-face {{ font-family: '{family}'; src: url('{os.path.basename(path)}'); font-weight: 100 900; }}\n")
    site, b = film_page.Site(a.site or os.path.join(root, page["site"]), film_page.answers(root, page)), Browser(browser, page["size"], page["scale"])
    try:
        film_page.ready(b, page)
        states = film_screen.act(b, page, film, work, site)
    finally:
        b.close()
        site.close()
    if film.get("guide"):
        guide(root, film, states, work, os.path.join(out, "guide"))
    value = {"answer": ms(t, "fast"), "press": ms(t, "slow"), "look": ms(t, "slower") * 1.5, "easeIn": bezier(t, "enter"), "standard": bezier(t, "standard")}
    html_, size = film_screen.stage(film, states, value, " ".join(p["text"] for g in film.get("words", []) for p in g["parts"]))
    pathlib.Path(work, "stage.html").write_text(html_, encoding="utf-8")
    b, seen, files = Browser(browser, size, page.get("out", 1.5)), {}, []
    try:
        b.open(pathlib.Path(work, "stage.html").resolve().as_uri())
        film_page.wait(b, "document.documentElement.dataset.ready")
        for f in range(int(film["seconds"] * film["fps"])):
            key = b.js(f"at_({f / film['fps']:.5f})")
            if key not in seen:
                seen[key] = os.path.join(work, "pictures", f"{f:04d}.png")
                b.picture(seen[key])
            files.append(seen[key])
    finally:
        b.close()
    dest, pixels = os.path.join(out, film["id"]), [round(v * page.get("out", 1.5)) for v in size]
    for i, f in enumerate(files):                        # one name for each picture, and no copy
        os.makedirs(os.path.join(work, "row"), exist_ok=True)
        os.link(f, os.path.join(work, "row", f"{i:04d}.png"))
    print(blender(blend, "film_cut.py", {"do": "cut", "fps": film["fps"], "size": pixels, "pictures": os.path.join(work, "row"), "out": dest + ".mp4", "video": int(min(3000, 15000 / film["seconds"])), "audio": 0, "best": True}, work, "cut"))
    tidy(dest + ".mp4")
    rows, each = [], 1000 / film["fps"]                  # a GIF holds a picture as long as nothing changes
    for f in files:
        if rows and rows[-1][0] == f:
            rows[-1][1] += each
        elif rows and rows[-1][1] < 60:                  # and shows at most fifteen in a second
            rows[-1][0], rows[-1][1] = f, rows[-1][1] + each
        else:
            rows.append([f, each])
    job = os.path.join(work, "gif.json")
    with open(job, "w", encoding="utf-8") as fh:
        json.dump({"packages": os.path.join(root, "os", "mission-control", "package.json"), "files": [r[0] for r in rows], "delays": [round(r[1] / 10) * 10 for r in rows], "width": film.get("gif", 960), "out": dest + ".gif"}, fh)
    print(subprocess.run(["node", os.path.join(HERE, "film_gif.mjs"), job], capture_output=True, text=True, check=True).stdout.strip())
    shutil.copy(files[int(film.get("poster", film["seconds"] - 0.1) * film["fps"])], dest + ".png")
    big = [f"{os.path.basename(p)} {os.path.getsize(p) / 1e6:.1f} MB" for p in (dest + ".mp4", dest + ".gif") if os.path.getsize(p) > 2e6]
    if big:
        print("over 2 MB, too much for a page: " + ", ".join(big))
    if not a.keep:
        shutil.rmtree(work)
    return 0


def digest(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


def finish(blend, film, name, motion, cut, dest, work):
    """The small copy for messengers, and the picture that stands for the film before it plays."""
    small = motion["file"]["small"]
    if any(p.get("small") and p["format"] == name for p in motion["platforms"]):
        room = small["mb"] * 8000 * 0.95 / film["seconds"] - small["audio"]
        blender(blend, "film_cut.py", {**cut, "save": None, "best": True, "video": int(min(small["video"], room)), "audio": small["audio"], "out": dest[:-4] + "-small.mp4"}, work, "small")
        tidy(dest[:-4] + "-small.mp4")
    f = int(film.get("poster", film["seconds"] - 0.5) * film["fps"]) + 1
    where = os.path.join(work, "poster")
    blender(blend, "film_cut.py", {"do": "look", "fps": film["fps"], "size": film["formats"][name]["size"], "film": dest, "percent": 100, "from": f, "to": f, "out": where}, work, "poster")
    shutil.move(os.path.join(where, f"{f:04d}.png"), dest[:-4] + ".png")


def rgb(hexed):
    return [int(hexed[i:i + 2], 16) for i in (1, 3, 5)]


def check(a):
    root, film = tk.repo_root(), read(os.path.join(a.project, "film.json"))
    if "formats" not in film:
        raise SystemExit(f"{film['id']} is a moving picture of a page, made with `screen`. `check` measures films")
    t, motion = tk.Tokens(tk.load(root)), read(os.path.join(root, "brand", "motion.json"))
    _, blend = tools(a, need_browser=False)
    colours = {"ground": rgb(t.hex("color.dark.surface.brand")), "lit": rgb(t.hex("color.dark.brand.accent")), "event": rgb(t.hex("color.signal.raspberry"))}
    out, results = os.path.join(root, "out", "films", film["id"]), {}
    for name in a.only or film["formats"]:
        path = os.path.join(out, f"{film['id']}-{name}.mp4")
        if not os.path.exists(path):
            raise SystemExit(f"{os.path.relpath(path, root)} is not there: make it first")
        side, small, work = read(path + ".json"), path[:-4] + "-small.mp4", os.path.join(out, "work", name + "-check")
        shutil.rmtree(work, ignore_errors=True)
        os.makedirs(work)
        result = os.path.join(work, "result.json")
        print(name, blender(blend, "film_measure.py", {"film": path, "fps": film["fps"], "size": film["formats"][name]["size"], "percent": 20, "work": work, "result": result, "words": side["words"], "colours": colours}, work, "measure"), flush=True)
        f = facts(path)
        results[name] = {"file": os.path.basename(path), "sha": side["file"], "with": side["made with"], "changed": film_check.changed(root, side, film), "rows": film_check.judge(film, name, film["formats"][name], motion, f, read(result), side, colours),
                         "places": film_check.places(motion, name, f, facts(small) if os.path.exists(small) else None)}
        results[name]["rows"].append(("File", "The file is the one that was made", "same SHA-256" if digest(path) == side["file"] else "another file", digest(path) == side["file"]))
        shutil.rmtree(work)
    text, good = film_check.report(film, results, root)
    kept = os.path.join(root, story.FOLDER, film["id"], "report.md")      # it is kept with the project (ADR 0096, D8). The README points to it after the next build.py
    with open(kept, "w", encoding="utf-8") as fh:
        fh.write(text)
    for name, r in results.items():
        for row in r["rows"] + r["places"]:
            if not row[-1]:
                print(f"{name}: {row[-3]}: {row[-2]}")
    print(f"{'right' if good else 'WRONG'}: {os.path.relpath(kept, root)}")
    return 0 if good else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("do", choices=("make", "check", "screen"))
    ap.add_argument("project")
    ap.add_argument("--fonts")
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--draft", action="store_true")
    ap.add_argument("--keep", action="store_true", help="keep the single pictures of the grid: the timeline in the .blend shows them")
    ap.add_argument("--go-on", action="store_true", help="keep the grid pictures of a broken-off run, when nothing they were drawn from has changed")
    ap.add_argument("--browser")
    ap.add_argument("--site", help="screen: another folder with the built pages, for a site that is not in this repository")
    a = ap.parse_args(argv)
    return {"make": make, "check": check, "screen": screen}[a.do](a)


if __name__ == "__main__":
    sys.exit(main())
