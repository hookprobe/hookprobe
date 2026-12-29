# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Finished files from brand/channels.json: a PNG for every screen piece, a PDF for every paper piece.

    python3 tools/brand/export.py --fonts DIR [--out out/brand-kit] [--only ID ...] [--browser PATH]

DIR holds the brand fonts as downloaded from their makers: files whose names start with SpaceGrotesk, Inter and JetBrainsMono
(.woff2, .ttf). They are not in this repository. Without all three the files are marked as drafts, because the letters
are then not ours. It fails when words do not fit their piece.
A parked piece is made only when --only names it, and its file says not-for-print.
Needs a Chromium browser and nothing else. Each piece opens alone, at its own size, and loads nothing from outside.
"""
import argparse
import concurrent.futures
import glob
import os
import pathlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import channels  # noqa: E402
import tokens as tk  # noqa: E402

FACES = (("Space Grotesk", "SpaceGrotesk"), ("Inter", "Inter"), ("JetBrains Mono", "JetBrainsMono"))
BROWSERS = ("chrome-headless-shell", "chromium", "google-chrome", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")


def find_fonts(folder) -> dict:
    """{family: file} of the upright brand fonts in a folder."""
    out = {}
    for family, start in FACES:
        hits = sorted(f for f in glob.glob(os.path.join(folder, "**", start + "*"), recursive=True) if f.endswith((".woff2", ".ttf", ".otf")) and "Italic" not in f) if folder else []
        if hits:
            out[family] = hits[0]
    return out


def png_size(path: str) -> tuple:
    with open(path, "rb") as fh:
        return struct.unpack(">II", fh.read(24)[16:24])


def other_fonts(pdf: bytes) -> list:
    """The fonts in a print file that are not ours: a font of this computer may not be licensed for it."""
    text = pdf
    for m in re.finditer(rb"stream\r?\n(.*?)endstream", pdf, re.S):
        try:
            text += zlib.decompressobj().decompress(m[1])
        except zlib.error:
            pass
    names = {n.decode("latin-1") for n in re.findall(rb"/(?:BaseFont|FontName)\s*/(?:[A-Z]{6}\+)?([^\s/<>\[\]()]+)", text)}
    return sorted(n for n in names if not n.startswith(tuple(start for _, start in FACES)))


ROOM = """<script>document.fonts.ready.then(() => {
  const near = (a, b, d) => a.right > b.left - d && a.left < b.right + d && a.bottom > b.top - d && a.top < b.bottom + d, wrong = new Set();
  for (const side of document.querySelectorAll('.piece .side')) {
    const id = side.parentElement.id, safe = side.querySelector('.safe'), room = safe.getBoundingClientRect(), dots = side.querySelector('.field rect');
    const zoom = side.getBoundingClientRect().width / side.offsetWidth || 1, texts = document.createTreeWalker(safe, NodeFilter.SHOW_TEXT);
    while (texts.nextNode()) {
      const node = texts.currentNode, range = document.createRange(), ground = node.parentElement.closest('.ink, .paper');
      range.selectNodeContents(node);
      if (node.data.trim()) for (const r of range.getClientRects()) {
        if (r.left < room.left - 2 || r.right > room.right + 2 || r.top < room.top - r.height * .12 || r.bottom > room.bottom + r.height * .12) wrong.add(id + ': words run into the free edge');
        if (dots && ground === side && near(r, dots.getBoundingClientRect(), CLEAR * zoom)) wrong.add(id + ': words stand on the dots, or too close');
      }
    }
    for (const head of safe.querySelectorAll('h1')) {
      const range = document.createRange();
      range.selectNodeContents(head);
      if (new Set([...range.getClientRects()].map(r => Math.round(r.top))).size > LINES) wrong.add(id + ': the headline has more than LINES lines');
    }
    for (const img of safe.querySelectorAll('img')) if (dots && near(img.getBoundingClientRect(), dots.getBoundingClientRect(), CLEAR * zoom)) wrong.add(id + ': a picture stands on the dots, or too close');
  }
  document.documentElement.dataset.room = [...wrong].join('|') || 'ok';
})</script>"""


def crowded(browser: str, work: str, template: str, clear: float, lines: int) -> list:
    """What does not fit in a template, measured with the fonts that are used."""
    src, page = pathlib.Path(work, "templates", template), pathlib.Path(work, "templates", "room-" + template)
    page.write_text(src.read_text(encoding="utf-8").replace("</body>", ROOM.replace("CLEAR", str(clear)).replace("LINES", str(lines)) + "</body>"), encoding="utf-8")
    r = subprocess.run([browser, "--headless", "--disable-gpu", "--allow-file-access-from-files", f"--user-data-dir={os.path.join(work, 'room-' + template)}-profile",
                        "--window-size=4000,3000", "--virtual-time-budget=4000", "--dump-dom", page.as_uri()], capture_output=True, text=True, timeout=120)
    m = re.search(r'data-room="([^"]*)"', r.stdout)
    return [f"{template}: not measured"] if not m else [] if m[1] == "ok" else m[1].split("|")


def one(browser: str, work: str, out: str, p: dict, final: bool = False) -> str:
    """Make one piece and return what is wrong with it, or nothing."""
    page = pathlib.Path(work, "templates", p["template"]).as_uri() + "#" + p["id"]
    dest = os.path.join(out, p["id"] + ("-not-for-print" if p.get("parked") else "") + (".png" if p["unit"] == "px" else ".pdf"))
    base = [browser, "--headless", "--disable-gpu", "--hide-scrollbars", "--force-color-profile=srgb", "--allow-file-access-from-files", f"--user-data-dir={os.path.join(work, 'profile-' + p['id'])}"]
    if p["unit"] == "px":
        w, h = p["size"]
        args = [f"--window-size={w},{h}", f"--screenshot={dest}"] + (["--default-background-color=00000000"] if p.get("clear") else [])
    else:
        args = ["--no-pdf-header-footer", f"--print-to-pdf={dest}"]
    r = subprocess.run(base + args + [page], capture_output=True, text=True, timeout=120)
    if not os.path.isfile(dest):
        return f"{p['id']}: not made. {r.stderr.strip()[-300:]}"
    if p["unit"] == "px" and png_size(dest) != tuple(p["size"]):
        return f"{p['id']}: is {png_size(dest)}, not {tuple(p['size'])}"
    if final and p["unit"] != "px":
        with open(dest, "rb") as fh:
            other = other_fonts(fh.read())
        if other:
            return f"{p['id']}: holds a font that is not ours: {', '.join(other)}"
    return ""


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--fonts")
    ap.add_argument("--out", default=os.path.join(tk.repo_root(), "out", "brand-kit"))
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--browser", default=next((b for b in map(shutil.which, BROWSERS) if b), None))
    a = ap.parse_args(argv)
    if not a.browser:
        print("no Chromium browser found: name one with --browser")
        return 2
    root, fonts = tk.repo_root(), find_fonts(a.fonts)
    data = channels.load(root)
    pieces = [p for p in data["pieces"] if (p["id"] in a.only if a.only else not p.get("parked"))]
    missing = [f for f, _ in FACES if f not in fonts]
    os.makedirs(a.out, exist_ok=True)
    with tempfile.TemporaryDirectory() as work:
        for d in ("templates", "dist", "logo"):
            shutil.copytree(os.path.join(root, "brand", d), os.path.join(work, d))
        faces = []
        for family, path in fonts.items():
            shutil.copy(path, os.path.join(work, "dist", os.path.basename(path)))
            faces.append(f"@font-face {{ font-family: '{family}'; src: url('{os.path.basename(path)}'); font-weight: 100 900; }}\n")
        with open(os.path.join(work, "dist", "pieces.css"), "a", encoding="utf-8") as fh:
            fh.writelines(faces)
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            room = [w for ws in pool.map(lambda f: crowded(a.browser, work, f, data["dots"]["clear"], data["layout"]["lines"]), sorted({p["template"] for p in pieces})) for w in ws]
            wrong = [w for w in pool.map(lambda p: one(a.browser, work, a.out, p, not missing), pieces) if w]
    print("\n".join(room + wrong + [f"{len(pieces) - len(wrong)} of {len(pieces)} pieces in {a.out}"]))
    if missing:
        print("DRAFT: made without " + ", ".join(missing) + ". Another font stands in its place, so do not print or post these files.")
    return 1 if wrong or room else 0


if __name__ == "__main__":
    sys.exit(main())
