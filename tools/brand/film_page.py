# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Real pages for films and moving pictures: a built site, opened by a browser on this computer, with sample data.

A page is described in the project (`page`): the folder of the built site, the file that answers for the device, the size
and the theme. The clock of the page stands still at a chosen moment, so the same project gives the same picture. No
network is used, and no device. The data is made up, in the format the device writes: whoever shows it says so.
"""
import functools
import http.server
import json
import os
import threading
import urllib.parse

CLOCK = """(() => { const at = %d, real = Date, begin = performance.now(); const now = () => at + (performance.now() - begin);
 globalThis.Date = class extends real { constructor(...a) { a.length ? super(...a) : super(now()); } static now() { return now(); } };
 try { localStorage.setItem('hp.theme', '%s'); } catch {} })()"""


class Site:
    """A folder of pages and a file of answers, on a port that only this computer can reach."""

    def __init__(self, folder, answers=None):
        self.asked = []
        self.answers = answers = dict(answers or {})     # a step of a film can change them: `then`
        site = self

        class Handler(http.server.SimpleHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                path = urllib.parse.unquote(urllib.parse.urlsplit(self.path).path)
                if not path.startswith("/api/"):
                    head, _, last = path.rstrip("/").rpartition("/")      # the device has one page for every incident (http.rs, asset_for)
                    if head == "/investigate" and not os.path.exists(os.path.join(folder, "investigate", last)):
                        self.path = "/investigate/incident/index.html"
                    return super().do_GET()
                self.say(path, answers.get(path))

            def do_POST(self):                           # a change: the first rule that fits answers, and its `then` is true from now on
                path = urllib.parse.urlsplit(self.path).path
                sent = dict(urllib.parse.parse_qsl(self.rfile.read(int(self.headers.get("content-length") or 0)).decode()))
                rule = next((r for r in answers.get(f"POST {path}", []) if r.get("if", {}).items() <= sent.items()), {})
                answers.update(rule.get("then", {}))
                self.say(f"POST {path}", rule.get("say"))

            def say(self, asked, answer):
                site.asked.append(asked)
                body = json.dumps(answer or {"error": "unknown"}).encode()
                self.send_response(200 if answer is not None else 404)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Handler, directory=folder))
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def answers(root, page):
    if not page.get("answers"):
        return {}
    path = os.path.join(root, page["answers"])
    with open(path, encoding="utf-8") as fh:
        own = json.load(fh)
    below = own.pop("$from", None)                       # a file can lie over another one in its folder, so a home is described once
    return {**answers(root, {"answers": os.path.join(os.path.dirname(path), below)}), **own} if below else own


def ready(browser, page):
    """Set the clock, the language, the zone and the theme before the first page is opened."""
    browser("Page.addScriptToEvaluateOnNewDocument", source=CLOCK % (page["clock"] * 1000, page.get("theme", "dark")))
    browser("Emulation.setTimezoneOverride", timezoneId="UTC")
    browser("Emulation.setLocaleOverride", locale="en-GB")
    browser("Emulation.setEmulatedMedia", features=[{"name": "prefers-reduced-motion", "value": "reduce"}, {"name": "prefers-color-scheme", "value": page.get("theme", "dark")}])


def wait(browser, code, seconds=8):
    """Until something is true on the page."""
    ok = browser.js(f"new Promise(r => {{ const end = performance.now() + {seconds * 1000}; const f = () => {{ let v; try {{ v = {code}; }} catch {{}} v || performance.now() > end ? r(!!v) : setTimeout(f, 40); }}; f(); }})")
    if not ok:
        raise RuntimeError(f"the page never showed: {code}")


FIND = """(t => { const box = e => { const r = e.getBoundingClientRect(); return [r.x, r.y, r.width, r.height]; };
 if (t.css) { const e = [...document.querySelectorAll(t.css)].filter(x => !t.text || x.textContent.includes(t.text))[t.nth || 0]; if (!e || !t.words) return e ? box(e) : null;
  const w = document.createTreeWalker(e, NodeFilter.SHOW_TEXT); for (let n; (n = w.nextNode());) { const i = n.data.indexOf(t.words); if (i >= 0) { const r = document.createRange(); r.setStart(n, i); r.setEnd(n, i + t.words.length); return box(r); } } return null; }
 const all = [...document.querySelectorAll('a,button,input,[role=tab],h1,h2,h3,td,span,p')].filter(e => e.textContent.trim() === t.text && e.getClientRects().length); return all.length ? box(all[t.nth || 0]) : null; })(%s)"""


def find(browser, what):
    """The place of a thing on the page, or of `words` in it: x, y, width, height."""
    wait(browser, FIND % json.dumps(what))
    return browser.js(FIND % json.dumps(what))


REACH = """(([x, y, w, h]) => { const own = (at) => { const r = document.elementFromPoint(x + w / 2, at)?.getBoundingClientRect(); return r && r.top >= y - 1 && r.bottom <= y + h + 1 && r.left >= x - 1 && r.right <= x + w + 1; };
 if ([y + 2, y + h / 2, y + h - 2].every(own)) return false;
 let e = document.elementFromPoint(x + w / 2, Math.min(innerHeight - 1, Math.max(0, y)));
 while (e && !(e.scrollHeight > e.clientHeight + 1 && /auto|scroll/.test(getComputedStyle(e).overflowY))) e = e.parentElement;
 e = e || document.scrollingElement; const was = e.scrollTop; e.scrollBy(0, y + h / 2 - innerHeight / 2); return e.scrollTop !== was; })(%s)"""


def reach(browser, what):
    """Scroll until a thing is in view and nothing lies over it, as a person does. True when the page moved."""
    return browser.js(REACH % json.dumps(find(browser, what)))
