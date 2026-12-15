#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""A factory or heal run trace (ADR 0085, `hookprobe.factory.event/1`) as ONE self-contained HTML page that shows
and replays the run.

    view.py render TRACE [-o OUT.html] [--title T]     one trace (validated first; problems are shown, never hidden)
    view.py index DIR [-o OUT.html] [--render-all]     every trace under DIR (*.jsonl, recursive), linked to
                                                       <trace>.html where it exists (--render-all writes them)
    view.py watch RUN_ID [--repo R] [--kind factory|heal] [-o OUT.html] [--interval 20]
                                                       a near-live view of a running workflow run: read-only gh
                                                       (`run view`, `run download`), re-rendered as jobs finish

The page is static: inline CSS and vanilla JS, the trace embedded as JSON (`<`, `>`, `&`, U+2028/9 escaped), all
text inserted with textContent, and a CSP that forbids every network request (default-src 'none'). Links to
github.com found in the trace are plain anchors (rel=noreferrer), never loaded resources.

Honesty (D8): a `not_recorded` hop is drawn hollow and labelled "not recorded", never as activity; a
reconstruction, an invalid or an incomplete trace says so in a banner; in watch mode a job still running is shown
with GitHub's start time only, never with invented events.
"""
import argparse
import html
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

FACTORY = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(FACTORY))
LANES = {"factory": ("claim", "agent", "judge", "regate", "review", "propose", "record"),
         "heal": ("triage", "rerun", "agent", "judge", "regate", "propose", "record")}
ARTIFACT = {"factory": "factory-trace", "heal": "heal-trace"}
CSP = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:"
RUNNING = ("queued", "in_progress", "waiting", "pending", "requested")


def tracemod():
    """tools/factory/trace.py under the name the other factory tools give it (`trace` is a standard module)."""
    mod = sys.modules.get("factory_trace")
    if mod is None:
        spec = importlib.util.spec_from_file_location("factory_trace", os.path.join(FACTORY, "trace.py"))
        mod = importlib.util.module_from_spec(spec)
        sys.modules["factory_trace"] = mod
        spec.loader.exec_module(mod)
    return mod


def _get(obj, *keys):
    for k in keys:
        if not isinstance(obj, dict):
            return None
        obj = obj.get(k)
    return obj


def _ms(ts):
    """Milliseconds since the epoch for an RFC 3339 UTC time, or None when it does not parse."""
    try:
        return tracemod()._when(ts).timestamp() * 1000.0
    except Exception:  # noqa: BLE001 — a bad time is a validation problem, shown elsewhere
        return None


def embed(obj) -> str:
    """JSON that cannot end the <script> element it sits in, nor a JS line: `<`, `>`, `&`, U+2028/9 escaped."""
    s = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    for a, b in (("&", "\\u0026"), ("<", "\\u003c"), (">", "\\u003e"), (" ", "\\u2028"), (" ", "\\u2029")):
        s = s.replace(a, b)
    return s


# ---------------------------------------------------------------- the model the page shows
def model(lines, source: str, title=None, running=None, notes=None, watching=False) -> dict:
    """Everything the page shows, computed here (testable without a browser). `events` are the trace's events as
    parsed, in file order, unchanged; the per-event extras (time offset, lane) are parallel lists."""
    tm = tracemod()
    parsed, _ = tm.parse_lines(lines)
    events = [ev for _, _, ev in parsed if ev is not None]
    found = tm.validate(lines) if lines else []
    if watching and not events:
        found = [p for p in found if not p.startswith("empty trace")]
    problems = [p for p in found if not p.startswith("incomplete:")]
    incomplete = [p[len("incomplete: "):] for p in found if p.startswith("incomplete:")]
    for ev in events:
        if _get(ev, "op", "name") == "trace.incomplete":
            reasons = _get(ev, "attrs", "reasons")
            incomplete += [str(r) for r in reasons] if isinstance(reasons, list) else []
    dicts = [ev if isinstance(ev, dict) else {} for ev in events]
    first = dicts[0] if dicts else {}
    kind = _get(first, "run", "kind") or ""
    running = running or []
    times = [_ms(_get(ev, "time", "occurred_at")) for ev in dicts]
    starts = [_ms(r.get("started_at")) for r in running]
    known = [t for t in times + starts if t is not None]
    t0 = min(known) if known else 0.0
    now = time.time() * 1000.0
    t_end = max([t for t in times if t is not None] + ([now] if running else []), default=t0)
    order = list(LANES.get(kind, ()))
    seen = [ev.get("producer") for ev in dicts] + [r["job"] for r in running]
    lanes = [lane for lane in order if lane in seen] + \
        sorted({str(p) for p in seen if p not in order}, key=lambda p: seen.index(p))
    spans = {}
    for ev, t in zip(dicts, times):
        name, prod = _get(ev, "op", "name"), str(ev.get("producer"))
        if name == "job.started":
            spans.setdefault(prod, {"lane": prod, "start": None if t is None else t - t0, "end": None, "status": "open"})
        elif name == "job.ended" and prod in spans:
            spans[prod].update(end=None if t is None else t - t0, status=_get(ev, "op", "status"))
    ended = [ev for ev in dicts if _get(ev, "op", "name") == "run.ended"]
    state = (_get(ended[-1], "attrs", "state") or _get(ended[-1], "op", "status")) if ended else "not ended"
    state_status = _get(ended[-1], "op", "status") if ended else None
    costs = [{"producer": ev.get("producer"), "actor": _get(ev, "actor", "id"), "model": _get(ev, "actor", "model"),
              "cost": _get(ev, "attrs", "cost")} for ev in dicts if _get(ev, "op", "name") == "model.result"]
    try:
        lessons = [list(x) for x in tm.lessons_given(lines)]
    except Exception:  # noqa: BLE001
        lessons = []
    patches = [o.get("digest") for ev in dicts if _get(ev, "op", "name") == "patch.created"   # the patch, not its notes
               for o in (ev.get("outputs") or []) if isinstance(o, dict) and
               any(w in str(o.get("role")) for w in ("patch", "diff"))]
    reconstructed = any(ev.get("producer") == "reconstruct" for ev in dicts)
    nrec = sum(1 for ev in dicts if _get(ev, "op", "status") == "not_recorded")
    banners = []
    if problems:
        banners.append({"level": "error", "text": f"This trace does not validate ({len(problems)} problem"
                        f"{'' if len(problems) == 1 else 's'}). It is shown as read, not repaired.", "items": problems})
    if reconstructed:
        banners.append({"level": "warn", "text": "Reconstructed trace: built after the run from GitHub's records, "
                        f"not emitted by it. {nrec} hop(s) the run never recorded are drawn hollow and labelled "
                        "\"not recorded\"; their times are the enclosing job's start, not observations.", "items": []})
    if incomplete:
        banners.append({"level": "warn", "text": "Incomplete trace: what is missing is listed, not hidden.",
                        "items": incomplete})
    for n in notes or []:
        banners.append({"level": "info", "text": n, "items": []})
    return {
        "title": title or f"{kind or 'unknown'} run trace: {os.path.basename(source)}",
        "source": source, "kind": kind, "type": _get(first, "run", "type"),
        "correlation": _get(first, "run", "correlation_id"), "attempt": _get(first, "run", "attempt"),
        "trace_id": _get(first, "trace", "trace_id"), "head": tm.head_digest(lines) if lines else None,
        "valid": not problems, "problems": problems, "complete": not incomplete and not running,
        "incomplete": incomplete, "state": state, "state_status": state_status, "count": len(events),
        "wall_s": round((t_end - t0) / 1000.0, 1) if known else None,
        "start": _get(dicts[0], "time", "occurred_at") if dicts else None,
        "t": [None if t is None else t - t0 for t in times], "span_ms": max(t_end - t0, 1.0),
        "lane_of": [str(ev.get("producer")) for ev in dicts], "lanes": lanes,
        "spans": list(spans.values()), "running": [dict(r, t=None if s is None else s - t0)
                                                    for r, s in zip(running, starts)],
        "now": now - t0, "patches": patches, "lessons": lessons, "costs": costs,
        "reconstructed": reconstructed, "not_recorded": nrec, "banners": banners, "watching": watching,
        "events": events,
    }


def page(m: dict, refresh=None) -> str:
    head = f'<meta http-equiv="refresh" content="{int(refresh)}">' if refresh else ""
    vals = {"TITLE": html.escape(m["title"]), "REFRESH": head, "CSP": CSP, "SOURCE": html.escape(m["source"]),
            "DATA": embed(m)}
    return re.sub(r"@@([A-Z]+)@@", lambda x: vals[x.group(1)], TEMPLATE)   # one pass: a value is never re-read


def _rel(path: str) -> str:
    p = os.path.abspath(path)
    return os.path.relpath(p, ROOT) if p.startswith(ROOT + os.sep) else os.path.basename(p)


def _write(out: str, text: str):
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    tmp = out + ".part"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, out)


def render(trace_path: str, out=None, title=None) -> str:
    out = out or trace_path + ".html"
    lines = tracemod().read_lines(trace_path)
    _write(out, page(model(lines, _rel(trace_path), title)))
    return out


# ---------------------------------------------------------------- index
def index(directory: str, out=None, render_all=False) -> str:
    out = out or os.path.join(directory, "index.html")
    tm = tracemod()
    rows, rejected = [], []
    paths = sorted(os.path.join(dp, f) for dp, _, fs in os.walk(directory) for f in fs if f.endswith(".jsonl"))
    for p in paths:
        try:
            lines = tm.read_lines(p)
            m = model(lines, _rel(p))
        except Exception as e:  # noqa: BLE001 — listed as unreadable, never dropped silently
            rejected.append((p, f"unreadable ({type(e).__name__})"))
            continue
        if not m["valid"]:
            rejected.append((p, "; ".join(m["problems"][:3])))
            continue
        if render_all:
            _write(p + ".html", page(m))
        rows.append((p, m))
    base = os.path.dirname(os.path.abspath(out))
    cells = []
    for p, m in rows:
        name = html.escape(os.path.relpath(p, directory))
        target = p + ".html"
        link = (f'<a href="{html.escape(os.path.relpath(target, base))}">{name}</a>'
                if os.path.exists(target) else name)
        done = "complete" if m["complete"] else "incomplete: " + "; ".join(m["incomplete"][:2])
        cells.append("<tr>" + "".join(f"<td>{c}</td>" for c in (
            link, html.escape(str(m["kind"])), html.escape(str(m["type"])), html.escape(str(m["correlation"])),
            html.escape(str(m["start"])), html.escape(f'{m["state"]} ({m["state_status"]})'), html.escape(done),
            f'<code title="{html.escape(str(m["head"]))}">{html.escape(str(m["head"])[:19])}…</code>')) + "</tr>")
    bad = "".join(f"<li><code>{html.escape(os.path.relpath(p, directory))}</code>: {html.escape(why)}</li>"
                  for p, why in rejected)
    body = (f"<h1>Factory traces in {html.escape(_rel(directory))}</h1><p>{len(rows)} trace(s).</p>"
            "<table><thead><tr><th>Trace</th><th>Kind</th><th>Type</th><th>Correlation</th><th>Start</th>"
            "<th>State</th><th>Complete?</th><th>Head digest</th></tr></thead><tbody>" + "".join(cells) +
            "</tbody></table>" + (f'<div class="banner error"><p>Not listed: these files are not valid traces.</p>'
                                  f"<ul>{bad}</ul></div>" if bad else ""))
    doc = (f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
           f'<meta http-equiv="Content-Security-Policy" content="{CSP}">'
           f'<meta name="viewport" content="width=device-width,initial-scale=1"><title>Factory traces</title>'
           f"<style>{CSS}</style></head><body><main>{body}</main><footer>Generated from "
           f"{html.escape(_rel(directory))} by tools/factory/view.py; this page makes no network request."
           f"</footer></body></html>\n")
    _write(out, doc)
    return out


# ---------------------------------------------------------------- watch (read-only gh)
def gh_run(args) -> bytes:
    return subprocess.run(args, check=True, capture_output=True, timeout=120).stdout


def watch(run_id, repo, kind, out, interval=20, gh=gh_run, sleep=time.sleep, workdir=None, max_polls=None) -> str:
    """Poll the run; download each finished job's trace artifact once; re-render OUT after every poll; stop when
    the run completes, rendering its merged trace when it was published. Only `gh run view` and
    `gh run download` are ever called."""
    tm = tracemod()
    own = workdir is None
    workdir = workdir or tempfile.mkdtemp(prefix="trace-view-")
    tried, polls, rid = set(), 0, str(int(run_id))
    jobs_order = LANES[kind]
    try:
        while True:
            polls += 1
            view = json.loads(gh(["gh", "run", "view", rid, "--repo", repo, "--json", "status,jobs"]) or b"{}")
            running, notes = [], []
            for job in view.get("jobs") or []:
                name = str(job.get("name") or "").strip().lower()
                if name not in jobs_order:
                    continue
                if job.get("status") == "completed":
                    if name not in tried and name != "record" and job.get("conclusion") != "skipped":
                        tried.add(name)
                        try:
                            gh(["gh", "run", "download", rid, "--repo", repo, "-n", f"{ARTIFACT[kind]}-{name}",
                                "-D", os.path.join(workdir, "jobs", name)])
                        except subprocess.CalledProcessError:
                            notes.append(f"the {name} job finished but its trace artifact could not be downloaded")
                elif job.get("status") in RUNNING:
                    running.append({"job": name, "status": job.get("status"), "started_at": job.get("startedAt")})
            files = [v[0] for v in tm._producer_files(os.path.join(workdir, "jobs"))[0].values()]
            lines = tm.merge(files) if files else []
            source = f"run {rid} ({repo}), {len(files)} job trace(s) so far"
            done = view.get("status") == "completed" or (max_polls and polls >= max_polls)
            if view.get("status") == "completed":
                final = os.path.join(workdir, "final")
                try:
                    gh(["gh", "run", "download", rid, "--repo", repo, "-n", ARTIFACT[kind], "-D", final])
                except subprocess.CalledProcessError:
                    pass
                merged = os.path.join(final, "trace.jsonl")
                if os.path.exists(merged):
                    lines, source = tm.read_lines(merged), f"run {rid} ({repo}): the published {ARTIFACT[kind]}"
                else:
                    notes.append(f"the run completed but published no {ARTIFACT[kind]}: shown are the job traces "
                                 "that could be downloaded")
            else:
                notes.insert(0, f"Live view of run {rid}: re-read every {interval} s. A job still running shows "
                                "GitHub's start time only; its events appear when its trace artifact does.")
            m = model(lines, source, f"{kind} run {rid}", running=[] if done else running, notes=notes,
                      watching=not done)
            _write(out, page(m, refresh=None if done else interval))
            if done:
                return out
            sleep(interval)
    finally:
        if own:
            shutil.rmtree(workdir, ignore_errors=True)


# ---------------------------------------------------------------- the page
CSS = """
:root{--bg:#fff;--fg:#1b1f24;--mute:#59636e;--line:#d0d7de;--panel:#f6f8fa;--ok:#1a7f37;--failed:#cf222e;
--blocked:#9a6700;--started:#0969da;--skipped:#6e7781;--unknown:#8250df;--nr:#8c959f;--hi:#fff8c5;--focus:#0969da}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--fg:#e6edf3;--mute:#9198a1;--line:#30363d;--panel:#161b22;
--ok:#3fb950;--failed:#f85149;--blocked:#d29922;--started:#58a6ff;--skipped:#8b949e;--unknown:#bc8cff;--nr:#6e7681;
--hi:#3b2e00;--focus:#58a6ff}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.45 system-ui,sans-serif}
main{padding:16px 20px;max-width:1400px;margin:auto}h1{font-size:20px;margin:0 0 8px}h2{font-size:16px;margin:18px 0 6px}
code,pre,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}pre{white-space:pre-wrap;margin:0}
table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid var(--line);padding:4px 8px;text-align:left;
vertical-align:top}th{color:var(--mute);font-weight:600}
.banner{border:1px solid var(--line);border-left:6px solid var(--started);padding:8px 12px;margin:8px 0;background:var(--panel)}
.banner.error{border-left-color:var(--failed)}.banner.warn{border-left-color:var(--blocked)}.banner p{margin:0}
.facts{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:4px 16px}.facts div span{color:var(--mute)}.facts code{word-break:break-all}
button{font:inherit;color:inherit;background:var(--panel);border:1px solid var(--line);border-radius:4px;padding:2px 8px;cursor:pointer}
button:focus-visible,a:focus-visible{outline:3px solid var(--focus);outline-offset:1px}
.controls{display:flex;gap:6px;align-items:center;flex-wrap:wrap;margin:8px 0}
.lanes{border:1px solid var(--line);position:relative}.lane{display:flex;border-bottom:1px solid var(--line)}
.lane:last-child{border-bottom:0}.lname{width:110px;flex:none;padding:6px;font-weight:600;border-right:1px solid var(--line)}
.track{position:relative;flex:1;min-height:34px;margin:0 14px}
.bar{position:absolute;top:4px;bottom:4px;border-radius:3px;opacity:.18;background:var(--started);min-width:2px}
.bar.ok{background:var(--ok)}.bar.failed{background:var(--failed)}.bar.open,.bar.running{background:repeating-linear-gradient(45deg,var(--started) 0 6px,transparent 6px 12px);opacity:.35}
.runlabel{position:absolute;top:8px;font-size:12px;color:var(--mute);white-space:nowrap}
.mark{position:absolute;width:20px;height:20px;margin-left:-10px;padding:0;border-radius:50%;line-height:16px;
text-align:center;font-size:11px;font-weight:700;border:2px solid currentColor;background:var(--bg)}
.mark.hl,.row.hl{background:var(--hi)}.mark.sel{box-shadow:0 0 0 3px var(--focus)}.mark[hidden],.row[hidden]{display:none}
.s-ok{color:var(--ok)}.s-failed{color:var(--failed)}.s-blocked{color:var(--blocked)}.s-started{color:var(--started)}
.s-skipped{color:var(--skipped)}.s-unknown{color:var(--unknown)}.s-not_recorded{color:var(--nr);border-style:dashed}
.cursor{position:absolute;top:0;bottom:0;width:2px;background:var(--focus);pointer-events:none;transition:left .3s}
.axis{display:flex;justify-content:space-between;color:var(--mute);font-size:12px;padding:2px 14px 2px 124px}
.cols{display:grid;grid-template-columns:minmax(0,1fr) minmax(320px,440px);gap:16px}
@media (max-width:900px){.cols{grid-template-columns:1fr}}
.panel{border:1px solid var(--line);background:var(--panel);padding:10px;position:sticky;top:8px;max-height:96vh;overflow:auto}
.panel td:first-child{color:var(--mute);white-space:nowrap}.rows .row{display:block;width:100%;text-align:left;
border:0;border-bottom:1px solid var(--line);border-radius:0;background:transparent}
.legend span{margin-right:12px}.digest{font-family:ui-monospace,monospace;font-size:12px;padding:0 4px;word-break:break-all}
footer{color:var(--mute);font-size:12px;padding:12px 20px;border-top:1px solid var(--line);margin-top:20px}
@media (prefers-reduced-motion:reduce){.cursor{transition:none}}
"""

TEMPLATE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="@@CSP@@">
<meta name="referrer" content="no-referrer">
<meta name="viewport" content="width=device-width,initial-scale=1">@@REFRESH@@
<title>@@TITLE@@</title><style>""" + CSS + """</style></head><body><main>
<h1 id="title"></h1><div id="banners"></div><div class="facts" id="facts"></div>
<noscript><p class="banner warn">This page draws the run with JavaScript; the trace is embedded below as JSON.</p></noscript>
<h2>Run</h2>
<div class="controls" role="group" aria-label="Replay">
<button id="play" type="button">Play</button><button id="back" type="button">Step back</button>
<button id="step" type="button">Step</button><button id="all" type="button">Show all</button>
<label>Speed <select id="speed"><option value="0.5">0.5x</option><option value="1" selected>1x</option>
<option value="2">2x</option><option value="4">4x</option></select></label>
<span id="pos" aria-live="polite"></span></div>
<div class="legend" id="legend"></div>
<div class="axis"><span id="ax0"></span><span id="ax1"></span></div>
<div class="lanes" id="lanes"></div>
<div class="cols"><div><h2>Lineage</h2><div id="lineage"></div><h2>Lessons given</h2><div id="lessons"></div>
<h2>Costs</h2><div id="costs"></div><h2>Events</h2><div class="rows" id="rows"></div></div>
<aside class="panel" id="detail" aria-live="polite"><p>Select an event.</p></aside></div>
</main><footer>Generated from @@SOURCE@@ by tools/factory/view.py; this page makes no network request.</footer>
<script type="application/json" id="trace-data">@@DATA@@</script>
<script>
"use strict";
const M = JSON.parse(document.getElementById("trace-data").textContent);
const E = M.events, $ = (id) => document.getElementById(id);
const GLYPH = {ok: "\\u2713", started: "\\u25B6", failed: "\\u2715", blocked: "\\u25A0", skipped: "\\u2013",
  unknown: "?", not_recorded: "\\u25CC"};
const LABEL = {not_recorded: "not recorded"};
const reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
function el(tag, text, cls) { const n = document.createElement(tag); if (text !== undefined && text !== null)
  n.textContent = String(text); if (cls) n.className = cls; return n; }
function g(o, ...k) { for (const x of k) { if (!o || typeof o !== "object") return undefined; o = o[x]; } return o; }
function status(ev) { const s = g(ev, "op", "status"); return GLYPH[s] ? s : "unknown"; }
function short(d) { return typeof d === "string" && d.length > 19 ? d.slice(0, 19) + "\\u2026" : String(d); }
function fmtS(ms) { return ms === null || ms === undefined ? "?" : "+" + (ms / 1000).toFixed(1) + " s"; }
function pct(ms) { return Math.max(0, Math.min(100, 100 * ms / M.span_ms)) + "%"; }
function link(text) { const s = String(text); if (/^https:\\/\\/github\\.com\\/[\\w./#-]+$/.test(s)) {
  const a = el("a", s); a.href = s; a.rel = "noreferrer noopener"; a.target = "_blank"; return a; } return el("span", s); }
function kv(table, k, v) { const tr = el("tr"); tr.append(el("td", k)); const td = el("td");
  if (v instanceof Node) td.append(v); else if (v !== null && typeof v === "object") td.append(el("pre", JSON.stringify(v, null, 2)));
  else td.append(link(v === undefined ? "" : v)); tr.append(td); table.append(tr); }
// order of replay: occurred_at, ties by merge (file) order; events without a time go last
const ORDER = E.map((_, i) => i).sort((a, b) => ((M.t[a] ?? Infinity) - (M.t[b] ?? Infinity)) || (a - b));
const marks = [], rows = [];
let pinned = null, sel = null, cur = -1, timer = null;

function header() {
  document.title = M.title; $("title").textContent = M.title;
  for (const b of M.banners) { const d = el("div", null, "banner " + b.level); d.setAttribute("role", b.level === "error" ? "alert" : "note");
    d.append(el("p", b.text)); if (b.items.length) { const ul = el("ul"); b.items.forEach((x) => ul.append(el("li", x))); d.append(ul); }
    $("banners").append(d); }
  const facts = [["Kind / type", (M.kind || "?") + " / " + (M.type || "?")], ["Correlation", M.correlation],
    ["Attempt", M.attempt], ["Trace id", M.trace_id], ["Head digest", M.head], ["State (run.ended)", M.state + (M.state_status ? " (op " + M.state_status + ")" : "")],
    ["Complete", M.watching ? "run in progress" : (M.complete ? "complete" : "incomplete (" + M.incomplete.length + " reason(s), above)")],
    ["Validation", M.valid ? "valid" : M.problems.length + " problem(s), above"], ["Events", M.count],
    ["Wall time", M.wall_s === null ? "?" : M.wall_s + " s"], ["Start", M.start], ["Not recorded hops", M.not_recorded]];
  for (const [k, v] of facts) { const d = el("div"); d.append(el("span", k + ": ")); d.append(el("code", v ?? "none")); $("facts").append(d); }
  for (const s of Object.keys(GLYPH)) { const sp = el("span"); sp.append(el("span", GLYPH[s] + " ", "s-" + s)); sp.append(el("span", LABEL[s] || s)); $("legend").append(sp); }
  $("ax0").textContent = M.start || ""; $("ax1").textContent = fmtS(M.span_ms);
}

function lanes() {
  const tracks = {};
  for (const name of M.lanes) { const lane = el("div", null, "lane"); lane.append(el("div", name, "lname"));
    const tr = el("div", null, "track"); lane.append(tr); $("lanes").append(lane); tracks[name] = tr; tr.lastX = []; }
  for (const s of M.spans) { if (!tracks[s.lane] || s.start === null) continue;
    const b = el("div", null, "bar " + (s.end === null ? "open" : s.status)); b.style.left = pct(s.start);
    b.style.width = "calc(" + pct((s.end ?? M.span_ms) - s.start) + " + 2px)";
    b.title = s.lane + " job span: " + (s.end === null ? "never closed" : s.status); tracks[s.lane].append(b); }
  for (const r of M.running) { const tr = tracks[r.job]; if (!tr) continue; const st = r.t ?? 0;
    const b = el("div", null, "bar running"); b.style.left = pct(st); b.style.width = pct(M.now - st); tr.append(b);
    const l = el("span", r.job + " " + (r.status === "in_progress" ? "running" : r.status) + " since " + (r.started_at || "?") +
      " (GitHub start time; no events yet)", "runlabel"); l.style.left = pct(st); tr.append(l); }
  ORDER.forEach((i) => { const ev = E[i], tr = tracks[M.lane_of[i]], s = status(ev); if (!tr) return;
    const x = 100 * (M.t[i] ?? 0) / M.span_ms; let row = 0; while (tr.lastX[row] !== undefined && x - tr.lastX[row] < 1.6) row++;
    tr.lastX[row] = x; tr.rows = Math.max(tr.rows || 0, row); tr.style.minHeight = (34 + tr.rows * 22) + "px";
    const b = el("button", GLYPH[s], "mark s-" + s); b.type = "button"; b.style.left = x + "%"; b.style.top = (6 + row * 22) + "px";
    const name = g(ev, "op", "name") || "?";
    b.setAttribute("aria-label", name + ", " + (LABEL[s] || s) + ", " + fmtS(M.t[i])); b.title = name + " \\u2014 " + (LABEL[s] || s);
    b.onclick = () => select(i); b.onmouseenter = () => hover(i, true); b.onmouseleave = () => hover(i, false);
    tr.append(b); marks[i] = b; });
  const c = el("div", null, "cursor"); c.id = "cursor"; c.hidden = true; $("lanes").append(c);
}

function digestsOf(ev) { return [].concat(ev.inputs || [], ev.outputs || []).map((x) => x && x.digest).filter(Boolean); }
function highlight(d) { E.forEach((ev, i) => { const on = d !== null && digestsOf(ev).includes(d);
  if (marks[i]) marks[i].classList.toggle("hl", on); if (rows[i]) rows[i].classList.toggle("hl", on); }); }
function hover(i, on) { const ds = digestsOf(E[i]).filter((d) => M.patches.includes(d)); highlight(on && ds.length ? ds[0] : pinned); }
function digestBtn(d) { const b = el("button", short(d), "digest"); b.type = "button"; b.title = "show the full digest; highlight every event naming it";
  b.onclick = () => { b.textContent = b.textContent === d ? short(d) : d; pinned = pinned === d ? null : d; highlight(pinned); }; return b; }

function select(i) {
  if (sel !== null && marks[sel]) marks[sel].classList.remove("sel"); sel = i; if (marks[i]) marks[i].classList.add("sel");
  const ev = E[i], p = $("detail"); p.textContent = ""; const s = status(ev);
  const h = el("h2"); h.append(el("span", GLYPH[s] + " ", "s-" + s)); h.append(el("span", g(ev, "op", "name") || "?")); p.append(h);
  const t = el("table"); kv(t, "Status", LABEL[s] || s); kv(t, "Producer", ev.producer + " #" + ev.seq);
  const a = ev.actor || {}; kv(t, "Actor", [a.kind, a.id].filter(Boolean).join(":"));
  if (a.model) kv(t, "Model", a.model); if (a.credential_scope) kv(t, "Credential scope", a.credential_scope);
  kv(t, "Occurred", g(ev, "time", "occurred_at") + " (" + fmtS(M.t[i]) + ")"); kv(t, "Recorded", g(ev, "time", "recorded_at"));
  kv(t, "Event id", ev.event_id); kv(t, "Span", g(ev, "trace", "span_id") + " \\u2190 " + g(ev, "trace", "parent_span_id"));
  for (const side of ["inputs", "outputs"]) { const box = el("div"); for (const x of ev[side] || []) { const d = el("div");
    d.append(el("span", (x && x.role) + " ")); d.append(digestBtn(x && x.digest)); box.append(d); }
    kv(t, side, (ev[side] || []).length ? box : "none"); }
  if (ev.causation_id) { const j = E.findIndex((x) => x.event_id === ev.causation_id);
    if (j >= 0) { const b = el("button", (g(E[j], "op", "name") || "?") + " (" + ev.causation_id + ")"); b.type = "button";
      b.onclick = () => { select(j); if (marks[j]) marks[j].focus(); }; kv(t, "Caused by", b); }
    else kv(t, "Caused by", ev.causation_id + " (not in this trace)"); }
  if (ev.evidence !== undefined) kv(t, "Evidence", ev.evidence); p.append(t);
  if (s === "not_recorded") p.append(el("p", "Not recorded: the run never captured this hop; it is listed, not observed.", "banner warn"));
  const attrs = ev.attrs && typeof ev.attrs === "object" ? ev.attrs : {};
  if (Object.keys(attrs).length) { p.append(el("h2", "attrs")); const at = el("table"); for (const k of Object.keys(attrs)) kv(at, k, attrs[k]); p.append(at); }
}

function lists() {
  if (!M.patches.length) $("lineage").append(el("p", "No patch.created in this trace."));
  for (const d of M.patches) { const box = el("div"); box.append(el("span", "patch ")); box.append(digestBtn(d)); box.append(el("span", " judged or used by:"));
    const ul = el("ul"); E.forEach((ev, i) => { if ((ev.inputs || []).some((x) => x && x.digest === d)) { const li = el("li");
      const b = el("button", (g(ev, "op", "name") || "?") + " (" + ev.producer + ", " + (LABEL[status(ev)] || status(ev)) + ")"); b.type = "button";
      b.onclick = () => select(i); li.append(b); ul.append(li); } }); box.append(ul);
    box.onmouseenter = () => highlight(d); box.onmouseleave = () => highlight(pinned); $("lineage").append(box); }
  if (!M.lessons.length) $("lessons").append(el("p", "No context.assembled event: no lesson record."));
  for (const [prod, ids, st] of M.lessons) $("lessons").append(el("p", prod + ": " + (ids === null ? "not recorded" :
    ids.length ? ids.join(", ") : "none") + " (" + (LABEL[st] || st) + ")"));
  if (!M.costs.length) $("costs").append(el("p", "No model.result event."));
  else { const t = el("table"); const hr = el("tr"); ["Producer", "Actor / model", "Status", "Provider", "Client est.", "Billed"].forEach((x) => hr.append(el("th", x)));
    t.append(hr); for (const c of M.costs) { const tr = el("tr"); const cost = c.cost || {};
      [c.producer, c.actor + (c.model ? " / " + c.model : ""), cost.status || "none", cost.provider_reported ?? "null", cost.client_estimated ?? "null", cost.billed ?? "null"]
        .forEach((x) => tr.append(el("td", x))); t.append(tr); } $("costs").append(t); }
  ORDER.forEach((i) => { const ev = E[i], s = status(ev);
    const b = el("button", null, "row"); b.type = "button"; b.append(el("span", GLYPH[s] + " ", "s-" + s));
    b.append(el("span", fmtS(M.t[i]) + "  " + M.lane_of[i] + "  " + (g(ev, "op", "name") || "?") + "  " + (LABEL[s] || s), "mono"));
    b.onclick = () => select(i); $("rows").append(b); rows[i] = b; });
}

function show(k) { cur = k; const upto = new Set(ORDER.slice(0, k + 1)); E.forEach((_, i) => { const vis = k < 0 || upto.has(i) || k >= ORDER.length;
    if (marks[i]) marks[i].hidden = !vis; if (rows[i]) rows[i].hidden = !vis; });
  const c = $("cursor"); if (k >= 0 && k < ORDER.length) { const i = ORDER[k]; c.hidden = false;
    c.style.left = "calc(110px + 14px + (100% - 138px) * " + ((M.t[i] ?? 0) / M.span_ms) + ")"; select(i);
    $("pos").textContent = "event " + (k + 1) + " of " + ORDER.length; } else { c.hidden = true; $("pos").textContent = ""; } }
function step(d) { const k = Math.max(0, Math.min(ORDER.length - 1, (cur < 0 ? -1 : cur) + d)); show(k); if (k >= ORDER.length - 1) pause(); }
function play() { if (reduced || !ORDER.length) return; if (cur >= ORDER.length - 1) show(-1);
  $("play").textContent = "Pause"; const tick = () => { step(1); if (timer !== null) timer = setTimeout(tick, 800 / Number($("speed").value)); };
  timer = 0; tick(); }
function pause() { if (timer) clearTimeout(timer); timer = null; $("play").textContent = "Play"; }
function controls() {
  if (reduced) { $("play").disabled = true; $("play").title = "reduced motion: use Step"; }
  $("play").onclick = () => (timer === null ? play() : pause()); $("step").onclick = () => { pause(); step(1); };
  $("back").onclick = () => { pause(); step(-1); }; $("all").onclick = () => { pause(); show(-1); };
  document.addEventListener("keydown", (e) => { if (e.target && /^(SELECT|INPUT|TEXTAREA)$/.test(e.target.tagName)) return;
    if (e.key === " ") { e.preventDefault(); timer === null ? play() : pause(); }
    else if (e.key === "ArrowRight") { e.preventDefault(); pause(); step(1); }
    else if (e.key === "ArrowLeft") { e.preventDefault(); pause(); step(-1); } });
}
header(); lanes(); lists(); controls();
</script></body></html>
"""


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="view.py", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("render")
    r.add_argument("trace")
    r.add_argument("-o", "--out")
    r.add_argument("--title")
    i = sub.add_parser("index")
    i.add_argument("dir")
    i.add_argument("-o", "--out")
    i.add_argument("--render-all", action="store_true")
    w = sub.add_parser("watch")
    w.add_argument("run_id", type=int)
    w.add_argument("--repo", default="hookprobe/hookprobe")
    w.add_argument("--kind", choices=sorted(LANES), default="factory")
    w.add_argument("-o", "--out")
    w.add_argument("--interval", type=int, default=20)
    a = ap.parse_args(argv)
    if a.cmd == "render":
        if not os.path.isfile(a.trace):
            print(f"view.py: no such trace: {a.trace}", file=sys.stderr)
            return 2
        print(render(a.trace, a.out, a.title))
    elif a.cmd == "index":
        if not os.path.isdir(a.dir):
            print(f"view.py: no such directory: {a.dir}", file=sys.stderr)
            return 2
        print(index(a.dir, a.out, a.render_all))
    else:
        if a.interval < 5:
            print("view.py: --interval must be at least 5 seconds", file=sys.stderr)
            return 2
        print(watch(a.run_id, a.repo, a.kind, a.out or f"run-{a.run_id}.html", a.interval))
    return 0


if __name__ == "__main__":
    sys.exit(main())
