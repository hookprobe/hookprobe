#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""A factory or heal run trace (ADR 0085, `hookprobe.factory.event/1`) as ONE self-contained HTML page that shows
and replays the run.

    view.py render TRACE [-o OUT.html] [--title T] [--decisions DIR]
                                                       one trace (validated first; problems are shown, never hidden);
                                                       with --decisions, the decisions naming its pull requests
    view.py index DIR [DIR ...] [-o OUT.html|OUTDIR] [--render] [--no-git]
                                                       the cross-run explorer (A6): every trace under the DIRs
                                                       (*.jsonl, recursive) with filters by kind, outcome, month and
                                                       PR/issue/commit; --render writes each run's page and each
                                                       decision's page beside the index and links them both ways
    view.py decision --decision adr:NNNN -o OUT.html [--archive D] [--traces D] [--decisions D] [--no-git]
                                                       one decision (ADR 0088 D5): its events in order by provenance,
                                                       its gaps as gaps, the pull requests its lineage names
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
import hashlib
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
    seen = [str(p) for p in [ev.get("producer") for ev in dicts] + [r["job"] for r in running]]
    lanes = [lane for lane in order if lane in seen] + [p for p in dict.fromkeys(seen) if p not in order]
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
    # phase 9 (M5): where each gate ran. A metal result's provenance in short, its unrecorded fields as gaps; any
    # other gate only its D9 substrate claim, so a QEMU pass is never drawn as metal.
    metal, substrates = [], []
    for ev in dicts:
        if _get(ev, "op", "name") != "gate.ran":
            continue
        at = ev.get("attrs") if isinstance(ev.get("attrs"), dict) else {}
        gate = at.get("gate") or _get(ev, "actor", "id")
        if at.get("substrate") == "metal":
            metal.append(dict(tm.metal_brief(at), gate=gate, status=_get(ev, "op", "status")))
        substrates.append({"gate": gate, "substrate": at.get("substrate") or "no claim (D9)"})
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
        "prs": [], "decisions": None, "decisions_read": 0, "events": events, "metal": metal, "substrates": substrates,
    }


def page(m: dict, refresh=None) -> str:
    head = f'<meta http-equiv="refresh" content="{int(refresh)}">' if refresh else ""
    tid, kind = str(m.get("trace_id")), str(m.get("kind"))
    meta = (f'<meta name="factory-trace-id" content="{tid}" data-kind="{kind}">'
            if re.fullmatch(r"trc_[0-9a-f]{32}", tid) and re.fullmatch(r"[a-z]*", kind) else "")
    vals = {"TITLE": html.escape(m["title"]), "REFRESH": head + meta, "CSP": CSP, "SOURCE": html.escape(m["source"]),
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


def render(trace_path: str, out=None, title=None, decisions_dir=None, archive_dir=None, traces_dir=None) -> str:
    """One run's page. With `decisions_dir`: the decisions naming its pull requests (each decision trace there is
    followed by trace.decision_lineage without git; their pages are linked when they sit beside OUT)."""
    tm = tracemod()
    out = out or trace_path + ".html"
    lines = tm.read_lines(trace_path)
    m = model(lines, _rel(trace_path), title)
    s = tm.summarize(m["trace_id"], [ev for ev in m["events"] if isinstance(ev, dict)])
    m["prs"] = sorted(s["prs"])
    if decisions_dir and os.path.isdir(decisions_dir):
        loaded = load_all([d for d in (archive_dir, traces_dir) if d and os.path.isdir(d)])
        res = {}
        for fn in sorted(os.listdir(decisions_dir)):
            if re.fullmatch(r"adr-[0-9]{4}", fn) and os.path.isfile(os.path.join(decisions_dir, fn, "trace.jsonl")):
                did = "adr:" + fn[4:]
                res[did] = tm.decision_lineage(did, decisions_dir=decisions_dir, loaded=loaded)
        base = os.path.dirname(os.path.abspath(out))
        m["decisions"] = decisions_naming(res, s["prs"], lambda n: os.path.exists(os.path.join(base, n)))
        m["decisions_read"] = len(res)
    _write(out, page(m))
    return out


# ---------------------------------------------------------------- the explorer (A6): many runs, and decisions
FRAGMENT_NAMES = ("append.jsonl", "signed.jsonl")   # a person's act appended to a run's trace, not a run of its own
PAGE_RX = re.compile(r"^[A-Za-z0-9._-]+\.html$")
GH_REPO_RX = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/")


def page_name(label: str) -> str:
    """The file name of a run's page in the explorer's directory: its path below the listed directory, flattened."""
    return re.sub(r"[^A-Za-z0-9._-]", "_", label.replace(os.sep, "__").replace("/", "__")) + ".html"


def decision_page_name(did: str) -> str:
    """adr:0084 -> adr-0084.html; adr:0084/A1 -> adr-0084-A1.html."""
    return re.sub(r"[^A-Za-z0-9._-]", "-", did) + ".html"


def trace_files(dirs) -> tuple:
    """([(label, path)] of every *.jsonl that may be a trace, [(label, path)] of fragments) under the directories:
    any depth, never a symlink, never a stored artifact (`files/`) nor the archive's weekly index files. A run file
    byte-identical to one already listed (the archive's copy of a trace committed by hand, kept beside its decision:
    tools/factory/archive.py decisions) is the same run and is listed once, at the first path found."""
    tm = tracemod()
    multi = len(dirs) > 1
    runs, frags, seen, digests = [], [], set(), set()
    for d in dirs:
        top = os.path.basename(os.path.normpath(os.path.abspath(d)))
        for dp, dns, fns in os.walk(d):
            dns[:] = sorted(x for x in dns if x != tm.FILES_DIR and not os.path.islink(os.path.join(dp, x)))
            for fn in sorted(fns):
                path = os.path.join(dp, fn)
                if not fn.endswith(".jsonl") or fn.startswith("index") or os.path.islink(path):
                    continue
                if os.path.realpath(path) in seen:
                    continue
                seen.add(os.path.realpath(path))
                rel = os.path.relpath(path, d)
                label = os.path.join(top, rel) if multi else rel
                if fn not in FRAGMENT_NAMES:
                    try:
                        with open(path, "rb") as f:
                            h = hashlib.sha256(f.read()).hexdigest()
                    except OSError:
                        h = None
                    if h is not None and h in digests:
                        continue
                    digests.add(h)
                (frags if fn in FRAGMENT_NAMES else runs).append((label, path))
    return runs, frags


def load_all(dirs) -> dict:
    """{trace id: [events]} over every directory (trace.load_traces at any depth), an event id counted once."""
    tm = tracemod()
    out, seen = {}, set()
    for d in dirs:
        for tid, evs in tm.load_traces(archive_dir=d).items():
            for ev in evs:
                if ev.get("event_id") not in seen:
                    seen.add(ev.get("event_id"))
                    out.setdefault(tid, []).append(ev)
    return out


def provenance_of(ev: dict) -> str:
    """Per event: the provenance it states (ADR 0088 D2), else `not recorded` for a not_recorded hop, else
    `reconstructed` for an event a reconstruction wrote, else `observed` (emitted by the run itself, ADR 0085)."""
    p = _get(ev, "attrs", "provenance")
    if p in tracemod().PROVENANCES:
        return p
    if _get(ev, "op", "status") == "not_recorded":
        return "not recorded"
    return "reconstructed" if ev.get("producer") == "reconstruct" else "observed"


def provenance_mix(events) -> dict:
    out = {}
    for ev in events:
        if isinstance(ev, dict):
            k = provenance_of(ev)
            out[k] = out.get(k, 0) + 1
    return dict(sorted(out.items()))


def outcome_of(m: dict) -> str:
    """run.ended's state; for a decision, its last governance event; never a guess."""
    if m["state"] != "not ended" or m["kind"] != "decision":
        return f'{m["state"]} ({m["state_status"]})' if m["state_status"] else str(m["state"])
    gov = [_get(ev, "op", "name") for ev in m["events"] if isinstance(ev, dict)
           and _get(ev, "op", "name") in tracemod().GOVERNANCE_EVENTS]
    return gov[-1].split(".", 1)[1] if gov else "no acceptance recorded"


def _decision_dir_of(path: str):
    """The decisions directory of a committed reconstruction <DIR>/adr-NNNN/trace.jsonl, else None."""
    parent = os.path.dirname(os.path.abspath(path))
    if os.path.basename(path) == "trace.jsonl" and re.fullmatch(r"adr-[0-9]{4}", os.path.basename(parent)):
        return os.path.dirname(parent)
    return None


def decisions_naming(res_by_did: dict, prs, has_page=lambda name: True) -> list:
    """The decisions whose lineage names one of these pull requests, with the roles it gives them; `href` the
    decision's page when `has_page` says it exists (or will), else None."""
    out = []
    for did, res in sorted(res_by_did.items()):
        roles = sorted({f"#{p['pr']}: {r}" for p in res["prs"] if p["pr"] in prs for r in p["roles"]})
        if roles:
            name = decision_page_name(did)
            out.append({"decision_id": did, "roles": roles, "href": name if has_page(name) else None})
    return out


def index(dirs, out=None, render=False, git=None, render_all=None) -> str:
    """The cross-run explorer (ADR 0087 D5, gap A6): one page listing every trace under the directories, with
    client-side filters; invalid traces and fragments listed apart, never hidden. `render`: each run's page and each
    decision's page are written into the output directory and linked."""
    dirs = [dirs] if isinstance(dirs, str) else list(dirs)
    render = render or bool(render_all)
    out = out or os.path.join(dirs[0], "index.html")
    base = os.path.dirname(os.path.abspath(out))
    tm = tracemod()
    runs, frags = trace_files(dirs)
    loaded = load_all(dirs)
    rows, rejected = [], []
    for label, p in runs:
        try:
            lines = tm.read_lines(p)
            m = model(lines, _rel(p))
        except Exception as e:  # noqa: BLE001 — listed as unreadable, never dropped silently
            rejected.append((label, [f"unreadable ({type(e).__name__})"]))
            continue
        if not m["valid"]:
            rejected.append((label, m["problems"]))
            continue
        s = tm.summarize(m["trace_id"], [ev for ev in m["events"] if isinstance(ev, dict)])
        rows.append({"label": label, "path": p, "m": m, "s": s})
    # the decisions among them, each followed once (trace.decision_lineage over what was read)
    decisions, dec_lines = {}, {}
    for r in rows:
        did = r["m"]["correlation"]
        if r["m"]["kind"] == "decision" and isinstance(did, str) and did not in decisions:
            try:
                decisions[did] = tm.decision_lineage(did, decisions_dir=_decision_dir_of(r["path"]), loaded=loaded,
                                                     git=git)
            except ValueError:
                continue
    for r in rows:
        r["m"]["prs"] = sorted(r["s"]["prs"])
        r["m"]["decisions"] = decisions_naming(
            decisions, r["s"]["prs"], lambda n: render or os.path.exists(os.path.join(base, n))) \
            if r["m"]["kind"] != "decision" else []
        r["m"]["decisions_read"] = len(decisions)
        r["page"] = page_name(r["label"])
    pages = {}
    for r in rows:
        pages.setdefault(r["m"]["trace_id"], []).append({"href": r["page"], "kind": r["m"]["kind"],
                                                         "label": r["label"]})
    if render:
        for r in rows:
            _write(os.path.join(base, r["page"]), page(r["m"]))
        for did, res in decisions.items():
            _write(os.path.join(base, decision_page_name(did)),
                   decision_page(res, *_decision_record(res, rows), pages=pages, index_href=os.path.basename(out)))
    _write(out, explorer_page(rows, rejected, frags, dirs, base, decisions))
    return out


def _decision_record(res: dict, rows: list) -> tuple:
    """(lines, source) of the decision trace decision_lineage chose: the file of that trace id among the rows."""
    dt = res.get("decision_trace") or {}
    for r in rows:
        if r["m"]["trace_id"] == dt.get("trace_id") and r["m"]["kind"] == "decision":
            return tracemod().read_lines(r["path"]), _rel(r["path"])
    return [], str(dt.get("source"))


def _opts(name: str, label: str, values) -> str:
    return (f'<label>{html.escape(label)} <select id="f-{name}" data-filter="{name}"><option value="">all</option>'
            + "".join(f'<option value="{html.escape(v)}">{html.escape(v)}</option>' for v in sorted(set(values)))
            + "</select></label>")


METAL_CELL = (("substrate", "substrate"), ("board", "board"), ("board_revision", "rev"), ("firmware", "firmware"),
              ("image", "image"), ("kernel", "kernel"))


def substrate_cell(m: dict) -> str:
    """The explorer's substrate column (phase 9, M5), escaped HTML: for each metal result its substrate, board and
    revision, firmware, image digest (short) and kernel commit (short), every unrecorded one drawn as a gap; for any
    other gate only the substrate it claims (host, qemu), so a QEMU pass is never shown as metal."""
    parts = []
    for b in m.get("metal") or []:
        bits = [f'{html.escape(str(b.get("gate")))} metal:']
        for k, label in METAL_CELL:
            v = b.get(k)
            bits.append(f"{label} <code>{html.escape(str(v))}{'…' if k == 'image' else ''}</code>" if v
                        else _gap(f"{label} not recorded"))
        rest = [g for g in b.get("gaps") or [] if g not in ("metal_substrate", "device", "board_revision", "firmware",
                                                              "image_digest", "kernel_commit")]
        if rest:
            bits.append(_gap("not recorded: " + ", ".join(rest)))
        parts.append(" ".join(bits))
    other = {}
    for x in m.get("substrates") or []:
        if x["substrate"] != "metal":
            other.setdefault(str(x["substrate"]), []).append(str(x["gate"]))
    parts += [f"{html.escape(sub)}: {html.escape(', '.join(gs))}" for sub, gs in sorted(other.items())]
    return "<br>".join(parts) if parts else '<span class="mute">no gate</span>'


def explorer_page(rows, rejected, frags, dirs, base, decisions) -> str:
    cells, kinds, outcomes, months = [], [], [], []
    for r in rows:
        m, s = r["m"], r["s"]
        target = os.path.join(base, r["page"])
        legacy = r["path"] + ".html"
        name = html.escape(r["label"])
        if os.path.exists(target):
            link = f'<a href="{html.escape(r["page"])}">{name}</a>'
        elif os.path.exists(legacy):
            link = f'<a href="{html.escape(os.path.relpath(legacy, base))}">{name}</a>'
        else:
            link = name
        if m["kind"] == "decision" and os.path.exists(os.path.join(base, decision_page_name(str(m["correlation"])))):
            link += f' (<a href="{html.escape(decision_page_name(str(m["correlation"])))}">decision page</a>)'
        outcome = outcome_of(m)
        month = str(m["start"] or "")[:7] or "unknown"
        commits = sorted(s["commits"])
        subject = ", ".join([f"#{n}" for n in sorted(s["prs"])] + [c[:9] for c in commits[:3]]
                            + ([f"+{len(commits) - 3} more"] if len(commits) > 3 else [])) or "none recorded"
        named = [p["pr"] for p in (decisions.get(m["correlation"]) or {}).get("prs") or []] \
            if m["kind"] == "decision" else []
        if named:
            subject = f"{len(named)} pull request(s) named (see its decision page)"
        mix = ", ".join(f"{k} {v}" for k, v in provenance_mix(m["events"]).items())
        where_ran = substrate_cell(m)
        done = "complete" if m["complete"] else "incomplete: " + "; ".join(m["incomplete"][:2])
        search = " ".join([r["label"], str(m["correlation"]), str(m["trace_id"])]
                          + [f"#{n}" for n in sorted(set(s["prs"]) | set(named))] + commits).lower()
        wf = os.path.basename(s["workflow"]) if isinstance(s["workflow"], str) else None
        wtype = str(m["type"]) + (f" ({wf})" if wf and wf != m["type"] else "")
        kinds.append(str(m["kind"]))
        outcomes.append(outcome)
        months.append(month)
        attrs = (f' data-kind="{html.escape(str(m["kind"]))}" data-outcome="{html.escape(outcome)}"'
                 f' data-month="{html.escape(month)}" data-search="{html.escape(search)}"')
        cells.append(f"<tr{attrs}>" + "".join(f"<td>{c}</td>" for c in (
            link, html.escape(str(m["kind"])), html.escape(wtype),
            html.escape(str(m["correlation"])), html.escape(subject), where_ran, html.escape(outcome),
            html.escape(str(m["start"])), html.escape(str(m["count"])), html.escape(mix), html.escape(done),
            f'<code title="{html.escape(str(m["head"]))}">{html.escape(str(m["head"])[:19])}…</code>')) + "</tr>")
    bad = "".join(f"<li><code>{html.escape(label)}</code><ul>"
                  + "".join(f"<li>{html.escape(str(x))}</li>" for x in why[:20])
                  + (f"<li>and {len(why) - 20} more</li>" if len(why) > 20 else "") + "</ul></li>"
                  for label, why in rejected)
    frag = "".join(f"<li><code>{html.escape(label)}</code></li>" for label, _ in frags)
    where = ", ".join(_rel(d) for d in dirs)
    filters = ('<div class="controls" role="group" aria-label="Filters">'
               + _opts("kind", "Kind", kinds) + _opts("outcome", "Outcome", outcomes) + _opts("month", "Month", months)
               + '<label>PR, issue or commit <input id="f-text" type="search" data-filter="text" '
               'placeholder="#2337, issue:2404, 83e158b"></label><span id="shown" aria-live="polite"></span></div>')
    body = (f"<h1>Factory runs and decisions in {html.escape(where)}</h1>"
            f"<p>{len(rows)} valid trace(s); {len(rejected)} invalid; {len(frags)} fragment(s); "
            f"{len(decisions)} decision(s) followed. Each row is one trace file; a row links to its page when one "
            "was rendered beside this index (<code>view.py index --render</code>).</p>" + filters +
            '<table id="runs"><thead><tr><th>Trace</th><th>Kind</th><th>Workflow or type</th><th>Correlation</th>'
            "<th>Subject (PRs, commits)</th><th>Substrate and hardware</th><th>Outcome</th><th>Start</th><th>Events</th>"
            "<th>Provenance</th>"
            "<th>Complete?</th><th>Head digest</th></tr></thead><tbody>" + "".join(cells) + "</tbody></table>"
            + (f'<div class="banner error" role="alert"><p>Not listed as runs: {len(rejected)} file(s) that are not '
               f"valid traces, each with its problems.</p><ul>{bad}</ul></div>" if bad else "")
            + (f'<div class="banner info"><p>Fragments, not runs of their own: a person\'s act appended to a run '
               f"(append.jsonl) or a release signature (signed.jsonl). <code>trace.py lineage</code> joins them to "
               f"their run by trace id.</p><ul>{frag}</ul></div>" if frag else ""))
    return (f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
            f'<meta http-equiv="Content-Security-Policy" content="{CSP}"><meta name="referrer" content="no-referrer">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1"><title>Factory traces</title>'
            f"<style>{CSS}</style></head><body><main>{body}</main><footer>Generated from "
            f"{html.escape(where)} by tools/factory/view.py; this page makes no network request.</footer>"
            f"<script>{INDEX_JS}</script></body></html>\n")


INDEX_JS = """
"use strict";
(function () {
  const sel = Array.from(document.querySelectorAll("[data-filter]"));
  const rows = Array.from(document.querySelectorAll("#runs tbody tr"));
  function apply() {
    const want = {}; sel.forEach((s) => { want[s.dataset.filter] = s.value.trim().toLowerCase(); });
    let n = 0;
    rows.forEach((r) => {
      const ok = (!want.kind || r.dataset.kind.toLowerCase() === want.kind) &&
        (!want.outcome || r.dataset.outcome.toLowerCase() === want.outcome) &&
        (!want.month || r.dataset.month.toLowerCase() === want.month) &&
        (!want.text || want.text.split(/\\s+/).every((w) => r.dataset.search.includes(w)));
      r.hidden = !ok; if (ok) n++; });
    document.getElementById("shown").textContent = n + " of " + rows.length + " shown";
  }
  sel.forEach((s) => s.addEventListener("input", apply)); apply();
})();
"""


# ---------------------------------------------------------------- the decision page (ADR 0088 D5)
STAGES = (("opened", ("decision.opened",)), ("alternatives", ("alternative.proposed",)),
          ("evidence", ("evidence.admitted",)), ("experiments", ("experiment.completed",)),
          ("objections", ("objection.raised",)), ("revisions", ("decision.revised",)),
          ("acceptance", ("decision.accepted", "decision.rejected")), ("supersession", ("decision.superseded",)))
NR = "not recorded"


def _gap(text: str) -> str:
    return f'<span class="gap">{html.escape(text)}</span>'


def _a(url, text=None) -> str:
    """A plain anchor to github.com (never a loaded resource), else the text."""
    u = str(url)
    if re.fullmatch(r"https://github\.com/[\w./#-]+", u):
        return f'<a href="{html.escape(u)}" rel="noreferrer noopener">{html.escape(text or u)}</a>'
    return html.escape(text or u)


def _event_lines(ev: dict, repo) -> list:
    """What the record holds for one decision event, as escaped HTML fragments; what it lacks, as gaps."""
    a = ev.get("attrs") if isinstance(ev.get("attrs"), dict) else {}
    name = _get(ev, "op", "name")
    actor = ev.get("actor") if isinstance(ev.get("actor"), dict) else {}
    out = []

    def pr_ref(v, what="pull request"):
        if isinstance(v, int) and not isinstance(v, bool) and v > 0:
            return _a(f"https://github.com/{repo}/pull/{v}", f"#{v}") if repo else f"#{v}"
        return _gap(f"{what}: {NR}")
    if name in ("decision.opened", "decision.revised"):
        out.append(f"commit <code>{html.escape(str(a.get('commit') or '')[:12]) or _gap('commit: ' + NR)}</code>, "
                   f"{pr_ref(a.get('pr'))}"
                   + (f", status line <q>{html.escape(str(a.get('status_line')))}</q>" if "status_line" in a else ""))
        out.append(f"why: {html.escape(str(a.get('why') or ''))}" if a.get("why") else _gap(f"why: {NR}"))
        out.append(f"by {html.escape(str(actor.get('kind')))}:{html.escape(str(actor.get('id')))} "
                   + ("(as the decision record declares)" if a.get("provenance") == "observed" and a.get("record")
                      else "(the commit's author identity, not necessarily who wrote the words)"))
    elif name in tracemod().GOVERNANCE_EVENTS:
        act = a.get("by_act") if isinstance(a.get("by_act"), dict) else {}
        out.append(f"by {html.escape(str(actor.get('kind')))}:{html.escape(str(actor.get('id')))}"
                   if actor.get("kind") == "person" else _gap(f"who: {NR}"))
        if act:
            out.append(f"by act: {html.escape(str(act.get('kind')))} of {pr_ref(act.get('pr'))} by "
                       f"{html.escape(str(act.get('by')))}"
                       + (f", commit <code>{html.escape(str(act.get('commit'))[:12])}</code>" if act.get("commit")
                          else "")
                       + (f" (GitHub merge commit <code>{html.escape(str(act['github_merge_commit'])[:12])}</code>)"
                          if act.get("github_merge_commit") and act.get("github_merge_commit") != act.get("commit")
                          else ""))
        else:
            out.append(_gap(f"the person's act (by_act): {NR}"))
        if a.get("superseded_by"):
            out.append(f"superseded by {html.escape(str(a['superseded_by']))}")
        if isinstance(a.get("by_act_candidates"), list) and a["by_act_candidates"]:
            out.append(f"{len(a['by_act_candidates'])} approving review(s) kept as candidates")
    elif name == "evidence.admitted":
        if a.get("kind") == "relationship":
            out.append(f"{html.escape(str(a.get('label')))} ({html.escape(str(a.get('ref')))}, {pr_ref(a.get('pr'))})")
        else:
            out.append(f"{html.escape(str(a.get('kind')))} <code>{html.escape(str(a.get('ref')))}</code>"
                       + (f" ({html.escape(str(a.get('label')))})" if a.get("label") and a.get("label") != a.get("ref")
                          else ""))
        if a.get("added_by"):
            out.append(f"cited in the ADR text by {html.escape(str(a.get('added_by')))}")
    elif name == "trace.incomplete":
        out += [_gap(str(x)) for x in (a.get("reasons") or [])] or [_gap("incomplete; no reason recorded")]
    else:
        for k in ("alternative", "summary", "objects_to", "label", "why", "text", "digest", "what", "result", "ref"):
            if a.get(k):
                out.append(f"{html.escape(k)}: {html.escape(str(a[k]))}")
        if a.get("recommended") is True:
            out.append("recommended by its author: a recommendation, not an acceptance")
        if name in ("alternative.proposed", "objection.raised", "experiment.completed"):
            out.append(f"by {html.escape(str(actor.get('kind')))}:{html.escape(str(actor.get('id')))}")
        if "pr" in a:
            out.append(pr_ref(a.get("pr")))
    src = a.get("source")
    if src:
        out.append(f"source: <code>{html.escape(str(src))}</code>")
    elif a.get("record"):      # observed: written from the decision record of the ADR's pull request (D3.2)
        out.append(f"record: <code>{html.escape(str(a['record']))}</code> "
                   f"<code>{html.escape(str(a.get('record_digest') or '')[:19])}</code>")
    else:
        out.append(_gap(f"source: {NR}"))
    ev_urls = [u for u in (ev.get("evidence") or []) if isinstance(u, str)]
    if ev_urls:
        short = (lambda u: u[len(f"https://github.com/{repo}/"):] if repo and u.startswith(f"https://github.com/{repo}/")
                 else u)
        out.append("evidence: " + ", ".join(_a(u, short(u)) for u in ev_urls[:6]) + (f" (+{len(ev_urls) - 6})" if len(ev_urls) > 6
                                                                            else ""))
    return out


def decision_page(res: dict, lines: list, source: str, pages=None, index_href=None) -> str:
    """One decision as a page: its events in order, each drawn by provenance; its gaps as gaps; then the pull
    requests its lineage names, each linked to its run page in the explorer when one exists. Server-rendered and
    escaped; a short inline script only steps through the timeline."""
    tm = tracemod()
    pages = pages or {}
    did = res["decision_id"]
    parsed, _ = tm.parse_lines(lines)
    evs = [ev for _, _, ev in parsed if isinstance(ev, dict)]
    problems = [p for p in (tm.validate(lines) if lines else ["no decision trace"]) if not p.startswith("incomplete:")]
    order = sorted(range(len(evs)), key=lambda i: (str(_get(evs[i], "time", "occurred_at")), i))
    repo = next((GH_REPO_RX.match(u).group(1) for ev in evs for u in (ev.get("evidence") or [])
                 if isinstance(u, str) and GH_REPO_RX.match(u)), None)
    mix = provenance_mix(evs)
    names = [_get(ev, "op", "name") for ev in evs]
    gaps = [str(r) for ev in evs if _get(ev, "op", "name") == "trace.incomplete"
            for r in (_get(ev, "attrs", "reasons") or [])]
    banners = []
    if res.get("decision_trace") is None:
        banners.append(("error", "No decision trace of this decision was found.", res.get("notes") or []))
    if problems and lines:
        banners.append(("error", f"This decision trace does not validate ({len(problems)} problem(s)). It is shown "
                                 "as read, not repaired.", problems[:20]))
    if evs and set(mix) == {"reconstructed"}:
        banners.append(("warn", "Reconstructed: every event below was written after the fact from git and GitHub "
                                "records, not observed as it happened (ADR 0088 D4).", []))
    if mix.get("inferred"):
        banners.append(("warn", f"{mix['inferred']} event(s) are inferred from prose, drawn dotted and labelled "
                                "inferred.", []))
    if gaps:
        banners.append(("warn", "The reconstruction recorded gaps (trace.incomplete): shown as gaps, not filled.",
                        gaps))
    # the stages: what the record holds, and "not recorded" where it holds nothing
    stage_rows = []
    for stage, ops in STAGES:
        n = sum(names.count(o) for o in ops)
        if stage == "acceptance" and n == 0:
            cell = _gap("who accepted: not recorded") + (f" ({html.escape('; '.join(gaps[:3]))})" if gaps else "")
        elif n == 0:
            cell = _gap(f"none recorded")
        else:
            cell = html.escape(str(n))
        stage_rows.append(f"<tr><td>{html.escape(stage)}</td><td>{cell}</td></tr>")
    items = []
    for k, i in enumerate(order):
        ev = evs[i]
        prov = provenance_of(ev)
        name = str(_get(ev, "op", "name"))
        cls = "prov-" + re.sub(r"[^a-z]", "-", prov)
        stated = _get(ev, "attrs", "provenance")
        plabel = prov if stated or prov in ("observed", "not recorded") else f"{prov} (no provenance stated)"
        items.append(f'<li class="dev {cls}" data-step="{k}"><div class="dhead"><span class="plabel">'
                     f'{html.escape(plabel)}</span> <b>{html.escape(name)}</b> <span class="mute">'
                     f'{html.escape(str(_get(ev, "time", "occurred_at")))}</span></div><ul>'
                     + "".join(f"<li>{x}</li>" for x in _event_lines(ev, repo)) + "</ul></li>")
    # the pull requests its lineage names
    link_cls = {tm.OBSERVED: "lab-observed", tm.RECONSTRUCTED: "lab-reconstructed", tm.REFERENCED: "lab-referenced",
                tm.MISSING: "lab-missing"}
    pr_rows = []
    for p in res.get("prs") or []:
        labs = "".join(f'<span class="lab {link_cls.get(p["links"][k], "lab-missing")}" title="'
                       f'{html.escape(str(p["details"].get(k)))}">{html.escape(tm.LINK_TITLE[k])}: '
                       f'{html.escape(p["links"][k])}</span> ' for k in tm.LINKS)
        runs = [pg for t in p["traces"] for pg in pages.get(t, [])]
        run_links = ", ".join(f'<a href="{html.escape(pg["href"])}">{html.escape(pg["kind"] or "run")} page</a>'
                              for pg in runs if PAGE_RX.match(pg["href"])) or _gap("no run page in this explorer")
        prn = _a(f"https://github.com/{repo}/pull/{p['pr']}", f"#{p['pr']}") if repo else f"#{p['pr']}"
        pr_rows.append(f"<tr><td>{prn}</td><td>{html.escape(', '.join(p['roles']))}</td><td>{labs}</td>"
                       f"<td>{run_links}</td></tr>")
    t = res.get("totals") or {}
    totals = (f"Over {t.get('prs', 0)} pull request(s): named by a trace {t.get('named_by_a_trace', 0)}; CI (host) "
              f"observed {t.get('ci_host_observed', 0)}; QEMU observed {t.get('ci_qemu_observed', 0)}; merge observed "
              f"{t.get('merge_observed', 0)}, reconstructed {t.get('merge_reconstructed', 0)}; metal "
              f"{t.get('metal_observed', 0)}; release artifacts {t.get('release_artifacts_observed', 0)}, signed "
              f"{t.get('release_signature_observed', 0)}.")
    dt = res.get("decision_trace") or {}
    facts = [("Decision", did), ("Trace id", dt.get("trace_id")), ("Source", dt.get("source")),
             ("Head digest", tm.head_digest(lines) if lines else None), ("Events", len(evs)),
             ("Provenance", ", ".join(f"{k} {v}" for k, v in mix.items()) or "none"),
             ("Validation", "valid" if not problems else f"{len(problems)} problem(s)"),
             ("Other decision traces of it", max(len(res.get("candidates") or []) - 1, 0)),
             ("Traces read", res.get("traces_read"))]
    body = (f"<h1>Decision {html.escape(did)}</h1>"
            + (f'<p><a href="{html.escape(index_href)}">Back to the explorer</a></p>'
               if index_href and PAGE_RX.match(index_href) else "")
            + "".join(f'<div class="banner {lv}"><p>{html.escape(tx)}</p>'
                      + (("<ul>" + "".join(f"<li>{html.escape(str(x))}</li>" for x in it) + "</ul>") if it else "")
                      + "</div>" for lv, tx, it in banners)
            + '<div class="facts">' + "".join(f"<div><span>{html.escape(k)}: </span><code>"
                                              f"{html.escape(str(v if v is not None else 'none'))}</code></div>"
                                              for k, v in facts) + "</div>"
            + '<h2>What the record holds, by stage</h2><table class="stages">' + "".join(stage_rows) + "</table>"
            + '<h2>Timeline</h2><p class="legend"><span class="lgd prov-observed"><span class="plabel">observed'
              '</span></span> <span class="lgd prov-reconstructed"><span class="plabel">reconstructed</span></span> '
              '<span class="lgd prov-inferred"><span class="plabel">inferred</span></span> '
              f'{_gap("not recorded")}</p>'
            + '<div class="controls" role="group" aria-label="Replay"><button id="dstep" type="button">Step</button>'
              '<button id="dback" type="button">Step back</button><button id="dplay" type="button">Play</button>'
              '<button id="dall" type="button">Show all</button><span id="dpos" aria-live="polite"></span></div>'
            + '<ol class="dtimeline" id="timeline">' + "".join(items) + "</ol>"
            + f"<h2>Pull requests it names ({len(res.get('prs') or [])} followed"
              f"{', ' + str(len(res.get('not_followed') or [])) + ' not followed' if res.get('not_followed') else ''})"
              "</h2><p>Each change's lineage (trace.py lineage): every link observed, reconstructed, referenced or "
              "missing, never inferred. Hover a label for its detail.</p>"
            + '<table><thead><tr><th>PR</th><th>Roles in the decision</th><th>Lineage</th><th>Run page</th></tr>'
              "</thead><tbody>" + "".join(pr_rows) + "</tbody></table>"
            + f"<p>{html.escape(totals)}</p>"
            + ("<h2>Notes</h2><ul>" + "".join(f"<li>{html.escape(str(n))}</li>" for n in res.get("notes") or [])
               + "</ul>" if res.get("notes") else ""))
    data = {"decision_id": did, "lineage": res, "events": evs}
    return (f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
            f'<meta http-equiv="Content-Security-Policy" content="{CSP}"><meta name="referrer" content="no-referrer">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1">'
            f"<title>Decision {html.escape(did)}</title><style>{CSS}{DECISION_CSS}</style></head><body><main>{body}"
            f"</main><footer>Generated from {html.escape(source)} by tools/factory/view.py; this page makes no network "
            f'request.</footer><script type="application/json" id="decision-data">{embed(data)}</script>'
            f"<script>{DECISION_JS}</script></body></html>\n")


DECISION_CSS = """
.dtimeline{list-style:none;padding:0;margin:0}.dtimeline>li{margin:6px 0;padding:6px 10px;background:var(--panel);
border:1px solid var(--line);border-left-width:6px}.dtimeline>li[hidden]{display:none}.dtimeline ul{margin:2px 0 0 18px;padding:0}
.prov-observed{border-left-style:solid!important;border-left-color:var(--ok)!important}
.prov-reconstructed{border-left-style:dashed!important;border-left-color:var(--blocked)!important}
.prov-inferred{border-left-style:dotted!important;border-left-color:var(--unknown)!important;font-style:italic}
.prov-not-recorded{border-left-style:double!important;border-left-color:var(--nr)!important}
.plabel{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.04em;border:1px solid currentColor;
border-radius:3px;padding:0 4px}.lgd{border-left:6px solid;padding-left:4px;margin-right:10px}
.gap{border:1px dashed var(--nr);color:var(--mute);padding:0 4px;border-radius:3px}.gap::before{content:"\\2205  "}
.mute{color:var(--mute)}.lab{display:inline-block;font-size:12px;border-radius:3px;padding:0 4px;margin:1px 0;
border:1px solid var(--line)}.lab-observed{border-style:solid;border-color:var(--ok)}.lab-reconstructed{border-style:dashed;
border-color:var(--blocked)}.lab-referenced{border-style:dotted}.lab-missing{border-style:dashed;color:var(--mute)}
.stages{width:auto}
"""

DECISION_JS = """
"use strict";
(function () {
  const items = Array.from(document.querySelectorAll("#timeline > li"));
  const reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  let cur = -1, timer = null;
  const $ = (id) => document.getElementById(id);
  function show(k) { cur = k; items.forEach((li, i) => { li.hidden = k >= 0 && i > k; });
    $("dpos").textContent = k >= 0 ? "event " + (k + 1) + " of " + items.length : ""; }
  function step(d) { show(Math.max(0, Math.min(items.length - 1, cur + d))); if (cur >= items.length - 1) pause(); }
  function pause() { if (timer) clearInterval(timer); timer = null; $("dplay").textContent = "Play"; }
  function play() { if (reduced || !items.length) return; if (cur >= items.length - 1) show(-1);
    $("dplay").textContent = "Pause"; timer = setInterval(() => step(1), 700); }
  if (reduced) { $("dplay").disabled = true; $("dplay").title = "reduced motion: use Step"; }
  $("dstep").onclick = () => { pause(); step(1); }; $("dback").onclick = () => { pause(); step(-1); };
  $("dall").onclick = () => { pause(); show(-1); }; $("dplay").onclick = () => (timer === null ? play() : pause());
})();
"""


def decision(did, out, archive_dir=None, traces_dir=None, decisions_dir=None, git=None) -> str:
    """`view.py decision`: the decision page alone, its run links to the pages found beside OUT (the explorer's
    output directory, when `view.py index --render` wrote it there)."""
    tm = tracemod()
    did = tm.decision_arg(did)
    dirs = [d for d in (archive_dir, traces_dir, decisions_dir) if d and os.path.isdir(d)]
    loaded = load_all([d for d in (archive_dir, traces_dir) if d and os.path.isdir(d)])
    res = tm.decision_lineage(did, decisions_dir=decisions_dir, loaded=loaded, git=git)
    lines, source = [], str((res.get("decision_trace") or {}).get("source"))
    tid = (res.get("decision_trace") or {}).get("trace_id")
    for label, p in trace_files(dirs)[0]:
        try:
            ls = tm.read_lines(p)
            first = json.loads(ls[0]) if ls else {}
        except Exception:  # noqa: BLE001
            continue
        if _get(first, "trace", "trace_id") == tid and _get(first, "run", "kind") == "decision":
            lines, source = ls, _rel(p)
            break
    base = os.path.dirname(os.path.abspath(out))
    pages = pages_in(base)
    idx = "index.html" if os.path.exists(os.path.join(base, "index.html")) else None
    _write(out, decision_page(res, lines, source, pages=pages, index_href=idx))
    return out


TRACE_META_RX = re.compile(r'<meta name="factory-trace-id" content="(trc_[0-9a-f]{32})" data-kind="([a-z]*)">')


def pages_in(directory: str) -> dict:
    """{trace id: [page]} of the run pages already rendered into a directory (their factory-trace-id meta)."""
    out = {}
    for fn in sorted(os.listdir(directory)) if os.path.isdir(directory) else []:
        if not PAGE_RX.match(fn):
            continue
        try:
            with open(os.path.join(directory, fn), encoding="utf-8", errors="replace") as f:
                head = f.read(4096)
        except OSError:
            continue
        m = TRACE_META_RX.search(head)
        if m:
            out.setdefault(m.group(1), []).append({"href": fn, "kind": m.group(2), "label": fn})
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
# BEGIN GENERATED:colours (from tokens.json by tools/brand/build.py; gate g0 refuses a stale copy)
COLOURS = {
    "light": {
        "bg": "#F3F3F3", "panel": "#FFFFFF", "line": "#CAD2D8", "fg": "#1B2B36", "mute": "#5B6267", "ok": "#04624E",
        "failed": "#D33F49", "blocked": "#787F85", "started": "#1B2B36", "skipped": "#5B6267", "unknown": "#5B6267",
        "nr": "#787F85", "hi": "#DDE5EB", "focus": "#1B2B36", "attention": "#EEB868", "on-attention": "#1B2B36"},
    "dark": {
        "bg": "#202020", "panel": "#2C2C2C", "line": "#444A4F", "fg": "#F3F3F3", "mute": "#9EA6AB", "ok": "#7EBC89",
        "failed": "#D33F49", "blocked": "#EEB868", "started": "#F3F3F3", "skipped": "#CAD2D8", "unknown": "#CAD2D8",
        "nr": "#787F85", "hi": "#2C2C2C", "focus": "#EEB868", "attention": "#EEB868", "on-attention": "#1B2B36"},
}
# END GENERATED:colours
LIGHT, DARK = ("; ".join(f"--{k}: {v}" for k, v in COLOURS[theme].items()) for theme in ("light", "dark"))
CSS = f"""
:root{{{LIGHT}}}
@media (prefers-color-scheme:dark){{:root{{{DARK}}}}}
""" + """.gap{border:1px dashed var(--nr);color:var(--mute);padding:0 4px;border-radius:3px}.gap::before{content:"\\2205  "}
.mute{color:var(--mute)}
:root{color-scheme:light dark}a{color:inherit}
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
.mark.s-blocked{background:var(--attention);color:var(--on-attention);border-color:var(--blocked)}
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
<h1 id="title"></h1><div id="banners"></div><div class="facts" id="facts"></div><p id="decisions"></p>
<div id="where"></div>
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
  const dn = $("decisions"); dn.append(el("span", "Decisions naming this change: "));
  if (M.decisions === null) dn.append(el("span", "not looked up (rendered without decision traces: view.py index over the decisions, or render --decisions)", "mute"));
  else if (!M.decisions.length) dn.append(el("span", "none of the " + M.decisions_read + " decision(s) read names " +
    (M.prs.length ? M.prs.map((n) => "#" + n).join(", ") : "a pull request of this run"), "mute"));
  else M.decisions.forEach((d, k) => { if (k) dn.append(el("span", "; "));
    if (typeof d.href === "string" && /^[A-Za-z0-9._-]+\\.html$/.test(d.href)) { const a = el("a", d.decision_id); a.href = d.href; dn.append(a); }
    else dn.append(el("span", d.decision_id + " (no page beside this one)"));
    dn.append(el("span", " (" + d.roles.join("; ") + ")")); });
}

function gapEl(text) { return el("span", text, "gap"); }
function where() {
  // phase 9 (M5): each metal result's substrate and hardware, unrecorded fields drawn as gaps; any other gate only
  // its substrate claim, so a QEMU pass is never shown as metal
  const box = $("where"); if (!M.metal.length && !M.substrates.length) return;
  box.append(el("h2", "Substrate and hardware"));
  const F = [["substrate", "Substrate"], ["board", "Board"], ["board_revision", "Revision"], ["firmware", "Firmware"],
    ["image", "Image digest"], ["kernel", "Kernel commit"], ["fixture", "Fixture"], ["operator", "Operator"],
    ["started_at", "Started"], ["ended_at", "Ended"], ["raw_evidence", "Raw evidence"],
    ["hardware_id", "Hardware id (salted hash)"]];
  for (const b of M.metal) { const t = el("table"); t.className = "metal";
    kv(t, "Gate", b.gate + " (" + (LABEL[b.status] || b.status) + "), substrate metal");
    for (const [k, label] of F) { const v = b[k];
      kv(t, label, v ? el("code", k === "image" ? v + "\\u2026" : v) : gapEl("not recorded")); }
    kv(t, "Not recorded", b.gaps.length ? b.gaps.join(", ") : "none"); box.append(t); }
  const other = M.substrates.filter((x) => x.substrate !== "metal");
  if (other.length) box.append(el("p", "Other gates (not metal): " +
    other.map((x) => x.gate + " on " + x.substrate).join(", ")));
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
header(); where(); lanes(); lists(); controls();
</script></body></html>
"""


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="view.py", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("render")
    r.add_argument("trace")
    r.add_argument("-o", "--out")
    r.add_argument("--title")
    r.add_argument("--decisions", help="decision traces (<adr-NNNN>/trace.jsonl): list the decisions naming this run's "
                                       "pull requests")
    r.add_argument("--archive", help="archived traces, for the decisions' lineage")
    r.add_argument("--traces", help="committed traces, for the decisions' lineage")
    i = sub.add_parser("index", help="the cross-run explorer over one or more directories")
    i.add_argument("dir", nargs="+")
    i.add_argument("-o", "--out")
    i.add_argument("--render", "--render-all", dest="render", action="store_true",
                   help="render every run's page and every decision's page into the output directory")
    i.add_argument("--no-git", action="store_true", help="no squash-merge join through git in the decisions' lineage")
    dp = sub.add_parser("decision", help="one decision's page (ADR 0088 D5)")
    dp.add_argument("--decision", required=True, help="adr:NNNN")
    dp.add_argument("-o", "--out", required=True)
    dp.add_argument("--archive", default=None, help="archived traces (default: docs/factory/traces/archive)")
    dp.add_argument("--traces", default=None, help="committed traces (default: docs/factory/traces)")
    dp.add_argument("--decisions", default=None, help="committed decision traces (default: docs/factory/decisions)")
    dp.add_argument("--no-git", action="store_true", help="no squash-merge join through git")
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
        print(render(a.trace, a.out, a.title, a.decisions, a.archive, a.traces))
    elif a.cmd == "index":
        missing = [d for d in a.dir if not os.path.isdir(d)]
        if missing:
            print(f"view.py: no such directory: {missing[0]}", file=sys.stderr)
            return 2
        out = a.out
        if out and (os.path.isdir(out) or out.endswith(os.sep)):
            out = os.path.join(out, "index.html")
        print(index(a.dir, out, a.render, git=None if a.no_git else tracemod()._git_default))
    elif a.cmd == "decision":
        tm = tracemod()
        try:
            did = tm.decision_arg(a.decision)
        except ValueError as e:
            print(f"view.py: {e}", file=sys.stderr)
            return 2
        print(decision(did, a.out, a.archive or tm.ARCHIVE_DIR, a.traces or tm.TRACES_DIR,
                       a.decisions or tm.DECISIONS_DIR, git=None if a.no_git else tm._git_default))
    else:
        if a.interval < 5:
            print("view.py: --interval must be at least 5 seconds", file=sys.stderr)
            return 2
        print(watch(a.run_id, a.repo, a.kind, a.out or f"run-{a.run_id}.html", a.interval))
    return 0


if __name__ == "__main__":
    sys.exit(main())
