#!/usr/bin/env python3
"""heqk production-readiness score: the README slider, from the release gate (items.txt + check.py).

  tools/release-gate/score.py [--validate-log F] [--e2e-log F] [--gate-results F]... [--log NAME=F]... [--write]
                              [--date YYYY-MM-DD] [--status-svg F --commit SHA]

Weights, areas, labels and partial-credit rules: score.toml (next to this file). Gate items are judged by check.py's
own `check()`, unchanged; items.txt is never edited here.

Without --write: prints the score and every item. With --write: rewrites the README block between the readiness
markers, docs/assets/readiness-slider.svg and docs/design/readiness.json, but ONLY when the score or an item's credit
changed since readiness.json (an unchanged night leaves every file untouched, so the nightly opens no pull request).
--write refuses (exit 3) when any evidence is UNVERIFIED (a log was not given) or a named CI gate is absent: a
missing log must never publish a lower score.

--status-svg writes the one-line "last checked" image on EVERY verified run, changed or not. The nightly pushes it to the
side branch `readiness-status`, which the README shows: the date moves each night without a pull request.
"""
import argparse
import datetime
import glob
import importlib.util
import json
import os
import re
import sys
import tomllib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
README = "README.md"
SVG = "docs/assets/readiness-slider.svg"
STATE = "docs/design/readiness.json"
STATUS_URL = "https://raw.githubusercontent.com/hookprobe/hookprobe/readiness-status/status.svg"
AUDIT = "docs/design/heqk-readiness-2026-12-16.md"
BEGIN = "<!-- readiness:begin"
END = "<!-- readiness:end -->"
BANDS = ["Bring-Up", "Datapath", "Security / IPS", "Hardening", "Production"]
BAND_SUB = ["boot · caps · EL0", "NAT · IDS · Wi-Fi · OTA", "signed trust · EL0 parsers",
            "key custody · OTP · fuses", "final soak · certification"]


def _load_check():
    spec = importlib.util.spec_from_file_location("release_gate_check", os.path.join(HERE, "check.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


CHECK = _load_check()


def gate_items(path=os.path.join(HERE, "items.txt")):
    """items.txt -> {id: [evidence terms]} in file order."""
    out = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = [p.strip() for p in line.split("|")]
            if len(parts) != 4:
                raise ValueError(f"malformed gate line: {line}")
            out[parts[0]] = [e.strip() for e in parts[3].split(",") if e.strip()]
    return out


class Inputs:
    def __init__(self, vlog=None, elog=None, gates=None, logs=None, root=ROOT):
        self.vlog, self.elog = vlog, elog
        self.gates = gates if gates is not None else {}   # gate -> status, or None when no results were given
        self.gates_given = gates is not None
        self.logs = logs or {}
        self.root = root


def term(ev, inp, gate):
    """-> (ok, state, detail) for one evidence term; check.py's kinds go to check.py."""
    kind, _, arg = ev.partition(":")
    if kind == "ci":
        if not inp.gates_given:
            return False, "UNVERIFIED", f"ci:{arg}: no --gate-results given"
        st = inp.gates.get(arg)
        if st is None:
            return False, "UNVERIFIED", f"ci:{arg}: gate absent from the results"
        return st == "pass", "PASS" if st == "pass" else "MISSING", f"ci:{arg} {st}"
    if kind == "log":
        name, _, rx = arg.partition(":")
        text = inp.logs.get(name)
        if text is None:
            return False, "UNVERIFIED", f"log {name}: not given"
        ok = re.search(rx, text, re.M) is not None
        return ok, "PASS" if ok else "MISSING", f"log {name} ~ /{rx}/"
    if kind == "anyfile":
        pat, _, rx = arg.partition(":")
        for p in sorted(glob.glob(os.path.join(inp.root, pat))):
            text = CHECK.read(p)
            if text is not None and re.search(rx, text):
                return True, "PASS", os.path.relpath(p, inp.root)
        return False, "MISSING", f"no {pat} ~ /{rx}/"
    if kind == "nonsignoff":
        evs = [e for e in gate.get(arg, []) if not e.startswith("signoff:")]
        if not evs:
            return False, "MISSING", f"nonsignoff:{arg}: no other evidence"
        res = [term(e, inp, gate) for e in evs]
        bad = [r for r in res if not r[0]]
        return (not bad), "PASS" if not bad else bad[0][1], f"nonsignoff:{arg}"
    return CHECK.check(ev, inp.vlog, inp.elog)


def judge(evs, inp, gate):
    res = [term(e, inp, gate) for e in evs]
    ok = bool(res) and all(r[0] for r in res)
    state = "PASS" if ok else next((r[1] for r in res if not r[0]), "MISSING")
    return ok, state, res


def evaluate(cfg, inp, gate):
    """-> dict with per-item credit/state, per-area score, total and the UNVERIFIED terms."""
    items, areas, unverified, total = {}, [], [], 0.0
    for a in cfg["area"]:
        got = 0.0
        for iid in a["items"]:
            spec = cfg.get("item", {}).get(iid, {})
            evs = gate[iid] if iid in gate else spec.get("evidence")
            if not evs:
                raise ValueError(f"{iid}: not in items.txt and no evidence in score.toml")
            ok, state, res = judge(evs, inp, gate)
            credit, note = (1.0, "") if ok else (0.0, "")
            part = spec.get("partial")
            if not ok and part:
                pok, _, pres = judge(part["evidence"], inp, gate)
                res = res + pres
                if pok:
                    credit, note = float(part["credit"]), part.get("note", "")
            unverified += [f"{iid}: {r[2]}" for r in res if r[1] == "UNVERIFIED"]
            items[iid] = {"credit": credit, "state": state, "note": note,
                          "label": (ok and spec.get("done_label")) or spec.get("label", iid), "area": a["key"]}
            got += credit
        pct = 100.0 * got / len(a["items"])
        areas.append({"key": a["key"], "name": a["name"], "weight": a["weight"], "credit": got,
                      "n": len(a["items"]), "score": round(pct)})
        total += a["weight"] * pct / 100.0
    wsum = sum(a["weight"] for a in cfg["area"])
    if wsum != 100:
        raise ValueError(f"area weights sum to {wsum}, not 100")
    return {"score": round(total), "exact": round(total, 2), "areas": areas, "items": items,
            "unverified": sorted(set(unverified))}


# ---- rendering -------------------------------------------------------------------------------------------------

def unicode_bar(pct, cells=20):
    eighths = " ▏▎▍▌▋▊▉"
    x = pct * cells / 100.0
    full = int(x)
    frac = round((x - full) * 8)
    if frac == 8:
        full, frac = full + 1, 0
    bar = "█" * full + (eighths[frac] if frac and full < cells else "")
    return bar + "░" * (cells - len(bar))


def band_labels(pct):
    out = []
    for i, name in enumerate(BANDS):
        lo, hi = 20 * i, 20 * (i + 1)
        out.append(("✓ " if pct >= hi else "▶ " if lo <= pct < hi else "") + name)
    return out


def render_svg(pct, changed, n_gate):
    x = 40 + pct * 8
    labels = band_labels(pct)
    texts = "\n".join(f'  <text class="txt" x="{120 + 160 * i}" y="90" text-anchor="middle">{t}</text>'
                      for i, t in enumerate(labels))
    subs = "\n".join(f'  <text class="sub" x="{120 + 160 * i}" y="108" text-anchor="middle">{t}</text>'
                     for i, t in enumerate(BAND_SUB))
    ticks = "\n".join(f'  <line class="tick" x1="{40 + 160 * i}" y1="46" x2="{40 + 160 * i}" y2="68"/>'
                      for i in range(1, 5))
    desc = ", ".join(labels).replace("✓ ", "").replace("▶ ", "current: ")
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="880" height="132" viewBox="0 0 880 132" role="img" aria-labelledby="t d">
  <!-- generated by tools/release-gate/score.py; do not edit by hand -->
  <title id="t">HookProbe OS production readiness: {pct} %</title>
  <desc id="d">Progress bar at {pct} percent. Milestones: {desc}. Source: tools/release-gate/score.toml</desc>
  <style>
    .txt  {{ font: 600 14px -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif; fill: #1f2328; }}
    .sub  {{ font: 400 12px -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif; fill: #59636e; }}
    .pct  {{ font: 700 20px -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif; fill: #1a7f37; }}
    .track {{ fill: #d1d9e0; }}
    .fill  {{ fill: #1f883d; }}
    .tick  {{ stroke: #ffffff; stroke-width: 3; }}
    .mark  {{ fill: #1f2328; }}
    @media (prefers-color-scheme: dark) {{
      .txt  {{ fill: #f0f6fc; }}
      .sub  {{ fill: #9198a1; }}
      .pct  {{ fill: #3fb950; }}
      .track {{ fill: #3d444d; }}
      .fill  {{ fill: #2ea043; }}
      .tick  {{ stroke: #0d1117; }}
      .mark  {{ fill: #f0f6fc; }}
    }}
  </style>

  <text class="pct" x="{x}" y="26" text-anchor="middle">{pct} %</text>
  <path class="mark" d="M{x - 7} 34 L{x + 7} 34 L{x} 43 Z"/>

  <rect class="track" x="40" y="48" width="800" height="18" rx="9"/>
  <rect class="fill"  x="40" y="48" width="{pct * 8}" height="18" rx="9"/>

{ticks}

{texts}

{subs}

  <text class="sub" x="440" y="127" text-anchor="middle">Weighted score of the {n_gate}-item release gate (tools/release-gate) · score last changed {changed}</text>
</svg>
"""


def render_status(pct, date, commit):
    text = f"Last checked {date} at commit {commit}: {pct} %"
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="440" height="22" viewBox="0 0 440 22" role="img" aria-label="{text}">
  <!-- generated nightly by tools/release-gate/score.py; do not edit by hand -->
  <style>
    text {{ font: 400 13px -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif; fill: #59636e; }}
    @media (prefers-color-scheme: dark) {{ text {{ fill: #9198a1; }} }}
  </style>
  <text x="220" y="15" text-anchor="middle">{text}</text>
</svg>
"""


def render_block(res, changed, n_gate):
    pct = res["score"]
    alt = " → ".join(band_labels(pct))
    lines = [
        f"{BEGIN} (generated nightly by tools/release-gate/score.py; edit score.toml, not this block) -->",
        '<p align="center">',
        f'  <img src="{SVG}" alt="Production readiness {pct} %: {alt}" width="880"/>',
        "</p>",
        "",
        f'<p align="center"><img src="{STATUS_URL}" alt="Date, commit and score of the last nightly check" width="440"/></p>',
        "",
        f'<p align="center"><code>{unicode_bar(pct)} {pct} %</code> · score last changed {changed} · recomputed every night '
        f"from the {n_gate}-item release gate",
        f'(<a href="tools/release-gate/score.toml"><code>tools/release-gate</code></a>) ·',
        f'<a href="{AUDIT}">how the number is made</a></p>',
        "",
        "| Area (weight) | Score | Verified or accepted | Left before production |",
        "|---|---|---|---|",
    ]
    for a in res["areas"]:
        its = [v for v in res["items"].values() if v["area"] == a["key"]]
        done = ", ".join(v["label"] for v in its if v["credit"] >= 1.0) or "—"
        left = ", ".join(v["label"] + (f" (½: {v['note']})" if 0 < v["credit"] < 1 else "")
                         for v in its if v["credit"] < 1.0) or "—"
        lines.append(f"| {a['name']} ({a['weight']} %) | {a['score']} % | {done} | {left} |")
    lines += [
        "",
        "Gate-by-gate status: [`heqk-gate-status.md`](docs/design/heqk-gate-status.md) ·",
        "gap register: [`heqk-parity-gaps.md`](docs/design/heqk-parity-gaps.md).",
        END,
    ]
    return "\n".join(lines)


def replace_block(text, block):
    b, e = text.find(BEGIN), text.find(END)
    if b < 0 or e < 0 or e < b:
        raise ValueError("README has no readiness markers")
    return text[:b] + block + text[e + len(END):]


def fingerprint(res):
    """What decides whether anything changed: the score, the area scores and every item's credit."""
    return {"score": res["score"], "areas": {a["key"]: a["score"] for a in res["areas"]},
            "items": {k: v["credit"] for k, v in res["items"].items()}}


def write(res, root, date, n_gate):
    spath = os.path.join(root, STATE)
    old = None
    try:
        with open(spath, encoding="utf-8") as f:
            old = json.load(f)
    except (OSError, ValueError):
        pass
    fp = fingerprint(res)
    if old and old.get("fingerprint") == fp:
        return False
    with open(os.path.join(root, README), encoding="utf-8") as f:
        readme = f.read()
    readme = replace_block(readme, render_block(res, date, n_gate))
    with open(os.path.join(root, README), "w", encoding="utf-8") as f:
        f.write(readme)
    with open(os.path.join(root, SVG), "w", encoding="utf-8") as f:
        f.write(render_svg(res["score"], date, n_gate))
    state = {"schema": 1, "changed": date, "exact": res["exact"], "fingerprint": fp,
             "states": {k: v["state"] for k, v in res["items"].items()}}
    with open(spath, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=1, sort_keys=True)
        f.write("\n")
    return True


def load_gate_results(paths):
    if not paths:
        return None
    out = {}
    for p in paths:
        with open(p, encoding="utf-8") as f:
            d = json.load(f)
        for g in d.get("gates", []):
            out[g["gate"]] = g.get("status")
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--validate-log")
    ap.add_argument("--e2e-log")
    ap.add_argument("--gate-results", action="append")
    ap.add_argument("--log", action="append", default=[], help="NAME=FILE")
    ap.add_argument("--config", default=os.path.join(HERE, "score.toml"))
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--date", default=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d"))
    ap.add_argument("--status-svg")
    ap.add_argument("--commit", default="")
    a = ap.parse_args(argv)
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", a.date):
        print("bad --date", file=sys.stderr)
        return 2
    if a.status_svg and not re.fullmatch(r"[0-9a-f]{9,40}", a.commit):
        print("--status-svg needs --commit SHA", file=sys.stderr)
        return 2
    logs = {}
    for spec in a.log:
        name, _, path = spec.partition("=")
        text = CHECK.read(path)
        if text is not None:
            logs[name] = text
    with open(a.config, "rb") as f:
        cfg = tomllib.load(f)
    gate = gate_items()
    inp = Inputs(CHECK.read(a.validate_log) if a.validate_log else None,
                 CHECK.read(a.e2e_log) if a.e2e_log else None,
                 load_gate_results(a.gate_results), logs)
    res = evaluate(cfg, inp, gate)
    for ar in res["areas"]:
        print(f"{ar['name']:<26} {ar['weight']:>3} %  {ar['credit']:>4}/{ar['n']:<2} = {ar['score']:>3} %")
    print(f"READINESS: {res['score']} % (exact {res['exact']})")
    for iid, v in res["items"].items():
        print(f"  {iid:<12} {v['credit']:<4} {v['state']:<10} {v['label']}" + (f"  [½ {v['note']}]" if v["note"] else ""))
    if not a.write and not a.status_svg:
        return 0
    if res["unverified"]:
        print("refused to write: unverified evidence (a log or gate result is missing):", file=sys.stderr)
        for u in res["unverified"]:
            print(f"  {u}", file=sys.stderr)
        return 3
    if a.status_svg:
        with open(a.status_svg, "w", encoding="utf-8") as f:
            f.write(render_status(res["score"], a.date, a.commit[:9]))
    if not a.write:
        return 0
    changed = write(res, ROOT, a.date, len(gate))
    print("written" if changed else "unchanged: nothing written")
    return 0


if __name__ == "__main__":
    sys.exit(main())
