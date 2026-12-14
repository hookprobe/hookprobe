#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Factory metrics (ADR 0084 D9), computed from run traces (ADR 0085 T5): one month, as text.

    metrics.py report --month 2026-12 [--fetch DIR] [--offline] [--repo OWNER/NAME] [TRACE_OR_DIR ...]

Traces come from the paths given (a .jsonl file, or a directory searched for *.jsonl), plus the committed ones under
docs/factory/traces/. With --fetch DIR, the month's factory.yml and autoheal.yml runs are listed and each run's
published trace (`factory-trace` / `heal-trace`) is downloaded into DIR. A run with no trace (from before
tracing, or its artifact expired) is counted as such; nothing is inferred for it.

Read-only: `gh run list`, `gh run download`, `gh pr view` and `git log`. No model, no write to GitHub. --offline
skips every gh call, and the metrics that need GitHub say "not checked".

What D9 asks for, and what is reported:
  run outcomes by type             run.ended's state, per kind and type, as each loop records it
  first-pass gate rate             runs that reached a gate: attempt 1 and every gate.ran ok
  repeat-signature rate            heal runs whose failure signature was seen in an earlier traced run, or after
                                   a lesson naming that signature existed
  model spend per merged change    model.result costs by status; "not measured" while any run is unmetered
  reverts and follow-up fixes      git: a revert of the merge commit; commits touching the PR's files within
                                   14 days after the merge (candidates a person judges, not verdicts)
"""
import argparse
import datetime
import glob
import importlib.util
import json
import os
import re
import subprocess
import sys

FACTORY = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(FACTORY))
TRACES = os.path.join(ROOT, "docs", "factory", "traces")
WORKFLOWS = {"factory.yml": "factory-trace", "autoheal.yml": "heal-trace"}
FOLLOW_UP_DAYS = 14
FEW = 5   # below this many runs, a rate is shown with its counts and a warning, never alone
PR_URL = re.compile(r"/pull/(\d+)$")


def pr_number(v):
    """A PR as the traces name it: a URL (live runs) or a number (the T0 reconstruction). None when absent."""
    if isinstance(v, int) and not isinstance(v, bool):
        return v
    m = PR_URL.search(v) if isinstance(v, str) else None
    return int(m.group(1)) if m else None
MONTH = re.compile(r"^\d{4}-(0[1-9]|1[0-2])$")


def tracemod():
    """tools/factory/trace.py under the name the other factory tools give it (`trace` is a standard module)."""
    mod = sys.modules.get("factory_trace")
    if mod is None:
        spec = importlib.util.spec_from_file_location("factory_trace", os.path.join(FACTORY, "trace.py"))
        mod = importlib.util.module_from_spec(spec)
        sys.modules["factory_trace"] = mod
        spec.loader.exec_module(mod)
    return mod


def lessons_mod():
    sys.path.insert(0, FACTORY)
    try:
        import lessons  # noqa: PLC0415
    finally:
        sys.path.remove(FACTORY)
    return lessons


def run_cmd(args) -> bytes:
    return subprocess.run(args, check=True, capture_output=True, timeout=120).stdout


# ---------------------------------------------------------------- reading traces
def trace_files(paths) -> list:
    out = []
    for p in paths:
        if os.path.isdir(p):
            out += sorted(glob.glob(os.path.join(p, "**", "*.jsonl"), recursive=True))
        elif os.path.exists(p):
            out.append(p)
    return out


def summarise(lines) -> dict:
    """One run, from its (valid) trace: what the metrics need and nothing more."""
    evs = [json.loads(x) for x in lines]
    first = evs[0]
    s = {"trace_id": first["trace"]["trace_id"], "kind": first["run"]["kind"], "type": first["run"]["type"],
         "attempt": max(e["run"]["attempt"] for e in evs), "correlation": first["run"]["correlation_id"],
         "started": min(e["time"]["occurred_at"] for e in evs), "state": None, "reconstructed": False,
         "complete": True, "gates": [], "costs": [], "pr": None, "lessons": None}
    for e in evs:
        name, status, attrs = e["op"]["name"], e["op"]["status"], e.get("attrs") or {}
        if status == "not_recorded":
            s["reconstructed"] = True   # nothing a step that was not captured states is counted (ADR 0085 D8)
            continue
        if name == "run.ended":
            s["state"] = attrs.get("state") or status
            s["pr"] = s["pr"] or pr_number(attrs.get("pr"))
        elif name == "trace.incomplete":
            s["complete"] = False
        elif name == "gate.ran":
            s["gates"].append((attrs.get("gate"), status))
        elif name == "model.result" and isinstance(attrs.get("cost"), dict):
            s["costs"].append(attrs["cost"])
        elif name == "pr.opened":
            s["pr"] = pr_number(attrs.get("url")) or pr_number(attrs.get("pr")) or s["pr"]
        elif name == "context.assembled" and isinstance(attrs.get("lessons_injected"), list):
            s["lessons"] = (s["lessons"] or []) + attrs["lessons_injected"]
    if s["kind"] == "factory" and not s["state"]:
        s["state"] = "unknown"
    return s


def load(paths) -> tuple:
    """({trace_id: run summary}, [(path, problem)]). An invalid trace is reported, never counted."""
    tr = tracemod()
    runs, bad = {}, []
    for path in trace_files(paths):
        try:
            lines = tr.read_lines(path)
            probs = tr.validate(lines)
        except (OSError, ValueError) as e:
            probs = [f"cannot read: {type(e).__name__}"]
        if probs:
            bad.append((path, probs[0]))
            continue
        if not lines:
            continue
        s = summarise(lines)
        s["path"] = os.path.relpath(path, ROOT) if path.startswith(ROOT) else path
        runs.setdefault(s["trace_id"], s)
    return runs, bad


# ---------------------------------------------------------------- GitHub (read-only)
def month_range(month: str) -> tuple:
    y, m = map(int, month.split("-"))
    start = datetime.date(y, m, 1)
    end = (datetime.date(y + (m == 12), m % 12 + 1, 1) - datetime.timedelta(days=1))
    return start.isoformat(), end.isoformat()


def fetch(month: str, out_dir: str, repo: str, known: set, gh=run_cmd) -> list:
    """Download each of the month's runs' traces that is not already loaded. [(workflow, run id, outcome)]."""
    tr = tracemod()
    a, b = month_range(month)
    seen = []
    for wf, artifact in WORKFLOWS.items():
        raw = gh(["gh", "run", "list", "--repo", repo, "--workflow", wf, "--created", f"{a}..{b}",
                  "--limit", "500", "--json", "databaseId,conclusion,status"])
        for r in json.loads(raw or b"[]"):
            if r.get("conclusion") == "skipped" or r.get("status") != "completed":
                continue   # a heal run that found nothing to do, or one still running
            rid = r["databaseId"]
            if tr.trace_id(repo, rid) in known:
                seen.append((wf, rid, "loaded"))
                continue
            dest = os.path.join(out_dir, f"{wf.split('.')[0]}-{rid}")
            try:
                gh(["gh", "run", "download", str(rid), "--repo", repo, "-n", artifact, "-D", dest])
                seen.append((wf, rid, "downloaded"))
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
                seen.append((wf, rid, "no trace"))
    return seen


def pr_facts(number: int, repo: str, gh=run_cmd):
    raw = gh(["gh", "pr", "view", str(number), "--repo", repo, "--json", "state,mergedAt,mergeCommit,files"])
    d = json.loads(raw)
    return {"state": d.get("state"), "merged_at": d.get("mergedAt"),
            "merge_commit": (d.get("mergeCommit") or {}).get("oid"), "files": [f["path"] for f in d.get("files") or []]}


def after_merge(pr: dict, git=run_cmd, ref: str = "origin/main") -> tuple:
    """(reverts, follow-up candidates) on `ref` after the merge: commit lines 'sha subject'."""
    merged = datetime.datetime.fromisoformat(pr["merged_at"].replace("Z", "+00:00"))
    until = merged + datetime.timedelta(days=FOLLOW_UP_DAYS)
    mc = pr["merge_commit"]
    log = git(["git", "-C", ROOT, "log", ref, f"--since={pr['merged_at']}", "--format=%H%x09%s%x09%b%x1e"])
    reverts = []
    for rec in log.decode("utf-8", "replace").split("\x1e"):
        parts = rec.strip().split("\t", 2)
        if len(parts) >= 2 and parts[0] != mc and mc and f"This reverts commit {mc}" in (parts[2] if len(parts) > 2 else ""):
            reverts.append(f"{parts[0][:9]} {parts[1]}")
    follow = []
    if pr["files"]:
        raw = git(["git", "-C", ROOT, "log", ref, f"--since={pr['merged_at']}", f"--until={until.isoformat()}",
                   "--format=%H%x09%s", "--", *pr["files"]])
        for ln in raw.decode("utf-8", "replace").splitlines():
            sha, _, subj = ln.partition("\t")
            if sha and sha != mc and not any(r.startswith(sha[:9]) for r in reverts):
                follow.append(f"{sha[:9]} {subj}")
    return reverts, follow


# ---------------------------------------------------------------- the report
def rate(n: int, d: int) -> str:
    if d == 0:
        return "no run reached it"
    pct = f"{100 * n / d:.0f}%"
    return f"{n} of {d} ({pct})" + (f"; fewer than {FEW} runs, not a rate to act on" if d < FEW else "")


def spend(costs: list) -> tuple:
    """(USD total of what was measured or estimated, {status: count}, measured?)."""
    total, by = 0.0, {}
    for c in costs:
        st = c.get("status", "unreported")
        by[st] = by.get(st, 0) + 1
        v = next((c[k] for k in ("billed", "provider_reported", "client_estimated") if c.get(k) is not None), None)
        if v is not None:
            total += float(v)
    measured = bool(costs) and all(k in ("measured", "estimated") for k in by)
    return total, by, measured


def report(month: str, runs: dict, bad: list, fetched: list, repo: str, gh=None, git=None,
           lessons_list=None, git_ref: str = "origin/main") -> str:
    in_month = sorted((s for s in runs.values() if s["started"].startswith(month)), key=lambda s: s["started"])
    out = [f"# Factory metrics, {month} (ADR 0084 D9, from traces: ADR 0085 T5)", ""]
    no_trace = [f for f in fetched if f[2] == "no trace"]
    out.append(f"Runs with a trace: {len(in_month)} "
               f"({sum(s['kind'] == 'factory' for s in in_month)} factory, {sum(s['kind'] == 'heal' for s in in_month)} heal)."
               + (f" Runs with no trace: {len(no_trace)} (before tracing, or the artifact expired): "
                  + ", ".join(f"{w.split('.')[0]} {r}" for w, r, _ in no_trace) + "." if no_trace else "")
               + ("" if fetched or gh is None else " GitHub was not asked for the month's runs (no --fetch)."))
    inc = [s for s in in_month if not s["complete"]]
    rec = [s for s in in_month if s["reconstructed"]]
    if inc:
        out.append(f"Incomplete traces: {len(inc)} ({', '.join(s['trace_id'] for s in inc)}): their gaps are not counted.")
    if rec:
        out.append(f"Reconstructed traces: {len(rec)}; their not_recorded steps are not counted.")
    if bad:
        out.append(f"Invalid traces, left out: {len(bad)} ({'; '.join(f'{p}: {why}' for p, why in bad)}).")
    out.append("")

    out.append("## 1. Run outcomes by type")
    groups = {}
    for s in in_month:
        groups.setdefault((s["kind"], s["type"]), {}).setdefault(s["state"] or "unknown", 0)
        groups[(s["kind"], s["type"])][s["state"] or "unknown"] += 1
    for (k, t), states in sorted(groups.items()):
        out.append(f"- {k} {t}: " + ", ".join(f"{st} {n}" for st, n in sorted(states.items())))
    if not groups:
        out.append("- no traced run")
    out.append("")

    out.append("## 2. First-pass gate rate")
    gated = [s for s in in_month if s["gates"]]
    first = [s for s in gated if s["attempt"] == 1 and all(st == "ok" for _, st in s["gates"])]
    out.append(f"- {rate(len(first), len(gated))}: attempt 1 and every gate green. Runs that never reached a gate "
               f"are not in the count ({len(in_month) - len(gated)}).")
    out.append("")

    out.append("## 3. Repeat-signature rate (heal)")
    heal = [s for s in in_month if s["kind"] == "heal" and s["correlation"].startswith("signature:")]
    earlier = sorted((s for s in runs.values() if s["kind"] == "heal"), key=lambda s: s["started"])
    lesson_sigs = {}
    for _, fm, _ in (lessons_list or []):
        if fm.get("signature"):
            lesson_sigs.setdefault(fm["signature"], fm["date"])
    repeats, after_lesson = [], []
    for s in heal:
        sig = s["correlation"].split(":", 1)[1]
        if sig in ("unknown", "none", ""):
            continue
        if any(e["correlation"] == s["correlation"] and e["started"] < s["started"] for e in earlier):
            repeats.append(s)
        if sig in lesson_sigs and lesson_sigs[sig] <= s["started"][:10]:
            after_lesson.append(s)
    known = [s for s in heal if s["correlation"].split(":", 1)[1] not in ("unknown", "none", "")]
    out.append(f"- seen in an earlier traced run: {rate(len(repeats), len(known))}")
    out.append(f"- after a lesson naming the signature existed: {rate(len(after_lesson), len(known))}")
    out.append("")

    out.append("## 4. Model spend per merged change")
    costs = [c for s in in_month for c in s["costs"]]
    total, by, measured = spend(costs)
    prs = {}
    for s in in_month:
        if s["pr"]:
            prs[s["pr"]] = s
    facts = {}
    if gh is not None:
        for n in sorted(prs):
            try:
                facts[n] = pr_facts(n, repo, gh)
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, ValueError, KeyError):
                facts[n] = None
    merged = [n for n, f in facts.items() if f and f["state"] == "MERGED"]
    out.append(f"- model calls: {len(costs)}; cost status: "
               + (", ".join(f"{k} {v}" for k, v in sorted(by.items())) or "none recorded"))
    if gh is None:
        out.append(f"- proposals: {len(prs)}; merged: not checked (--offline)")
    else:
        out.append(f"- proposals: {len(prs)}; merged: {len(merged)}"
                   + (f"; state unknown: {sum(f is None for f in facts.values())}" if None in facts.values() else ""))
    if not costs:
        out.append("- spend per merged change: no model call")
    elif not measured:
        out.append("- spend per merged change: **not measured**: some runs are free_unmetered or unreported, "
                   "so a total would understate spend (ADR 0085 D5)")
    elif merged:
        out.append(f"- spend per merged change: ${total / len(merged):.4f} (total ${total:.4f}, from "
                   + ("billed/provider figures" if all(k == "measured" for k in by) else "CLI estimates") + ")")
    else:
        out.append(f"- spend: ${total:.4f}, no merged change to divide it by")
    out.append("")

    out.append(f"## 5. Reverts and follow-up fixes of factory merges (within {FOLLOW_UP_DAYS} days)")
    if gh is None or git is None:
        out.append("- not checked (--offline)")
    elif not merged:
        out.append("- no merged factory change")
    for n in merged:
        try:
            reverts, follow = after_merge(facts[n], git, git_ref)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, ValueError) as e:
            out.append(f"- #{n}: not checked ({type(e).__name__})")
            continue
        out.append(f"- #{n}: reverts {len(reverts)}, later commits on its files {len(follow)}"
                   + (" (candidates a person judges)" if follow else ""))
        out += [f"  - revert {r}" for r in reverts] + [f"  - later {c}" for c in follow]
    out.append("")
    out.append("Not measured (D9): the number of agents, lines of code, PR counts on their own.")
    return "\n".join(out) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    rp = sub.add_parser("report")
    rp.add_argument("--month", required=True, help="YYYY-MM")
    rp.add_argument("--fetch", metavar="DIR", help="download the month's published traces into DIR first")
    rp.add_argument("--offline", action="store_true", help="no gh call: merged state and reverts are not checked")
    rp.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", "hookprobe/hookprobe"))
    rp.add_argument("--git-ref", default="origin/main")
    rp.add_argument("traces", nargs="*")
    a = ap.parse_args(argv)
    if not MONTH.match(a.month):
        print("metrics: --month must be YYYY-MM", file=sys.stderr)
        return 2
    if a.fetch and a.offline:
        print("metrics: --fetch needs GitHub; drop --offline", file=sys.stderr)
        return 2
    paths = [TRACES] + list(a.traces)
    runs, _ = load(paths)
    fetched = []
    if a.fetch:
        os.makedirs(a.fetch, exist_ok=True)
        fetched = fetch(a.month, a.fetch, a.repo, set(runs))
        paths.append(a.fetch)
    runs, bad = load(paths)
    sys.stdout.write(report(a.month, runs, bad, fetched, a.repo, gh=None if a.offline else run_cmd,
                            git=None if a.offline else run_cmd, lessons_list=lessons_mod().load(),
                            git_ref=a.git_ref))
    return 0


if __name__ == "__main__":
    sys.exit(main())
