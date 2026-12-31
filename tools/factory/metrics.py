#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Factory metrics (ADR 0084 D9), computed from run traces (ADR 0085 T5): one month, as text.

    metrics.py report --month 2026-12 [--fetch DIR] [--offline] [--repo OWNER/NAME] [TRACE_OR_DIR ...]

Traces come from the paths given (a .jsonl file, or a directory searched for *.jsonl), plus the committed ones under
docs/factory/traces/. With --fetch DIR, the month's completed factory.yml and autoheal.yml runs are listed and each
run's published trace (`factory-trace` / `heal-trace`) is downloaded into DIR. The listing is exhaustive: one query
per conclusion other than skipped, its date window halved while it reaches GitHub's 1,000-result cap, and what is
listed compared with GitHub's total_count; a difference is reported as "incomplete listing", never undercounted
silently. A run with no trace (from before tracing, or its artifact expired) is counted as such; nothing is
inferred for it.

Read-only: `gh api` GETs (the workflow-runs listing), `gh run download`, `gh pr view` and `git log`. No model, no
write to GitHub. --offline skips every gh call, and the metrics that need GitHub say "not checked".

What D9 asks for, and what is reported:
  run outcomes by type             run.ended's state, per kind and type, as each loop records it
  first-pass gate rate             runs that reached a gate: attempt 1 and every gate.ran ok
  repeat-signature rate            heal runs whose failure signature was seen in an earlier traced run, or after
                                   a lesson naming that signature existed
  model spend per merged change    model.result costs by status; "not measured" while any run is unmetered
  reverts and follow-up fixes      git: a revert of the merge commit; commits touching the PR's files within
                                   14 days after the merge (candidates a person judges, not verdicts)
  lessons (section 6)              the lesson lifecycle changes of the month, and the lessons runs were given
  gaps seen live (section 7)       tools/factory/liveness.py, offline over the archive and the committed traces:
                                   each built gap `seen` with its evidence, or `not yet`
  factory readiness (section 8)    tools/factory/readiness.py, offline (no drill log): Blocked, Restricted or
                                   Ready, the task types that may run, and every check with its status and expiry
  the reviewer and people (9)      what a person did with each change the independent review let through: merged as
                                   it was, merged after a change by a person, or closed
  the brand (section 10)           tools/brand/lint.py --figures, at the day of the report: records per state, what
                                   somebody should look at again, drift; runs the brand check stopped; pull requests
                                   on brand files that were closed without a merge
                                   tools/factory/links.py figures: code, claims, films, pictures and pages (A7)
"""
import argparse
import datetime
import functools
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
BRAND = ("brand/", "tools/brand/", "tokens.json", "DESIGN.md")   # a change to one of these is a brand change
LISTED = 100   # `gh pr list` names at most this many files of a pull request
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
def _not_a_trace(path: str) -> bool:
    """The trace archive's other files (tools/factory/archive.py): a run's append.jsonl (the person's decision, one
    event, read with its trace.jsonl, never as a run of its own) and a week's index, archive/<YYYY-MM>/index-*.jsonl."""
    parts = os.path.normpath(path).split(os.sep)
    return parts[-1] == "append.jsonl" or bool(len(parts) >= 3 and parts[-3] == "archive"
                                           and re.match(r"^index-[0-9]{4}-[0-9]{2}-[0-9]{2}(?:-[2-9])?\.jsonl$", parts[-1]))


def trace_files(paths) -> list:
    out = []
    for p in paths:
        if os.path.isdir(p):
            out += sorted(f for f in glob.glob(os.path.join(p, "**", "*.jsonl"), recursive=True) if not _not_a_trace(f))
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
         "complete": True, "gates": [], "costs": [], "pr": None, "lessons": None, "review": None, "brand": None}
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
            s["brand"] = (attrs.get("checks") or {}).get("brand", s["brand"])
        elif name == "review.ended":
            s["review"] = status
        elif name == "model.result" and isinstance(attrs.get("cost"), dict):
            s["costs"].append(attrs["cost"])
        elif name == "pr.opened":
            s["pr"] = pr_number(attrs.get("url")) or pr_number(attrs.get("pr")) or s["pr"]
        elif name == "context.assembled" and isinstance(attrs.get("lessons_injected"), list):
            s["lessons"] = (s["lessons"] or []) + attrs["lessons_injected"]
    if s["kind"] == "factory" and not s["state"]:
        s["state"] = "unknown"
    return s


def _is_decision(first_line: str) -> bool:
    try:
        return json.loads(first_line)["run"]["kind"] == "decision"
    except (ValueError, KeyError, TypeError):
        return False


def load(paths) -> tuple:
    """({trace_id: run summary}, [(path, problem)]). An invalid trace is reported, never counted. An incomplete one
    is valid (`incomplete:` notes say what is missing) and is counted; the report names it (`complete`)."""
    tr = tracemod()
    runs, bad = {}, []
    for path in trace_files(paths):
        try:
            lines = tr.read_lines(path)
            if lines and _is_decision(lines[0]):
                continue      # a decision trace (ADR 0088, archived weekly) is the history of an ADR, not a run
            notes = tr.validate(lines)
            probs = [p for p in notes if not p.startswith("incomplete:")]
        except (OSError, ValueError) as e:
            probs = [f"cannot read: {type(e).__name__}"]
        if probs:
            bad.append((path, probs[0]))
            continue
        if not lines:
            continue
        s = summarise(lines)
        s["complete"] = s["complete"] and not notes
        s["path"] = os.path.relpath(path, ROOT) if path.startswith(ROOT) else path
        runs.setdefault(s["trace_id"], s)
    return runs, bad


# ---------------------------------------------------------------- GitHub (read-only)
def month_range(month: str) -> tuple:
    y, m = map(int, month.split("-"))
    start = datetime.date(y, m, 1)
    end = (datetime.date(y + (m == 12), m % 12 + 1, 1) - datetime.timedelta(days=1))
    return start.isoformat(), end.isoformat()


# Every conclusion a completed run can have except "skipped" (a heal run that found nothing to do): each is listed
# on its own, so the thousands of skipped runs never crowd out the ones that did something.
CONCLUSIONS = ("success", "failure", "cancelled", "timed_out", "action_required", "neutral", "stale", "startup_failure")
LIST_CAP = 1000   # GitHub returns at most this many results for a filtered run listing
RUNS_JQ = '{total: .total_count, runs: [.workflow_runs[] | {id, status, conclusion}]}'
STAMP = "%Y-%m-%dT%H:%M:%SZ"


def _pages(text: str) -> list:
    """The JSON documents `gh api --paginate -q` prints, one per page."""
    dec, i, text, out = json.JSONDecoder(), 0, text.strip(), []
    while i < len(text):
        doc, i = dec.raw_decode(text, i)
        out.append(doc)
        while i < len(text) and text[i].isspace():
            i += 1
    return out


def list_runs(repo: str, wf: str, conclusion: str, start, end, gh, problems: list) -> list:
    """Every run of `wf` created in [start, end] (UTC, whole seconds) with this conclusion: [run id].

    A window whose total_count reaches the listing cap is halved until each half is under it. What is listed is
    compared with total_count; any difference, or a window that cannot be split further, is added to `problems`
    (the report says so), never silently undercounted."""
    window = f"{start.strftime(STAMP)}..{end.strftime(STAMP)}"
    q = f"repos/{repo}/actions/workflows/{wf}/runs?created={window}&status={conclusion}&per_page="
    where = f"{wf} {conclusion} {window}"
    try:
        total = int(json.loads(gh(["gh", "api", q + "1", "-q", ".total_count"]) or b"null"))
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, ValueError, TypeError) as e:
        problems.append(f"{where}: total_count not read ({type(e).__name__})")
        return []
    if total == 0:
        return []
    if total >= LIST_CAP:
        if end <= start:
            problems.append(f"{where}: total_count {total} reaches the listing cap of {LIST_CAP} in one second")
            return []
        mid = (start + (end - start) // 2).replace(microsecond=0)
        return (list_runs(repo, wf, conclusion, start, mid, gh, problems)
                + list_runs(repo, wf, conclusion, mid + datetime.timedelta(seconds=1), end, gh, problems))
    try:
        pages = _pages(gh(["gh", "api", "--paginate", q + "100", "-q", RUNS_JQ]).decode("utf-8", "replace"))
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, ValueError) as e:
        problems.append(f"{where}: listing failed ({type(e).__name__}); total_count {total}")
        return []
    ids, got = [], set()
    for page in pages:
        for r in page.get("runs") or []:
            if r.get("conclusion") == conclusion and r.get("status") == "completed" and r.get("id") not in got:
                got.add(r["id"])
                ids.append(r["id"])
    if len(ids) != total:
        problems.append(f"{where}: listed {len(ids)} of total_count {total}")
    return ids


def fetch(month: str, out_dir: str, repo: str, known: set, gh=run_cmd, download: bool = True) -> tuple:
    """Download each of the month's runs' traces that is not already loaded.

    Returns ([(workflow, run id, outcome)], [incomplete listing problem]). Completed runs are listed exhaustively,
    per conclusion other than skipped (see list_runs). download=False lists only (outcome "listed")."""
    tr = tracemod()
    a, b = month_range(month)
    start = datetime.datetime.fromisoformat(a + "T00:00:00")
    end = datetime.datetime.fromisoformat(b + "T23:59:59")
    seen, problems = [], []
    for wf, artifact in WORKFLOWS.items():
        ids = set()
        for c in CONCLUSIONS:
            ids.update(list_runs(repo, wf, c, start, end, gh, problems))
        for rid in sorted(ids):
            if tr.trace_id(repo, rid) in known:
                seen.append((wf, rid, "loaded"))
                continue
            if not download:
                seen.append((wf, rid, "listed"))
                continue
            dest = os.path.join(out_dir, f"{wf.split('.')[0]}-{rid}")
            try:
                gh(["gh", "run", "download", str(rid), "--repo", repo, "-n", artifact, "-D", dest])
                seen.append((wf, rid, "downloaded"))
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
                seen.append((wf, rid, "no trace"))
    return seen, problems


def pr_facts(number: int, repo: str, gh=run_cmd):
    raw = gh(["gh", "pr", "view", str(number), "--repo", repo, "--json", "state,mergedAt,mergeCommit,files,commits"])
    d = json.loads(raw)
    return {"number": number, "state": d.get("state"), "merged_at": d.get("mergedAt"),
            "merge_commit": (d.get("mergeCommit") or {}).get("oid"), "files": [f["path"] for f in d.get("files") or []],
            "commits": sum(not str(c.get("messageHeadline", "")).startswith("Merge ") for c in d["commits"])
            if isinstance(d.get("commits"), list) else None,          # without the merges that only bring main in
            "corrections": [h for c in (d.get("commits") or [])[1:] if (h := str(c.get("messageHeadline", ""))) and not h.startswith("Merge ")]}


def after_merge(pr: dict, git=run_cmd, ref: str = "origin/main") -> tuple:
    """(reverts, follow-up candidates) on `ref` after the merge: commit lines 'sha subject'.

    The PR's own merge is known by its commit id AND by its subject ending in "(#N)": after a history rewrite
    (main, 2026-12-14) GitHub still reports the pre-rewrite merge id, which is on no branch. For the same reason a
    revert is known by "This reverts commit <id>" or by a subject 'Revert "…(#N)"'."""
    merged = datetime.datetime.fromisoformat(pr["merged_at"].replace("Z", "+00:00"))
    until = merged + datetime.timedelta(days=FOLLOW_UP_DAYS)
    mc = pr["merge_commit"]
    n = pr.get("number")
    own = f"(#{n})" if isinstance(n, int) and not isinstance(n, bool) else None

    def is_own(subject: str) -> bool:
        return bool(own) and subject.rstrip().endswith(own) and not subject.startswith("Revert ")

    def is_revert(subject: str, body: str) -> bool:
        return bool((mc and f"This reverts commit {mc}" in body)
                    or (own and subject.startswith('Revert "') and own in subject))
    log = git(["git", "-C", ROOT, "log", ref, f"--since={pr['merged_at']}", "--format=%H%x09%s%x09%b%x1e"])
    reverts = []
    for rec in log.decode("utf-8", "replace").split("\x1e"):
        parts = rec.strip().split("\t", 2)
        if len(parts) >= 2 and parts[0] != mc and not is_own(parts[1]) and is_revert(parts[1], parts[2] if len(parts) > 2 else ""):
            reverts.append(f"{parts[0][:9]} {parts[1]}")
    follow = []
    if pr["files"]:
        raw = git(["git", "-C", ROOT, "log", ref, f"--since={pr['merged_at']}", f"--until={until.isoformat()}",
                   "--format=%H%x09%s", "--", *pr["files"]])
        for ln in raw.decode("utf-8", "replace").splitlines():
            sha, _, subj = ln.partition("\t")
            if sha and sha != mc and not is_own(subj) and not any(r.startswith(sha[:9]) for r in reverts):
                follow.append(f"{sha[:9]} {subj}")
    return reverts, follow


# ---------------------------------------------------------------- the report
def month_lessons(month: str, git, ref: str, events_fn=None) -> list:
    """The net lesson lifecycle changes of the month on `ref` (ADR 0084 D9 as decided 2026-12-15): the `lesson`
    events of tools/factory/lessons.py for the last commit before the month .. the last commit in it, each as its
    decoded detail. [] when `ref` has no commit in the month. Raises when git cannot answer (the caller says so)."""
    a, b = month_range(month)
    end = (datetime.date.fromisoformat(b) + datetime.timedelta(days=1)).isoformat()
    head = git(["git", "rev-list", "-1", f"--before={end}T00:00:00Z", ref]).decode().strip()
    base = git(["git", "rev-list", "-1", f"--before={a}T00:00:00Z", ref]).decode().strip()
    if not head or not base or head == base:
        return []
    events_fn = events_fn or (lambda x, y: lessons_mod().lesson_events(x, y, session="metrics"))
    return [json.loads(e["detail"]) for e in events_fn(base, head)]


def lessons_section(month: str, in_month: list, git, ref: str, events_fn=None) -> list:
    out = ["## 6. Lessons"]
    given = {}
    for s in in_month:
        for lid in s["lessons"] or []:
            given.setdefault(str(lid), 0)
            given[str(lid)] += 1
    with_lessons = sum(1 for s in in_month if s["lessons"])
    out.append(f"- runs given at least one lesson: {with_lessons} of {len(in_month)}"
               + (" (" + ", ".join(f"{k} in {v}" for k, v in sorted(given.items())) + ")" if given else ""))
    if git is None:
        out.append("- lifecycle changes: not checked (--offline)")
        return out
    try:
        changes = month_lessons(month, git, ref, events_fn)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, ValueError, KeyError) as e:
        out.append(f"- lifecycle changes: not checked ({type(e).__name__})")
        return out
    if not changes:
        out.append("- lifecycle changes: none")
    for d in changes:
        moved = d.get("previous") and d["previous"] != d["status"]
        out.append(f"- lesson {d['id']} {d['change']}: "
                   + (f"{d['previous']} -> {d['status']}" if moved else d["status"]))
    return out


def liveness_mod():
    mod = sys.modules.get("factory_liveness")
    if mod is None:
        spec = importlib.util.spec_from_file_location("factory_liveness", os.path.join(FACTORY, "liveness.py"))
        mod = importlib.util.module_from_spec(spec)
        sys.modules["factory_liveness"] = mod
        spec.loader.exec_module(mod)
    return mod


def liveness_section(results=None, compute=None) -> list:
    """Section 7 (phase 6 of docs/factory/gaps-and-build-plan-2026-12.md): each built-but-not-yet-live gap, `seen`
    with its evidence or `not yet` with what closes it, from tools/factory/liveness.py OFFLINE over the archive and
    the committed traces at report time (no gh call: the online rules say "not checked")."""
    out = ["## 7. Gaps seen live"]
    try:
        if results is None:
            results = compute() if compute else liveness_mod().check()[0]
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as e:
        out.append(f"- not checked ({type(e).__name__})")
        return out
    for r in results:
        if r["status"] in ("seen", "failed"):   # failed: S3 / M1, a live proof that contradicts the property
            out.append(f"- {r['gap']}: {r['status']}: " + "; ".join(r["evidence"]) + (f" ({r['note']})" if r["note"] else ""))
        else:
            out.append(f"- {r['gap']}: {r['status']} ({r['closes']})" + (f"; {r['note']}" if r["note"] else ""))
    return out


def readiness_mod():
    mod = sys.modules.get("factory_readiness")
    if mod is None:
        spec = importlib.util.spec_from_file_location("factory_readiness", os.path.join(FACTORY, "readiness.py"))
        mod = importlib.util.module_from_spec(spec)
        sys.modules["factory_readiness"] = mod
        spec.loader.exec_module(mod)
    return mod


def readiness_section(compute=None) -> list:
    """Section 8 (phase 12 of docs/factory/gaps-and-build-plan-2026-12.md): the factory's readiness from
    tools/factory/readiness.py OFFLINE at report time (no gh call, no drill log: those checks say `missing`)."""
    out = ["## 8. Factory readiness"]
    try:
        if compute is None:
            rd = readiness_mod()
            result = rd.check(rd.Evidence())
        else:
            result = compute()
        out += readiness_mod().summary_lines(result, "offline, no drill log: the drill checks say missing")
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as e:
        out.append(f"- not checked ({type(e).__name__})")
    return out


def learned(numbers, lessons=None) -> set:
    """The pull requests that a lesson names, in any state. What was corrected and stands in no lesson is lost at the next run."""
    text = "\n".join(f"{fm} {body}" for _, fm, body in (lessons_mod().load() if lessons is None else lessons))
    return {n for n in numbers if re.search(rf"#{n}\b", text)}


def reviewer_section(in_month: list, facts: dict, checked: bool, lessons=None) -> list:
    """Does the independent review agree with people? A run proposes one commit, so another one on the pull request
    is a correction. What the review stopped was never proposed, so no person judged it: counted, not rated."""
    out = ["## 9. The reviewer and people"]
    judged = [s for s in in_month if s.get("review")]
    through = [s for s in judged if s["review"] == "ok" and s["pr"]]
    out.append(f"- reviews that ended: {len(judged)}; let through to a pull request: {len(through)}; "
               f"stopped (no person saw them): {sum(s['review'] == 'failed' for s in judged)}")
    if not checked:
        return out + ["- what people did with them: not checked (--offline)"]
    known = {s["pr"]: facts[s["pr"]] for s in through if facts.get(s["pr"])}
    merged = {n: f for n, f in known.items() if f["state"] == "MERGED"}
    closed = sorted(n for n, f in known.items() if f["state"] == "CLOSED")
    changed = sorted(n for n, f in merged.items() if (f["commits"] or 0) > 1)
    unread = sum(f["commits"] is None for f in merged.values())
    out.append(f"- merged as they were: {rate(len(merged) - len(changed) - unread, len(merged) + len(closed))}")
    for what, prs in (("merged after another commit", changed), ("closed without a merge", closed)):
        out.append(f"- {what}: {len(prs)}" + (f" ({', '.join(f'#{n}' for n in prs)})" if prs else ""))
    if changed or closed:
        out.append("- read why in each: only some of them are something the review should have seen")
        told = learned(changed + closed, lessons)
        for n in changed:
            what = "; ".join("`" + re.sub(r"[`\s]+", " ", h)[:120].strip() + "`" for h in merged[n].get("corrections", [])[:5])
            out.append(f"  - #{n}: {what or 'the commit has no title'}" + ("" if n in told else " (no lesson names it)"))
        out += [f"  - #{n}: closed (no lesson names it)" for n in closed if n not in told]
    waiting = len({s["pr"] for s in through}) - len(merged) - len(closed)
    if waiting or unread:
        out.append(f"- not decided yet or unknown: {waiting + unread}")
    return out


@functools.lru_cache(maxsize=1)
def brand_figures() -> str:
    return run_cmd([sys.executable, "-I", os.path.join(ROOT, "tools", "brand", "lint.py"), "--figures"]).decode()


@functools.lru_cache(maxsize=1)
def link_figures() -> str:
    return run_cmd([sys.executable, "-I", os.path.join(ROOT, "tools", "factory", "links.py"), "figures", "--root", ROOT]).decode()


def link_lines(compute=None) -> list:
    """What holds the software, the brand and the films together, and what hangs loose (ADR 0084 A7)."""
    try:
        f = json.loads((compute or link_figures)())
        states = lambda d: ", ".join(f"{s} {n}" for s, n in sorted(d.items())) or "none"  # noqa: E731
        return [f"- what we say, connected to the code that makes it true: {f['with_code']} of {f['claims']}; code changed since somebody last compared: {len(f['changed'])}"
                + (f" ({', '.join(f['changed'])})" if f["changed"] else ""),
                f"- proven, but in no film, picture or page yet: {len(f['unused'])}" + (f" ({', '.join(f['unused'])})" if f["unused"] else ""),
                "- of these, an idea for a film is there for: " + ("; ".join(f"{c} (scenario {', '.join(n)})" for c, n in f["ideas"].items()) or "none"),
                f"- films: {states(f['films'])}; ways to move: {states(f['techniques'])}; to draw again, because what they show has changed: {len(f['redraw'])}" + (f" ({', '.join(f['redraw'])})" if f["redraw"] else "") + f"; scenes that stand on nothing: {len(f['loose'])} of {f['scenes']}" + (f" ({', '.join(f['loose'])})" if f["loose"] else ""),
                f"- guides connected to the code that their steps stand on: {f['guides']}; to read again, because it changed: {len(f['reread'])}" + (f" ({', '.join(f['reread'])})" if f["reread"] else ""),
                "- planned, and already in a film, a picture or a page: " + ("; ".join(f"{c} ({', '.join(u)})" for c, u in f["waiting"].items()) or "nothing"),
                "- said with less than a proof on the device, so a run there helps the films most: " + ("; ".join(f"{k}: {', '.join(v) or 'none'}" for k, v in f["wanted"].items())),
                "- waiting for the operator: " + "; ".join(f"{k} {n}" for k, n in f["waits"].items()) + ". The list: `python3 -I tools/factory/links.py waiting`",
                f"- parts of the brand that nothing connects yet: {', '.join(f['strangers']) or 'none'}. Every part: `python3 -I tools/factory/links.py parts`",
                f"- new in the last month and named by no claim: {f['new']['tests']} tests, {f['new']['runs']} runs on the device. What to say or show next: `python3 -I tools/factory/links.py news`"]
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as e:
        return [f"- how the software, the brand and the films hang together: not checked ({type(e).__name__})"]


def closed_brand_prs(month: str, repo: str, gh) -> tuple:
    """(the month's pull requests on brand files that were closed without a merge, how many could not be judged)"""
    a, b = month_range(month)
    prs = json.loads(gh(["gh", "pr", "list", "--repo", repo, "--state", "closed", "--limit", str(LIST_CAP), "--search",
                         f"is:unmerged closed:{a}..{b}", "--json", "number,files,changedFiles"]))
    brand = sorted(p["number"] for p in prs if any(f["path"].startswith(BRAND) for f in p["files"]))
    return brand, sum(p["changedFiles"] > LISTED and p["number"] not in brand for p in prs) + (len(prs) >= LIST_CAP)


def brand_section(month: str, in_month: list, repo: str, gh=None, compute=None, links=None) -> list:
    """Section 10 (BF-12 of docs/factory/brand-factory-plan.md): what waits for a person, and what was stopped."""
    out = ["## 10. The brand"]
    try:
        f = json.loads((compute or brand_figures)())
        for kind, what in (("claims", "claims"), ("assets", "pictures and templates")):
            states, due = f["states"][kind], f["due"][kind]
            out.append(f"- {what}: {sum(states.values())}" + (f" ({', '.join(f'{s} {n}' for s, n in sorted(states.items()))})" if states else "")
                       + f"; waiting for approval: {states.get('review', 0)}; to look at again: {len(due)}" + (f" ({', '.join(due)})" if due else ""))
        named, raw = f["colours"]
        out.append(f"- drift in Mission Control: {f['drift']} old spots; colours that come from a token: {named} of {named + raw}")
        if f["unread"]:
            out.append(f"- records that cannot be read: {f['unread']}")
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as e:
        out.append(f"- records and drift: not checked ({type(e).__name__})")
    out += link_lines(links)
    judged = [s for s in in_month if s.get("brand")]
    out.append(f"- factory runs that the brand check stopped: {sum(s['brand'] != 'pass' for s in judged)} of {len(judged)} it judged")
    what = "pull requests on brand files, closed without a merge"
    if gh is None:
        return out + [f"- {what}: not checked (--offline)"]
    try:
        prs, unknown = closed_brand_prs(month, repo, gh)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as e:
        return out + [f"- {what}: not checked ({type(e).__name__})"]
    out.append(f"- {what}: {len(prs)}" + (f" ({', '.join(f'#{n}' for n in prs)}). Read why in each: one may have been refused, or replaced by another" if prs else ""))
    return out + ([f"- too large to judge from the listing: {unknown}"] if unknown else [])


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
           lessons_list=None, git_ref: str = "origin/main", incomplete=(), liveness=None, readiness=None, brand=None) -> str:
    in_month = sorted((s for s in runs.values() if s["started"].startswith(month)), key=lambda s: s["started"])
    out = [f"# Factory metrics, {month} (ADR 0084 D9, from traces: ADR 0085 T5)", ""]
    for p in incomplete:
        out.append(f"incomplete listing: {p}. The month's runs below are undercounted.")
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
    out += lessons_section(month, in_month, git, git_ref)
    out.append("")
    out += liveness_section(liveness)
    out.append("")
    out += readiness_section(readiness)
    out.append("")
    out += reviewer_section(in_month, facts, gh is not None)
    out.append("")
    out += brand_section(month, in_month, repo, gh, brand)
    out.append("")
    out.append("Not measured (D9): the number of agents, lines of code, PR counts on their own.")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------- the monthly issue (factory-metrics.yml)
# One issue per month, written by the workflow token. A month counts as filed only when an issue, open or closed,
# written by github-actions[bot], BEGINS with its marker: a marker anyone else writes suppresses nothing.
REPORT_MARK = "<!-- factory-metrics {} -->"
REPORT_MARK_RX = re.compile(r"<!-- factory-metrics (\d{4}-(?:0[1-9]|1[0-2])) -->")
REPORT_JQ = ('.[] | select((.body // "") | startswith("<!-- factory-metrics ")) | '
             '{login: (.user.login // ""), head: ((.body // "")[0:60])}')
BOT_LOGIN = "github-actions[bot]"
REPO_RX = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
REPORT_CAP = 60000   # GitHub caps an issue body at 65536 characters


def last_month(today=None) -> str:
    """The calendar month before `today` (UTC), as YYYY-MM."""
    d = today or datetime.datetime.now(datetime.timezone.utc).date()
    first = d.replace(day=1)
    return (first - datetime.timedelta(days=1)).strftime("%Y-%m")


def gh_text(*args) -> str:
    p = subprocess.run(["gh", *args], capture_output=True, text=True)
    if p.returncode != 0:
        err = "".join(ch if " " <= ch <= "~" else " " for ch in p.stderr.strip())[:300]
        raise RuntimeError(f"gh {' '.join(args[:2])} failed (exit {p.returncode}): {err}")
    return p.stdout


def filed_months(repo: str, gh_fn=None) -> set:
    """The months already reported, from every issue (open or closed) the workflow token wrote. Raises when the
    list cannot be read, so nothing is filed on a guess."""
    out = set()
    text = (gh_fn or gh_text)("api", "--paginate", f"repos/{repo}/issues?state=all&per_page=100", "-q", REPORT_JQ)
    dec, i, text = json.JSONDecoder(), 0, text.strip()
    while i < len(text):
        doc, j = dec.raw_decode(text, i)
        if not isinstance(doc, dict) or not isinstance(doc.get("head"), str) or not isinstance(doc.get("login"), str):
            raise ValueError("the issue list is not in the expected shape")
        m = REPORT_MARK_RX.match(doc["head"])
        if m and doc["login"] == BOT_LOGIN:
            out.add(m.group(1))
        i = j
        while i < len(text) and text[i].isspace():
            i += 1
    return out


def report_body(month: str, report_text: str, run_url: str = "") -> str:
    text = report_text if len(report_text) <= REPORT_CAP else report_text[:REPORT_CAP] + "\n\n(cut at the issue size limit)\n"
    tail = (f"\n---\nComputed by `tools/factory/metrics.py report --month {month} --fetch` (ADR 0084 D9, from the "
            f"run traces: ADR 0085 T5) in `factory-metrics.yml`" + (f", run {run_url}" if run_url else "") +
            ". Read-only: no model, no change to the repository. Close this issue once it has been read.\n")
    return REPORT_MARK.format(month) + "\n" + text + tail


def file_report(repo: str, month: str, report_text: str, run_url: str = "", gh_fn=None, say=print) -> str:
    """File the month's report as one issue, unless one was filed before. Returns its URL, or "" when the month
    was already reported. Raises on any failure, before anything is filed when the list cannot be read."""
    if not REPO_RX.match(repo or ""):
        raise ValueError("the repository name could not be read")
    if not MONTH.match(month or ""):
        raise ValueError("--month must be YYYY-MM")
    if not report_text.strip():
        raise ValueError("the report is empty")
    if run_url and not re.fullmatch(r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/actions/runs/\d+", run_url):
        raise ValueError("the run URL is not a GitHub Actions run URL")
    if month in filed_months(repo, gh_fn):
        say(f"the report for {month} was filed before; nothing filed")
        return ""
    import tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False, encoding="utf-8") as tf:
        tf.write(report_body(month, report_text, run_url))
        body_file = tf.name
    try:
        url = (gh_fn or gh_text)("issue", "create", "--repo", repo, "--title", f"Factory metrics, {month} (ADR 0084 D9)",
                                 "--body-file", body_file).strip()
    finally:
        os.unlink(body_file)
    say(f"filed {url[:200]} for {month}")
    return url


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
    sub.add_parser("last-month", help="print the calendar month before today (UTC), YYYY-MM")
    fr = sub.add_parser("file-report", help="file a month's report as one issue, unless filed before")
    fr.add_argument("--month", required=True)
    fr.add_argument("--report", required=True, help="the text `metrics.py report` wrote")
    fr.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""))
    fr.add_argument("--run-url", default="")
    a = ap.parse_args(argv)
    if a.cmd == "last-month":
        print(last_month())
        return 0
    if a.cmd == "file-report":
        try:
            with open(a.report, encoding="utf-8") as f:
                text = f.read()
            file_report(a.repo, a.month, text, a.run_url)
            return 0
        except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as e:
            msg = "".join(ch if " " <= ch <= "~" else " " for ch in str(e))[:400]
            print(f"ERROR: metrics.py file-report: {msg}; nothing was filed", file=sys.stderr)
            return 1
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
        fetched, incomplete = fetch(a.month, a.fetch, a.repo, set(runs))
        for p in incomplete:
            print(f"metrics: incomplete listing: {p}", file=sys.stderr)
        paths.append(a.fetch)
    else:
        incomplete = []
    runs, bad = load(paths)
    sys.stdout.write(report(a.month, runs, bad, fetched, a.repo, gh=None if a.offline else run_cmd,
                            git=None if a.offline else run_cmd, lessons_list=lessons_mod().load(),
                            git_ref=a.git_ref, incomplete=incomplete))
    return 0


if __name__ == "__main__":
    sys.exit(main())
