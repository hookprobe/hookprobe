#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The factory trace archive (ADR 0085 Amendment A1.1) and the person's merge (A1.3, gap O5).

    archive.py window [--since D] [--until D]           the week to collect (default: the seven days before today)
    archive.py collect --since D --until D --out DIR [--repo R]
                                                         read-only: every completed factory.yml / autoheal.yml run
                                                         created in [since, until] (UTC days), its published trace
                                                         checked and copied into DIR, one index line per run
    archive.py decisions --out DIR [--repo R]            read-only: for each archived run whose pull request was
                                                         merged or closed, one human.merged / human.closed event in
                                                         an append.jsonl beside the trace (written once per trace)
    archive.py check --dir DIR                           the layout, names, digests, caps and no links: exit 1 on
                                                         any problem (the propose job runs a trusted copy)
    archive.py new --dir DIR                             prints true when DIR holds a trace or an append to add
    archive.py install --from DIR --to docs/factory/traces/archive --date D
                                                         check, then copy into the archive: new files only, never
                                                         over an existing one; exit 3 when there is nothing new
    archive.py pr-body --dir DIR --date D                the pull request body: the index as a table

The layout, in DIR and under docs/factory/traces/archive/ (docs/factory/traces/README.md):

    <YYYY-MM>/<trace id>/trace.jsonl        the run's published trace, byte for byte (never repaired)
    <YYYY-MM>/<trace id>/files/<sha256>     each stored artifact an event of the trace names, its bytes checked
    <YYYY-MM>/<trace id>/append.jsonl       the person's decision on the run's pull request (A1.3), if any
    index.jsonl                             (in DIR) one line per run and per decision; installed as
                                            <YYYY-MM>/index-<YYYY-MM-DD>.jsonl (the month of the week's last day)

That is the layout tools/factory/checkpoint.py signs (ADR 0085 A1.2): a trace directory holds only trace.jsonl,
files/ and append.jsonl, and the month directory's other files (the weekly index) are covered as month files. A
month that already has a checkpoint (docs/factory/traces/checkpoints/<YYYY-MM>.json) is never changed: its runs are
listed `not_archived`, its traces get no late decision, and `install` refuses to write into it.

Every name written is built from a trace id derived from the repository and the run id (trace.trace_id) or from a
hex digest the file's bytes were checked against; nothing a downloaded artifact says becomes a path. A trace that
does not validate is archived as it is, with its problems in the index. A stored file is copied only when its
bytes match its name, it is one an event names, and it fits the caps (FILES_PER_RUN, FILES_TOTAL); anything else
is listed as `not_archived` with the reason. Runs already archived (by trace id, under ARCHIVE) and the traces a
person committed by hand under docs/factory/traces/ are skipped.

Read-only towards GitHub: `gh api` GETs, `gh run download` and `gh pr view`, through tools/factory/metrics.py's
exhaustive listing (list_runs). No model, no write; the pull request is opened by the workflow
(.github/workflows/factory-archive.yml), not here.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
ARCHIVE_REL = "docs/factory/traces/archive"
ARCHIVE = os.path.join(ROOT, *ARCHIVE_REL.split("/"))
HAND_TRACES = os.path.join(ROOT, "docs", "factory", "traces")
CHECKPOINTS = os.path.join(ROOT, "docs", "factory", "traces", "checkpoints")

FILES_PER_RUN = 2 * 1024 * 1024      # A1.1: at most 2 MiB of files/ per run
FILES_TOTAL = 50 * 1024 * 1024       # A1.1: at most 50 MiB of files/ per pull request
TRACE_CAP = 8 * 1024 * 1024          # a trace.jsonl larger than this is not archived (none is near it)
INDEX_CAP = 4 * 1024 * 1024
APPEND_CAP = 64 * 1024

MONTH_RX = re.compile(r"^[0-9]{4}-(0[1-9]|1[0-2])$")
DATE_RX = re.compile(r"^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])$")
TID_RX = re.compile(r"^trc_[0-9a-f]{32}$")
HEX_RX = re.compile(r"^[0-9a-f]{64}$")
REPO_RX = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
LOGIN_RX = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})(?:\[bot\])?$")
SHA_RX = re.compile(r"^[0-9a-f]{40}$")
# Every path DIR may hold, relative to it. Nothing else is accepted by `check`.
LAYOUT = (
    re.compile(r"^index\.jsonl$"),
    re.compile(r"^[0-9]{4}-(?:0[1-9]|1[0-2])/trc_[0-9a-f]{32}/(?:trace|append)\.jsonl$"),
    re.compile(r"^[0-9]{4}-(?:0[1-9]|1[0-2])/trc_[0-9a-f]{32}/files/[0-9a-f]{64}$"),
)
# A file whose first lines carry an SPDX identifier other than the project's would fail g0 (tools/ci/spdx_check.py
# reads every tracked file's first three lines): it is not archived, and is named.
SPDX_RX = re.compile(r"SPDX-License-Identifier:\s*(\S+)")
SPDX_WANT = "LicenseRef-HookProbe-HRL-1.0"
PRODUCER = "archive"
SOURCE = "github-pull-request"
PR_JSON = "number,url,state,mergedAt,mergedBy,mergeCommit,closedAt,headRefName"
CLOSED_JQ = '.[] | select(.event == "closed") | {created_at, login: .actor.login, type: .actor.type}'
RUN_JQ = "{created_at, conclusion, status, path}"


class Refused(ValueError):
    """A path or a name the archive will not write."""


# ---------------------------------------------------------------- the factory modules
def _metrics():
    mod = sys.modules.get("factory_metrics")
    if mod is None:
        import importlib.util  # noqa: PLC0415
        spec = importlib.util.spec_from_file_location("factory_metrics", os.path.join(HERE, "metrics.py"))
        mod = importlib.util.module_from_spec(spec)
        sys.modules["factory_metrics"] = mod
        spec.loader.exec_module(mod)
    return mod


def _trace():
    return _metrics().tracemod()


# ---------------------------------------------------------------- safe paths
def _no_links(root: str, path: str) -> None:
    """Every component from root down to path (those that exist) is a real directory or file, never a link."""
    rel = os.path.relpath(path, root)
    cur = root
    if os.path.islink(root):
        raise Refused(f"{root} is a link")
    for part in rel.split(os.sep):
        cur = os.path.join(cur, part)
        if os.path.islink(cur):
            raise Refused(f"{os.path.relpath(cur, root)} is a link")


def safe_path(root: str, rel: str) -> str:
    """root/rel, for a rel the layout allows, that stays inside root and passes through no link."""
    if not isinstance(rel, str) or not any(rx.match(rel) for rx in LAYOUT):
        raise Refused(f"`{rel}` is not a path the archive writes")
    root = os.path.abspath(root)
    path = os.path.abspath(os.path.join(root, *rel.split("/")))
    if os.path.commonpath([root, path]) != root or path == root:
        raise Refused(f"`{rel}` is outside {root}")
    _no_links(root, path)
    real_root = os.path.realpath(root)
    if os.path.commonpath([real_root, os.path.realpath(path)]) != real_root:
        raise Refused(f"`{rel}` resolves outside {root}")
    return path


def _write_new(root: str, rel: str, data: bytes) -> str:
    path = safe_path(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    _no_links(root, os.path.dirname(path))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o644)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    return path


def _read_regular(path: str, cap: int) -> bytes:
    """The bytes of a regular file that is not a link and not larger than cap. Raises Refused otherwise."""
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        raise Refused("a link")
    if not stat.S_ISREG(st.st_mode):
        raise Refused("not a regular file")
    if st.st_size > cap:
        raise Refused(f"{st.st_size} bytes, over the {cap}-byte cap")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as f:
        data = f.read(cap + 1)
    if len(data) > cap:
        raise Refused(f"over the {cap}-byte cap")
    return data


def foreign_spdx(data: bytes):
    head = data[:2048].decode("utf-8", "replace").splitlines()[:3]
    for line in head:
        m = SPDX_RX.search(line)
        if m and m.group(1).rstrip(".,;*/\"'") != SPDX_WANT:
            return m.group(1)[:60]
    return None


# ---------------------------------------------------------------- what is already kept
def archived_ids(archive_dir: str = ARCHIVE) -> set:
    out = set()
    if not os.path.isdir(archive_dir):
        return out
    for month in sorted(os.listdir(archive_dir)):
        mdir = os.path.join(archive_dir, month)
        if not MONTH_RX.match(month) or not os.path.isdir(mdir):
            continue
        for tid in os.listdir(mdir):
            if TID_RX.match(tid) and os.path.isfile(os.path.join(mdir, tid, "trace.jsonl")):
                out.add(tid)
    return out


def checkpointed_months(checkpoints_dir: str = None) -> set:
    """The months that have a checkpoint (<YYYY-MM>.json, tools/factory/checkpoint.py): the archive never changes
    them, or the checkpoint would no longer verify."""
    out = set()
    checkpoints_dir = CHECKPOINTS if checkpoints_dir is None else checkpoints_dir
    if not checkpoints_dir or not os.path.isdir(checkpoints_dir):
        return out
    for fn in os.listdir(checkpoints_dir):
        m = re.match(r"^([0-9]{4}-(?:0[1-9]|1[0-2]))\.json$", fn)
        if m:
            out.add(m.group(1))
    return out


CHECKPOINTED = "the month {} already has a checkpoint; the archive never changes a checkpointed month"


def hand_ids(traces_dir: str = HAND_TRACES) -> set:
    """The trace ids of the traces a person committed under docs/factory/traces/ (top level, *.jsonl)."""
    out = set()
    if not os.path.isdir(traces_dir):
        return out
    for fn in sorted(os.listdir(traces_dir)):
        p = os.path.join(traces_dir, fn)
        if not fn.endswith(".jsonl") or not os.path.isfile(p):
            continue
        with open(p, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    tid = json.loads(line)["trace"]["trace_id"]
                except (ValueError, KeyError, TypeError):
                    continue
                if isinstance(tid, str) and TID_RX.match(tid):
                    out.add(tid)
                break
    return out


# ---------------------------------------------------------------- collect (A1.1)
def window(since: str, until: str) -> tuple:
    for v in (since, until):
        if not isinstance(v, str) or not DATE_RX.match(v):
            raise ValueError("dates must be YYYY-MM-DD")
    a = datetime.datetime.fromisoformat(since + "T00:00:00")
    b = datetime.datetime.fromisoformat(until + "T23:59:59")
    if b < a:
        raise ValueError("until is before since")
    if (b - a).days > 92:
        raise ValueError("a window longer than 92 days: the artifacts are kept 90")
    return a, b


def default_window(today=None) -> tuple:
    today = today or datetime.datetime.now(datetime.timezone.utc).date()
    return (today - datetime.timedelta(days=7)).isoformat(), (today - datetime.timedelta(days=1)).isoformat()


def _named(lines) -> set:
    """The hex digests the trace's events name (inputs and outputs), from whatever lines parse."""
    out = set()
    for raw in lines:
        try:
            ev = json.loads(raw)
        except ValueError:
            continue
        if not isinstance(ev, dict):
            continue
        for key in ("inputs", "outputs"):
            for a in ev.get(key) or []:
                d = a.get("digest") if isinstance(a, dict) else None
                if isinstance(d, str) and d.startswith("sha256:") and HEX_RX.match(d[7:]):
                    out.add(d[7:])
    return out


def archive_run(src: str, out_dir: str, tid: str, month: str, budget: dict, env=None) -> dict:
    """Copy one downloaded trace artifact (src) into out_dir/<month>/<tid>/. Returns the index fields it decides:
    status, problems, head, events, files, files_bytes, not_archived, absent_named. `budget["total"]` is the files/
    byte count already taken by earlier runs of this collection."""
    tr = _trace()
    if not TID_RX.match(tid) or not MONTH_RX.match(month):
        raise Refused("bad trace id or month")
    rec = {"status": "archived", "problems": [], "head": None, "events": 0, "files": 0, "files_bytes": 0,
           "not_archived": [], "absent_named": 0}
    tpath = os.path.join(src, "trace.jsonl")
    try:
        _no_links(src, tpath)
        data = _read_regular(tpath, TRACE_CAP)
    except FileNotFoundError:
        rec.update(status="no_trace_file", problems=["the artifact holds no trace.jsonl"])
        return rec
    except (Refused, OSError) as e:
        rec.update(status="not_archived", problems=[f"trace.jsonl not archived: {e}"])
        return rec
    lines = [ln for ln in data.decode("utf-8", "replace").split("\n") if ln.strip()]
    problems = list(tr.validate(lines))
    ids = set()
    for raw in lines:
        try:
            ids.add(json.loads(raw)["trace"]["trace_id"])
        except (ValueError, KeyError, TypeError):
            pass
    if ids and ids != {tid}:
        problems.append(f"the trace names {', '.join(sorted(str(i) for i in ids))[:200]}, not {tid}, the id of its run")
    if tr.holds_secret(data, env):
        rec.update(status="not_archived", problems=["trace.jsonl holds the value of a model credential; not archived"])
        return rec
    who = foreign_spdx(data)
    if who:
        rec.update(status="not_archived", problems=[f"trace.jsonl starts with SPDX identifier {who} (g0 would fail)"])
        return rec
    rec["head"] = tr.head_digest([ln.rstrip("\r") for ln in lines])
    rec["events"] = len(lines)
    rec["problems"] = [p[:300] for p in problems[:20]] + ([f"... {len(problems) - 20} more"] if len(problems) > 20 else [])
    if problems:
        rec["status"] = "archived_invalid"
    base = f"{month}/{tid}"
    _write_new(out_dir, f"{base}/trace.jsonl", data)       # the bytes as published; never rewritten
    named = _named(lines)
    fdir = os.path.join(src, "files")
    present = []
    if os.path.lexists(fdir):
        if os.path.islink(fdir) or not os.path.isdir(fdir):
            rec["not_archived"].append({"name": "files", "reason": "files/ is not a directory"})
        else:
            present = sorted(os.listdir(fdir))
    seen = set()
    for fn in present:
        p = os.path.join(fdir, fn)
        label = fn if HEX_RX.match(fn) else fn[:80]

        def skip(reason):
            rec["not_archived"].append({"name": label, "reason": reason})
        if not HEX_RX.match(fn):
            skip("its name is not a sha256 digest")
            continue
        seen.add(fn)
        if fn not in named:
            skip("no event of the trace names it")
            continue
        try:
            blob = _read_regular(p, FILES_PER_RUN)
        except (Refused, OSError) as e:
            skip(f"not read: {e}")
            continue
        if hashlib.sha256(blob).hexdigest() != fn:
            skip("its bytes do not match its digest")
            continue
        if tr.holds_secret(blob, env):
            skip("it holds the value of a model credential")
            continue
        who = foreign_spdx(blob)
        if who:
            skip(f"its first lines carry SPDX identifier {who} (g0 would fail)")
            continue
        if rec["files_bytes"] + len(blob) > FILES_PER_RUN:
            skip(f"over the per-run cap of {FILES_PER_RUN} bytes")
            continue
        if budget["total"] + len(blob) > FILES_TOTAL:
            skip(f"over the total cap of {FILES_TOTAL} bytes")
            continue
        _write_new(out_dir, f"{base}/files/{fn}", blob)
        rec["files"] += 1
        rec["files_bytes"] += len(blob)
        budget["total"] += len(blob)
    rec["absent_named"] = len(named - seen)   # named by digest only (inputs are not stored) or never stored
    return rec


def run_facts(repo: str, rid, gh) -> dict:
    raw = gh(["gh", "api", f"repos/{repo}/actions/runs/{int(rid)}", "-q", RUN_JQ])
    d = json.loads(raw)
    created = str(d.get("created_at") or "")
    if not DATE_RX.match(created[:10]):
        raise ValueError("no created_at")
    return {"month": created[:7], "created_at": created, "conclusion": d.get("conclusion")}


def collect(since: str, until: str, out_dir: str, repo: str, gh=None, archive_dir: str = ARCHIVE,
            traces_dir: str = HAND_TRACES, env=None, say=print, checkpoints_dir: str = None) -> dict:
    """List, download, check and copy. Returns {"index": [lines], "skipped": [...], "listing": [problems]}."""
    m = _metrics()
    tr = _trace()
    gh = gh or m.run_cmd
    if not REPO_RX.match(repo or ""):
        raise ValueError("repo must be OWNER/NAME")
    start, end = window(since, until)
    if os.path.lexists(out_dir) and (os.path.islink(out_dir) or not os.path.isdir(out_dir) or os.listdir(out_dir)):
        raise ValueError(f"{out_dir} must be a new or empty directory")
    os.makedirs(out_dir, exist_ok=True)
    known_archived, known_hand = archived_ids(archive_dir), hand_ids(traces_dir)
    sealed = checkpointed_months(checkpoints_dir)
    index, skipped, listing = [], [], []
    budget = {"total": 0}
    with tempfile.TemporaryDirectory(prefix="factory-archive-") as tmp:
        for wf, artifact in m.WORKFLOWS.items():
            ids = set()
            for c in m.CONCLUSIONS:
                ids.update(m.list_runs(repo, wf, c, start, end, gh, listing))
            for rid in sorted(ids):
                if not isinstance(rid, int) or isinstance(rid, bool) or rid <= 0:
                    listing.append(f"{wf}: a run id that is not a positive integer was listed; ignored")
                    continue
                tid = tr.trace_id(repo, rid)
                if tid in known_archived or tid in known_hand:
                    skipped.append({"trace_id": tid, "run": rid, "workflow": wf,
                                    "why": "already archived" if tid in known_archived else "committed by hand"})
                    continue
                line = {"entry": "run", "trace_id": tid, "run": rid, "workflow": wf, "artifact": artifact,
                        "status": None, "problems": [], "not_archived": []}
                try:
                    facts = run_facts(repo, rid, gh)
                except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, ValueError, TypeError) as e:
                    line.update(status="no_run_facts", problems=[f"the run could not be read ({type(e).__name__})"])
                    index.append(line)
                    continue
                line.update(month=facts["month"], created_at=facts["created_at"], conclusion=facts["conclusion"])
                if not MONTH_RX.match(facts["month"]):
                    line.update(status="no_run_facts", problems=["created_at is not a date"])
                    index.append(line)
                    continue
                if facts["month"] in sealed:
                    line.update(status="not_archived", problems=[CHECKPOINTED.format(facts["month"])])
                    index.append(line)
                    continue
                dest = os.path.join(tmp, str(rid))
                try:
                    gh(["gh", "run", "download", str(rid), "--repo", repo, "-n", artifact, "-D", dest])
                except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
                    line.update(status="no_trace", problems=[f"no `{artifact}` artifact (before tracing, expired, or "
                                                             "the run published none)"])
                    index.append(line)
                    continue
                line.update(archive_run(dest, out_dir, tid, facts["month"], budget, env))
                if line["status"] in ("archived", "archived_invalid"):
                    line["path"] = f"{ARCHIVE_REL}/{facts['month']}/{tid}/"
                index.append(line)
                shutil.rmtree(dest, ignore_errors=True)
    for p in listing:
        index.append({"entry": "listing", "problem": p[:300]})
    _write_index(out_dir, index)
    for s in skipped:
        say(f"archive: skipped run {s['run']} ({s['workflow']}): {s['why']} ({s['trace_id']})")
    return {"index": index, "skipped": skipped, "listing": listing}


def _write_index(out_dir: str, lines: list) -> None:
    path = safe_path(out_dir, "index.jsonl")
    with open(path, "a", encoding="utf-8") as f:
        for ln in lines:
            f.write(json.dumps(ln, ensure_ascii=False, sort_keys=True) + "\n")


# ---------------------------------------------------------------- decisions (A1.3)
def _events(path: str) -> list:
    out = []
    try:
        data = _read_regular(path, TRACE_CAP)
    except (Refused, OSError):
        return out
    for raw in data.decode("utf-8", "replace").split("\n"):
        try:
            ev = json.loads(raw)
        except ValueError:
            continue
        if isinstance(ev, dict):
            out.append(ev)
    return out


def _traces_in(base: str) -> list:
    """[(month, trace id, trace.jsonl path)] under an archive-shaped directory."""
    out = []
    if not os.path.isdir(base) or os.path.islink(base):
        return out
    for month in sorted(os.listdir(base)):
        mdir = os.path.join(base, month)
        if not MONTH_RX.match(month) or os.path.islink(mdir) or not os.path.isdir(mdir):
            continue
        for tid in sorted(os.listdir(mdir)):
            p = os.path.join(mdir, tid, "trace.jsonl")
            if TID_RX.match(tid) and not os.path.islink(os.path.join(mdir, tid)) and os.path.isfile(p) \
                    and not os.path.islink(p):
                out.append((month, tid, p))
    return out


def _opened(events: list, tid: str):
    """The trace's pr.opened event (status ok) and its PR number, or (None, None)."""
    m = _metrics()
    for ev in events:
        try:
            if ev["op"]["name"] == "pr.opened" and ev["op"]["status"] == "ok" and ev["trace"]["trace_id"] == tid:
                attrs = ev.get("attrs") or {}
                n = m.pr_number(attrs.get("url")) or m.pr_number(attrs.get("pr"))
                if n:
                    return ev, n
        except (KeyError, TypeError):
            continue
    return None, None


def _actor(login, is_bot) -> dict:
    if not isinstance(login, str) or not LOGIN_RX.match(login):
        return None
    bot = bool(is_bot) or login.endswith("[bot]")
    return {"kind": "bot" if bot else "person", "id": login}


def decide(pr: dict, repo: str, number: int, gh):
    """(event name, actor, occurred_at, attrs) for a merged or closed pull request, or (None, why)."""
    state = pr.get("state")
    url = pr.get("url") or ""
    if url != f"https://github.com/{repo}/pull/{number}":
        return None, f"PR #{number}: GitHub returned another pull request ({url[:80]})"
    if state == "OPEN":
        return None, f"PR #{number} is open; its decision waits for a later archive"
    if state == "MERGED":
        by = pr.get("mergedBy") or {}
        actor = _actor(by.get("login"), by.get("is_bot"))
        at = pr.get("mergedAt") or ""
        commit = (pr.get("mergeCommit") or {}).get("oid")
        if not actor or not _utc(at):
            return None, f"PR #{number} is merged, but who merged it or when was not reported"
        attrs = {"pr": number, "url": url, "source": SOURCE, "time_basis": "pr_merged_at",
                 "merge_commit": commit if isinstance(commit, str) and SHA_RX.match(commit) else None}
        if actor["kind"] == "bot":
            attrs["note"] = "merged by a bot account, not a person"
        return ("human.merged", actor, at, attrs), None
    if state == "CLOSED":
        raw = gh(["gh", "api", f"repos/{repo}/issues/{number}/events", "--paginate", "-q", CLOSED_JQ])
        closes = []
        for ln in raw.decode("utf-8", "replace").splitlines():
            try:
                closes.append(json.loads(ln))
            except ValueError:
                continue
        last = closes[-1] if closes else {}
        actor = _actor(last.get("login"), last.get("type") == "Bot")
        at = last.get("created_at") or ""
        if not actor or not _utc(at):
            return None, f"PR #{number} is closed, but GitHub did not report who closed it; nothing is written"
        attrs = {"pr": number, "url": url, "source": SOURCE, "time_basis": "pr_closed_event", "merge_commit": None}
        if actor["kind"] == "bot":
            attrs["note"] = "closed by a bot account, not a person"
        return ("human.closed", actor, at, attrs), None
    return None, f"PR #{number}: state {str(state)[:20]} is not one the archive records"


def _utc(ts) -> bool:
    return isinstance(ts, str) and re.match(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$", ts)


def decisions(out_dir: str, repo: str, gh=None, archive_dir: str = ARCHIVE, env=None, say=print,
              checkpoints_dir: str = None) -> list:
    """For each archived trace (in out_dir and in archive_dir) with a pr.opened and no decision yet: read the pull
    request (read-only) and, when it was merged or closed, write out_dir/<month>/<tid>/append.jsonl holding ONE
    human.merged / human.closed event. trace.jsonl is never touched. Returns the index lines written."""
    m = _metrics()
    tr = _trace()
    gh = gh or m.run_cmd
    if not REPO_RX.match(repo or ""):
        raise ValueError("repo must be OWNER/NAME")
    os.makedirs(out_dir, exist_ok=True)
    done, written = set(), []
    sealed = checkpointed_months(checkpoints_dir)
    for base in (out_dir, archive_dir):
        for month, tid, path in _traces_in(base):
            if tid in done:
                continue
            done.add(tid)
            rel = f"{month}/{tid}/append.jsonl"
            if any(os.path.lexists(os.path.join(b, month, tid, "append.jsonl")) for b in (out_dir, archive_dir)):
                continue          # written once: a decision already archived (or written this run) stays the only one
            events = _events(path)
            if any((ev.get("op") or {}).get("name") in ("human.merged", "human.closed") for ev in events):
                continue          # the trace already holds the decision (a reconstruction)
            opened, number = _opened(events, tid)
            if not opened:
                continue
            if month in sealed:
                say(f"archive: {tid}: PR #{number}: {CHECKPOINTED.format(month)}; no decision is appended")
                written.append({"entry": "decision_not_written", "trace_id": tid, "month": month, "pr": number,
                                "reason": CHECKPOINTED.format(month)})
                continue
            try:
                raw = gh(["gh", "pr", "view", str(number), "--repo", repo, "--json", PR_JSON])
                pr = json.loads(raw)
                got, why = decide(pr, repo, number, gh)
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, ValueError, TypeError,
                    AttributeError) as e:
                got, why = None, f"PR #{number} could not be read ({type(e).__name__})"
            if not got:
                say(f"archive: {tid}: {why}")
                continue
            name, actor, at, attrs = got
            target = safe_path(out_dir, rel)
            run = opened.get("run")
            if not isinstance(run, dict):
                continue
            root = tr.attempt_span_id(tid, run.get("attempt") or 1)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            em = tr.Emitter(target, PRODUCER, tid, run, {"kind": "job", "id": PRODUCER}, env=env)
            ev = em.emit(name, "ok", parent_span_id=root, actor=actor, occurred_at=at,
                         causation_id=opened.get("event_id") if isinstance(opened.get("event_id"), str) else None,
                         evidence=[attrs["url"]], attrs=attrs)
            lines = tr.read_lines(target) if os.path.exists(target) else []
            probs = tr.validate(lines) if ev else ["the event could not be written"]
            if probs or len(lines) != 1:
                if os.path.exists(target):
                    os.unlink(target)
                say(f"archive: {tid}: {name} not written: {'; '.join(probs)[:300]}")
                continue
            line = {"entry": "decision", "trace_id": tid, "month": month, "pr": number, "event": name,
                    "actor": f"{actor['kind']}:{actor['id']}", "at": at, "merge_commit": attrs.get("merge_commit"),
                    "source": SOURCE, "path": f"{ARCHIVE_REL}/{rel}"}
            if actor["kind"] == "bot":
                line["note"] = attrs["note"]
                say(f"archive: {tid}: PR #{number} was decided by a bot account ({actor['id']}); recorded as bot:, "
                    "not as a person")
            written.append(line)
    if written:
        _write_index(out_dir, written)
    return [w for w in written if w["entry"] == "decision"]


# ---------------------------------------------------------------- check and install (the propose job, trusted copy)
def check(src: str) -> list:
    """Every reason DIR may not be installed: a link, a non-regular file, a path outside the layout, a file whose
    bytes do not match its name, a cap exceeded. Empty = it may be installed."""
    out = []
    src = os.path.abspath(src)
    if os.path.islink(src) or not os.path.isdir(src):
        return [f"{src} is not a directory"]
    total, per_run = 0, {}
    for dirpath, dirnames, filenames in os.walk(src, followlinks=False):
        for d in list(dirnames):
            p = os.path.join(dirpath, d)
            if os.path.islink(p):
                out.append(f"{os.path.relpath(p, src)}: a link")
                dirnames.remove(d)
        for fn in filenames:
            p = os.path.join(dirpath, fn)
            rel = os.path.relpath(p, src).replace(os.sep, "/")
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                out.append(f"{rel}: a link")
                continue
            if not stat.S_ISREG(st.st_mode):
                out.append(f"{rel}: not a regular file")
                continue
            if not any(rx.match(rel) for rx in LAYOUT):
                out.append(f"{rel}: not a path the archive writes")
                continue
            parts = rel.split("/")
            cap = INDEX_CAP if rel == "index.jsonl" else APPEND_CAP if parts[-1] == "append.jsonl" else \
                TRACE_CAP if parts[-1] == "trace.jsonl" else FILES_PER_RUN
            if st.st_size > cap:
                out.append(f"{rel}: {st.st_size} bytes, over its cap of {cap}")
                continue
            if len(parts) == 4:     # <month>/<tid>/files/<hex>
                with open(p, "rb") as f:
                    if hashlib.sha256(f.read()).hexdigest() != parts[3]:
                        out.append(f"{rel}: its bytes do not match its name")
                per_run[parts[1]] = per_run.get(parts[1], 0) + st.st_size
                total += st.st_size
            elif parts[-1] == "trace.jsonl" or parts[-1] == "append.jsonl":
                with open(p, "rb") as f:
                    if foreign_spdx(f.read(2048)):
                        out.append(f"{rel}: starts with a foreign SPDX identifier")
    for tid, n in sorted(per_run.items()):
        if n > FILES_PER_RUN:
            out.append(f"{tid}: {n} bytes of files/, over the per-run cap of {FILES_PER_RUN}")
    if total > FILES_TOTAL:
        out.append(f"{total} bytes of files/ in all, over the total cap of {FILES_TOTAL}")
    return out


def payload(src: str) -> list:
    """The relative paths of the traces and appends in a checked DIR (what makes it worth a pull request)."""
    out = []
    for dirpath, _dirs, filenames in os.walk(src, followlinks=False):
        for fn in filenames:
            if fn in ("trace.jsonl", "append.jsonl"):
                out.append(os.path.relpath(os.path.join(dirpath, fn), src).replace(os.sep, "/"))
    return sorted(out)


def index_name(date: str) -> str:
    """Where a week's index.jsonl is installed: a file of the month directory, which checkpoint.py covers."""
    return f"{date[:7]}/index-{date}.jsonl"


def install(src: str, dest: str, date: str, checkpoints_dir: str = None) -> tuple:
    """(exit code, message). Check src, then copy every file into dest (the archive) as a NEW file: an existing
    file is never overwritten, and index.jsonl becomes <YYYY-MM>/index-<date>.jsonl. Nothing is written into a
    month that has a checkpoint (checkpoints_dir, by default the archive's sibling checkpoints/), and an
    append.jsonl is installed only beside a trace.jsonl (checkpoint.py refuses a trace directory without one).
    3 = nothing new, nothing written."""
    if not DATE_RX.match(date or ""):
        return 1, "date must be YYYY-MM-DD"
    dest_abs = os.path.abspath(dest)
    if dest_abs.replace(os.sep, "/").rstrip("/").split("/")[-4:] != ARCHIVE_REL.split("/") \
            or os.path.realpath(dest_abs) != dest_abs:
        return 1, f"the destination must be {ARCHIVE_REL}, reached through no link"
    probs = check(src)
    if probs:
        return 1, "refused: " + "; ".join(probs[:20])
    new = payload(src)
    if not new:
        return 3, "nothing new to archive"
    sealed = checkpointed_months(checkpoints_dir if checkpoints_dir is not None
                                 else os.path.join(os.path.dirname(dest_abs), "checkpoints"))
    for rel in new:
        if rel.endswith("/append.jsonl"):
            tdir = rel[:-len("append.jsonl")]
            if not any(os.path.isfile(os.path.join(b, *tdir.split("/"), "trace.jsonl")) for b in (src, dest_abs)):
                return 1, f"refused: {rel} has no trace.jsonl beside it, in the collection or in the archive"
    plan = []
    for dirpath, _dirs, filenames in os.walk(src, followlinks=False):
        for fn in filenames:
            rel = os.path.relpath(os.path.join(dirpath, fn), src).replace(os.sep, "/")
            to = index_name(date) if rel == "index.jsonl" else rel
            target = os.path.join(dest_abs, *to.split("/"))
            if to[:7] in sealed:
                return 1, f"refused: {ARCHIVE_REL}/{to}: " + CHECKPOINTED.format(to[:7])
            if os.path.lexists(target):
                return 1, f"refused: {ARCHIVE_REL}/{to} already exists; the archive only adds files"
            plan.append((os.path.join(dirpath, fn), to, target))
    for p, to, target in sorted(plan, key=lambda x: x[1]):
        d = os.path.dirname(target)
        os.makedirs(d, exist_ok=True)
        if os.path.realpath(d) != d or os.path.commonpath([dest_abs, d]) != dest_abs:
            return 1, f"refused: {to} would be written through a link"
        with open(p, "rb") as f:
            data = f.read()
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o644)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
    return 0, f"installed {len(plan)} file(s): {len(new)} trace or decision file(s)"


# ---------------------------------------------------------------- the pull request body
def read_index(src: str) -> list:
    p = os.path.join(src, "index.jsonl")
    out = []
    if not os.path.isfile(p) or os.path.islink(p):
        return out
    with open(p, encoding="utf-8", errors="replace") as f:
        for ln in f:
            try:
                d = json.loads(ln)
            except ValueError:
                continue
            if isinstance(d, dict):
                out.append(d)
    return out


def _cell(v, cap: int = 120) -> str:
    s = " ".join(str(v).split())[:cap]
    return s.replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;").replace("@", "@​")


def pr_body(src: str, date: str) -> str:
    idx = read_index(src)
    runs = [d for d in idx if d.get("entry") == "run"]
    decs = [d for d in idx if d.get("entry") == "decision"]
    lst = [d for d in idx if d.get("entry") == "listing"]
    held = [d for d in idx if d.get("entry") == "decision_not_written"]
    out = [f"Factory trace archive for the week ending {_cell(date, 10)} (ADR 0085 Amendment A1.1, A1.3), written by "
           "`.github/workflows/factory-archive.yml` from the runs' published `factory-trace` / `heal-trace` artifacts. "
           "Read-only collection; checked again by a trusted copy of `tools/factory/archive.py` before this commit. "
           "Not auto-merged: a person reviews and merges it.", "",
           f"Runs: {len(runs)} listed; {sum(1 for d in runs if d.get('status') == 'archived')} archived valid, "
           f"{sum(1 for d in runs if d.get('status') == 'archived_invalid')} archived with problems, "
           f"{sum(1 for d in runs if d.get('status') not in ('archived', 'archived_invalid'))} not archived. "
           f"Decisions: {len(decs)}.", ""]
    if runs:
        out += ["| Run | Workflow | Trace | Status | Files | Not archived | Problems |", "|---|---|---|---|---|---|---|"]
        for d in runs:
            na = [x for x in d.get("not_archived") or [] if isinstance(x, dict)]
            shown = "; ".join(f"{str(x.get('name', ''))[:12]}: {x.get('reason', '')}" for x in na[:3])
            if len(na) > 3:
                shown += f" (+{len(na) - 3})"
            probs = "; ".join(str(p) for p in d.get("problems") or [])
            out.append(f"| {_cell(d.get('run'))} | {_cell(d.get('workflow'))} | `{_cell(d.get('trace_id'), 40)}` | "
                       f"{_cell(d.get('status'))} | {_cell(d.get('files', 0))} ({_cell(d.get('files_bytes', 0))} B) | "
                       f"{_cell(shown, 200) or 'none'} | {_cell(probs, 200) or 'none'} |")
        out.append("")
    if decs:
        out += ["| Trace | PR | Event | Actor | Merge commit |", "|---|---|---|---|---|"]
        for d in decs:
            out.append(f"| `{_cell(d.get('trace_id'), 40)}` | #{_cell(d.get('pr'))} | {_cell(d.get('event'))} | "
                       f"{_cell(d.get('actor'))}{' (a bot)' if d.get('note') else ''} | {_cell(d.get('merge_commit') or 'none', 40)} |")
        out.append("")
    if held:
        out += ["Decisions not appended:", ""] + [f"- `{_cell(d.get('trace_id'), 40)}` (PR #{_cell(d.get('pr'))}): "
                                                  f"{_cell(d.get('reason'), 200)}" for d in held] + [""]
    if lst:
        out += ["Listing problems (the listing may be incomplete):", ""] + [f"- {_cell(d.get('problem'), 300)}" for d in lst] + [""]
    return "\n".join(out)[:60000] + "\n"


# ---------------------------------------------------------------- CLI
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    wp = sub.add_parser("window")
    wp.add_argument("--since", default="")
    wp.add_argument("--until", default="")
    cp = sub.add_parser("collect")
    cp.add_argument("--since", required=True)
    cp.add_argument("--until", required=True)
    cp.add_argument("--out", required=True)
    cp.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", "hookprobe/hookprobe"))
    dp = sub.add_parser("decisions")
    dp.add_argument("--out", required=True)
    dp.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", "hookprobe/hookprobe"))
    sub.add_parser("check").add_argument("--dir", required=True)
    sub.add_parser("new").add_argument("--dir", required=True)
    ip = sub.add_parser("install")
    ip.add_argument("--from", dest="src", required=True)
    ip.add_argument("--to", required=True)
    ip.add_argument("--date", required=True)
    bp = sub.add_parser("pr-body")
    bp.add_argument("--dir", required=True)
    bp.add_argument("--date", required=True)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "window":
            ds, du = default_window()
            since, until = a.since or ds, a.until or du
            window(since, until)
            print(f"{since} {until}")
            return 0
        if a.cmd == "collect":
            res = collect(a.since, a.until, a.out, a.repo)
            runs = [d for d in res["index"] if d["entry"] == "run"]
            for d in runs:
                print(f"archive: run {d['run']} ({d['workflow']}) {d['trace_id']}: {d['status']}"
                      + (f", {d.get('files', 0)} file(s), {len(d['not_archived'])} not archived" if 'files' in d else "")
                      + (f"; {d['problems'][0]}" if d["problems"] else ""))
            for p in res["listing"]:
                print(f"archive: incomplete listing: {p}")
            print(f"archive: {len(runs)} run(s) in the index, {len(res['skipped'])} skipped as already kept")
            return 0
        if a.cmd == "decisions":
            got = decisions(a.out, a.repo)
            for d in got:
                print(f"archive: {d['trace_id']}: {d['event']} by {d['actor']} (PR #{d['pr']})")
            print(f"archive: {len(got)} decision(s) written")
            return 0
        if a.cmd == "check":
            probs = check(a.dir)
            for p in probs:
                print(f"archive: FAIL {p}")
            if not probs:
                print(f"archive: {a.dir}: ok ({len(payload(a.dir))} trace or decision file(s))")
            return 1 if probs else 0
        if a.cmd == "new":
            print("true" if not check(a.dir) and payload(a.dir) else "false")
            return 0
        if a.cmd == "install":
            code, msg = install(a.src, a.to, a.date)
            print(f"archive: {msg}")
            return code
        if not DATE_RX.match(a.date):
            raise ValueError("date must be YYYY-MM-DD")
        sys.stdout.write(pr_body(a.dir, a.date))
        return 0
    except (ValueError, OSError) as e:
        print(f"archive: FAIL {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
