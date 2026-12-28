#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The factory trace archive (ADR 0085 Amendment A1.1) and the person's merge (A1.3, gap O5).

    archive.py window [--since D] [--until D]           the week to collect (default: the seven days before today)
    archive.py collect --since D --until D --out DIR [--repo R] [--ci/--no-ci] [--decisions/--no-decisions]
                       [--ref origin/main]
                                                         read-only: every completed factory.yml / autoheal.yml run
                                                         created in [since, until] (UTC days), its published trace
                                                         checked and copied into DIR, one index line per run;
                                                         (--ci, the default) the CI traces A2.2 keeps (below); and
                                                         (--decisions, the default) the decision trace of every ADR
                                                         changed in the window (below)
    archive.py decisions --out DIR [--repo R] [--traces D]
                                                         read-only: for each archived run whose pull request was
                                                         merged or closed, one human.merged / human.closed event in
                                                         an append.jsonl beside the trace (written once per trace),
                                                         after a merge preceded by one human.approved per APPROVED
                                                         review (the commit it was given on; VAE v1 M7), and
                                                         the required checks on the merged head (ADR 0085 A4);
                                                         a trace committed by hand under D (docs/factory/traces/) is
                                                         decided too, copied byte for byte beside its append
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
person committed by hand under docs/factory/traces/ are skipped. Once the pull request a committed trace opened is
decided, `decisions` archives that trace (its committed bytes, never its artifact, never edited) with the decision's
append.jsonl under <YYYY-MM>/<trace id>/, so every decision sits beside a trace.jsonl in the archive.

CI traces (ADR 0085 A2.2, A2.3): the traces `trace.py ci-emit` / `metal-emit` / `release-emit` publish from ci.yml,
nightly.yml, arm-gates.yml, build-heqk.yml (the QEMU gate), release.yml and metal.yml (CI_WORKFLOWS). The retention
rule: every completed release, metal, nightly and arm-gates run created in the window; ci.yml and build-heqk.yml
runs of event `push` on main created in the window; and, for each pull request merged in the window, only the LAST
completed ci.yml and build-heqk.yml `pull_request` run on its head commit.
The CI runs of an unmerged pull request are never archived (they expire after 90 days with their artifacts). The
parts of one run (one trace.jsonl per job or results file, all with the run's trace id) are read from its
artifacts (regular files only, no link, PART_DEPTH deep, TRACE_CAP) and merged as `trace.py merge` does into one
trace.jsonl, with no files/; a run whose parts do not merge into a valid trace is archived as it is, its problems
named. At most CI_PER_WEEK CI traces per collection; the rest are listed `not_archived` (cap).

Decision traces (ADR 0088 D3.2): every ADR file (docs/adr/NNNN-*.md) that a commit on --ref committed in the window
changed is reconstructed by tools/factory/decisions.py (git, and `gh pr view`, read-only) and archived like a run,
<YYYY-MM>/<trace id>/trace.jsonl in the month of the ADR's last commit, with an index line of kind `decision`. The
trace id names the ADR's head commit, so a revision already archived is skipped, and a new revision is archived as
a new trace beside the older one, which stays. Every event is still `reconstructed` (written after the fact); an
ADR that cannot be reconstructed is named in the index, never guessed. At most DECISIONS_PER_WEEK per collection.
When the ADR's decision record (docs/factory/decisions/adr-NNNN/record.json) also changed in the window, its
`observed` events (`decisions.py emit`: alternatives, objections, experiments, evidence, the revision's why; never
an acceptance) are merged into the same trace, with the deny-list named by FACTORY_DENYLIST_FILE; without it the
index line says `emit: skipped, no deny-list: emit skipped` and only the reconstruction is archived.

Read-only towards GitHub: `gh api` GETs, `gh pr list` (merged pull requests), `gh run download` and `gh pr view`, through tools/factory/metrics.py's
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
PR_JSON = "number,url,state,mergedAt,mergedBy,mergeCommit,closedAt,headRefName,headRefOid,body"
# ADR 0084 A1: the last line of a proposal the factory opened ready with auto-merge (tools/factory/run.py
# AUTO_MERGE_MARK), and the timeline events GitHub writes when auto-merge is turned on for a pull request.
AUTO_MERGE_MARK = "<!-- factory-auto-merge -->"
AUTO_MERGE_EVENTS_JQ = '[.[] | select(.event == "auto_merge_enabled" or .event == "auto_squash_enabled" ' \
                       'or .event == "auto_rebase_enabled")] | length'
# VAE v1 M7: the APPROVED reviews of a merged pull request, each with the commit it was given on (read-only).
REVIEWS_JQ = ('.[] | select(.state == "APPROVED") | {id, login: .user.login, type: .user.type, commit_id, '
              'submitted_at}')
APPROVALS_CAP = 50
# ADR 0085 A4 (VAE v1 M7, a single operator's binding): the checks branch protection requires on main, as (workflow
# file, job name). ci.yml's final job `ci-ok` is "the ONE required status check" (its header). For a merged pull
# request the archive reads, read-only, the runs of each workflow on the merged head commit and their jobs (the
# Actions API, which the archive job's `actions: read` already allows; the checks API would need `checks: read`).
REQUIRED_CHECKS = (("ci.yml", "ci-ok"),)
HEAD_RUNS_CAP = 100      # runs of one workflow on one head commit: more is unreadable (nothing is written)
HEAD_RUNS_JQ = "[.total_count, [.workflow_runs[] | {id, head_sha, created_at}]]"
HEAD_JOBS_JQ = "[.total_count, [.jobs[] | {id, name, head_sha, status, conclusion, completed_at}]]"
CONCLUSION_RX = re.compile(r"^[a-z_]{1,32}$")
MISSING_CHECK = "missing"                          # no run of the job on the merged head
NOT_DONE_CHECK = "not_completed_before_merge"      # the job ran on the head, but finished after the merge or never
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


def hand_traces(traces_dir: str = HAND_TRACES) -> list:
    """[(trace id, path)] of the traces a person committed under docs/factory/traces/ (top level, *.jsonl, regular
    files, no link), the id read from the first line."""
    out = []
    if not traces_dir or not os.path.isdir(traces_dir):
        return out
    for fn in sorted(os.listdir(traces_dir)):
        p = os.path.join(traces_dir, fn)
        if not fn.endswith(".jsonl") or os.path.islink(p) or not os.path.isfile(p):
            continue
        with open(p, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    tid = json.loads(line)["trace"]["trace_id"]
                except (ValueError, KeyError, TypeError):
                    continue
                if isinstance(tid, str) and TID_RX.match(tid):
                    out.append((tid, p))
                break
    return out


def hand_ids(traces_dir: str = HAND_TRACES) -> set:
    """The trace ids of the traces a person committed under docs/factory/traces/ (top level, *.jsonl)."""
    return {tid for tid, _ in hand_traces(traces_dir)}


def copy_problems(root: str, traces_dir: str) -> list:
    """Every archived <month>/<tid>/trace.jsonl under root whose trace id is that of a trace committed by hand in
    traces_dir and whose bytes differ from it: the archive copies a committed trace (to hold its decision, A1.3)
    byte for byte, never another version of it."""
    out = []
    hand = {}
    for tid, p in hand_traces(traces_dir):
        hand.setdefault(tid, p)
    if not hand:
        return out
    for month, tid, path in _traces_in(root):
        if tid in hand:
            with open(path, "rb") as a, open(hand[tid], "rb") as b:
                if a.read() != b.read():
                    out.append(f"{month}/{tid}/trace.jsonl: not byte-identical to the committed trace "
                               f"{os.path.basename(hand[tid])} of the same id")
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
            traces_dir: str = HAND_TRACES, env=None, say=print, checkpoints_dir: str = None, ci: bool = False,
            ci_cap: int = None, decisions: bool = False, repo_dir: str = ROOT, ref: str = "origin/main",
            git=None) -> dict:
    """List, download, check and copy. Returns {"index": [lines], "skipped": [...], "listing": [problems]}.
    ci: also the CI traces (collect_ci, A2.2's retention rule); the CLI turns it on by default (--ci/--no-ci).
    decisions: also the decision trace of every ADR changed in the window (collect_decisions, ADR 0088 D3.2), from
    git at `ref` in repo_dir; the CLI turns it on by default (--decisions/--no-decisions)."""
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
    note_unfinished(repo, [*m.WORKFLOWS, *(CI_WORKFLOWS if ci else ())], start, end, gh, listing)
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
        if ci:
            collect_ci(repo, start, end, out_dir, tmp, gh, index, skipped, listing,
                       known_archived | known_hand, sealed, env, say, CI_PER_WEEK if ci_cap is None else ci_cap)
        if decisions:
            collect_decisions(repo, since, until, out_dir, tmp, gh, index, skipped, known_archived | known_hand,
                              sealed, env, say, budget, repo_dir=repo_dir, ref=ref, git=git)
    for p in listing:
        index.append({"entry": "listing", "problem": p[:300]})
    _write_index(out_dir, index)
    for s in skipped:
        say(f"archive: skipped run {s['run']} ({s['workflow']}): {s['why']} ({s['trace_id']})")
    return {"index": index, "skipped": skipped, "listing": listing}


# ---------------------------------------------------------------- CI traces (A2.2, A2.3)
# The workflows whose runs publish envelope traces written by `trace.py ci-emit` / `metal-emit`, and the artifacts
# that hold them (each artifact may hold several trace.jsonl, one per job or results file: the parts of one run).
CI_WORKFLOWS = {
    "release.yml": ("release-gates", "release-trace"),
    "metal.yml": ("metal-g6",),
    "ci.yml": ("gates-g0", "gates-g1", "gates-g3", "gates-g4-sbom"),
    "nightly.yml": ("nightly-traces",),
    "arm-gates.yml": ("arm-gates",),
    "build-heqk.yml": ("heqk-qemu-trace",),
    # the operator-dispatched tool-permission probe (phase 13, tools/factory/probe.py): run kind ci, type factory-probe
    "factory-probe.yml": ("factory-probe-trace",),
}
# The index line's kind. A release.yml run's trace has a ci part (its gates, ci-emit) and a release part (the
# candidate's artifact.built, release-emit); it is indexed as the release run it is.
CI_KIND = {"metal.yml": "metal", "release.yml": "release"}
CI_PR_WORKFLOW = "ci.yml"              # pushes to main, and the last run of each merged pull request
# The same rule for build-heqk.yml (the heqk QEMU gate, validate.sh). It is path-filtered (os/kernel, os/build,
# os/mission-control, ...), so a merged pull request with no run of it is normal and is not listed as missing.
CI_PR_WORKFLOWS = (CI_PR_WORKFLOW, "build-heqk.yml")
CI_MAIN = "main"
CI_PER_WEEK = 400                      # CI traces archived per collection; beyond it, `not_archived: cap`
PART_DEPTH = 4                         # how deep under an artifact a trace.jsonl is looked for
PARTS_MAX = 32                         # trace.jsonl files read per run
CI_RUNS_JQ = ('{total: .total_count, runs: [.workflow_runs[] | {id, status, conclusion, event, head_sha, head_branch, '
              'created_at, pull_requests: [.pull_requests[]?.number]}]}')
ARTS_JQ = "[.artifacts[] | {name, expired}]"
MERGED_JSON = "number,headRefOid,mergedAt"
MERGED_LIMIT = 1000
TS_RX = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")


def list_ci_runs(repo: str, wf: str, query: str, start, end, gh, problems: list) -> list:
    """Every completed run of `wf` matching `query` (extra &key=value filters), created in [start, end] when they
    are given: [{id, event, head_sha, head_branch, created_at, conclusion, pull_requests}]. As metrics.list_runs:
    a window at the listing cap is halved, and a listing that does not match total_count is a problem, never a
    silent undercount."""
    m = _metrics()
    created = f"&created={start.strftime(m.STAMP)}..{end.strftime(m.STAMP)}" if start is not None else ""
    q = f"repos/{repo}/actions/workflows/{wf}/runs?status=completed{query}{created}&per_page="
    where = f"{wf}{query}{created}"
    try:
        total = int(json.loads(gh(["gh", "api", q + "1", "-q", ".total_count"]) or b"null"))
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, ValueError, TypeError) as e:
        problems.append(f"{where}: total_count not read ({type(e).__name__})")
        return []
    if total == 0:
        return []
    if total >= m.LIST_CAP:
        if start is None or end <= start:
            problems.append(f"{where}: total_count {total} reaches the listing cap of {m.LIST_CAP}")
            return []
        mid = (start + (end - start) // 2).replace(microsecond=0)
        return (list_ci_runs(repo, wf, query, start, mid, gh, problems)
                + list_ci_runs(repo, wf, query, mid + datetime.timedelta(seconds=1), end, gh, problems))
    try:
        pages = m._pages(gh(["gh", "api", "--paginate", q + "100", "-q", CI_RUNS_JQ]).decode("utf-8", "replace"))
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, ValueError) as e:
        problems.append(f"{where}: listing failed ({type(e).__name__}); total_count {total}")
        return []
    out, got = [], set()
    for page in pages:
        for r in (page.get("runs") or []) if isinstance(page, dict) else []:
            if not isinstance(r, dict) or r.get("status") != "completed" or r.get("id") in got:
                continue
            got.add(r.get("id"))
            out.append(r)
    if len(out) != total:
        problems.append(f"{where}: listed {len(out)} of total_count {total}")
    return out


UNFINISHED = ("in_progress", "queued", "waiting")
WAITS_FOR_A_PERSON = ("release.yml", "metal.yml")   # an environment's reviewer may start the job days later
LOOK_BACK = datetime.timedelta(days=7)


def note_unfinished(repo: str, workflows, start, end, gh, problems: list) -> None:
    """Say which runs created in [start, end] have not finished: their traces are not in this collection, and the
    next one starts after they were created. A run of WAITS_FOR_A_PERSON is taken then all the same (LOOK_BACK)."""
    m = _metrics()
    window = f"{start.strftime(m.STAMP)}..{end.strftime(m.STAMP)}"
    for wf in workflows:
        for status in UNFINISHED:
            q = f"repos/{repo}/actions/workflows/{wf}/runs?created={window}&status={status}&per_page=100"
            try:
                ids = json.loads(gh(["gh", "api", q, "-q", "[.workflow_runs[].id]"]) or b"null")
                ids = [i for i in ids if isinstance(i, int)]
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, ValueError, TypeError) as e:
                problems.append(f"{wf} {status} {window}: not listed ({type(e).__name__})")
                continue
            for i in ids:
                problems.append(f"{wf} run {i} had not finished ({status}): not collected. " + (
                    "The next weekly collection looks back for it" if wf in WAITS_FOR_A_PERSON else
                    f"Collect again from {start.date().isoformat()} once it has"))


def merged_prs(repo: str, since: str, until: str, gh, problems: list) -> list:
    """[(number, head sha)] of the pull requests merged in [since, until] (read-only search)."""
    try:
        raw = gh(["gh", "pr", "list", "--repo", repo, "--state", "merged", "--search", f"merged:{since}..{until}",
                  "--json", MERGED_JSON, "--limit", str(MERGED_LIMIT)])
        prs = json.loads(raw)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, ValueError, TypeError) as e:
        problems.append(f"merged pull requests {since}..{until}: not listed ({type(e).__name__})")
        return []
    if not isinstance(prs, list):
        problems.append(f"merged pull requests {since}..{until}: not a list")
        return []
    if len(prs) >= MERGED_LIMIT:
        problems.append(f"merged pull requests {since}..{until}: {len(prs)} reach the listing limit of {MERGED_LIMIT}")
    out = []
    for p in prs:
        n = p.get("number") if isinstance(p, dict) else None
        sha = p.get("headRefOid") if isinstance(p, dict) else None
        if not isinstance(n, int) or isinstance(n, bool) or n <= 0 or not isinstance(sha, str) or not SHA_RX.match(sha):
            problems.append("a merged pull request without a usable number or head commit was listed; ignored")
            continue
        out.append((n, sha))
    return sorted(set(out))


def ci_candidates(repo: str, start, end, gh, listing: list, index: list) -> list:
    """A2.2's retention rule, as [(workflow, run, subject)]: every completed release / metal / nightly / arm-gates
    run created in the window; ci.yml and build-heqk.yml (CI_PR_WORKFLOWS) runs of event `push` on main created in
    the window; and, for each pull request merged in the window, only the LAST completed `pull_request` run of each
    of them on its head commit (whenever it ran). The CI runs of a pull request that was not merged are never kept
    (they expire with their artifacts). A merged pull request with no ci.yml run is listed `ci_missing`; one with no
    build-heqk.yml run is not (that workflow is path-filtered).
    In the order the cap (CI_PER_WEEK) spends: release, metal, nightly, the merged pull requests' runs (the CI gates
    of a change: ci.yml, then build-heqk.yml's QEMU gate, per pull request), ci.yml pushes to main, build-heqk.yml
    pushes to main, then arm-gates (one run per push to main, as ci.yml), then every completed factory-probe.yml run
    (operator-dispatched, phase 13)."""
    def every(wf, query=""):
        since = start - LOOK_BACK if wf in WAITS_FOR_A_PERSON else start   # a run already archived is skipped
        return [(wf, r, {"commits": [r["head_sha"]] if SHA_RX.match(str(r.get("head_sha"))) else [], "pr": None})
                for r in list_ci_runs(repo, wf, query, since, end, gh, listing)
                if not query or (r.get("event") == "push" and r.get("head_branch") == CI_MAIN)]
    res = every("release.yml") + every("metal.yml") + every("nightly.yml")
    for n, sha in merged_prs(repo, start.date().isoformat(), end.date().isoformat(), gh, listing):
        for wf in CI_PR_WORKFLOWS:
            runs = [r for r in list_ci_runs(repo, wf, f"&event=pull_request&head_sha={sha}", None, None, gh, listing)
                    if r.get("event") == "pull_request" and r.get("head_sha") == sha
                    and (not r.get("pull_requests") or n in r["pull_requests"])]
            if not runs:
                if wf == CI_PR_WORKFLOW:
                    index.append({"entry": "ci_missing", "pr": n, "head_sha": sha,
                                  "reason": "no completed ci.yml pull_request run on its head commit"})
                continue
            last = max(runs, key=lambda r: (str(r.get("created_at")),
                                            r.get("id") if isinstance(r.get("id"), int) else 0))
            res.append((wf, last, {"commits": [sha], "pr": n}))
    pushes = []
    for wf in CI_PR_WORKFLOWS:
        pushes += every(wf, f"&event=push&branch={CI_MAIN}")
    return res + pushes + every("arm-gates.yml") + every("factory-probe.yml")


def trace_parts(root: str) -> tuple:
    """([(relative path, lines)], [{"name", "reason"}]): every trace.jsonl under root (at most PART_DEPTH deep,
    PARTS_MAX of them), regular files only, no link, each under TRACE_CAP and all together under TRACE_CAP."""
    parts, refused, total = [], [], 0
    if os.path.islink(root) or not os.path.isdir(root):
        return parts, refused
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = os.path.relpath(dirpath, root)
        depth = 0 if rel_dir == "." else len(rel_dir.split(os.sep))
        for d in sorted(dirnames):
            if os.path.islink(os.path.join(dirpath, d)):
                refused.append({"name": os.path.relpath(os.path.join(dirpath, d), root).replace(os.sep, "/")[:120],
                                "reason": "a link; not followed"})
        dirnames[:] = sorted(d for d in dirnames if not os.path.islink(os.path.join(dirpath, d))) \
            if depth < PART_DEPTH else []
        for fn in sorted(filenames):
            if fn != "trace.jsonl":
                continue
            p = os.path.join(dirpath, fn)
            rel = os.path.relpath(p, root).replace(os.sep, "/")[:120]
            if len(parts) >= PARTS_MAX:
                refused.append({"name": rel, "reason": f"more than {PARTS_MAX} parts"})
                continue
            try:
                data = _read_regular(p, TRACE_CAP)
            except (Refused, OSError) as e:
                refused.append({"name": rel, "reason": f"not read: {e}"})
                continue
            if total + len(data) > TRACE_CAP:
                refused.append({"name": rel, "reason": f"the parts together are over the {TRACE_CAP}-byte cap"})
                continue
            total += len(data)
            parts.append((rel, [ln for ln in data.decode("utf-8", "replace").split("\n") if ln.strip()]))
    return sorted(parts, key=lambda x: x[0]), refused


def archive_ci_run(dl: str, out_dir: str, tid: str, month: str, budget: dict, env=None) -> dict:
    """The parts of one CI run (every trace.jsonl under dl), merged as `trace.py merge` does into one trace and
    archived through archive_run (validated, its trace id checked, never repaired; no files/: a CI trace names no
    stored artifact). A part that was refused leaves the trace incomplete: archived_invalid, the part named."""
    tr = _trace()
    parts, refused = trace_parts(dl)
    if not parts:
        return {"status": "no_trace", "parts": 0, "not_archived": refused,
                "problems": ["no trace.jsonl in the run's artifacts (before tracing, expired, or none published)"]
                + [f"{r['name']}: {r['reason']}" for r in refused]}
    merged = tr.merge_lines(lines for _, lines in parts)
    src = os.path.join(dl, ".merged")
    os.makedirs(src)
    with open(os.path.join(src, "trace.jsonl"), "wb") as f:
        f.write(("\n".join(merged) + "\n").encode("utf-8"))
    rec = archive_run(src, out_dir, tid, month, budget, env)
    rec["parts"] = len(parts)
    rec["not_archived"] = refused + rec["not_archived"]
    if refused and rec["status"] in ("archived", "archived_invalid"):
        rec["status"] = "archived_invalid"
        rec["problems"] = [f"incomplete: part {r['name']} not read ({r['reason']})" for r in refused] + rec["problems"]
    return rec


def run_artifacts(repo: str, rid: int, gh):
    """The names of a run's unexpired artifacts (one read-only listing, so a run that published none costs one call,
    not one download attempt per name), or None when the listing could not be read (then every name is tried)."""
    try:
        raw = gh(["gh", "api", f"repos/{repo}/actions/runs/{int(rid)}/artifacts?per_page=100", "-q", ARTS_JQ])
        arts = json.loads(raw)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, ValueError, TypeError):
        return None
    if not isinstance(arts, list):
        return None
    return {a["name"] for a in arts if isinstance(a, dict) and isinstance(a.get("name"), str) and not a.get("expired")}


# The API allowance the CI collection keeps in reserve. A collection over a wide window (2026-12-17: 1161 runs from
# 2026-12-10) can spend the job token's hourly allowance; every call after that fails, and each failed listing or
# download used to be recorded as an artifact "missing", which is not what happened. Below the reserve the
# collection stops and says so on every run it did not try, so a later, narrower collection takes them.
API_RESERVE = 50
RATE_LIMITED = ("the API allowance ran out ({} requests left of the hour's); not tried. Collect again later, with a "
                "narrower since/until")


def api_remaining(gh):
    """The core API requests left this hour (`gh api rate_limit`, which itself costs none), or None if unreadable."""
    try:
        n = json.loads(gh(["gh", "api", "rate_limit", "-q", ".resources.core.remaining"]))
    except Exception:  # noqa: BLE001  (unreadable: unknown, and the collection goes on as before)
        return None
    return n if isinstance(n, int) and not isinstance(n, bool) else None


def collect_ci(repo, start, end, out_dir, tmp, gh, index, skipped, listing, known, sealed, env, say, cap) -> None:
    """The CI traces of the window (ci_candidates), downloaded artifact by artifact (read-only), merged per run and
    archived under <YYYY-MM>/<trace id>/trace.jsonl with an index line of kind `ci` or `metal`."""
    tr = _trace()
    budget, taken, done = {"total": 0}, 0, set()
    for wf, r, subject in ci_candidates(repo, start, end, gh, listing, index):
        rid = r.get("id")
        if not isinstance(rid, int) or isinstance(rid, bool) or rid <= 0:
            listing.append(f"{wf}: a run id that is not a positive integer was listed; ignored")
            continue
        tid = tr.trace_id(repo, rid)
        if tid in done:
            continue
        done.add(tid)
        if tid in known:
            skipped.append({"trace_id": tid, "run": rid, "workflow": wf, "why": "already archived"})
            continue
        created = str(r.get("created_at") or "")
        line = {"entry": "run", "kind": CI_KIND.get(wf, "ci"), "trace_id": tid, "run": rid, "workflow": wf,
                "event": str(r.get("event") or "")[:40], "subject": subject, "artifact": list(CI_WORKFLOWS[wf]),
                "status": None, "problems": [], "not_archived": []}
        if not TS_RX.match(created):
            line.update(status="no_run_facts", problems=["created_at is not a time"])
            index.append(line)
            continue
        month = created[:7]
        line.update(month=month, created_at=created,
                    conclusion=r.get("conclusion") if isinstance(r.get("conclusion"), str) else None)
        if month in sealed:
            line.update(status="not_archived", problems=[CHECKPOINTED.format(month)])
            index.append(line)
            continue
        if taken >= cap:
            line.update(status="not_archived", problems=[f"over the cap of {cap} CI traces per collection"],
                        not_archived=[{"name": "trace.jsonl", "reason": "cap"}])
            index.append(line)
            continue
        left = api_remaining(gh)
        if left is not None and left < API_RESERVE:
            line.update(status="not_archived", problems=[RATE_LIMITED.format(left)],
                        not_archived=[{"name": "trace.jsonl", "reason": "rate_limit"}])
            index.append(line)
            continue
        dl = os.path.join(tmp, f"ci-{rid}")
        missing = []
        present = run_artifacts(repo, rid, gh)
        for i, name in enumerate(CI_WORKFLOWS[wf]):
            if present is not None and name not in present:
                missing.append(name)      # not published, or expired: no download is tried
                continue
            try:
                gh(["gh", "run", "download", str(rid), "--repo", repo, "-n", name, "-D", os.path.join(dl, str(i))])
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
                missing.append(name)
        line["artifacts_missing"] = missing
        line.update(archive_ci_run(dl, out_dir, tid, month, budget, env))
        if line["status"] in ("archived", "archived_invalid"):
            taken += 1
            line["path"] = f"{ARCHIVE_REL}/{month}/{tid}/"
        index.append(line)
        shutil.rmtree(dl, ignore_errors=True)
    say(f"archive: {taken} CI trace(s) archived (cap {cap})")


# ---------------------------------------------------------------- decision traces (ADR 0088 D3.2)
# Every ADR whose file changed in the window is reconstructed (tools/factory/decisions.py, git and `gh pr view`,
# read-only) and archived like a run: <YYYY-MM>/<trace id>/trace.jsonl, the month of the ADR's last commit. The trace
# id names the ADR's head commit (decisions.decision_trace_id), so the same revision is archived once and a new
# revision is a new trace beside the older one, which stays. Still `reconstructed`: written after the fact.
ADR_PATH_RX = re.compile(r"^docs/adr/([0-9]{4})-[^/]+\.md$")
DECISIONS_PER_WEEK = 50                # ADRs reconstructed per collection; beyond it, `not_archived: cap`
DENYLIST_ENV = "FACTORY_DENYLIST_FILE"  # the operator's deny-list (ADR 0088 A1.1), a path outside the workspace


def _decisions_mod():
    mod = sys.modules.get("factory_decisions")
    if mod is None:
        import importlib.util  # noqa: PLC0415
        _trace()           # decisions.py loads trace.py under the same name metrics does
        spec = importlib.util.spec_from_file_location("factory_decisions", os.path.join(HERE, "decisions.py"))
        mod = importlib.util.module_from_spec(spec)
        sys.modules["factory_decisions"] = mod
        spec.loader.exec_module(mod)
    return mod


def _git_in(repo_dir: str):
    def run(args) -> str:
        return subprocess.run(["git", "-C", repo_dir, *args], check=True, capture_output=True, text=True,
                              timeout=120).stdout
    return run


def changed_adrs(since: str, until: str, ref: str, git) -> list:
    """[(number, path at ref)] of every ADR file a commit on `ref` committed in [since, until] (UTC days) changed,
    that still exists at `ref`."""
    window(since, until)
    out = git(["log", ref, f"--since={since}T00:00:00Z", f"--until={until}T23:59:59Z", "--format=",
               "--name-only", "--", "docs/adr/"])
    at_ref = set(git(["ls-tree", "--name-only", ref, "docs/adr/"]).splitlines())
    seen = {}
    for p in out.splitlines():
        m = ADR_PATH_RX.match(p.strip())
        if m and p.strip() in at_ref:
            seen.setdefault(m.group(1), p.strip())
    return sorted(seen.items())


def collect_decisions(repo, since, until, out_dir, tmp, gh, index, skipped, known, sealed, env, say, budget,
                      repo_dir: str = ROOT, ref: str = "origin/main", git=None, cap: int = DECISIONS_PER_WEEK) -> None:
    dm = _decisions_mod()
    git = git or _git_in(repo_dir)
    try:
        adrs = changed_adrs(since, until, ref, git)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, ValueError) as e:
        index.append({"entry": "listing", "problem": f"decisions: the ADRs changed in the window could not be listed "
                                                     f"from git at {ref} ({type(e).__name__})"})
        return
    done = 0
    for number, path in adrs:
        did = f"adr:{number}"
        line = {"entry": "run", "kind": "decision", "decision_id": did, "adr": path, "run": None,
                "workflow": "decisions.py reconstruct", "status": None, "problems": [], "not_archived": []}
        try:
            head, committed = git(["log", "-1", "--format=%H%x09%cI", ref, "--", path]).strip().split("\t")
            month = dm.utc(committed)[:7]
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, ValueError) as e:
            line.update(status="no_run_facts", problems=[f"the ADR's last commit could not be read ({type(e).__name__})"])
            index.append(line)
            continue
        tid = dm.decision_trace_id(repo, did, head)
        line.update(trace_id=tid, head_commit=head, created_at=dm.utc(committed), month=month)
        if tid in known:
            skipped.append({"trace_id": tid, "run": did, "workflow": "decisions.py reconstruct",
                            "why": f"this revision (head {head[:12]}) is already archived"})
            continue
        if month in sealed:
            line.update(status="not_archived", problems=[CHECKPOINTED.format(month)])
            index.append(line)
            continue
        if done >= cap:
            line.update(status="not_archived", problems=[f"cap: at most {cap} decision traces per collection"])
            index.append(line)
            continue
        done += 1
        dest = os.path.join(tmp, f"decision-{number}")
        try:
            res = dm.reconstruct(repo_dir, ref, number, dest, repo=repo, per_revision=True,
                                 gh_fn=lambda args: gh(["gh", *args]))
        except Exception as e:  # noqa: BLE001 — named in the index, never guessed around
            line.update(status="not_reconstructed", problems=[f"decisions.py reconstruct failed ({type(e).__name__}: "
                                                              f"{str(e)[:160]})"])
            index.append(line)
            shutil.rmtree(dest, ignore_errors=True)
            continue
        if res["trace_id"] != tid:
            line.update(status="not_archived", problems=["the reconstruction's trace id is not its revision's"])
            index.append(line)
            shutil.rmtree(dest, ignore_errors=True)
            continue
        line["emit"] = emit_record(dm, git, repo, repo_dir, ref, since, until, number, head,
                                   os.path.join(dest, "trace.jsonl"), env)
        line.update(archive_run(dest, out_dir, tid, month, budget, env))
        line["gaps"] = len(res["gaps"])
        if line["status"] in ("archived", "archived_invalid"):
            line["path"] = f"{ARCHIVE_REL}/{month}/{tid}/"
            known.add(tid)
        index.append(line)
        shutil.rmtree(dest, ignore_errors=True)
        say(f"archive: {did} ({path}) head {head[:12]}: {line['status']}, {line.get('events', 0)} event(s), "
            f"{line['gaps']} gap(s); record: {line['emit']['status']}"
            + (f" ({line['emit']['reason']})" if line["emit"].get("reason") and line["emit"]["status"] != "none"
               else ""))


def emit_record(dm, git, repo, repo_dir, ref, since, until, number, head, trace_path, env) -> dict:
    """ADR 0088 D3.2: when the ADR's decision record (docs/factory/decisions/adr-NNNN/record.json) changed in the
    window too, its observed events are appended to the revision's reconstructed trace (decisions.emit_into), with
    the deny-list from FACTORY_DENYLIST_FILE (A1.1: kept outside the repository; in CI a secret written to the
    runner's temporary directory). Without it nothing is emitted and the index says so. The index line's `emit`:
    {"status": none | skipped | emitted | refused, ...}; a refusal names a count, never a keyword."""
    rel = dm.RECORD_REL.format(number=number)
    try:
        changed = git(["log", ref, f"--since={since}T00:00:00Z", f"--until={until}T23:59:59Z", "--format=%H",
                       "--", rel]).strip()
        data = git(["show", f"{ref}:{rel}"]).encode("utf-8") if changed else None
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
        return {"status": "none", "reason": "no decision record at the ref"}
    if not changed:
        return {"status": "none", "reason": "the decision record did not change in the window"}
    deny_path = (os.environ if env is None else env).get(DENYLIST_ENV) or ""
    if not deny_path:
        return {"status": "skipped", "reason": "no deny-list: emit skipped"}
    try:
        deny = dm.load_deny_checked(deny_path)
        facts = dm.revision_facts(repo_dir, ref, number, head, run=git)
        res = dm.emit_into(trace_path, data, deny, number, facts, repo, dm.pr_number(facts["subject"]))
    except dm.Refused as e:
        return {"status": "skipped" if e.code == 2 else "refused", "reason": str(e)[:300]}
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, ValueError) as e:
        return {"status": "refused", "reason": f"emit failed ({type(e).__name__})"}
    return {"status": "emitted", "events": res["events"]}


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
        # VAE v1 M7: the approvals, bound to the commit each was given on, against the head that was merged
        approvals, why = approvals_of(repo, number, gh)
        if approvals is None:
            return None, why
        head = pr.get("headRefOid")
        head = head if isinstance(head, str) and SHA_RX.match(head) else None
        newest = approvals[-1]["commit"] if approvals else None
        attrs.update(head_commit=head, approved_commit=newest,
                     approved_matches_head=None if newest is None else (head is not None and newest == head))
        # ADR 0085 A4: the person's merge of the exact head whose required checks passed on that same commit
        checks, why = head_checks_of(repo, number, head, at, gh)
        if why:
            return None, why
        attrs.update(head_checks=checks,
                     merged_head_verified=None if checks is None else all(v == "success" for v in checks.values()))
        # ADR 0084 A1: a proposal the factory opened with auto-merge is merged by GitHub once the required check
        # passes. The account that "merged" it is the token's owner, who decided nothing at that moment: say so.
        if str(pr.get("headRefName") or "").startswith("factory/") and AUTO_MERGE_MARK in str(pr.get("body") or ""):
            on, why = auto_merge_was_on(repo, number, gh)
            if on is None:
                return None, why
            if on:
                attrs.update(merge_mode="factory_auto_merge",
                             note="merged by GitHub auto-merge that the factory requested (ADR 0084 A1): the "
                                  "person's act is the label on the issue (run.claimed labelled_by), not this merge")
        return ("human.merged", actor, at, attrs, approvals), None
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


def auto_merge_was_on(repo: str, number: int, gh) -> tuple:
    """(True/False, None) or (None, why). Read-only: did GitHub record auto-merge being turned on for this pull
    request (its timeline)? Unreadable = (None, why): nothing is written and a later archive tries again, because
    an auto-merge must never read as a person's merge."""
    try:
        raw = gh(["gh", "api", f"repos/{repo}/issues/{int(number)}/timeline", "--paginate", "-q", AUTO_MERGE_EVENTS_JQ])
        return sum(int(ln) for ln in raw.decode("utf-8", "replace").split()) > 0, None
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, ValueError) as e:
        return None, f"PR #{number}: its timeline could not be read ({type(e).__name__}); nothing is written"


def approvals_of(repo: str, number: int, gh) -> tuple:
    """([approval], None) or (None, why). Each APPROVED review of the pull request, oldest first, as
    {"actor", "at", "review_id", "commit"}: who approved, when, and the commit the review was given on (its
    commit_id). Read-only (`gh api .../pulls/N/reviews`). A list that cannot be read, or an approval without its
    reviewer, time or commit, is (None, why): the decision then waits for a later archive, because a missing
    approval would read as "merged without approval"."""
    try:
        raw = gh(["gh", "api", f"repos/{repo}/pulls/{int(number)}/reviews", "--paginate", "-q", REVIEWS_JQ])
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as e:
        return None, f"PR #{number}: its reviews could not be read ({type(e).__name__}); nothing is written"
    out = []
    for ln in raw.decode("utf-8", "replace").splitlines():
        if not ln.strip():
            continue
        try:
            r = json.loads(ln)
        except ValueError:
            return None, f"PR #{number}: a review GitHub returned is not JSON; nothing is written"
        actor = _actor(r.get("login"), r.get("type") == "Bot") if isinstance(r, dict) else None
        rid, commit, at = (r.get("id"), r.get("commit_id"), r.get("submitted_at")) if isinstance(r, dict) else (None,) * 3
        if not actor or type(rid) is not int or rid <= 0 or not (isinstance(commit, str) and SHA_RX.match(commit)) \
                or not _utc(at):
            return None, f"PR #{number}: an approval without its reviewer, id, commit or time; nothing is written"
        out.append({"actor": actor, "at": at, "review_id": rid, "commit": commit})
    if len(out) > APPROVALS_CAP:
        return None, f"PR #{number}: {len(out)} approvals, over the cap of {APPROVALS_CAP}; nothing is written"
    return sorted(out, key=lambda a: (a["at"], a["review_id"])), None


def _gh_json(gh, args):
    v = json.loads(gh(args))
    if not (isinstance(v, list) and len(v) == 2 and type(v[0]) is int and isinstance(v[1], list)
            and all(isinstance(x, dict) for x in v[1])):
        raise ValueError("not the listing asked for")
    return v


def _t(ts):
    return datetime.datetime.strptime(ts.split(".")[0].rstrip("Z"), "%Y-%m-%dT%H:%M:%S") if _utc(ts) else None


def head_checks_of(repo: str, number: int, head, merged_at: str, gh) -> tuple:
    """ADR 0085 A4. ({job: conclusion}, None), (None, None) or (None, why).

    For each required check (REQUIRED_CHECKS), read-only: the workflow's runs on exactly the merged head commit
    (`actions/workflows/<wf>/runs?head_sha=<head>`), created no later than the merge, and every attempt's jobs of
    those runs (`actions/runs/<id>/jobs?filter=all`). The check's conclusion is the newest such job, of that name,
    on that head, that completed no later than the merge (what the merge button saw): `success`, `failure`, ...;
    MISSING_CHECK when no run of the job exists on the head (checks that passed on an earlier commit only are not
    on this one); NOT_DONE_CHECK when it ran on the head but did not complete before the merge.

    (None, None) when the head commit is not known (nothing to bind; null, written). (None, why) when anything
    could not be read: as for approvals, nothing is written and a later archive tries again, because an unread
    check must never read as "merged unverified"."""
    if head is None:
        return None, None
    until = _t(merged_at)
    out = {}
    for wf, job in REQUIRED_CHECKS:
        try:
            total, runs = _gh_json(gh, ["gh", "api", f"repos/{repo}/actions/workflows/{wf}/runs?head_sha={head}"
                                        f"&per_page={HEAD_RUNS_CAP}", "-q", HEAD_RUNS_JQ])
            if total > HEAD_RUNS_CAP or len(runs) != total:
                return None, (f"PR #{number}: {total} {wf} runs on its head, {len(runs)} listed (cap "
                              f"{HEAD_RUNS_CAP}); nothing is written")
            seen, done = False, []
            for r in runs:
                rid, rt = r.get("id"), _t(r.get("created_at"))
                if r.get("head_sha") != head or type(rid) is not int or rid <= 0:
                    continue
                if rt is None:
                    return None, f"PR #{number}: a {wf} run on its head without its time; nothing is written"
                if rt > until:
                    seen = True      # a run started after the merge cannot be what the merge saw
                    continue
                jt, jobs = _gh_json(gh, ["gh", "api", f"repos/{repo}/actions/runs/{rid}/jobs?filter=all&per_page=100",
                                         "-q", HEAD_JOBS_JQ])
                if jt > 100 or len(jobs) != jt:
                    return None, f"PR #{number}: run {rid}: {jt} jobs, {len(jobs)} listed; nothing is written"
                for j in jobs:
                    if j.get("name") != job or j.get("head_sha") != head:
                        continue
                    seen = True
                    ct, c = _t(j.get("completed_at")), j.get("conclusion")
                    if j.get("status") == "completed" and ct is not None and ct <= until:
                        if not (isinstance(c, str) and CONCLUSION_RX.match(c)):
                            return None, f"PR #{number}: a {job} job without its conclusion; nothing is written"
                        done.append((ct, j.get("id") if type(j.get("id")) is int else 0, c))
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, ValueError, TypeError) as e:
            return None, f"PR #{number}: the checks on its head could not be read ({type(e).__name__}); nothing is written"
        out[job] = max(done)[2] if done else (NOT_DONE_CHECK if seen else MISSING_CHECK)
    return out, None


def _utc(ts) -> bool:
    return isinstance(ts, str) and re.match(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$", ts)


def _append_exists(tid: str, bases) -> bool:
    """An append.jsonl of trace tid already in any month of any of the bases."""
    for b in bases:
        if b and os.path.isdir(b):
            for month in os.listdir(b):
                if MONTH_RX.match(month) and os.path.lexists(os.path.join(b, month, tid, "append.jsonl")):
                    return True
    return False


def _hand_month(events: list, tid: str, repo: str, gh):
    """(month, None) of the run a committed trace records: the month GitHub states its workflow run was created
    (run_facts, as collect files a run), the run id read from the trace's attrs.workflow_run_id and accepted only
    when it derives the trace's id; else (None, why)."""
    tr = _trace()
    rids = set()
    for ev in events:
        v = (ev.get("attrs") or {}).get("workflow_run_id") if isinstance(ev.get("attrs"), dict) else None
        if isinstance(v, (str, int)) and not isinstance(v, bool) and re.match(r"^[1-9][0-9]{0,19}$", str(v)):
            rids.add(int(v))
    rid = next((r for r in sorted(rids) if tr.trace_id(repo, r) == tid), None)
    if rid is None:
        return None, "no workflow_run_id in the committed trace derives its trace id"
    try:
        return run_facts(repo, rid, gh)["month"], None
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, ValueError, TypeError) as e:
        return None, f"run {rid} could not be read ({type(e).__name__})"


def decisions(out_dir: str, repo: str, gh=None, archive_dir: str = ARCHIVE, env=None, say=print,
              checkpoints_dir: str = None, traces_dir: str = None) -> list:
    """For each archived trace (in out_dir and in archive_dir) with a pr.opened and no decision yet: read the pull
    request (read-only) and, when it was merged or closed, write out_dir/<month>/<tid>/append.jsonl holding ONE
    human.merged / human.closed event. trace.jsonl is never touched. Returns the index lines written.

    traces_dir (the CLI passes docs/factory/traces/): the traces a person committed by hand there are decided too
    (gap O5 for runs whose artifact collect skips). Such a decision is archived as a run's is, under
    <month>/<tid>/ (month: the run's creation, run_facts): the committed trace.jsonl copied byte for byte (it is
    never edited; install and verify refuse a copy that differs) beside the new append.jsonl, so install's rule
    (an append only beside a trace.jsonl), verify and checkpoint.py's coverage are unchanged, and the committed
    file and its copy join by trace id (the same event ids) in trace.load_traces."""
    m = _metrics()
    tr = _trace()
    gh = gh or m.run_cmd
    if not REPO_RX.match(repo or ""):
        raise ValueError("repo must be OWNER/NAME")
    os.makedirs(out_dir, exist_ok=True)
    done, written = set(), []
    sealed = checkpointed_months(checkpoints_dir)
    # the collection's traces, the archive's, then the committed ones (hand: their month is read from GitHub)
    sources = [[(month, tid, path, False) for month, tid, path in _traces_in(base)]
               for base in (out_dir, archive_dir)]
    sources.append([(None, tid, path, True) for tid, path in hand_traces(traces_dir)])
    for source in sources:
        for month, tid, path, hand in source:
            if tid in done:
                continue
            done.add(tid)
            if _append_exists(tid, (out_dir, archive_dir)):
                continue          # written once: a decision already archived (or written this run) stays the only one
            events = _events(path)
            if any((ev.get("op") or {}).get("name") in ("human.merged", "human.closed") for ev in events):
                continue          # the trace already holds the decision (a reconstruction)
            opened, number = _opened(events, tid)
            if not opened:
                continue
            copy = None
            if hand:
                try:
                    copy = _read_regular(path, TRACE_CAP)
                except (Refused, OSError) as e:
                    say(f"archive: {tid}: the committed trace {os.path.basename(path)} not read ({e}); no decision")
                    continue
                cl = [ln for ln in copy.decode("utf-8", "replace").split("\n") if ln.strip()]
                if [p for p in tr.validate(cl) if not p.startswith("incomplete:")] or foreign_spdx(copy) \
                        or tr.holds_secret(copy, env):
                    say(f"archive: {tid}: the committed trace {os.path.basename(path)} is not one the archive copies "
                        "(it does not validate, starts with another SPDX identifier or holds a credential); "
                        "no decision")
                    continue
                month, why = _hand_month(events, tid, repo, gh)
                if not month or not MONTH_RX.match(month):
                    say(f"archive: {tid}: PR #{number}: the committed trace's month is not known ({why}); no decision")
                    continue
            rel = f"{month}/{tid}/append.jsonl"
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
            name, actor, at, attrs = got[:4]
            approvals = got[4] if len(got) > 4 else []
            target = safe_path(out_dir, rel)
            run = opened.get("run")
            if not isinstance(run, dict):
                continue
            root = tr.attempt_span_id(tid, run.get("attempt") or 1)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            em = tr.Emitter(target, PRODUCER, tid, run, {"kind": "job", "id": PRODUCER}, env=env)
            cause = opened.get("event_id") if isinstance(opened.get("event_id"), str) else None
            ok = True
            for ap in approvals:   # VAE v1 M7: one human.approved per APPROVED review, before the merge
                ok = bool(em.emit("human.approved", "ok", parent_span_id=root, actor=ap["actor"], occurred_at=ap["at"],
                                  causation_id=cause, evidence=[attrs["url"]],
                                  attrs={"pr": number, "review_id": ap["review_id"], "commit": ap["commit"],
                                         "source": SOURCE})) and ok
            ev = em.emit(name, "ok", parent_span_id=root, actor=actor, occurred_at=at, causation_id=cause,
                         evidence=[attrs["url"]], attrs=attrs)
            lines = tr.read_lines(target) if os.path.exists(target) else []
            probs = tr.validate(lines) if ev and ok else ["the event could not be written"]
            if probs or len(lines) != 1 + len(approvals):
                if os.path.exists(target):
                    os.unlink(target)
                say(f"archive: {tid}: {name} not written: {'; '.join(probs)[:300]}")
                continue
            if copy is not None:      # the committed trace beside its decision, byte for byte (the append's trace)
                try:
                    _write_new(out_dir, f"{month}/{tid}/trace.jsonl", copy)
                except (Refused, OSError) as e:
                    os.unlink(target)
                    say(f"archive: {tid}: the committed trace not copied ({e}); {name} not written")
                    continue
            line = {"entry": "decision", "trace_id": tid, "month": month, "pr": number, "event": name,
                    "actor": f"{actor['kind']}:{actor['id']}", "at": at, "merge_commit": attrs.get("merge_commit"),
                    "source": SOURCE, "path": f"{ARCHIVE_REL}/{rel}"}
            if name == "human.merged":
                line.update(approvals=len(approvals), approved_commit=attrs["approved_commit"],
                            approved_matches_head=attrs["approved_matches_head"], head_checks=attrs["head_checks"],
                            merged_head_verified=attrs["merged_head_verified"])
            if copy is not None:
                line["committed_trace"] = os.path.basename(path)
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


def declared_invalid(archive: str) -> dict:
    """{absolute trace.jsonl path: head digest} of every trace an index line of the installed archive declares
    `archived_invalid` (ADR 0085 A1.1: an invalid trace is archived as published, never repaired, its problems in the
    index). Such a trace is a known problem of the run that wrote it, not damage to the archive, as long as its bytes
    still have the head the index recorded; a trace that fails validation without that declaration (or whose head
    changed) is."""
    out = {}
    root = os.path.abspath(archive)
    if not os.path.isdir(root) or os.path.islink(root):
        return out
    for month in sorted(os.listdir(root)):
        mdir = os.path.join(root, month)
        if not MONTH_RX.match(month) or os.path.islink(mdir) or not os.path.isdir(mdir):
            continue
        for fn in sorted(os.listdir(mdir)):
            if not (fn.startswith("index-") and fn.endswith(".jsonl")):
                continue
            try:
                with open(os.path.join(mdir, fn), encoding="utf-8") as f:
                    for line in f:
                        try:
                            d = json.loads(line)
                        except ValueError:
                            continue
                        tid, head = d.get("trace_id"), d.get("head")
                        if d.get("status") == "archived_invalid" and isinstance(tid, str) and TID_RX.match(tid) \
                                and isinstance(head, str):
                            out[os.path.join(mdir, tid, "trace.jsonl")] = head
            except OSError:
                continue
    return out


INSTALLED_LAYOUT = (
    re.compile(r"^[0-9]{4}-(?:0[1-9]|1[0-2])/index-[0-9]{4}-[0-9]{2}-[0-9]{2}(?:-[2-9])?\.jsonl$"),
) + LAYOUT[1:]


def verify(archive: str, traces_dir: str = None) -> tuple:
    """(problems, counts): the INSTALLED archive (docs/factory/traces/archive) checked end to end, read-only. `check`
    is for a collection before install (its index.jsonl at the root); this is for what install produced: every path
    in the installed layout, no link, every trace.jsonl valid (trace.validate; `incomplete:` notes are not
    problems), every files/<sha256> matching its bytes, every append.jsonl valid and beside a trace.jsonl, every
    index line a JSON object, and the caps; a trace.jsonl whose id is that of a trace committed by hand (traces_dir,
    by default the archive's parent, docs/factory/traces/) is byte-identical to it. Empty problems = intact."""
    tr = _trace()
    probs, n = [], {"traces": 0, "events": 0, "files": 0, "appends": 0, "index_lines": 0, "declared_invalid": 0}
    root = os.path.abspath(archive)
    if os.path.islink(root) or not os.path.isdir(root):
        return [f"{archive} is not a directory"], n
    declared = declared_invalid(root)
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for d in list(dirnames):
            if os.path.islink(os.path.join(dirpath, d)):
                probs.append(f"{os.path.relpath(os.path.join(dirpath, d), root)}: a link")
                dirnames.remove(d)
        for fn in filenames:
            path = os.path.join(dirpath, fn)
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            st = os.lstat(path)
            if not stat.S_ISREG(st.st_mode):
                probs.append(f"{rel}: not a regular file")
                continue
            if fn == "README.md" and dirpath == root:
                continue
            if not any(rx.match(rel) for rx in INSTALLED_LAYOUT):
                probs.append(f"{rel}: not a path of the installed archive")
                continue
            parts = rel.split("/")
            cap = INDEX_CAP if parts[-1].startswith("index-") else APPEND_CAP if parts[-1] == "append.jsonl" else \
                TRACE_CAP if parts[-1] == "trace.jsonl" else FILES_PER_RUN
            if st.st_size > cap:
                probs.append(f"{rel}: {st.st_size} bytes, over its cap of {cap}")
                continue
            with open(path, "rb") as f:
                data = f.read()
            if parts[-1].startswith("index-"):
                for i, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
                    try:
                        ok = isinstance(json.loads(line), dict)
                    except ValueError:
                        ok = False
                    if not ok:
                        probs.append(f"{rel}: line {i} is not a JSON object")
                    n["index_lines"] += 1
            elif parts[-2] == "files":
                n["files"] += 1
                if hashlib.sha256(data).hexdigest() != parts[-1]:
                    probs.append(f"{rel}: its bytes do not match its name")
            else:
                lines = data.decode("utf-8", "replace").splitlines()
                bad = [p for p in tr.validate(lines) if not p.startswith("incomplete:")]
                if parts[-1] == "trace.jsonl":
                    n["traces"] += 1
                    n["events"] += len(lines)
                    if bad and declared.get(path) == tr.head_digest(lines):
                        n["declared_invalid"] += 1      # archived as published, its problems in the index
                        bad = []
                else:
                    n["appends"] += 1
                    if not os.path.isfile(os.path.join(os.path.dirname(path), "trace.jsonl")):
                        bad.append("no trace.jsonl beside it")
                probs += [f"{rel}: {p}" for p in bad[:3]]
    probs += copy_problems(root, os.path.dirname(root) if traces_dir is None else traces_dir)
    return probs, n


def index_name(date: str, dest: str) -> str:
    """Where a collection's index.jsonl is installed: a file of the month directory, which checkpoint.py covers. A
    second collection with the same last day (one by hand, then the weekly one) gets `-2`, up to `-9`: no file is ever
    overwritten, and when none is free the first name is returned, which install then refuses."""
    names = [f"{date[:7]}/index-{date}{n}.jsonl" for n in ["", *(f"-{i}" for i in range(2, 10))]]
    return next((n for n in names if not os.path.lexists(os.path.join(dest, *n.split("/")))), names[0])


def install(src: str, dest: str, date: str, checkpoints_dir: str = None) -> tuple:
    """(exit code, message). Check src, then copy every file into dest (the archive) as a NEW file: an existing
    file is never overwritten, and index.jsonl becomes <YYYY-MM>/index-<date>.jsonl (index_name). Nothing is written into a
    month that has a checkpoint (checkpoints_dir, by default the archive's sibling checkpoints/), and an
    append.jsonl is installed only beside a trace.jsonl (checkpoint.py refuses a trace directory without one).
    3 = nothing new, nothing written."""
    if not DATE_RX.match(date or ""):
        return 1, "date must be YYYY-MM-DD"
    dest_abs = os.path.abspath(dest)
    if dest_abs.replace(os.sep, "/").rstrip("/").split("/")[-4:] != ARCHIVE_REL.split("/") \
            or os.path.realpath(dest_abs) != dest_abs:
        return 1, f"the destination must be {ARCHIVE_REL}, reached through no link"
    probs = check(src) or copy_problems(src, os.path.dirname(dest_abs))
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
            to = index_name(date, dest_abs) if rel == "index.jsonl" else rel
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
    no_ci = [d for d in idx if d.get("entry") == "ci_missing"]
    ci = [d for d in runs if d.get("kind") in ("ci", "metal", "release")]
    out = [f"Factory trace archive for the week ending {_cell(date, 10)} (ADR 0085 Amendment A1.1, A1.3, A2.2), written "
           "by `.github/workflows/factory-archive.yml` from the runs' published `factory-trace` / `heal-trace` artifacts "
           "and the CI, QEMU (build-heqk), nightly, arm-gates, release and metal trace artifacts (pushes to main, the "
           "last CI and QEMU run of each merged pull request, every nightly, arm-gates, release and metal run). "
           "Read-only collection; checked again by a trusted copy of `tools/factory/archive.py` before this commit. "
           "Not auto-merged: a person reviews and merges it.", "",
           f"Runs: {len(runs)} listed ({len(ci)} CI); {sum(1 for d in runs if d.get('status') == 'archived')} archived "
           f"valid, {sum(1 for d in runs if d.get('status') == 'archived_invalid')} archived with problems, "
           f"{sum(1 for d in runs if d.get('status') not in ('archived', 'archived_invalid'))} not archived. "
           f"Decisions: {len(decs)}. Decision traces (ADR 0088 D3.2, reconstructed from git and the pull requests): "
           f"{sum(1 for d in runs if d.get('kind') == 'decision')}.", ""]
    if runs:
        out += ["| Run | Workflow | Trace | Status | Files | Not archived | Problems |", "|---|---|---|---|---|---|---|"]
        for d in runs:
            na = [x for x in d.get("not_archived") or [] if isinstance(x, dict)]
            shown = "; ".join(f"{str(x.get('name', ''))[:12]}: {x.get('reason', '')}" for x in na[:3])
            if len(na) > 3:
                shown += f" (+{len(na) - 3})"
            probs = "; ".join(str(p) for p in d.get("problems") or [])
            wf = d.get("workflow") if not d.get("event") else f"{d.get('workflow')} ({d.get('event')})"
            out.append(f"| {_cell(d.get('run') if d.get('run') is not None else d.get('decision_id'))} | {_cell(wf)} | `{_cell(d.get('trace_id'), 40)}` | "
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
    if no_ci:
        out += ["Merged pull requests with no CI run to keep:", ""] + [
            f"- PR #{_cell(d.get('pr'))}: {_cell(d.get('reason'), 200)}" for d in no_ci] + [""]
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
    cp.add_argument("--ci", action=argparse.BooleanOptionalAction, default=True,
                    help="also the CI, QEMU, nightly, arm-gates, release and metal traces (A2.2's retention rule)")
    cp.add_argument("--decisions", action=argparse.BooleanOptionalAction, default=True,
                    help="also the decision trace of every ADR changed in the window (ADR 0088 D3.2)")
    cp.add_argument("--ref", default="origin/main", help="where the ADRs' history is read (default: %(default)s)")
    dp = sub.add_parser("decisions")
    dp.add_argument("--out", required=True)
    dp.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", "hookprobe/hookprobe"))
    dp.add_argument("--traces", default=HAND_TRACES,
                    help="the traces committed by hand, decided too (default: %(default)s)")
    sub.add_parser("check").add_argument("--dir", required=True)
    vp = sub.add_parser("verify")
    vp.add_argument("--dir", default=ARCHIVE)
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
            res = collect(a.since, a.until, a.out, a.repo, ci=a.ci, decisions=a.decisions, ref=a.ref)
            runs = [d for d in res["index"] if d["entry"] == "run"]
            for d in runs:
                print(f"archive: run {d['run'] if d.get('run') is not None else d.get('decision_id')} "
                      f"({d['workflow']}{' ' + d['event'] if d.get('event') else ''}) "
                      f"{d.get('trace_id')}: {d['status']}"
                      + (f", {d.get('files', 0)} file(s), {len(d['not_archived'])} not archived" if 'files' in d else "")
                      + (f"; {d['problems'][0]}" if d["problems"] else ""))
            for p in res["listing"]:
                print(f"archive: incomplete listing: {p}")
            for d in res["index"]:
                if d["entry"] == "ci_missing":
                    print(f"archive: merged PR #{d['pr']}: {d['reason']}")
            ci_runs = [d for d in runs if d.get("kind") in ("ci", "metal")]
            dec = [d for d in runs if d.get("kind") == "decision"]
            print(f"archive: {len(dec)} decision trace(s) in the index, "
                  f"{sum(d['status'] in ('archived', 'archived_invalid') for d in dec)} archived")
            print(f"archive: {len(runs)} run(s) in the index ({len(ci_runs)} CI, "
                  f"{sum(d['status'] in ('archived', 'archived_invalid') for d in ci_runs)} CI trace(s) archived), "
                  f"{len(res['skipped'])} skipped as already kept")
            return 0
        if a.cmd == "decisions":
            got = decisions(a.out, a.repo, traces_dir=a.traces)
            for d in got:
                print(f"archive: {d['trace_id']}: {d['event']} by {d['actor']} (PR #{d['pr']})")
            print(f"archive: {len(got)} decision(s) written")
            return 0
        if a.cmd == "verify":
            probs, n = verify(a.dir)
            for p in probs:
                print(f"archive: FAIL {p}")
            print(f"archive: {a.dir}: {'ok' if not probs else 'FAILED'} ({n['traces']} trace(s), {n['events']} "
                  f"event(s), {n['files']} file(s), {n['appends']} append(s), {n['index_lines']} index line(s), "
                  f"{n['declared_invalid']} declared invalid by its index)")
            return 1 if probs else 0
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
