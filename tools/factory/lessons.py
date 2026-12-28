#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Factory lessons (ADR 0084 D6): validate the lesson files and select the ones a run starts from.

    lessons.py check                         every file under docs/factory/lessons/ is well-formed
    lessons.py match [--all-states] PATH...  lessons whose `paths` globs match any PATH (active only by default)
    lessons.py match --gate g1 --signature S active lessons recorded against a gate or a failure signature
    lessons.py events --base REV --head REV [--out FILE]
                                             one schema-1 `lesson` lifecycle event per lesson file added,
                                             changed or removed between two revisions (D6: the graph is an index)

Deterministic on purpose: no model, no index, no network. The files are the source of truth.
"""
import argparse
import datetime
import fnmatch
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LESSONS = os.path.join(ROOT, "docs", "factory", "lessons")
STATES = ("candidate", "active", "superseded", "rejected")
REQUIRED = ("id", "title", "status", "date", "paths", "evidence")
LISTS = ("paths", "evidence")
OPTIONAL = ("gate", "signature", "enforced_by", "supersedes")
NAME = re.compile(r"^(\d{4})-[a-z0-9]+(?:-[a-z0-9]+)*\.md$")
# ADR 0085 T4: a lesson may cite a run by its trace id, optionally with the trace committed under
# docs/factory/traces/ in parentheses; a note may follow, never a second parenthesised path.
TRACE_EVIDENCE = re.compile(
    r"^trace (trc_[0-9a-f]{32})(?: \((docs/factory/traces/[A-Za-z0-9._-]+\.jsonl)\))?(?: [^(].*)?$")


def parse(text: str):
    """(front matter dict, body). Front matter: `key: value` lines, or `key:` followed by `  - item` lines."""
    lines = text.split("\n")
    if not lines or lines[0].strip() != "---":
        raise ValueError("no front matter (first line must be ---)")
    try:
        end = lines.index("---", 1)
    except ValueError:
        raise ValueError("front matter is not closed with ---") from None
    fm, key = {}, None
    for ln in lines[1:end]:
        if not ln.strip():
            continue
        item = re.match(r"^\s+-\s+(.*\S)\s*$", ln)
        if item:
            if key is None or not isinstance(fm.get(key), list):
                raise ValueError(f"list item with no list key: {ln!r}")
            fm[key].append(item.group(1))
            continue
        kv = re.match(r"^([a-z_]+):\s*(.*?)\s*$", ln)
        if not kv:
            raise ValueError(f"not `key: value`: {ln!r}")
        key = kv.group(1)
        if key in fm:
            raise ValueError(f"duplicate key {key}")
        fm[key] = [] if (kv.group(2) == "" and key in LISTS) else kv.group(2)
    return fm, "\n".join(lines[end + 1:])


def problems(name: str, text: str) -> list:
    """Every reason this lesson file is not valid (empty list = valid)."""
    m = NAME.match(name)
    if not m:
        return [f"{name}: file name must be NNNN-lower-case-slug.md"]
    try:
        fm, body = parse(text)
    except ValueError as e:
        return [f"{name}: {e}"]
    out = []
    for k in REQUIRED:
        if not fm.get(k):
            out.append(f"{name}: missing or empty `{k}`")
    for k in fm:
        if k not in REQUIRED + OPTIONAL:
            out.append(f"{name}: unknown key `{k}`")
    for k in LISTS:
        if k in fm and not isinstance(fm[k], list):
            out.append(f"{name}: `{k}` must be a list")
    if fm.get("id") and fm["id"] != m.group(1):
        out.append(f"{name}: id {fm['id']} does not match the file name")
    if fm.get("status") and fm["status"] not in STATES:
        out.append(f"{name}: status must be one of {', '.join(STATES)}")
    if fm.get("date") and not re.match(r"^\d{4}-\d{2}-\d{2}$", str(fm["date"])):
        out.append(f"{name}: date must be YYYY-MM-DD")
    if not body.strip():
        out.append(f"{name}: empty body")
    evidence = fm.get("evidence") if isinstance(fm.get("evidence"), list) else []
    for item in evidence:
        if item.split(" ", 1)[0].lower() == "trace" or item.startswith("trc_"):
            if not TRACE_EVIDENCE.match(item):
                out.append(f"{name}: trace evidence must read `trace trc_<32 hex>` with an optional"
                           f" `(docs/factory/traces/<file>.jsonl)`: {item!r}")
    return out


def trace_citations(fm: dict) -> list:
    """[(trace id, committed trace path or None)] for every trace the lesson cites as evidence."""
    out = []
    for item in fm.get("evidence") or []:
        m = TRACE_EVIDENCE.match(item)
        if m:
            out.append((m.group(1), m.group(2)))
    return out


def citation_problems(name: str, fm: dict, root: str = ROOT) -> list:
    """A cited trace file must exist and belong to the cited trace (every event carries that trace id)."""
    out = []
    for tid, rel in trace_citations(fm):
        if not rel:
            continue
        path = os.path.join(root, rel)
        try:
            with open(path, encoding="utf-8") as f:
                ids = {json.loads(ln)["trace"]["trace_id"] for ln in f if ln.strip()}
        except (OSError, ValueError, KeyError, TypeError) as e:
            out.append(f"{name}: cited trace {rel} cannot be read ({type(e).__name__})")
            continue
        if ids != {tid}:
            out.append(f"{name}: cited trace {rel} is not trace {tid} (it holds {', '.join(sorted(ids)) or 'no event'})")
    return out


def load(directory: str = LESSONS) -> list:
    """[(name, front matter, body)] for every lesson file, in id order. Invalid files raise in `check`, not here."""
    out = []
    for name in sorted(os.listdir(directory)) if os.path.isdir(directory) else []:
        if not name.endswith(".md"):
            continue
        with open(os.path.join(directory, name), encoding="utf-8") as f:
            text = f.read()
        if problems(name, text):
            continue
        fm, body = parse(text)
        out.append((name, fm, body))
    return out


def glob_match(path: str, pattern: str) -> bool:
    """`dir/**` covers everything under dir; otherwise fnmatch on the repo-relative path."""
    path = path.removeprefix("./")      # one prefix; lstrip("./") also turned `.github/x` into `github/x`
    if pattern.endswith("/**"):
        return path.startswith(pattern[:-2])
    return fnmatch.fnmatchcase(path, pattern)


def match(lessons: list, paths: list, all_states: bool = False) -> list:
    return [(n, fm, b) for n, fm, b in lessons
            if (all_states or fm["status"] == "active")
            and fm["status"] not in ("superseded", "rejected")
            and any(glob_match(p, g) for p in paths for g in fm["paths"])]


def match_failure(lessons: list, gate: str = "", signature: str = "") -> list:
    """Active lessons recorded against this gate or this exact failure signature (what the heal loop knows
    before any file is touched). Empty gate and signature match nothing."""
    return [(n, fm, b) for n, fm, b in lessons
            if fm["status"] == "active"
            and ((gate and fm.get("gate") == gate) or (signature and fm.get("signature") == signature))]


def render(found: list, limit: int = 6000) -> str:
    """The text a run is given. Whole lessons only, in id order, until `limit` characters; never a cut lesson."""
    out, used = [], 0
    for _, fm, body in found:
        block = f"### Lesson {fm['id']}: {fm['title']}\n{body.strip()}\n"
        if used + len(block) > limit:
            break
        out.append(block)
        used += len(block)
    return "\n".join(out)


def check(directory: str = LESSONS, root: str = ROOT) -> list:
    out, seen = [], {}
    for name in sorted(os.listdir(directory)) if os.path.isdir(directory) else []:
        if not name.endswith(".md"):
            continue
        with open(os.path.join(directory, name), encoding="utf-8") as f:
            text = f.read()
        probs = problems(name, text)
        out += probs
        if not probs:
            out += citation_problems(name, parse(text)[0], root)
        if NAME.match(name):
            num = name[:4]
            if num in seen:
                out.append(f"{name}: id {num} is also used by {seen[num]}")
            seen[num] = name
    return out


# ---------------------------------------------------------------- lifecycle events (ADR 0084 D6, ADR 0013)
LESSONS_REL = "docs/factory/lessons"
ZERO_REV = re.compile(r"^0{40}$|^0{64}$")     # what a push event gives as `before` when the branch is new
DETAIL_CAP = 500                              # the schema-1 `detail` length every other producer keeps to
SUMMARY_CAP = 200


def _git(cwd: str, *args) -> str:
    p = subprocess.run(["git", "-c", "core.quotePath=false", *args], cwd=cwd, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"git {args[0]}: {p.stderr.strip()[:300]}")
    return p.stdout


def _front_matter(name: str, text):
    """The front matter of one revision of a lesson file, or None when the file is absent or not valid."""
    if text is None or problems(name, text):
        return None
    return parse(text)[0]


def _detail(doc: dict) -> str:
    """`detail` as JSON that still parses after the 500-character limit: paths are dropped from the end, and
    counted, until it fits. (A cut JSON string is not JSON.)"""
    doc = dict(doc)
    while True:
        text = json.dumps(doc, ensure_ascii=False, separators=(",", ":"))
        if len(text) <= DETAIL_CAP:
            return text
        if doc.get("paths"):
            doc["paths"] = doc["paths"][:-1]
            doc["paths_cut"] = doc.get("paths_cut", 0) + 1
        elif doc.get("enforced_by") or doc.get("signature"):
            doc["enforced_by"] = doc["signature"] = ""
        else:
            return json.dumps({"id": doc["id"], "change": doc["change"], "status": doc["status"], "sha": doc["sha"]})


def lesson_events(base: str, head: str, cwd: str = ROOT, session: str = None) -> list:
    """Pure with respect to the repository: the schema-1 events for base..head, in file order. One event per
    lesson file that was added, changed or removed. The envelope is the schema-1 lifecycle line (the
    gate feed that once wrote it beside them, ci_to_cortex.py, is retired): schema, kind, session, ts, summary,
    detail (a JSON string).

    `ts` is the commit time of `head`, so the same range always gives the same events. A revision of a file
    that does not pass `problems` has status `invalid`: the event records that a change happened, not what an
    unreadable file claims."""
    sha = _git(cwd, "rev-parse", "--verify", f"{head}^{{commit}}").strip()
    _git(cwd, "rev-parse", "--verify", f"{base}^{{commit}}")
    when = _git(cwd, "show", "-s", "--format=%cI", sha).strip()
    ts = datetime.datetime.fromisoformat(when).astimezone(datetime.timezone.utc).isoformat(timespec="seconds")
    if session is None:
        session = f"ci-{os.environ.get('GITHUB_WORKFLOW') or 'local'}-{os.environ.get('GITHUB_RUN_ID') or 'local'}"
    raw = _git(cwd, "diff", "--name-status", "--no-renames", "-z", base, sha, "--", LESSONS_REL).split("\0")
    out = []
    for code, path in sorted(zip(raw[0::2], raw[1::2]), key=lambda cp: cp[1]):
        name = os.path.basename(path)
        m = NAME.match(name)
        if not m or os.path.dirname(path) != LESSONS_REL:
            continue
        change = {"A": "added", "D": "removed"}.get(code[:1], "changed")
        before = _front_matter(name, _git(cwd, "show", f"{base}:{path}")) if change != "added" else None
        after = _front_matter(name, _git(cwd, "show", f"{sha}:{path}")) if change != "removed" else None
        status = "removed" if change == "removed" else (after["status"] if after else "invalid")
        shown = after or before or {}
        detail = {"id": m.group(1), "change": change, "status": status}
        if change != "added":
            detail["previous"] = before["status"] if before else "invalid"
        detail.update(paths=list(shown.get("paths") or []), gate=shown.get("gate", ""),
                      signature=shown.get("signature", ""), enforced_by=shown.get("enforced_by", ""),
                      sha=sha, file=path)
        moved = change == "changed" and detail["previous"] != status
        summary = (f"lesson {m.group(1)} {change}: "
                   + (f"{detail['previous']} -> {status}" if moved else status)
                   + f" — {shown.get('title', '(no readable title)')}")
        out.append({"schema": 1, "kind": "lesson", "session": session[:40], "ts": ts,
                    "summary": summary[:SUMMARY_CAP], "detail": _detail(detail)})
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check")
    mp = sub.add_parser("match")
    mp.add_argument("--all-states", action="store_true", help="include candidate lessons (never superseded/rejected)")
    mp.add_argument("--gate", default="", help="also lessons recorded against this gate (active only)")
    mp.add_argument("--signature", default="", help="also lessons recorded against this failure signature")
    mp.add_argument("paths", nargs="*")
    ep = sub.add_parser("events", help="records only: nothing reads these events to act")
    ep.add_argument("--base", required=True, help="the revision before the change (a push event's `before`)")
    ep.add_argument("--head", required=True)
    ep.add_argument("--out", help="append the events to this JSONL file (default: print them)")
    a = ap.parse_args(argv)
    if a.cmd == "events":
        if ZERO_REV.match(a.base):
            print("lessons: no base revision (a new branch); no events")
            return 0
        try:
            evs = lesson_events(a.base, a.head)
        except Exception as e:  # noqa: BLE001
            print(f"FAIL: lesson events for {a.base[:40]}..{a.head[:40]} could not be built: {e}", file=sys.stderr)
            return 1
        lines = "".join(json.dumps(e, ensure_ascii=False) + "\n" for e in evs)
        if a.out:
            os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
            with open(a.out, "a", encoding="utf-8") as f:
                f.write(lines)
            print(f"lessons: {len(evs)} lesson event(s) -> {a.out}")
        else:
            sys.stdout.write(lines)
        return 0
    if a.cmd == "check":
        bad = check()
        for b in bad:
            print(f"FAIL: {b}")
        print(f"lessons: {len(load())} valid, {len(bad)} problem(s)")
        return 1 if bad else 0
    if not (a.paths or a.gate or a.signature):
        ap.error("match needs a PATH, --gate or --signature")
    every = load()
    found = {n: (n, fm, b) for n, fm, b in match(every, a.paths, a.all_states) + match_failure(every, a.gate, a.signature)}
    for name, fm, body in sorted(found.values()):
        print(f"## Lesson {fm['id']} ({fm['status']}): {fm['title']}\n{body.strip()}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
