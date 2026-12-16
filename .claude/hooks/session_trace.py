#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The session trace (ADR 0085 Amendment A2.4, decision D12 option a): which commits and pull requests an operator's
Claude Code session created, in the factory envelope, on the operator's machine only.

    python3 -I "$CLAUDE_PROJECT_DIR/.claude/hooks/session_trace.py" start|bash|end     (hook JSON on stdin)

  start  SessionStart: session.started (the session id, the repository); nothing when the trace already exists
         (a resumed session continues its trace)
  bash   PostToolUse Bash: only after a `git commit` (HEAD's sha and its paths, once per sha, a commit made since
         the session started, in this repository) or a `gh pr create` whose output holds a pull request URL of this
         repository (its number). Every other command: nothing, not even a git call
  end    SessionEnd: session.ended (the counts)

Writes `$CLAUDE_PROJECT_DIR/.claude/cortex/sessions/<trace id>/trace.jsonl` (git-ignored), continuing the chain
across calls (tools/factory/trace.py Emitter, under a lock). It records ids, shas, paths, pull request numbers and
times only: NEVER the prompt, the conversation, tool output text, the command line, a diff or file contents. The
session id is sha256("hookprobe-session:" + Claude Code's session id)[:16]; the raw id is never written.

Fail-open: every path exits 0, every exception is swallowed, nothing is printed, no network."""
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys

STDIN_CAP = 8 * 1024 * 1024
GIT_TIMEOUT = 2
CLOCK_SLACK = 5            # seconds: a commit's committer time may be this much before the session's start
COMMIT_RX = re.compile(r"(?:^|[\s;&|(`])git((?:\s+-[Cc]\s+\S+|\s+--?[A-Za-z][\w.-]*(?:=\S+)?)*)\s+commit\b")
GIT_C_RX = re.compile(r"\s-C\s+(\S+)")
PR_CREATE_RX = re.compile(r"(?:^|[\s;&|(`])gh\s+pr\s+create\b")
PR_URL_RX = re.compile(r"https://github\.com/([A-Za-z0-9][A-Za-z0-9-]{0,38})/([A-Za-z0-9._-]{1,100})/pull/"
                       r"([1-9][0-9]{0,8})\b")
REMOTE_RX = re.compile(r"[:/]([A-Za-z0-9][A-Za-z0-9-]{0,38})/([A-Za-z0-9._-]{1,100}?)(?:\.git)?/?$")


def _git(cwd: str, *args) -> str:
    p = subprocess.run(["git", "-C", cwd, *args], capture_output=True, timeout=GIT_TIMEOUT,
                       stdin=subprocess.DEVNULL)
    if p.returncode != 0:
        raise RuntimeError("git failed")
    return p.stdout.decode("utf-8", "replace")


def _repository(cwd: str) -> str:
    """OWNER/NAME of `origin`, or None. Nothing else of the URL (it may hold a credential) is kept."""
    try:
        m = REMOTE_RX.search(_git(cwd, "remote", "get-url", "origin").strip())
    except Exception:  # noqa: BLE001
        return None
    return f"{m.group(1)}/{m.group(2)}" if m else None


def _load_trace(root: str):
    spec = importlib.util.spec_from_file_location("factory_trace", os.path.join(root, "tools", "factory", "trace.py"))
    tr = importlib.util.module_from_spec(spec)
    sys.modules["factory_trace"] = tr
    spec.loader.exec_module(tr)
    return tr


def _state(path: str) -> dict:
    """What the trace already holds: the start (time, repository), the commits and pull requests recorded."""
    st = {"started": None, "repository": None, "commits": [], "prs": []}
    if not os.path.exists(path):
        return st
    with open(path, encoding="utf-8") as f:
        for raw in f:
            try:
                ev = json.loads(raw)
            except ValueError:
                continue
            name, attrs = (ev.get("op") or {}).get("name"), ev.get("attrs") or {}
            if name == "session.started" and st["started"] is None:
                st["started"], st["repository"] = ev["time"]["occurred_at"], attrs.get("repository")
            elif name == "session.changed":
                if "commit" in attrs:
                    st["commits"].append(attrs["commit"])
                if "pr" in attrs:
                    st["prs"].append(attrs["pr"])
    return st


def _epoch(tr, ts: str) -> float:
    return tr._when(ts).timestamp()


def _response_text(resp) -> str:
    """The text fields of a Bash tool_response, searched for a pull request URL only (never recorded)."""
    if isinstance(resp, str):
        return resp
    if isinstance(resp, dict):
        return "\n".join(v for k, v in resp.items() if k in ("stdout", "stderr", "output") and isinstance(v, str))
    return ""


def main(mode: str) -> None:
    if mode not in ("start", "bash", "end"):
        return
    try:
        h = json.loads(sys.stdin.buffer.read(STDIN_CAP).decode("utf-8"))
    except Exception:  # noqa: BLE001 — no or malformed JSON: nothing to record
        return
    if not isinstance(h, dict):
        return
    raw = h.get("session_id")
    root = os.environ.get("CLAUDE_PROJECT_DIR") or ""
    if not isinstance(raw, str) or not raw.strip() or not root or not os.path.isdir(root):
        return
    cwd = h.get("cwd") if isinstance(h.get("cwd"), str) and os.path.isdir(h["cwd"]) else root
    commit_dir = pr_number = None
    if mode == "bash":                       # the fast path: decide from the command alone, then forget it
        if h.get("tool_name") != "Bash":
            return
        cmd = (h.get("tool_input") or {}).get("command")
        if not isinstance(cmd, str):
            return
        m = COMMIT_RX.search(cmd)
        if m:
            c = GIT_C_RX.search(" " + m.group(1))
            commit_dir = os.path.join(cwd, os.path.expanduser(c.group(1))) if c else cwd
            if not os.path.isdir(commit_dir):
                return
        elif PR_CREATE_RX.search(cmd):
            pr_number = [(u.group(1), u.group(2), int(u.group(3)))
                         for u in PR_URL_RX.finditer(_response_text(h.get("tool_response")))]
            if not pr_number:
                return
        else:
            return
        del cmd
    tr = _load_trace(root)
    sid = tr.session_id(raw)
    tid = tr.session_trace_id(sid)
    d = os.path.join(root, ".claude", "cortex", "sessions", tid)
    path = os.path.join(d, tr.SESSION_FILE)
    if mode != "start" and not os.path.exists(path):
        return                               # no session.started (the hook was not on at the start): nothing
    os.makedirs(d, exist_ok=True)
    import fcntl
    with open(os.path.join(d, ".lock"), "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        st = _state(path)
        em = tr.Emitter(path, tr.SESSION_PRODUCER, tid, tr.session_run(sid), tr.SESSION_ACTOR)
        root_span = tr.attempt_span_id(tid, 1)
        if mode == "start":
            if st["started"] is None and not os.path.exists(path):
                em.emit("session.started", "ok", span_id=root_span, parent_span_id=None,
                        attrs={"session": sid, "repository": _repository(cwd) or tr.NOT_RECORDED})
            return
        if st["started"] is None:
            return
        if mode == "end":
            em.emit("session.ended", "ok", parent_span_id=root_span,
                    attrs={"commits": len(st["commits"]), "prs": len(st["prs"])})
            return
        repo = st["repository"]
        if pr_number is not None:
            for owner, name, n in pr_number:
                if repo and f"{owner}/{name}".lower() == repo.lower() and n not in st["prs"]:
                    em.emit("session.changed", "ok", parent_span_id=root_span, attrs={"pr": n})
                    st["prs"].append(n)
            return
        # a git commit: HEAD, once, made since the session started, in this repository
        head, _, ct = _git(commit_dir, "log", "-1", "--format=%H%x09%ct", "HEAD").strip().partition("\t")
        if not tr.SHA_RX.match(head) or head in st["commits"] or not ct.isdigit():
            return
        if int(ct) < _epoch(tr, st["started"]) - CLOCK_SLACK:
            return                           # an older HEAD: the commit command made nothing
        if not repo or repo == tr.NOT_RECORDED or (_repository(commit_dir) or "").lower() != repo.lower():
            return
        names = [p for p in _git(commit_dir, "show", "--name-only", "--format=", head).splitlines() if p]
        listed = [p for p in names if len(p) <= tr.SESSION_PATH_CAP][:tr.SESSION_PATHS_MAX]
        em.emit("session.changed", "ok", parent_span_id=root_span,
                attrs={"commit": head, "paths": listed, "paths_count": len(names)})


if __name__ == "__main__":
    try:
        sys.stdout = open(os.devnull, "w")   # nothing reaches the hook's stdout
        main(sys.argv[1] if len(sys.argv) > 1 else "")
    except BaseException:  # noqa: BLE001 — fail-open, always
        pass
    os._exit(0)
