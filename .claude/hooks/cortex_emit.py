#!/usr/bin/env python3
"""The dev-time red-action notice (ADR 0013; kept by ADR 0084 as observe-only), invoked by cortex-emit.sh from the
PreToolUse Bash hook. It reads the hook JSON on stdin; when the command matches a high-impact pattern it prints a
notice to stderr and appends ONE event to the local log that names the pattern only, never the command text (a
command line can hold a token or a path to one).

Retired 2026-12-16: the intent (prompt text), change, gate and ingest modes, which had no reader; see
cortex-emit.sh. Fail-open: any error is a silent no-op."""
import datetime
import json
import re
import sys

CMD_CAP = 64 * 1024
RED = (  # (name, pattern): single alternations, no nested repetition
    ("block-device-write", re.compile(r"\bdd\b[^\n]{0,512}?\bof=/dev/sd")),
    ("bootc-install-or-upgrade", re.compile(r"\bbootc\s+(?:install|upgrade)\b")),
    ("flash", re.compile(r"\bhookprobe-flash\b|\bflash\b")),
)


def main():
    if len(sys.argv) < 3 or sys.argv[1] != "redgate":
        return
    log = sys.argv[2]
    try:
        h = json.load(sys.stdin)
    except Exception:
        return
    if h.get("tool_name") != "Bash":
        return
    cmd = (h.get("tool_input") or {}).get("command")
    if not isinstance(cmd, str) or len(cmd) > CMD_CAP:
        return
    hit = next((name for name, rx in RED if rx.search(cmd)), None)
    if not hit:
        return
    ev = {"schema": 1, "kind": "red_action",
          "session": (str(h.get("session_id") or "unknown"))[:16],
          "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="microseconds"),
          "summary": f"RED: {hit}", "detail": ""}
    with open(log, "a", encoding="utf-8") as f:
        f.write(json.dumps(ev) + "\n")
    print(f"[cortex red-gate · observe] high-impact action recorded: {hit}", file=sys.stderr)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        pass
