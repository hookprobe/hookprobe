#!/usr/bin/env bash
# cortex-emit.sh redgate — the dev-time red-action notice (ADR 0013; kept by ADR 0084: observe-only, a record,
# not a control; controls are credentials and branch protection).
#
# Called by the PreToolUse Bash hook. When a command matches a high-impact pattern (writing a block device, bootc
# install/upgrade, flashing), it prints a one-line notice and appends one event naming the pattern, never the
# command, to the local, git-ignored .claude/cortex/events.jsonl.
#
# Retired 2026-12-16: the intent (prompt text), change, gate and ingest modes. Nothing read their log, and the
# evidence binary ingest called no longer exists. The session trace (.claude/hooks/session_trace.py, ADR 0085
# A2.4) records a session's commits and pull requests instead. Any other mode is a no-op.
#
# ALWAYS fail-open: every path exits 0.
set +e
[ "${1:-}" = "redgate" ] || exit 0
ROOT="${CLAUDE_PROJECT_DIR:-$PWD}"
HOOKDIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DIR="$ROOT/.claude/cortex"
mkdir -p "$DIR" 2>/dev/null
# The hook JSON on stdin flows straight into python (not a heredoc, which would take stdin).
python3 -I "$HOOKDIR/cortex_emit.py" redgate "$DIR/events.jsonl" 2>/dev/null
exit 0
