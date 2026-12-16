#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Run the agent CLI and read its stream: turn and tool-call limits for one run (ADR 0085 D6, step T2).

Shared by tools/factory/run.py (the author's call) and tools/ci/heal/heal.py (the heal agent). Standard library
only; imports nothing of ours except, lazily and optionally, tools/factory/trace.py. Trusted code; no model in here.

What the CLI does, and where that is written down (read 2026-12-13; checked in the CI-pinned 2.1.319 and the
local 2.1.346 binaries):

  https://code.claude.com/docs/en/cli-reference.md
    - `--max-turns <n>` (print mode) limits the agentic turns. It is NOT listed by `claude --help`. A run that
      reaches it ends with a `result` message of subtype `error_max_turns` (no `result` text; an `errors`
      list). The exit code of that case is not documented, so the harness decides on the subtype alone.
  https://code.claude.com/docs/en/headless.md, https://code.claude.com/docs/en/agent-sdk/agent-loop.md
    - `--output-format stream-json` (with `--verbose`) writes one JSON object per line: `system` (subtype
      `init`: session_id, model, tools, cwd, claude_code_version, ...), `assistant` messages whose
      `message.content` holds `{"type": "tool_use", "id", "name", "input"}` blocks, `user` messages that carry
      `tool_result` blocks (`tool_use_id`), and a final `result` message: `subtype` (`success`,
      `error_max_turns`, `error_during_execution`, `error_max_budget_usd`, ...), `is_error`, `num_turns`,
      `total_cost_usd`, `usage`, `modelUsage`, `duration_ms`, `session_id`. A subagent's messages carry
      `parent_tool_use_id`; its tool calls count like any other.
    - SIGTERM ends the process (exit 143); the unfinished turn records no result. So a run the harness stops
      has NO `result` line, and its cost is not reported.

The field names of tool_use and tool_result blocks beyond `type` and `name` are not quoted in the documents,
so nothing here depends on them: a block of type `tool_use` is counted whatever else it holds or lacks.

What the reader does:
  - counts every `tool_use` block (subagents included; a block seen twice under the same id counts once);
  - stops the process GROUP with SIGTERM when the count passes `max_tool_calls`, then SIGKILL after `grace`
    seconds, and goes on reading stdout until the stream ends (the CLI may still print);
  - stops it the same way at the wall-clock `timeout`;
  - keeps the final `result` object if one arrives, the `init` facts, the tail of stderr and of any stdout
    line that is not JSON. A line that cannot be parsed is counted and ignored, never fatal;
  - optionally writes `tool.invoked` / `tool.completed` events (ADR 0085 D2) with tools/factory/trace.py. An
    event names the tool and a digest of its input JSON, nothing more: no file contents, no tool output (D2,
    "Not captured"). Emission never fails the run (D8): any problem leaves `trace_ok` False and nothing else.
"""
import collections
import hashlib
import importlib.util
import json
import os
import queue
import signal
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))

# The flags this reader needs. `--max-turns` is added by the caller with its own limit (turn_flags).
FLAGS = ["--output-format", "stream-json", "--verbose"]
DEFAULT_GRACE = 10.0          # seconds between SIGTERM and SIGKILL
DRAIN_AFTER_EXIT = 2.0        # the CLI exited but something it started still holds stdout open: give it this long
LINE_CAP = 8 * 1024 * 1024    # a longer line is not parsed (counted as unparsed); a Read result can be large
TAIL_CAP = 4000
STDERR_CAP = 4000
STOPPED_TOOL_CALLS = "tool_calls"
STOPPED_TIMEOUT = "timeout"


def turn_flags(max_turns: int) -> list:
    """`--max-turns <n>`, checked: a positive integer, or this raises (a limit must never be silently dropped)."""
    if type(max_turns) is not int or max_turns < 1:
        raise ValueError(f"max_turns must be a positive integer, not {max_turns!r}")
    return ["--max-turns", str(max_turns)]


def input_digest(value) -> str:
    """sha256 of a tool input as canonical JSON: the input is named, never stored."""
    try:
        data = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    except (TypeError, ValueError, RecursionError):
        data = repr(type(value))
    return "sha256:" + hashlib.sha256(data.encode("utf-8", "replace")).hexdigest()


def _trace_module():
    """tools/factory/trace.py, loaded from its file under a name of its own: `trace` is also a standard-library
    module, and whichever was imported first would otherwise win."""
    mod = sys.modules.get("factory_trace")
    if mod is None:
        spec = importlib.util.spec_from_file_location("factory_trace", os.path.join(HERE, "trace.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        sys.modules["factory_trace"] = mod
    return mod


def _blocks(msg: dict) -> list:
    m = msg.get("message")
    content = m.get("content") if isinstance(m, dict) else None
    return [b for b in content if isinstance(b, dict)] if isinstance(content, list) else []


class _Tracer:
    """tool.invoked / tool.completed through trace.Emitter. Every method swallows every error (D8)."""

    def __init__(self, cfg):
        self.ok, self.em, self.spans = None, None, {}
        if not cfg:
            return
        try:
            tracemod = self.tracemod = _trace_module()
            self.parent = cfg.get("parent_span_id")
            self.em = tracemod.Emitter(cfg["path"], cfg.get("producer", "agent"), cfg["trace_id"], cfg["run"],
                                       cfg.get("actor") or {"kind": "agent", "id": "claude"},
                                       problems_path=cfg.get("problems_path"))
            self.ok = self.em.ok
        except Exception:  # noqa: BLE001
            self.ok, self.em = False, None

    def invoked(self, block: dict, parent_tool_use_id):
        if not self.em:
            return
        try:
            span = self.tracemod.new_span_id()
            attrs = {"tool": str(block.get("name") or "")[:100] or "(unnamed)",
                     "input_digest": input_digest(block.get("input"))}
            if isinstance(block.get("id"), str):
                attrs["tool_use_id"] = block["id"][:100]
            if isinstance(parent_tool_use_id, str):
                attrs["parent_tool_use_id"] = parent_tool_use_id[:100]
            ev = self.em.emit("tool.invoked", "started", span_id=span, parent_span_id=self.parent, attrs=attrs)
            if ev and isinstance(block.get("id"), str):
                self.spans[block["id"]] = (span, ev["event_id"], attrs["tool"])
            self.ok = self.em.ok
        except Exception:  # noqa: BLE001
            self.ok = False

    def completed(self, block: dict):
        if not self.em:
            return
        try:
            tid = block.get("tool_use_id")
            span, cause, name = self.spans.pop(tid, (None, None, None)) if isinstance(tid, str) else (None, None, None)
            attrs = {"tool": name or "(unknown)"}
            if isinstance(tid, str):
                attrs["tool_use_id"] = tid[:100]
            self.em.emit("tool.completed", "failed" if block.get("is_error") is True else "ok",
                         span_id=span, parent_span_id=self.parent, causation_id=cause, attrs=attrs)
            self.ok = self.em.ok
        except Exception:  # noqa: BLE001
            self.ok = False


def _signal_group(p, sig, group: bool) -> None:
    """Signal the agent's process group (it was started in a session of its own), or with `group` False (a
    stand-in process object in a test) the object alone: never a process group the harness did not create."""
    if group:
        try:
            os.killpg(p.pid, sig)
            return
        except (ProcessLookupError, PermissionError, OSError):
            pass
    try:
        p.send_signal(sig)
    except (ProcessLookupError, OSError):
        pass


def run_stream(cmd: list, cwd: str, env: dict, timeout: float, max_tool_calls: int, trace: dict = None,
               grace: float = DEFAULT_GRACE, popen=subprocess.Popen, observer=None) -> dict:
    """Start `cmd` (which must already carry FLAGS and its --max-turns) in a process group of its own, read its
    stream, enforce the tool-call limit and the timeout. `observer` (optional, trusted code: the tool-permission
    probe, tools/factory/probe.py) is called with every parsed JSON object of the stream, in order; whatever it
    raises is ignored, and it changes nothing here. Returns:

        result        the final `result` object, or None (a stopped run has none)
        stopped_for   None | "tool_calls" | "timeout"
        tool_calls    tool_use blocks seen (subagents included)
        tool_results  tool_result blocks seen
        turns         the result's `num_turns` when it is an integer, else None
        exit_code     the process's exit status (negative = killed by that signal, as subprocess reports it)
        terminated    SIGTERM was sent; killed: SIGKILL was sent as well
        stderr_tail   the last STDERR_CAP characters of stderr
        text_tail     the last TAIL_CAP characters of stdout lines that were not JSON
        lines, unparsed   lines read, lines that were not a JSON object
        init          {session_id, model, claude_code_version} from the `system`/`init` line, when present
        trace_ok      None (no trace asked), True, or False (some event could not be written; the run goes on)
    """
    if type(max_tool_calls) is not int or max_tool_calls < 1:
        raise ValueError(f"max_tool_calls must be a positive integer, not {max_tool_calls!r}")
    out = {"result": None, "stopped_for": None, "tool_calls": 0, "tool_results": 0, "turns": None,
           "exit_code": None, "terminated": False, "killed": False, "stderr_tail": "", "text_tail": "",
           "lines": 0, "unparsed": 0, "init": {}, "trace_ok": None}
    tracer = _Tracer(trace)
    group = popen is subprocess.Popen
    p = popen(cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
              start_new_session=True)
    lines_q = queue.Queue()
    err = bytearray()

    def pump_out():
        try:
            for raw in iter(p.stdout.readline, b""):
                lines_q.put(raw)
        except (OSError, ValueError):
            pass
        lines_q.put(None)

    def pump_err():
        try:
            for chunk in iter(lambda: p.stderr.read(4096), b""):
                err.extend(chunk)
                if len(err) > 4 * STDERR_CAP:
                    del err[:-STDERR_CAP]
        except (OSError, ValueError):
            pass

    threads = [threading.Thread(target=pump_out, daemon=True), threading.Thread(target=pump_err, daemon=True)]
    for t in threads:
        t.start()
    seen_ids, text_tail = set(), collections.deque()
    start = time.monotonic()
    deadline = start + timeout
    kill_at = None          # when SIGKILL follows the SIGTERM already sent
    drain_until = None      # the process exited; stdout is still open
    give_up = None          # SIGKILL was sent; stop waiting for the stream after this

    def stop(why):
        if out["terminated"]:
            return
        out["stopped_for"], out["terminated"] = why, True
        _signal_group(p, signal.SIGTERM, group)
        nonlocal kill_at
        kill_at = time.monotonic() + grace

    def handle(raw: bytes):
        out["lines"] += 1
        text = raw.decode("utf-8", "replace").strip()
        if not text:
            out["lines"] -= 1
            return
        msg = None
        if len(raw) <= LINE_CAP and text[0] == "{":
            try:
                msg = json.loads(text)
            except (ValueError, RecursionError):
                msg = None
        if not isinstance(msg, dict):
            out["unparsed"] += 1
            text_tail.append(text[-TAIL_CAP:])
            while sum(len(x) for x in text_tail) > TAIL_CAP and len(text_tail) > 1:
                text_tail.popleft()
            return
        if observer is not None:
            try:
                observer(msg)
            except Exception:  # noqa: BLE001  (an observer never changes the run)
                pass
        kind = msg.get("type")
        if kind == "system" and msg.get("subtype") == "init":
            out["init"] = {k: str(msg[k])[:200] for k in ("session_id", "model", "claude_code_version")
                           if isinstance(msg.get(k), (str, int, float))}
        elif kind == "assistant":
            for b in _blocks(msg):
                if b.get("type") != "tool_use":
                    continue
                bid = b.get("id")
                if isinstance(bid, str) and bid:
                    if bid in seen_ids:
                        continue
                    seen_ids.add(bid)
                out["tool_calls"] += 1
                tracer.invoked(b, msg.get("parent_tool_use_id"))
                if out["tool_calls"] > max_tool_calls:
                    stop(STOPPED_TOOL_CALLS)
        elif kind == "user":
            for b in _blocks(msg):
                if b.get("type") == "tool_result":
                    out["tool_results"] += 1
                    tracer.completed(b)
        elif kind == "result":
            out["result"] = msg
            if type(msg.get("num_turns")) is int and msg["num_turns"] >= 0:
                out["turns"] = msg["num_turns"]

    eof = False
    while not eof:
        now = time.monotonic()
        if not out["terminated"] and now >= deadline:
            stop(STOPPED_TIMEOUT)
        if kill_at is not None and now >= kill_at and not out["killed"]:
            out["killed"] = True
            _signal_group(p, signal.SIGKILL, group)
            give_up = now + grace
        if drain_until is None and p.poll() is not None:
            drain_until = now + DRAIN_AFTER_EXIT
        if drain_until is not None and now >= drain_until and not out["killed"]:
            # the CLI is gone and something it started keeps the stream open: no agent process outlives its run
            out["killed"] = True
            _signal_group(p, signal.SIGKILL, group)
            give_up = now + grace
        if give_up is not None and now >= give_up:
            break
        try:
            raw = lines_q.get(timeout=0.1)
        except queue.Empty:
            continue
        if raw is None:
            eof = True
        else:
            handle(raw)
    try:
        out["exit_code"] = p.wait(timeout=grace)
    except subprocess.TimeoutExpired:
        out["killed"] = True
        _signal_group(p, signal.SIGKILL, group)
        out["exit_code"] = p.wait()
    # Nothing the agent started outlives the run: whatever is left of its process group is ended. The group
    # is the CLI's own session (start_new_session), so this reaches nothing else.
    if group:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass
    threads[1].join(timeout=1.0)
    for f in (p.stdout, p.stderr):
        try:
            f.close()
        except (OSError, ValueError, AttributeError):
            pass
    out["stderr_tail"] = bytes(err).decode("utf-8", "replace")[-STDERR_CAP:]
    out["text_tail"] = "\n".join(text_tail)[-TAIL_CAP:]
    out["trace_ok"] = tracer.ok
    return out


def trace_config(path: str, kind: str, type_name: str, correlation_id: str, env=None, actor=None) -> dict:
    """The trace settings for run_stream from the facts GitHub gives every job (ADR 0085 D1): the trace id
    from GITHUB_REPOSITORY + GITHUB_RUN_ID, the attempt span from GITHUB_RUN_ATTEMPT as the parent. Outside
    Actions the run id is `local-<pid>`. None when `path` is empty or the trace module cannot be loaded."""
    if not path:
        return None
    env = os.environ if env is None else env
    try:
        tracemod = _trace_module()
        tid = tracemod.trace_id(env.get("GITHUB_REPOSITORY") or "local", env.get("GITHUB_RUN_ID") or f"local-{os.getpid()}")
        attempt = int(env.get("GITHUB_RUN_ATTEMPT") or 1)
        return {"path": path, "producer": "agent", "trace_id": tid,
                "parent_span_id": tracemod.attempt_span_id(tid, attempt),
                "run": {"kind": kind, "type": type_name, "attempt": attempt, "correlation_id": correlation_id},
                "actor": actor or {"kind": "agent", "id": "claude"}}
    except Exception:  # noqa: BLE001  (D8: no trace, never a failed run)
        return None


def limit_reason(outcome: dict, max_turns: int, max_tool_calls: int):
    """("turns" | "tool_calls", reason) when the run ended at one of its limits, else (None, ""). Decided on the
    result's subtype and on the harness's own stop, never on the exit code."""
    res = outcome.get("result") if isinstance(outcome, dict) else None
    if outcome.get("stopped_for") == STOPPED_TOOL_CALLS:
        return "tool_calls", (f"tool-call limit ({max_tool_calls}): the agent made more than {max_tool_calls} tool "
                              "calls and was stopped; nothing it produced was kept")
    if isinstance(res, dict) and res.get("subtype") == "error_max_turns":
        return "turns", (f"turn limit ({max_turns}): the agent used its {max_turns} turns without finishing; "
                         "nothing it produced was kept")
    return None, ""
