# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Test helpers for tools/factory/agentstream.py: a stand-in process object that replays a recorded stream, and
builders for stream-json lines in the documented shape. The REAL reader (agentstream.run_stream) parses the
replayed stream; only the process is a stand-in, and it is never signalled as a process group.

Also loaded by path from tools/ci/tests (heal.py uses the same reader)."""
import io
import json
from unittest.mock import patch


def init(**kw) -> dict:
    return dict({"type": "system", "subtype": "init", "session_id": "sess-test", "model": "test-model",
                 "tools": ["Read", "Edit"], "cwd": "/tmp", "apiKeySource": "none", "claude_code_version": "test"}, **kw)


def tool_use(i: int, name: str = "Read", parent=None, **inp) -> dict:
    return {"type": "assistant", "parent_tool_use_id": parent, "session_id": "sess-test",
            "message": {"role": "assistant", "content": [
                {"type": "text", "text": "looking"},
                {"type": "tool_use", "id": f"toolu_{i:04d}", "name": name, "input": inp or {"file_path": "docs/a.md"}}]}}


def tool_result(i: int, is_error: bool = False, content: str = "file contents that must never reach an event") -> dict:
    return {"type": "user", "parent_tool_use_id": None, "session_id": "sess-test",
            "message": {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": f"toolu_{i:04d}", "content": content, "is_error": is_error}]}}


def result(subtype: str = "success", **kw) -> dict:
    doc = {"type": "result", "subtype": subtype, "is_error": subtype != "success", "num_turns": 3,
           "duration_ms": 1200, "session_id": "sess-test", "total_cost_usd": 0.4312,
           "usage": {"input_tokens": 10, "output_tokens": 20}, "modelUsage": {}}
    if subtype == "success":
        doc["result"] = "fixed the link"
    else:
        doc["errors"] = [subtype]
    doc.update(kw)
    return {k: v for k, v in doc.items() if v is not None}


def lines(*docs) -> str:
    """One JSON object per line; a str item is written as it is (a line that is not JSON)."""
    return "".join((d if isinstance(d, str) else json.dumps(d)) + "\n" for d in docs)


def stream(n_tools: int = 1, res: dict = None) -> str:
    """init, n tool calls each with its result, then the result line (default: success)."""
    docs = [init()]
    for i in range(1, n_tools + 1):
        docs += [tool_use(i), tool_result(i)]
    docs.append(result() if res is None else res)
    return lines(*docs)


class FakePopen:
    """Replays `stdout` and `stderr` and exits with `rc`; records what it was started with and what it was sent."""

    def __init__(self, stdout: str = "", stderr: str = "", rc: int = 0, seen: dict = None):
        self.out, self.err, self.rc = stdout.encode(), stderr.encode(), rc
        self.seen = {} if seen is None else seen
        self.signals = self.seen.setdefault("signals", [])

    def __call__(self, cmd, **kw):
        self.seen.update(cmd=cmd, cwd=kw.get("cwd"), env=kw.get("env"), popen_kw=kw)
        self.stdout, self.stderr = io.BytesIO(self.out), io.BytesIO(self.err)
        self.pid, self.returncode = None, self.rc
        return self

    def poll(self):
        return self.rc

    def wait(self, timeout=None):
        return self.rc

    def send_signal(self, sig):
        self.signals.append(sig)


def patch_stream(agentstream, stdout: str = "", rc: int = 0, stderr: str = "", seen: dict = None):
    """Patch agentstream.run_stream so that the REAL reader reads a replayed process. `seen` receives cmd,
    cwd, env, timeout, max_tool_calls and trace."""
    seen = {} if seen is None else seen
    real = agentstream.run_stream

    def fake(cmd, cwd, env, timeout, max_tool_calls, trace=None, grace=1.0, popen=None):
        seen.update(timeout=timeout, max_tool_calls=max_tool_calls, trace=trace)
        return real(cmd, cwd, env, timeout, max_tool_calls, trace=trace, grace=grace,
                    popen=FakePopen(stdout, stderr, rc, seen))
    return patch.object(agentstream, "run_stream", fake)
