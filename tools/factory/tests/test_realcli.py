# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""OPT-IN (FACTORY_REAL_CLI=1): the REAL local `claude` binary against a stand-in Messages API on 127.0.0.1, to see
what `-p --output-format stream-json --verbose --max-turns N` really emits, and that tools/factory/agentstream.py
reads it (ADR 0085 D6, build step T2). Skipped by default: it needs the CLI installed, and gate g0 must not.

No model, no credential, no network beyond the loopback interface:
  - the stand-in API (stdlib http.server) answers every streaming /v1/messages request with one `tool_use` of a
    harmless tool (Read of a file in the scratch directory), as server-sent events in the Messages API's shape;
  - the CLI runs with HOME and CLAUDE_CONFIG_DIR in an empty temporary directory (no login of anyone's), an
    API key assembled at run time that is not a key, ANTHROPIC_BASE_URL on the stand-in, nonessential
    traffic, telemetry, error reporting and the auto-updater switched off, and HTTP(S)_PROXY pointed at a closed
    local port with only the loopback exempt, so anything else it tried would fail instead of leaving the host.

    FACTORY_REAL_CLI=1 python3 -I -m unittest discover -s tools/factory/tests -t tools/factory -p test_realcli.py -v

FACTORY_REAL_CLI_REPORT=<file> also writes what was observed (line types, block fields, the result) as JSON."""
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

FACTORY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, FACTORY)
import agentstream  # noqa: E402
from tests import _GUARD  # noqa: E402  (the refusing `claude` every other test sees first on PATH)

ON = os.environ.get("FACTORY_REAL_CLI") == "1"
# the real binary: PATH without the guard directory
CLAUDE = shutil.which("claude", path=os.pathsep.join(p for p in os.environ.get("PATH", "").split(os.pathsep)
                                                     if p != _GUARD))


class StandInAPI(http.server.BaseHTTPRequestHandler):
    """A Messages API that always asks for one more tool call. Records every request path and model."""
    seen = []
    target = ""

    def log_message(self, *a):   # quiet
        pass

    def _json(self, code, doc):
        body = json.dumps(doc).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.seen.append({"method": "GET", "path": self.path})
        self._json(404, {"type": "error", "error": {"type": "not_found_error", "message": "stand-in"}})

    def do_POST(self):
        n = int(self.headers.get("content-length") or 0)
        try:
            req = json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            req = {}
        self.seen.append({"method": "POST", "path": self.path, "model": req.get("model"), "stream": req.get("stream"),
                          "tools": len(req.get("tools") or [])})
        if not self.path.startswith("/v1/messages") or "count_tokens" in self.path:
            if "count_tokens" in self.path:
                return self._json(200, {"input_tokens": 10})
            return self._json(404, {"type": "error", "error": {"type": "not_found_error", "message": "stand-in"}})
        model = req.get("model") or "stand-in"
        k = len(self.seen)
        if not req.get("stream"):
            return self._json(200, {"id": f"msg_{k}", "type": "message", "role": "assistant", "model": model,
                                    "content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn",
                                    "stop_sequence": None, "usage": {"input_tokens": 5, "output_tokens": 1}})
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.send_header("cache-control", "no-cache")
        self.end_headers()

        def ev(name, doc):
            self.wfile.write(f"event: {name}\ndata: {json.dumps(doc)}\n\n".encode())
            self.wfile.flush()
        ev("message_start", {"type": "message_start", "message": {
            "id": f"msg_{k}", "type": "message", "role": "assistant", "model": model, "content": [],
            "stop_reason": None, "stop_sequence": None, "usage": {"input_tokens": 12, "output_tokens": 1}}})
        ev("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {
            "type": "tool_use", "id": f"toolu_standin_{k:04d}", "name": "Read", "input": {}}})
        ev("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {
            "type": "input_json_delta", "partial_json": json.dumps({"file_path": self.target})}})
        ev("content_block_stop", {"type": "content_block_stop", "index": 0})
        ev("message_delta", {"type": "message_delta", "delta": {"stop_reason": "tool_use", "stop_sequence": None},
                             "usage": {"output_tokens": 20}})
        ev("message_stop", {"type": "message_stop"})


@unittest.skipUnless(ON and CLAUDE, "opt-in: FACTORY_REAL_CLI=1 and a `claude` on PATH")
class RealCLI(unittest.TestCase):
    def test_the_real_cli_stream_at_its_turn_limit(self):
        d = tempfile.mkdtemp(prefix="factory-real-cli-")
        self.addCleanup(shutil.rmtree, d, True)
        home, work = os.path.join(d, "home"), os.path.join(d, "work")
        os.makedirs(os.path.join(home, "config"))
        os.makedirs(work)
        target = os.path.join(work, "hello.txt")
        with open(target, "w") as f:
            f.write("hello\n")
        StandInAPI.seen, StandInAPI.target = [], target
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), StandInAPI)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        port = srv.server_address[1]
        closed = "http://127.0.0.1:9"     # the discard port: nothing listens, so a proxied request fails at once
        env = {"PATH": os.environ["PATH"], "HOME": home, "CLAUDE_CONFIG_DIR": os.path.join(home, "config"),
               "TMPDIR": d, "LANG": "C.UTF-8",
               "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{port}",
               "ANTHROPIC_API_KEY": "-".join(("not", "a", "key", "standin")),
               "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "DISABLE_TELEMETRY": "1",
               "DISABLE_ERROR_REPORTING": "1", "DISABLE_AUTOUPDATER": "1",
               "HTTPS_PROXY": closed, "HTTP_PROXY": closed, "https_proxy": closed, "http_proxy": closed,
               "NO_PROXY": "127.0.0.1,localhost", "no_proxy": "127.0.0.1,localhost"}
        cmd = [CLAUDE, "-p", "Read hello.txt.", "--allowedTools", "Read"] + agentstream.turn_flags(2) + agentstream.FLAGS
        raw = subprocess.run(cmd, cwd=work, env=env, capture_output=True, text=True, timeout=120)
        docs = []
        for ln in raw.stdout.splitlines():
            try:
                docs.append(json.loads(ln))
            except ValueError:
                docs.append({"(not json)": ln[:200]})
        res = next((x for x in reversed(docs) if x.get("type") == "result"), None)
        uses = [b for x in docs if x.get("type") == "assistant"
                for b in (x.get("message") or {}).get("content") or [] if isinstance(b, dict) and b.get("type") == "tool_use"]
        results = [b for x in docs if x.get("type") == "user"
                   for b in (x.get("message") or {}).get("content") or [] if isinstance(b, dict) and b.get("type") == "tool_result"]
        observed = {
            "claude_version": subprocess.run([CLAUDE, "--version"], env=env, capture_output=True, text=True).stdout.strip(),
            "exit_code": raw.returncode, "stderr_tail": raw.stderr[-600:],
            "line_types": [[x.get("type"), x.get("subtype")] for x in docs],
            "init_keys": sorted(next((x for x in docs if x.get("type") == "system"), {}).keys()),
            "assistant_keys": sorted(next((x for x in docs if x.get("type") == "assistant"), {}).keys()),
            "tool_use_keys": sorted(uses[0].keys()) if uses else [],
            "tool_result_keys": sorted(results[0].keys()) if results else [],
            "result": {k: v for k, v in (res or {}).items() if k not in ("modelUsage", "usage", "permission_denials")},
            "result_keys": sorted((res or {}).keys()),
            "api_requests": StandInAPI.seen,
        }
        report = os.environ.get("FACTORY_REAL_CLI_REPORT")
        if report:
            with open(report, "w") as f:
                json.dump(observed, f, indent=2)
        self.assertTrue(StandInAPI.seen, observed)
        self.assertIsNotNone(res, observed)
        self.assertEqual(res.get("subtype"), "error_max_turns", observed)
        self.assertGreaterEqual(len(uses), 1, observed)
        # and the harness's own reader sees the same: the turn limit, decided on the subtype
        o = agentstream.run_stream(cmd, work, env, 120, 60, grace=2.0)
        self.assertEqual(agentstream.limit_reason(o, 2, 60)[0], "turns", o)
        self.assertGreaterEqual(o["tool_calls"], 1)
        # past a tool-call limit of 2 (turn limit 20) the reader stops the real CLI with SIGTERM: no result line
        cmd = [CLAUDE, "-p", "Read hello.txt.", "--allowedTools", "Read"] + agentstream.turn_flags(20) + agentstream.FLAGS
        o = agentstream.run_stream(cmd, work, env, 120, 2, grace=5.0)
        observed["tool_call_limit"] = {k: o[k] for k in ("stopped_for", "tool_calls", "tool_results", "exit_code",
                                                         "terminated", "killed", "lines", "unparsed")}
        observed["tool_call_limit"]["result"] = (o["result"] or {}).get("subtype")
        if report:
            with open(report, "w") as f:
                json.dump(observed, f, indent=2)
        self.assertEqual((o["stopped_for"], o["result"]), ("tool_calls", None), observed["tool_call_limit"])
        self.assertEqual(agentstream.limit_reason(o, 20, 2)[0], "tool_calls")


if __name__ == "__main__":
    unittest.main()
