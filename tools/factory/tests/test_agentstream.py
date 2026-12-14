# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""tools/factory/agentstream.py and the run limits of ADR 0085 D6 (build step T2): the stream reader, the tool-call
limit and how it stops a process group, the turn limit decided on the result subtype, the trace events, the task
type fields, and run_agent ending `blocked` with nothing kept.

No test here starts a model. The processes are stand-ins: a replayed stream (streamfake.FakePopen), or small
Python scripts that speak the documented stream-json shape and are really started, signalled and reaped."""
import json
import os
import signal
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from unittest.mock import patch

FACTORY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(os.path.dirname(FACTORY))
sys.path[:0] = [FACTORY, os.path.join(ROOT, "tools", "ci"), os.path.join(ROOT, "tools", "ci", "heal")]
import agentstream  # noqa: E402
import run  # noqa: E402
from tests import streamfake as sf  # noqa: E402

DOCS_FIX = run.load_type("docs-fix")
TR = agentstream._trace_module()


def replay(text, max_tool_calls=60, rc=0, trace=None, stderr=""):
    seen = {}
    o = agentstream.run_stream(["claude"], "/", {}, 30, max_tool_calls, trace=trace, grace=0.5,
                               popen=sf.FakePopen(text, stderr, rc, seen))
    return o, seen


def gone(pid: int, within: float = 3.0) -> bool:
    """True once `pid` is no longer alive. run_stream has already sent SIGKILL to the whole group when it
    returns, and SIGKILL cannot be caught; but the kernel finishes tearing a process down asynchronously, so
    the check allows a bounded moment for that instead of sampling the instant the call returns (it failed
    about one run in 30 that way)."""
    end = time.monotonic() + within
    while alive(pid):
        if time.monotonic() > end:
            return False
        time.sleep(0.02)
    return True


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    # a zombie is not alive for our purposes
    try:
        with open(f"/proc/{pid}/stat") as f:
            return f.read().split(")")[-1].split()[0] != "Z"
    except OSError:
        return False


# A stand-in agent that is really started: it speaks stream-json, may start a grandchild, and does what MODE says.
STANDIN = textwrap.dedent(r'''
    import json, os, signal, subprocess, sys, time
    mode, pidfile = sys.argv[1], sys.argv[2]
    kid = subprocess.Popen(["sleep", "300"])                   # something the agent started (a Bash tool, say)
    with open(pidfile, "w") as f:
        f.write(f"{os.getpid()} {kid.pid}\n")
    if mode == "ignore-term":
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
    def say(doc):
        sys.stdout.write(json.dumps(doc) + "\n"); sys.stdout.flush()
    say({"type": "system", "subtype": "init", "session_id": "s", "model": "m", "claude_code_version": "x"})
    i = 0
    while mode in ("forever", "ignore-term"):
        i += 1
        say({"type": "assistant", "message": {"content": [{"type": "tool_use", "id": f"t{i}", "name": "Read",
                                                           "input": {"file_path": "docs/a.md"}}]}})
        time.sleep(0.005)
    if mode == "sleep":
        time.sleep(300)
    kid.kill()
''')


class Reader(unittest.TestCase):
    def test_tool_calls_are_counted_from_the_stream_subagents_included(self):
        text = sf.lines(sf.init(), sf.tool_use(1), sf.tool_result(1), sf.tool_use(2, "Task"),
                        sf.tool_use(3, "Grep", parent="toolu_0002"), sf.tool_result(3), sf.tool_result(2),
                        sf.tool_use(1),                                  # the same block again: counted once
                        {"type": "assistant", "message": {"content": [{"type": "tool_use", "name": "Edit"}]}},  # no id
                        "not json at all", '{"truncated": ', "[1, 2]",
                        sf.result())
        o, seen = replay(text)
        self.assertEqual((o["tool_calls"], o["tool_results"], o["turns"], o["stopped_for"]), (4, 3, 3, None))
        self.assertEqual((o["unparsed"], o["result"]["subtype"]), (3, "success"))
        self.assertEqual(o["init"], {"session_id": "sess-test", "model": "test-model", "claude_code_version": "test"})
        self.assertIn("not json at all", o["text_tail"])
        self.assertEqual((o["exit_code"], o["terminated"], seen["signals"]), (0, False, []))

    def test_past_the_limit_the_process_is_stopped_and_the_result_is_none(self):
        o, seen = replay(sf.lines(sf.init(), *[sf.tool_use(i) for i in range(1, 6)]), max_tool_calls=3, rc=-15)
        self.assertEqual((o["stopped_for"], o["terminated"], o["result"]), ("tool_calls", True, None))
        self.assertEqual(o["tool_calls"], 5)                       # it went on reading until the stream ended
        self.assertEqual(seen["signals"][0], signal.SIGTERM)
        # exactly at the limit is not past it
        o, _ = replay(sf.stream(3), max_tool_calls=3)
        self.assertEqual((o["stopped_for"], o["tool_calls"]), (None, 3))

    def test_a_turn_limit_is_decided_on_the_subtype_never_the_exit_code(self):
        for rc in (0, 1):
            o, _ = replay(sf.stream(1, sf.result("error_max_turns")), rc=rc)
            self.assertEqual(agentstream.limit_reason(o, 25, 60)[0], "turns", rc)
            self.assertIn("turn limit (25)", agentstream.limit_reason(o, 25, 60)[1])
        o, _ = replay(sf.stream(1, sf.result("error_during_execution")), rc=1)
        self.assertEqual(agentstream.limit_reason(o, 25, 60), (None, ""))
        o, _ = replay(sf.lines(sf.init(), *[sf.tool_use(i) for i in range(1, 6)]), max_tool_calls=4)
        kind, why = agentstream.limit_reason(o, 25, 4)
        self.assertEqual(kind, "tool_calls")
        self.assertIn("tool-call limit (4)", why)

    def test_limits_must_be_positive_integers(self):
        for bad in (0, -1, True, "25", 2.5, None):
            with self.assertRaises(ValueError):
                agentstream.turn_flags(bad)
            with self.assertRaises(ValueError):
                agentstream.run_stream(["true"], "/", {}, 1, bad)
        self.assertEqual(agentstream.turn_flags(25), ["--max-turns", "25"])
        self.assertEqual(agentstream.FLAGS, ["--output-format", "stream-json", "--verbose"])

    def test_the_input_digest_is_stable_and_holds_nothing_of_the_input(self):
        a = agentstream.input_digest({"b": 1, "a": "secret text"})
        self.assertEqual(a, agentstream.input_digest({"a": "secret text", "b": 1}))
        self.assertRegex(a, r"^sha256:[0-9a-f]{64}$")
        self.assertNotIn("secret", a)


class Processes(unittest.TestCase):
    """Real processes: the reader stops a process group, escalates to SIGKILL, and enforces the timeout."""

    def start(self, mode, max_tool_calls=60, timeout=30, grace=1.0):
        d = tempfile.mkdtemp()
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", d]))
        script, pidfile = os.path.join(d, "standin.py"), os.path.join(d, "pids")
        with open(script, "w") as f:
            f.write(STANDIN)
        t0 = time.monotonic()
        o = agentstream.run_stream([sys.executable, "-I", script, mode, pidfile], d, {"PATH": os.environ["PATH"]},
                                   timeout, max_tool_calls, grace=grace)
        took = time.monotonic() - t0
        with open(pidfile) as f:
            pids = [int(x) for x in f.read().split()]
        return o, took, pids

    def test_a_run_past_its_tool_call_limit_is_terminated_with_everything_it_started(self):
        o, took, pids = self.start("forever", max_tool_calls=60)
        self.assertEqual((o["stopped_for"], o["terminated"], o["killed"]), ("tool_calls", True, False))
        self.assertGreater(o["tool_calls"], 60)
        self.assertIsNone(o["result"])
        self.assertIn(o["exit_code"], (-signal.SIGTERM, 128 + signal.SIGTERM))
        self.assertLess(took, 10)
        for pid in pids:
            self.assertTrue(gone(pid), pid)                          # the grandchild too: the whole group

    def test_a_process_that_ignores_sigterm_is_killed_after_the_grace_period(self):
        o, took, pids = self.start("ignore-term", max_tool_calls=20, grace=0.5)
        self.assertEqual((o["stopped_for"], o["terminated"], o["killed"]), ("tool_calls", True, True))
        self.assertEqual(o["exit_code"], -signal.SIGKILL)
        self.assertLess(took, 8)
        for pid in pids:
            self.assertTrue(gone(pid), pid)

    def test_the_timeout_stops_a_silent_process(self):
        o, took, pids = self.start("sleep", timeout=1, grace=0.5)
        self.assertEqual((o["stopped_for"], o["result"]), ("timeout", None))
        self.assertLess(took, 6)
        for pid in pids:
            self.assertTrue(gone(pid), pid)

    def test_a_finished_run_leaves_nothing_behind(self):
        o, _, pids = self.start("done")
        self.assertEqual((o["stopped_for"], o["exit_code"]), (None, 0))
        for pid in pids:
            self.assertTrue(gone(pid), pid)


class Trace(unittest.TestCase):
    def cfg(self, path):
        env = {"GITHUB_REPOSITORY": "o/r", "GITHUB_RUN_ID": "42", "GITHUB_RUN_ATTEMPT": "2"}
        return agentstream.trace_config(path, "factory", "docs-fix", "issue:7", env=env)

    def test_tool_events_follow_the_envelope_and_carry_no_content(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "trace", "agent.jsonl")
            cfg = self.cfg(path)
            self.assertEqual(cfg["trace_id"], TR.trace_id("o/r", "42"))
            self.assertEqual(cfg["parent_span_id"], TR.attempt_span_id(cfg["trace_id"], 2))
            text = sf.lines(sf.init(), sf.tool_use(1, "Write", file_path="docs/a.md", content="SECRET BODY TEXT"),
                            sf.tool_result(1, content="FILE CONTENTS"), sf.tool_use(2), sf.tool_result(2, is_error=True),
                            sf.result())
            o, _ = replay(text, trace=cfg)
            self.assertIs(o["trace_ok"], True)
            with open(path) as f:
                raw = f.read()
            evs = [json.loads(ln) for ln in raw.splitlines()]
        self.assertNotIn("SECRET BODY TEXT", raw)
        self.assertNotIn("FILE CONTENTS", raw)
        self.assertNotIn("docs/a.md", raw)                             # not even the path: only a digest of the input
        self.assertEqual([(e["op"]["name"], e["op"]["status"]) for e in evs],
                         [("tool.invoked", "started"), ("tool.completed", "ok"),
                          ("tool.invoked", "started"), ("tool.completed", "failed")])
        for e in evs:
            self.assertEqual(TR.event_problems(e), [], e)
        self.assertEqual(TR.validate([json.dumps(e, ensure_ascii=False, separators=(",", ":")) for e in evs]), [])
        self.assertEqual(evs[0]["attrs"]["tool"], "Write")
        self.assertEqual(evs[0]["attrs"]["input_digest"],
                         agentstream.input_digest({"file_path": "docs/a.md", "content": "SECRET BODY TEXT"}))
        self.assertEqual(evs[1]["causation_id"], evs[0]["event_id"])   # the result names the call it answers
        self.assertEqual(evs[1]["trace"]["span_id"], evs[0]["trace"]["span_id"])
        self.assertEqual(evs[0]["run"], {"kind": "factory", "type": "docs-fix", "attempt": 2, "correlation_id": "issue:7"})

    def test_a_trace_that_cannot_be_written_never_changes_the_outcome(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = self.cfg(d)                                         # a directory, not a file: every write fails
            o, _ = replay(sf.stream(3), trace=cfg)
        self.assertIs(o["trace_ok"], False)
        self.assertEqual((o["tool_calls"], o["result"]["subtype"]), (3, "success"))
        self.assertIsNone(agentstream.trace_config("", "factory", "docs-fix", "issue:7"))
        broken = {"path": "/nonexistent/x", "trace_id": "bad", "run": {}}   # the emitter refuses nothing; the reader goes on
        o, _ = replay(sf.stream(1), trace=broken)
        self.assertEqual(o["result"]["subtype"], "success")


class TypeFields(unittest.TestCase):
    def test_every_type_states_its_limits_within_bounds(self):
        good, bad = run.check_types()
        self.assertEqual(bad, [])
        self.assertEqual((good["docs-fix"]["max_turns"], good["docs-fix"]["max_tool_calls"]), (25, 60))
        base = dict(DOCS_FIX)
        for k, v, ok in (("max_turns", 1, True), ("max_turns", 100, True), ("max_turns", 101, False),
                         ("max_turns", 0, False), ("max_turns", True, False), ("max_turns", "25", False),
                         ("max_tool_calls", 400, True), ("max_tool_calls", 401, False),
                         ("max_tool_calls", -1, False), ("max_tool_calls", 6.0, False)):
            probs = run.type_problems("docs-fix", dict(base, **{k: v}))
            self.assertEqual(not probs, ok, (k, v, probs))
        for k in ("max_turns", "max_tool_calls"):
            doc = dict(base)
            del doc[k]
            self.assertIn(f"missing `{k}`", run.type_problems("docs-fix", doc))


class AuthorAtItsLimit(unittest.TestCase):
    """run_agent with a `claude` on PATH that is a real stand-in process speaking stream-json."""

    def go(self, mode):
        from tests.test_run import make_repo, issue
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        t = tmp.name
        repo, self.emit, gho, bindir = (os.path.join(t, x) for x in ("repo", "emit/patch", "gho", "bin"))
        os.makedirs(repo)
        os.makedirs(bindir)
        make_repo(repo)
        self.argv, self.pids = os.path.join(t, "argv.json"), os.path.join(t, "pids")
        with open(os.path.join(bindir, "claude"), "w") as f:
            f.write(f"#!{sys.executable}\n" + textwrap.dedent(f'''
                import json, os, sys, time
                json.dump(sys.argv[1:], open({self.argv!r}, "w"))
                open({self.pids!r}, "w").write(str(os.getpid()))
                # it does the task: a change and notes that would be proposed if they were kept
                p = "docs/a.md"; open(p, "w").write(open(p).read().replace("READ.md", "README.md"))
                open("FACTORY-NOTES.md", "w").write("fixed")
                def say(d): sys.stdout.write(json.dumps(d) + "\\n"); sys.stdout.flush()
                say({{"type": "system", "subtype": "init", "session_id": "s", "model": "m"}})
                if {mode!r} == "turns":
                    say({{"type": "result", "subtype": "error_max_turns", "is_error": True, "num_turns": 26,
                          "errors": ["max turns"], "total_cost_usd": 0.25, "usage": {{"output_tokens": 5}}}})
                    sys.exit(0)                     # exit 0: the harness must decide on the subtype
                i = 0
                while True:
                    i += 1
                    say({{"type": "assistant", "message": {{"content": [{{"type": "tool_use", "id": "t%d" % i,
                          "name": "Read", "input": {{}}}}]}}}})
                    time.sleep(0.002)
            '''))
        os.chmod(os.path.join(bindir, "claude"), 0o755)
        e = {"ANTHROPIC_API_KEY": "", "CI": "true", "GITHUB_OUTPUT": gho, "PATH": bindir + os.pathsep + os.environ["PATH"],
             "FACTORY_GATEWAY_TOKEN": "", "FACTORY_MODEL_BASE_URL": "", "FACTORY_MODEL": ""}
        with patch.dict(os.environ, e), patch.object(run, "STOP_GRACE", 2.0):
            res = run.run_agent(DOCS_FIX, issue(), "claude", self.emit, root=repo, wt_root=os.path.join(t, "wt"),
                                timeout=60)
        outs = {}
        with open(gho) as f:
            for ln in f:
                k, _, v = ln.rstrip("\n").partition("=")
                outs[k] = v
        with open(self.argv) as f:
            argv = json.load(f)
        with open(self.pids) as f:
            pid = int(f.read())
        return res, outs, argv, pid

    def assert_nothing_kept(self, res):
        self.assertEqual(res["state"], "blocked", res)
        self.assertEqual(os.listdir(self.emit), [])                   # no factory.patch, no meta.json
        self.assertTrue(res["invoked"])                               # a model was started: the run counts

    def test_the_turn_limit_ends_blocked_with_nothing_kept_and_its_cost_recorded(self):
        res, outs, argv, _ = self.go("turns")
        self.assert_nothing_kept(res)
        self.assertIn("turn limit (25)", res["reason"])
        self.assertEqual(argv[argv.index("--max-turns") + 1], "25")
        self.assertEqual(argv[argv.index("--output-format") + 1], "stream-json")
        self.assertIn("--verbose", argv)
        self.assertEqual((res["cost_usd"], outs["cost"]), (0.25, "0.2500"))   # the result line reported it

    def test_the_tool_call_limit_stops_the_agent_with_nothing_kept_and_no_cost(self):
        t0 = time.monotonic()
        res, outs, argv, pid = self.go("forever")
        self.assert_nothing_kept(res)
        self.assertIn("tool-call limit (60)", res["reason"])
        self.assertGreater(res["tool_calls"], 60)
        self.assertIsNone(res["cost_usd"])
        self.assertNotIn("cost", outs)                                # the record job writes `unreported`
        self.assertTrue(gone(pid), pid)
        self.assertLess(time.monotonic() - t0, 30)


if __name__ == "__main__":
    unittest.main()
