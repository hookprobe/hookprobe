# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The heal agent's run limits (ADR 0085 D6, build step T2): `--max-turns HEAL_MAX_TURNS` on the command line,
tool calls counted from `--output-format stream-json` by tools/factory/agentstream.py, and an attempt at either
limit ending `stopped_at_limit` with nothing committed, guarded, re-gated or proposed.

No test here starts a model: the `claude` that runs is a small stand-in script that speaks stream-json."""
import json
import os
import sys
import tempfile
import textwrap
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

CI = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ROOT = os.path.abspath(os.path.join(CI, "..", ".."))
sys.path[:0] = [CI, os.path.join(CI, "heal")]
import classify  # noqa: E402
import heal  # noqa: E402


def decision():
    return classify.classify_text("error[E0599]: no method\nerror: could not compile `x`", "g1")


STANDIN = textwrap.dedent('''
    import json, os, sys, time
    json.dump({"argv": sys.argv[1:], "pid": os.getpid()}, open(os.environ["STANDIN_NOTE"], "w"))
    def say(d): sys.stdout.write(json.dumps(d) + "\\n"); sys.stdout.flush()
    say({"type": "system", "subtype": "init", "session_id": "s", "model": "m"})
    if os.environ["STANDIN_MODE"] == "turns":
        say({"type": "result", "subtype": "error_max_turns", "is_error": True, "num_turns": 41,
             "errors": ["max turns"], "total_cost_usd": 0.75, "usage": {"output_tokens": 3}})
        sys.exit(0)
    if os.environ["STANDIN_MODE"] == "ok":
        say({"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "a", "name": "Read", "input": {}}]}})
        say({"type": "result", "subtype": "success", "result": "fixed", "num_turns": 2, "total_cost_usd": 0.5})
        sys.exit(0)
    i = 0
    while True:
        i += 1
        say({"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "t%d" % i, "name": "Bash",
                                                           "input": {"command": "cargo test"}}]}})
        time.sleep(0.002)
''')


class Invoke(unittest.TestCase):
    """heal.invoke_agent with a stand-in `claude` that is really started."""

    def run_mode(self, mode):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        bindir, note, pf = (os.path.join(d.name, x) for x in ("bin", "note.json", "p.md"))
        os.makedirs(bindir)
        with open(os.path.join(bindir, "claude"), "w") as f:
            f.write(f"#!{sys.executable}\n" + STANDIN)
        os.chmod(os.path.join(bindir, "claude"), 0o755)
        with open(pf, "w") as f:
            f.write("PROMPT")
        env = {"PATH": bindir + os.pathsep + os.environ["PATH"], "FACTORY_GATEWAY_TOKEN": "",
               "FACTORY_MODEL_BASE_URL": "", "FACTORY_MODEL": "", "ANTHROPIC_API_KEY": ""}
        keep = set(heal.SAFE_ENV_KEYS) | {"STANDIN_NOTE", "STANDIN_MODE"}   # the stand-in's own two settings
        with patch.dict(os.environ, dict(env, STANDIN_NOTE=note, STANDIN_MODE=mode)), \
                patch.object(heal, "SAFE_ENV_KEYS", keep), patch.object(heal, "HEAL_MAX_TOOL_CALLS", 30), \
                patch.object(heal, "STOP_GRACE", 1.0):
            t0 = time.monotonic()
            got = heal.invoke_agent("claude", d.name, pf, pf, 60)
            took = time.monotonic() - t0
        with open(note) as f:
            return got, json.load(f), took

    def test_the_command_carries_the_turn_limit_and_asks_for_the_stream(self):
        (rc, log, spend), note, _ = self.run_mode("ok")
        a = note["argv"]
        self.assertEqual(a[a.index("--max-turns") + 1], str(heal.HEAL_MAX_TURNS))
        self.assertEqual(a[a.index("--output-format") + 1], "stream-json")
        self.assertIn("--verbose", a)
        self.assertEqual((rc, log, spend["cost_usd"], spend["tool_calls"], spend["limit"]), (0, "fixed", 0.5, 1, None))

    def test_a_turn_limit_is_read_from_the_result_subtype(self):
        (rc, _, spend), _, _ = self.run_mode("turns")
        self.assertEqual((rc, spend["limit"], spend["cost_usd"]), (0, "turns", 0.75))
        self.assertIn(f"turn limit ({heal.HEAL_MAX_TURNS})", spend["limit_reason"])

    def test_past_the_tool_call_limit_the_agent_is_stopped_and_reports_no_cost(self):
        (rc, _, spend), note, took = self.run_mode("forever")
        self.assertEqual((spend["limit"], spend["cost_usd"], spend["usage"]), ("tool_calls", None, None))
        self.assertGreater(spend["tool_calls"], 30)
        self.assertIn("tool-call limit (30)", spend["limit_reason"])
        self.assertLess(took, 20)
        with self.assertRaises(ProcessLookupError):
            os.kill(note["pid"], 0)

    def test_the_limits_are_documented_constants(self):
        self.assertEqual((heal.HEAL_MAX_TURNS, heal.HEAL_MAX_TOOL_CALLS), (60, 150))
        self.assertIsNotNone(heal.STREAM)
        self.assertEqual(os.path.dirname(os.path.abspath(heal.STREAM.__file__)), os.path.join(ROOT, "tools", "factory"))
        with open(os.path.join(CI, "heal", "heal.py")) as f:
            src = f.read()
        self.assertLess(src.index('STREAM = _factory_module("agentstream")'), src.index("def invoke_agent"))


class Autofix(unittest.TestCase):
    def autofix(self, spend, rc=0, snapshot=lambda: "s"):
        calls = []

        def fake_sh(cmd, cwd=None, env=None, timeout=None, check=False):
            calls.append(" ".join(cmd))
            return SimpleNamespace(returncode=0, stdout="a" * 40 + "\n", stderr="")

        out = tempfile.TemporaryDirectory()
        self.addCleanup(out.cleanup)
        gho = os.path.join(out.name, "gho")
        args = SimpleNamespace(agent="claude", max_attempts=1, agent_invoked=False, base="HEAD", wt_root=out.name,
                               agent_timeout=5, emit_patch=os.path.join(out.name, "patch"), push=False, pr_base="main")
        with patch.object(heal, "sh", fake_sh), patch.object(heal, "trusted_snapshot", side_effect=snapshot), \
                patch.object(heal, "read_agent_file", return_value=None) as raf, \
                patch.object(heal, "run_gates") as gates, \
                patch.object(heal, "invoke_agent", return_value=(rc, "agent log", spend)), \
                patch.dict(os.environ, {"GITHUB_OUTPUT": gho, "FACTORY_GATEWAY_TOKEN": "", "FACTORY_MODEL_BASE_URL": "",
                                        "FACTORY_MODEL": ""}):
            res = heal.autofix(decision(), "log", args, {}, out.name)
        with open(gho) as f:
            outs = dict(ln.rstrip("\n").split("=", 1) for ln in f)
        return res, outs, calls, gates, raf, args

    def test_tampering_is_reported_whatever_ended_the_attempt(self):
        for rc, limit in ((0, None), (1, None), (0, "turns")):
            spend = {"cost_usd": 0.1, "usage": None, "limit": limit, "limit_reason": "stopped" if limit else None}
            self.snaps = iter(["before", "after", "after"])
            res, _, calls, gates, _, args = self.autofix(spend, rc, snapshot=lambda: next(self.snaps))
            self.assertEqual((res["status"], res["detail"]), ("tamper_detected", heal.TAMPERED), (rc, limit))
            gates.assert_not_called()
            self.assertEqual(args.trusted_before, "before")               # main() compares with it and stops

    def test_no_attempt_starts_on_machinery_an_earlier_one_changed(self):
        args = SimpleNamespace(agent="claude", max_attempts=1, agent_invoked=False, base="HEAD", wt_root="/nonexistent",
                               agent_timeout=5, emit_patch=None, push=False, pr_base="main", trusted_before="before")
        with tempfile.TemporaryDirectory() as t, patch.object(heal, "trusted_snapshot", return_value="after"), \
                patch.object(heal, "sh", return_value=SimpleNamespace(returncode=0, stdout="a" * 40, stderr="")), \
                patch.object(heal, "invoke_agent") as agent, \
                patch.dict(os.environ, {"FACTORY_GATEWAY_TOKEN": "", "FACTORY_MODEL_BASE_URL": "", "FACTORY_MODEL": ""}):
            self.assertEqual(heal.autofix(decision(), "log", args, {}, t)["status"], "tamper_detected")
            agent.assert_not_called()

    def test_the_agents_words_are_not_in_the_commit_message(self):
        with open(os.path.join(CI, "heal", "heal.py")) as f:
            src = f.read()
        msg = src[src.index("    msg = (f\"autofix("):src.index('"commit", "-q", "--no-verify"')]
        self.assertNotIn("{notes}", msg)
        self.assertIn("FACTORY_RUN.defuse_notes(notes)", src)

    def test_an_attempt_at_its_limit_proposes_nothing_whatever_its_exit_code(self):
        for rc, limit, cost in ((0, "turns", 0.75), (1, "turns", 0.75), (-15, "tool_calls", None)):
            why = f"{'turn' if limit == 'turns' else 'tool-call'} limit (N): stopped"
            res, outs, calls, gates, raf, args = self.autofix(
                {"cost_usd": cost, "usage": None, "limit": limit, "limit_reason": why, "tool_calls": 7, "turns": None}, rc)
            self.assertEqual((res["status"], res["detail"]), ("stopped_at_limit", why))
            self.assertFalse([c for c in calls if " commit " in c or "format-patch" in c or "autofix_guard" in c])
            gates.assert_not_called()
            self.assertFalse(os.path.exists(args.emit_patch))           # no autofix.patch, no meta.json
            self.assertEqual(outs["invoked"], "true")                    # a model was started: the attempt counts
            self.assertEqual(outs["cost"], "" if cost is None else f"{cost:.4f}")
            self.assertEqual(raf.call_count, 2)                          # the note files are removed, not read into a PR
            self.assertEqual(res["tool_calls"], 7)


if __name__ == "__main__":
    unittest.main()
