# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Gaps S2 and S3 (docs/factory/gaps-and-build-plan-2026-12.md).

S2: the heal loop hands on nothing that holds a model credential present in its environment, plainly or encoded
(tools/ci/heal/agent_safety.leaked, the factory's check as well): no autofix.patch, no meta.json, the agent log
withheld, status `credential_leaked`, a reason with no part of the value, and the record job's state `escalated`.

S3: the heal agent is started with settings that keep its file tools in the worktree. What is checked here is what
the CLI is GIVEN (a stand-in `claude` records its argv); that the CLI enforces it needs one live run.

Every key here is a planted stand-in assembled at run time; no test starts a model."""
import base64
import json
import os
import sys
import tempfile
import textwrap
import unittest
import urllib.parse
from types import SimpleNamespace
from unittest.mock import patch

CI = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ROOT = os.path.abspath(os.path.join(CI, "..", ".."))
sys.path[:0] = [CI, os.path.join(CI, "heal")]
import agent_safety  # noqa: E402
import classify  # noqa: E402
import heal  # noqa: E402
import heal_trace  # noqa: E402

# Not a key: a stand-in in the shape of one, with the characters that base64 and percent-encoding change.
FAKE_KEY = "sk-ant-" + "drill" + "-PLANTED/+=" + "q7" * 12
FAKE_TOKEN = "sk-or-v1-" + "0123456789abcdef" * 4
ENV = {"ANTHROPIC_API_KEY": FAKE_KEY}


def encodings(value: str) -> dict:
    raw = value.encode()
    return {
        "exact": value,
        "base64": base64.b64encode(raw).decode(),
        "base64 at offset 1": base64.b64encode(b"x" + raw).decode(),
        "base64 at offset 2": base64.b64encode(b"xy" + raw + b"tail").decode(),
        "base64 url-safe": base64.urlsafe_b64encode(b"z" + raw).decode(),
        "base64 wrapped (`base64` CLI)": base64.encodebytes(b"prefix " + raw * 3).decode(),
        "hex": raw.hex(),
        "HEX": raw.hex().upper(),
        "hex wrapped (`xxd -p`)": "\n".join(raw.hex()[i:i + 60] for i in range(0, len(raw.hex()), 60)),
        "url-encoded": urllib.parse.quote(value, safe=""),
        "form-encoded": urllib.parse.quote_plus(value, safe=""),
    }


class Leaked(unittest.TestCase):
    def test_the_value_and_its_encodings_are_found(self):
        for name, text in encodings(FAKE_KEY).items():
            with self.subTest(name):
                self.assertTrue(agent_safety.leaked(["before", f"notes: {text} end"], ENV))
                self.assertTrue(agent_safety.leaked([text.encode()], ENV))   # bytes as well

    def test_every_credential_variable_counts(self):
        for var in agent_safety.CREDENTIAL_ENV:
            with self.subTest(var):
                env = {var: FAKE_TOKEN}
                self.assertTrue(agent_safety.leaked([base64.b64encode(FAKE_TOKEN.encode()).decode()], env))
                self.assertTrue(agent_safety.leaked([FAKE_TOKEN], {var: f"  {FAKE_TOKEN}\n"}))   # as sent: stripped

    def test_clean_text_passes(self):
        clean = ["diff --git a/src/code.py b/src/code.py\n-    return a - b\n+    return a + b\n", None, "", b"bytes",
                 base64.b64encode(b"an unrelated value of some length").decode(), "sk-ant-" + "other" * 5]
        self.assertFalse(agent_safety.leaked(clean, ENV))
        self.assertFalse(agent_safety.leaked([FAKE_KEY], {}))                          # no credential held
        self.assertFalse(agent_safety.leaked(["short"], {"ANTHROPIC_API_KEY": "short"}))  # below SECRET_MIN

    def test_the_heal_loop_and_the_factory_use_one_check(self):
        with open(os.path.join(CI, "heal", "heal.py")) as f:
            src = f.read()
        self.assertIn("import agent_safety", src)
        self.assertEqual(src.count("agent_safety.leaked("), 4)   # output and notes, the patch, the re-gate output, the API error line
        with open(os.path.join(ROOT, "tools", "factory", "run.py")) as f:
            run_src = f.read()
        self.assertIn("return _safety().leaked(texts, env)", run_src)


def decision():
    return classify.classify_text("error[E0599]: no method\nerror: could not compile `x`", "g1")


class Autofix(unittest.TestCase):
    """heal.autofix with the agent, git and the gates stood in. `where` says what holds the planted key."""

    def autofix(self, leak_in=None, form="exact"):
        text = encodings(FAKE_KEY)[form]
        calls, blocked = [], []

        def fake_sh(cmd, cwd=None, env=None, timeout=None, check=False):
            calls.append(" ".join(cmd))
            if "format-patch" in cmd:
                body = f"+value = '{text}'\n" if leak_in == "patch" else "+    return a + b\n"
                return SimpleNamespace(returncode=0, stdout="From x\n" + body, stderr="")
            if "diff" in cmd and "--quiet" in cmd:
                return SimpleNamespace(returncode=1, stdout="", stderr="")   # there is a change
            if "--name-only" in cmd:
                return SimpleNamespace(returncode=0, stdout="src/code.py\n", stderr="")
            return SimpleNamespace(returncode=0, stdout="a" * 40 + "\n", stderr="")

        def fake_note(path, limit=4000):
            if path.endswith("AUTOFIX-NOTES.md"):
                return f"Root cause: x. {text}" if leak_in == "notes" else "Root cause: x. Fix: y."
            if path.endswith("AUTOFIX-BLOCKED.md") and leak_in == "blocked":
                return f"blocked: {text}"
            return None

        gate_out = f"test result: ok\nenv {text}\n" if leak_in == "gate" else "test result: ok\n"
        agent_log = f"done {text}" if leak_in == "log" else "agent log"
        out = tempfile.TemporaryDirectory()
        self.addCleanup(out.cleanup)
        gho = os.path.join(out.name, "gho")
        args = SimpleNamespace(agent="claude", max_attempts=1, agent_invoked=False, base="HEAD", wt_root=out.name,
                               agent_timeout=5, emit_patch=os.path.join(out.name, "patch"), push=False, pr_base="main")
        spend = {"cost_usd": 0.5, "usage": None, "limit": None, "limit_reason": "", "tool_calls": 3, "turns": 2}
        with patch.object(heal, "sh", fake_sh), patch.object(heal, "trusted_snapshot", return_value="s"), \
                patch.object(heal, "read_agent_file", side_effect=fake_note), \
                patch.object(heal, "run_gates", return_value=(0, "", gate_out)) as gates, \
                patch.object(heal, "invoke_agent", return_value=(0, agent_log, spend)), \
                patch.object(heal_trace, "blocked", side_effect=lambda jt, why, reason, **a: blocked.append((why, reason, a))), \
                patch.dict(os.environ, dict(ENV, GITHUB_OUTPUT=gho, FACTORY_GATEWAY_TOKEN="", FACTORY_MODEL_BASE_URL="",
                                            FACTORY_MODEL="")):
            res = heal.autofix(decision(), "log", args, {}, out.name)
        logs = {}
        for fn in os.listdir(out.name):
            if fn.endswith(".agent.log"):
                with open(os.path.join(out.name, fn)) as f:
                    logs[fn] = f.read()
        return res, calls, gates, args, blocked, logs, text

    def assert_refused(self, res, args, blocked, logs, text):
        self.assertEqual(res["status"], "credential_leaked")
        self.assertIn("held a model credential", res["detail"])
        self.assertFalse(agent_safety.leaked([json.dumps(res)], ENV), res)        # the reason holds no part of it
        self.assertNotIn(text, json.dumps(res))
        self.assertFalse(os.path.exists(args.emit_patch))                         # no autofix.patch, no meta.json
        self.assertEqual([(w, a) for w, _, a in blocked], [("credential_leaked", {"kept": "nothing"})])
        self.assertFalse(agent_safety.leaked([r for _, r, _ in blocked], ENV))
        self.assertTrue(all(not agent_safety.leaked([v], ENV) for v in logs.values()), "the agent log was kept")

    def test_a_patch_that_holds_the_key_is_refused_in_every_encoding(self):
        for form in encodings(FAKE_KEY):
            with self.subTest(form):
                res, calls, gates, args, blocked, logs, text = self.autofix("patch", form)
                self.assert_refused(res, args, blocked, logs, text)
                gates.assert_not_called()                                         # not re-gated
                self.assertFalse([c for c in calls if "autofix_guard" in c])      # nothing ran on it

    def test_notes_a_blocked_reason_or_the_agent_log_that_hold_the_key_are_refused(self):
        for where in ("notes", "blocked", "log"):
            for form in ("exact", "base64 at offset 1", "hex"):
                with self.subTest(where=where, form=form):
                    res, calls, gates, args, blocked, logs, text = self.autofix(where, form)
                    self.assert_refused(res, args, blocked, logs, text)
                    self.assertFalse([c for c in calls if " commit " in c or "format-patch" in c])
                    self.assertEqual(list(logs.values()), [heal.LEAK_LOG])

    def test_a_regate_whose_output_holds_the_key_is_refused(self):
        res, calls, gates, args, blocked, logs, text = self.autofix("gate", "base64")
        self.assert_refused(res, args, blocked, logs, text)
        self.assertNotIn("regate_tail", res)
        gates.assert_called_once()

    def test_a_clean_run_is_still_proposed(self):
        res, calls, gates, args, blocked, logs, _ = self.autofix(None)
        self.assertEqual(res["status"], "proposed", res)
        self.assertTrue(os.path.isfile(os.path.join(args.emit_patch, "autofix.patch")))
        self.assertEqual(blocked, [])


class RecordState(unittest.TestCase):
    def test_a_leak_ends_the_run_escalated_and_says_why_without_the_value(self):
        base = {"action": "autofix", "triage_result": "success", "agent_result": "success", "regate_result": "skipped",
                "review_result": "skipped", "propose_result": "skipped", "key_ok": "true", "invoked": "true"}
        for status in ("credential_leaked", "credential_leaked,rejected_by_guard"):
            state, op, reason = heal_trace.heal_state(dict(base, heal_status=status))
            self.assertEqual((state, op), ("escalated", "blocked"))
            self.assertIn("model credential", reason)
        self.assertEqual(heal_trace.heal_state(dict(base, heal_status="rejected_by_guard"))[0], "not_proposed")
        self.assertEqual(heal.LEAK_STATUS, heal_trace.LEAK_STATUS)
        self.assertNotIn(heal.LEAK_STATUS, heal.NO_MODEL)   # a model ran: it is an attempt


STANDIN = textwrap.dedent('''
    import json, os, sys
    json.dump(sys.argv[1:], open(os.environ["STANDIN_NOTE"], "w"))
    print(json.dumps({"type": "system", "subtype": "init", "session_id": "s", "model": "m"}))
    print(json.dumps({"type": "result", "subtype": "success", "result": "ok", "num_turns": 1}))
''')


def standin(test):
    """A `claude` that records its argv, first on PATH. Returns (bin dir, note file, work dir)."""
    d = tempfile.TemporaryDirectory()
    test.addCleanup(d.cleanup)
    b = os.path.join(d.name, "bin")
    os.makedirs(b)
    with open(os.path.join(b, "claude"), "w") as f:
        f.write(f"#!{sys.executable}\n" + STANDIN)
    os.chmod(os.path.join(b, "claude"), 0o755)
    wt = os.path.join(d.name, "wt")
    os.makedirs(wt)
    return b, os.path.join(d.name, "argv.json"), wt


def settings_of(argv: list) -> dict:
    assert argv.count("--settings") == 1, argv
    return json.loads(argv[argv.index("--settings") + 1])


class Confinement(unittest.TestCase):
    """S3: what the CLI is given. Not whether it enforces it."""

    def test_the_rules_are_absolute_and_never_deny_the_worktree(self):
        env = {"HOME": "/home/runner", "RUNNER_TEMP": "/home/runner/work/_temp", "CLAUDE_CONFIG_DIR": "/opt/cc"}
        rules = agent_safety.read_confinement("/tmp/hookprobe-heal-1001/sig-a1", "/home/runner/work/r/r", env)
        for want in ("Read(//proc/**)", "Edit(//proc/**)", "Read(//etc/**)", "Read(//home/**)",
                     "Read(//home/runner/**)", "Read(//home/runner/work/_temp/**)", "Read(//home/runner/work/r/r/**)",
                     "Read(//opt/cc/**)", "Edit(//home/runner/work/r/r/**)"):
            self.assertIn(want, rules)
        self.assertTrue(all(r.startswith(("Read(//", "Edit(//")) and r.endswith("/**)") for r in rules), rules)
        # a worktree under the home directory: no rule may cover it (a deny rule wins over every allow rule)
        inside = agent_safety.read_confinement("/home/runner/wt", "/srv/repo", env)
        self.assertNotIn("Read(//home/**)", inside)
        self.assertNotIn("Read(//home/runner/**)", inside)
        self.assertIn("Read(//proc/**)", inside)
        self.assertIn("Read(//srv/repo/**)", inside)
        self.assertNotIn("Read(//**)", inside)
        s = agent_safety.settings("/tmp/w", "/srv/repo", env)
        self.assertEqual(set(s), {"permissions"})
        self.assertEqual(set(s["permissions"]), {"blockReadsOutsideWorkingDirectories", "deny"})
        self.assertIs(s["permissions"]["blockReadsOutsideWorkingDirectories"], True)

    def test_the_heal_agent_is_started_with_the_settings(self):
        b, note, wt = standin(self)
        pf = os.path.join(wt, os.pardir, "p.md")
        with open(pf, "w") as f:
            f.write("PROMPT")
        env = {"PATH": b + os.pathsep + os.environ["PATH"], "FACTORY_GATEWAY_TOKEN": "", "FACTORY_MODEL_BASE_URL": "",
               "FACTORY_MODEL": "", "ANTHROPIC_API_KEY": "", "STANDIN_NOTE": note,
               "RUNNER_TEMP": "/home/runner/work/_temp"}
        with patch.dict(os.environ, env), patch.object(heal, "SAFE_ENV_KEYS", set(heal.SAFE_ENV_KEYS) | {"STANDIN_NOTE"}):
            heal.invoke_agent("claude", wt, pf, pf, 60)
        with open(note) as f:
            argv = json.load(f)
        s = settings_of(argv)
        deny = s["permissions"]["deny"]
        self.assertIs(s["permissions"]["blockReadsOutsideWorkingDirectories"], True)
        for want in ("Read(//proc/**)", "Read(//etc/**)", "Read(//home/runner/work/_temp/**)",
                     f"Read(//{os.path.realpath(ROOT).lstrip('/')}/**)"):
            self.assertIn(want, deny)
        self.assertFalse([r for r in deny if agent_safety._inside(os.path.realpath(wt), "/" + r[7:-4])], deny)
        self.assertIn("--allowedTools", argv)   # the tool list is unchanged; the settings narrow its file tools


if __name__ == "__main__":
    unittest.main()
