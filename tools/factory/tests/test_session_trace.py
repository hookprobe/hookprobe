# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The session trace (ADR 0085 A2.4, D12 option a): .claude/hooks/session_trace.py fed synthetic hook JSON in a
temporary git repository (never this one), trace.py session-ref, and lineage reading the reference."""
import contextlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

FACTORY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(os.path.dirname(FACTORY))
_spec = importlib.util.spec_from_file_location("factory_trace", os.path.join(FACTORY, "trace.py"))
tr = importlib.util.module_from_spec(_spec)
sys.modules["factory_trace"] = tr
_spec.loader.exec_module(tr)

HOOK = os.path.join(ROOT, ".claude", "hooks", "session_trace.py")
SETTINGS = os.path.join(ROOT, ".claude", "settings.json")
MARK = "ZQX-SECRET-MARKER-7731"
RAW_SID = "4f1c2a90-0000-4000-8000-" + "a" * 12
REPO = "hookprobe/hookprobe"

# .claude/settings.json: the one Product Cortex entry kept (the red-action notice, ADR 0084), byte for byte. Its
# intent, change, gate and ingest entries were retired 2026-12-16.
CORTEX = '"$CLAUDE_PROJECT_DIR/.claude/hooks/cortex-emit.sh"'
CORTEX_SH = os.path.join(ROOT, ".claude", "hooks", "cortex-emit.sh")
OLD_HOOKS = {
    "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": f"{CORTEX} redgate"}]}],
}
OLD_LINES = [
    '          { "type": "command", "command": "\\"$CLAUDE_PROJECT_DIR/.claude/hooks/cortex-emit.sh\\" redgate" }',
]


def session_cmd(mode: str) -> str:
    return f'python3 -I "$CLAUDE_PROJECT_DIR/.claude/hooks/session_trace.py" {mode}'


class Hook(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="session-trace-")
        self.proj = os.path.join(self.tmp, "proj")
        os.makedirs(os.path.join(self.proj, "tools", "factory"))
        shutil.copy(os.path.join(FACTORY, "trace.py"), os.path.join(self.proj, "tools", "factory", "trace.py"))
        self.genv = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", HOME=self.tmp, GIT_AUTHOR_NAME="t",
                         GIT_AUTHOR_EMAIL="t@example.invalid", GIT_COMMITTER_NAME="t",
                         GIT_COMMITTER_EMAIL="t@example.invalid")
        self.git("init", "-q", "-b", "main")
        self.git("remote", "add", "origin", f"git@github.com:{REPO}.git")
        self.sessions = os.path.join(self.proj, ".claude", "cortex", "sessions")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def git(self, *args, env=None) -> str:
        return subprocess.run(["git", "-C", self.proj, *args], check=True, capture_output=True, text=True,
                              env=env or self.genv).stdout

    def commit(self, files, msg="c", env=None) -> str:
        for name in files:
            p = os.path.join(self.proj, name)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "a", encoding="utf-8") as f:
                f.write(MARK + "\n")
        self.git("add", "--", *files)
        self.git("commit", "-q", "-m", msg, env=env)
        return self.git("rev-parse", "HEAD").strip()

    def hook(self, mode, payload, project=True, raw=None):
        env = {k: v for k, v in os.environ.items() if k != "CLAUDE_PROJECT_DIR"}
        env.update(HOME=self.tmp, GIT_CONFIG_NOSYSTEM="1")
        if project:
            env["CLAUDE_PROJECT_DIR"] = self.proj
        data = raw if raw is not None else json.dumps(payload).encode()
        p = subprocess.run([sys.executable, "-I", HOOK, mode], input=data, capture_output=True, env=env,
                           cwd=self.tmp, timeout=30)
        self.assertEqual(p.returncode, 0)
        self.assertEqual(p.stdout, b"")
        return p

    def base(self, sid=RAW_SID, **kw):
        return dict({"session_id": sid, "cwd": self.proj, "transcript_path": f"/x/{MARK}.jsonl"}, **kw)

    def bash(self, command, stdout="", sid=RAW_SID):
        return self.base(sid, hook_event_name="PostToolUse", tool_name="Bash", tool_input={"command": command},
                         tool_response={"stdout": stdout, "stderr": MARK, "interrupted": False})

    def trace_path(self, raw=RAW_SID):
        return os.path.join(self.sessions, tr.session_trace_id(tr.session_id(raw)), "trace.jsonl")

    def events(self, raw=RAW_SID):
        with open(self.trace_path(raw), encoding="utf-8") as f:
            return [json.loads(x) for x in f if x.strip()]

    def run_session(self):
        """start -> commit -> the same commit again -> pr create -> end. Returns (head sha, pr number)."""
        self.hook("start", self.base(hook_event_name="SessionStart", source="startup", prompt=MARK))
        sha = self.commit(["docs/a.md", "src/b.rs"], msg=f"feat: {MARK}")
        self.hook("bash", self.bash(f'git add -A && git commit -m "{MARK}"', stdout=f"[main {sha[:7]}] {MARK}"))
        self.hook("bash", self.bash(f'git commit -m "{MARK}"', stdout=MARK))            # nothing new: once only
        self.hook("bash", self.bash(f"echo {MARK} && ls", stdout=MARK))                  # not a commit: nothing
        self.hook("bash", self.base(hook_event_name="UserPromptSubmit", prompt=MARK))   # not a Bash call
        url = f"https://github.com/{REPO}/pull/4242"
        self.hook("bash", self.bash(f'gh pr create --title "{MARK}" --body "{MARK}"', stdout=f"{MARK}\n{url}\n"))
        self.hook("bash", self.bash("gh pr create --fill", stdout=url))                  # the same PR again
        self.hook("bash", self.bash("gh pr create --fill", stdout="https://github.com/other/repo/pull/9"))
        self.hook("end", self.base(hook_event_name="SessionEnd", reason="other"))
        return sha, 4242

    def test_a_session_gives_one_valid_trace(self):
        sha, pr = self.run_session()
        evs = self.events()
        with open(self.trace_path(), encoding="utf-8") as f:
            lines = [x.rstrip("\n") for x in f if x.strip()]
        self.assertEqual(tr.validate(lines), [])
        self.assertEqual([e["op"]["name"] for e in evs],
                         ["session.started", "session.changed", "session.changed", "session.ended"])
        sid = tr.session_id(RAW_SID)
        self.assertEqual(len(sid), 16)
        for e in evs:
            self.assertEqual(e["run"], {"kind": "session", "type": "claude-code", "attempt": 1,
                                        "correlation_id": f"session:{sid}"})
            self.assertEqual(e["actor"], {"kind": "agent", "id": "claude-code"})
            self.assertEqual(e["producer"], "session")
            self.assertEqual(e["trace"]["trace_id"], tr.session_trace_id(sid))
        self.assertEqual(evs[0]["attrs"], {"session": sid, "repository": REPO})
        self.assertEqual(evs[1]["attrs"], {"commit": sha, "paths": ["docs/a.md", "src/b.rs"], "paths_count": 2})
        self.assertEqual(evs[2]["attrs"], {"pr": pr})
        self.assertEqual(evs[3]["attrs"], {"commits": 1, "prs": 1})

    def test_no_prompt_output_or_command_text_is_recorded(self):
        self.run_session()
        with open(self.trace_path(), encoding="utf-8") as f:
            text = f.read()
        self.assertNotIn(MARK, text)
        self.assertNotIn(RAW_SID, text)                 # the raw session id neither
        self.assertNotIn("git commit", text)
        self.assertNotIn("gh pr", text)
        self.assertEqual(os.listdir(self.sessions), [tr.session_trace_id(tr.session_id(RAW_SID))])

    def test_malformed_or_missing_input_writes_nothing(self):
        for mode in ("start", "bash", "end", "bogus"):
            for raw in (b"", b"{not json", b"[1, 2]", b"\xff\xfe", json.dumps({"session_id": ""}).encode()):
                self.hook(mode, None, raw=raw)
        self.hook("start", self.base(), project=False)    # no CLAUDE_PROJECT_DIR
        self.assertFalse(os.path.exists(os.path.join(self.proj, ".claude")))

    def test_bash_and_end_without_a_start_write_nothing(self):
        self.commit(["a.txt"])
        self.hook("bash", self.bash('git commit -m x'))
        self.hook("end", self.base())
        self.assertFalse(os.path.exists(self.sessions))

    def test_an_older_head_is_not_taken_for_a_new_commit(self):
        old = dict(self.genv, GIT_COMMITTER_DATE="2020-01-01T00:00:00Z", GIT_AUTHOR_DATE="2020-01-01T00:00:00Z")
        self.commit(["a.txt"], env=old)
        self.hook("start", self.base())
        self.hook("bash", self.bash("git commit -m 'nothing to commit'"))
        self.assertEqual([e["op"]["name"] for e in self.events()], ["session.started"])

    def test_another_repository_is_not_recorded(self):
        self.hook("start", self.base())
        self.git("remote", "set-url", "origin", "https://github.com/someone/else.git")
        self.commit(["a.txt"])
        self.hook("bash", self.bash("git commit -m x"))
        self.assertEqual([e["op"]["name"] for e in self.events()], ["session.started"])

    def test_paths_are_capped_and_counted(self):
        self.hook("start", self.base())
        files = [f"many/f{i:03}.txt" for i in range(205)]
        self.commit(files)
        self.hook("bash", self.bash("git -C . commit -qm many"))
        ch = self.events()[1]["attrs"]
        self.assertEqual((len(ch["paths"]), ch["paths_count"]), (200, 205))

    def test_concurrent_sessions_write_different_files(self):
        other = "9" * 36
        self.hook("start", self.base())
        self.hook("start", self.base(sid=other))
        self.hook("start", self.base())                 # a resumed session: no second session.started
        self.assertEqual(len(os.listdir(self.sessions)), 2)
        self.assertEqual(len(self.events()), 1)
        self.assertNotEqual(self.trace_path(), self.trace_path(other))

    def test_session_ref_and_lineage(self):
        self.hook("start", self.base())
        self.commit(["x.md"])
        self.hook("bash", self.bash("git commit -m x"))
        self.hook("bash", self.bash("gh pr create --fill", stdout=f"https://github.com/{REPO}/pull/77"))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = tr.main(["session-ref", "--session-dir", self.sessions, "--latest"])
        self.assertEqual(rc, 0)
        line = out.getvalue().strip()
        sid = tr.session_id(RAW_SID)
        self.assertRegex(line, rf"^Session trace: session:{sid} sha256:[0-9a-f]{{64}}$")
        self.assertEqual(tr.session_ref(self.sessions, tr.session_trace_id(sid)), line)
        # the session goes on after the line was written: the reference still names a prefix of its trace
        self.hook("end", self.base())
        body = f"Fixes x.\n\n{line}\n"
        m = tr.SESSION_LINE_RX.search(body)
        self.assertIsNotNone(m)
        empty = os.path.join(self.tmp, "none")
        res = tr.lineage(pr=77, archive_dir=empty, traces_dir=empty, pr_body=body, git=None,
                         sessions_dir=self.sessions)
        link = res["links"][0]
        self.assertEqual((link["link"], link["label"]), ("session", "observed"))
        self.assertIn("it records PR #77", link["detail"])
        self.assertEqual(link["traces"], [tr.session_trace_id(sid)])
        # without the session traces the link is only referenced
        res = tr.lineage(pr=77, archive_dir=empty, traces_dir=empty, pr_body=body, git=None)
        self.assertEqual(res["links"][0]["label"], "referenced")
        # an edited session trace no longer matches the reference
        p = self.trace_path()
        with open(p, encoding="utf-8") as f:
            text = f.read()
        with open(p, "w", encoding="utf-8") as f:
            f.write(text.replace('"pr":77', '"pr":78'))
        res = tr.lineage(pr=77, archive_dir=empty, traces_dir=empty, pr_body=body, git=None,
                         sessions_dir=self.sessions)
        self.assertEqual(res["links"][0]["label"], "referenced")
        self.assertIn("no prefix of it has that head", res["links"][0]["detail"])
        # the CLI
        bf = os.path.join(self.tmp, "body.md")
        with open(bf, "w", encoding="utf-8") as f:
            f.write(body)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = tr.main(["lineage", "--pr", "77", "--archive", empty, "--traces", empty, "--no-git", "--pr-body",
                          bf, "--sessions", self.sessions, "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out.getvalue())["links"][0]["label"], "referenced")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(tr.main(["session-ref", "--session-dir", empty, "--latest"]), 2)


class CommitScan(unittest.TestCase):
    """git_commit: a word scan in linear time (CodeQL py/redos flagged the earlier regular expression)."""

    def setUp(self):
        spec = importlib.util.spec_from_file_location("session_trace_hook", HOOK)
        self.h = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.h)

    def test_what_is_and_is_not_a_commit(self):
        cases = {
            "git commit -m x": (True, None),
            "cd a && git -C ../b commit -am y": (True, "../b"),
            "git -c user.name=a --no-pager commit": (True, None),
            "(git commit -m z)": (True, None),
            "git log --oneline; echo commit": (False, None),
            "echo git; commit": (False, None),
            "git\ncommit": (False, None),
            "gitx commit": (False, None),
            "git status": (False, None),
        }
        for cmd, want in cases.items():
            self.assertEqual(self.h.git_commit(cmd), want, cmd)

    def test_pathological_input_stays_fast(self):
        import time
        t = time.monotonic()
        for cmd in ("git" + " -" * 30000 + "x", "git " + "--a=b " * 10000, "git -C " * 10000,
                    "git " + "-" * (self.h.CMD_CAP + 1)):
            self.h.git_commit(cmd)
        self.assertLess(time.monotonic() - t, 1.0)


class Validator(unittest.TestCase):
    SID = "0123456789abcdef"

    def trace(self, changed_attrs, name="session.changed", kind="session"):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "t.jsonl")
            tid = tr.session_trace_id(self.SID)
            run = dict(tr.session_run(self.SID), kind=kind)
            em = tr.Emitter(p, "session", tid, run, tr.SESSION_ACTOR)
            root = tr.attempt_span_id(tid, 1)
            em.emit("session.started", "ok", span_id=root, attrs={"session": self.SID, "repository": REPO})
            em.emit(name, "ok", parent_span_id=root, attrs=changed_attrs)
            with open(p, encoding="utf-8") as f:
                return tr.validate([x.rstrip("\n") for x in f])

    def test_only_the_closed_attrs(self):
        self.assertEqual(self.trace({"commit": "a" * 40, "paths": ["x"], "paths_count": 1}), [])
        self.assertEqual(self.trace({"pr": 3}), [])
        for bad in ({"commit": "a" * 40, "paths": ["x"], "paths_count": 1, "prompt": "hi"},
                    {"pr": 3, "output": "text"}, {"commit": "abc", "paths": [], "paths_count": 0},
                    {"commit": "a" * 40, "pr": 3}, {"commit": "a" * 40, "paths": ["x"] * 201, "paths_count": 201},
                    {"commit": "a" * 40, "paths": ["x", "y"], "paths_count": 1}, {"pr": 0}, {}):
            self.assertTrue(self.trace(bad), bad)
        self.assertTrue(self.trace({"commits": 1, "prs": 0, "command": "x"}, name="session.ended"))
        self.assertTrue(self.trace({}, name="gate.ran"))                    # a session run holds session events only

    def test_session_names_outside_a_session_run(self):
        ev = {"schema": tr.SCHEMA_ID, "event_id": "evt_" + "0" * 26, "producer": "ci", "seq": 1,
              "trace": {"trace_id": "trc_" + "0" * 32, "span_id": tr.attempt_span_id("trc_" + "0" * 32, 1),
                        "parent_span_id": None},
              "run": {"kind": "ci", "type": "CI", "attempt": 1, "correlation_id": "change:3"},
              "actor": {"kind": "job", "id": "ci"}, "time": {"occurred_at": "2026-12-16T00:00:00Z",
                                                            "recorded_at": "2026-12-16T00:00:00Z"},
              "op": {"name": "session.ended", "status": "ok"}, "inputs": [], "outputs": [], "causation_id": None,
              "prev": None, "attrs": {"commits": 0, "prs": 0}}
        self.assertTrue(any("belongs to a run of kind session" in p for p in tr.event_problems(ev)))
        ev["run"] = {"kind": "session", "type": "claude-code", "attempt": 1, "correlation_id": "session:abc"}
        self.assertTrue(any("session:<16 hex>" in p for p in tr.event_problems(ev)))


class Settings(unittest.TestCase):
    def test_existing_entries_unchanged_and_the_session_hooks_present(self):
        with open(SETTINGS, encoding="utf-8") as f:
            text = f.read()
        for ln in OLD_LINES:
            self.assertIn(ln + "\n", text)
        hooks = json.loads(text)["hooks"]
        for event, entries in OLD_HOOKS.items():
            for e in entries:
                self.assertIn(e, hooks[event], event)
        self.assertEqual(hooks["PreToolUse"], OLD_HOOKS["PreToolUse"])
        cortex = [h["command"] for es in hooks.values() for e in es for h in e["hooks"] if "cortex-emit" in h["command"]]
        self.assertEqual(cortex, [f"{CORTEX} redgate"])   # intent, change, gate and ingest retired 2026-12-16
        self.assertEqual(hooks["SessionStart"], [{"hooks": [{"type": "command", "command": session_cmd("start")}]}])
        self.assertEqual(hooks["PostToolUse"], [{"matcher": "Bash", "hooks": [{"type": "command",
                                                                                   "command": session_cmd("bash")}]}])
        self.assertEqual(hooks["SessionEnd"], [{"hooks": [{"type": "command", "command": session_cmd("end")}]}])
        self.assertEqual(set(hooks), set(OLD_HOOKS) | {"SessionStart", "PostToolUse", "SessionEnd"})


class CortexHook(unittest.TestCase):
    """The kept red-action notice records the pattern, never the command; the retired modes write nothing."""

    def run_hook(self, mode, payload):
        with tempfile.TemporaryDirectory() as d:
            env = dict(os.environ, CLAUDE_PROJECT_DIR=d)
            p = subprocess.run(["bash", CORTEX_SH, mode], input=json.dumps(payload), capture_output=True, text=True,
                               env=env, timeout=30)
            self.assertEqual(p.returncode, 0)
            log = os.path.join(d, ".claude", "cortex", "events.jsonl")
            return open(log, encoding="utf-8").read() if os.path.exists(log) else ""

    def test_retired_modes_write_nothing(self):
        marker = "MARKER-prompt-7f3a"
        for mode, payload in (("intent", {"prompt": marker, "session_id": "s"}),
                              ("change", {"tool_name": "Write", "tool_input": {"file_path": f"/x/{marker}"}}),
                              ("gate", {"tool_name": "Bash", "tool_input": {"command": f"cargo test {marker}"}}),
                              ("ingest", {})):
            self.assertEqual(self.run_hook(mode, payload), "", mode)

    def test_redgate_records_the_pattern_not_the_command(self):
        secret = "ghp_MARKERtoken1234"
        out = self.run_hook("redgate", {"tool_name": "Bash", "session_id": "abc",
                                        "tool_input": {"command": f"TOKEN={secret} dd if=x.img of=/dev/sdb bs=4M"}})
        ev = json.loads(out.strip())
        self.assertEqual((ev["kind"], ev["summary"], ev["detail"]), ("red_action", "RED: block-device-write", ""))
        self.assertNotIn(secret, out)
        self.assertNotIn("/dev/sdb", out)

    def test_redgate_ignores_ordinary_commands(self):
        self.assertEqual(self.run_hook("redgate", {"tool_name": "Bash", "tool_input": {"command": "git status"}}), "")


if __name__ == "__main__":
    unittest.main()
