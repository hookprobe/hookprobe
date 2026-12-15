# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Gap S3 (docs/factory/gaps-and-build-plan-2026-12.md): the factory's author and its independent reviewer are
started with settings that keep the file tools in their working directory (tools/ci/heal/agent_safety.py), and the
factory's leak check is the heal loop's (S2).

What is checked is what the CLI is GIVEN: a stand-in `claude`, first on PATH, records its argv. Whether the CLI
enforces the rules needs one live run. No test here starts a model."""
import base64
import json
import os
import sys
import tempfile
import textwrap
import unittest
from unittest.mock import patch

FACTORY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, FACTORY)
import run  # noqa: E402

OFF_ENV = {"FACTORY_GATEWAY_TOKEN": "", "FACTORY_MODEL_BASE_URL": "", "FACTORY_MODEL": "", "ANTHROPIC_API_KEY": "",
           "CI": ""}
STANDIN = textwrap.dedent('''
    import json, os, sys
    json.dump({"argv": sys.argv[1:], "cwd": os.getcwd()}, open(os.environ["STANDIN_NOTE"], "w"))
    print(json.dumps({"type": "system", "subtype": "init", "session_id": "s", "model": "m"}))
    print(json.dumps({"type": "result", "subtype": "success", "result": "ok", "num_turns": 1}))
''')


class Started(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.bin, self.note, self.wt = (os.path.join(d.name, x) for x in ("bin", "argv.json", "wt"))
        os.makedirs(self.bin)
        os.makedirs(self.wt)
        with open(os.path.join(self.bin, "claude"), "w") as f:
            f.write(f"#!{sys.executable}\n" + STANDIN)
        os.chmod(os.path.join(self.bin, "claude"), 0o755)
        self.pf = os.path.join(d.name, "p.md")
        with open(self.pf, "w") as f:
            f.write("PROMPT")
        heal = run._heal()
        env = dict(OFF_ENV, PATH=self.bin + os.pathsep + os.environ["PATH"], STANDIN_NOTE=self.note,
                   RUNNER_TEMP="/home/runner/work/_temp")
        for p in (patch.dict(os.environ, env), patch.object(heal, "SAFE_ENV_KEYS", set(heal.SAFE_ENV_KEYS) | {"STANDIN_NOTE"})):
            p.start()
            self.addCleanup(p.stop)

    def given(self) -> tuple:
        with open(self.note) as f:
            seen = json.load(f)
        argv = seen["argv"]
        self.assertEqual(argv.count("--settings"), 1, argv)
        return argv, json.loads(argv[argv.index("--settings") + 1])

    def check(self, s: dict, workdir: str):
        perms = s["permissions"]
        self.assertEqual(set(s), {"permissions"})
        self.assertIs(perms["blockReadsOutsideWorkingDirectories"], True)
        for want in ("Read(//proc/**)", "Edit(//proc/**)", "Read(//etc/**)", "Read(//home/runner/work/_temp/**)",
                     f"Read(//{os.path.realpath(run.ROOT).lstrip('/')}/**)"):
            self.assertIn(want, perms["deny"])
        self.assertNotIn("allow", perms)   # the settings allow nothing
        real = os.path.realpath(workdir)
        for rule in perms["deny"]:
            root = "/" + rule[len("Read(//"):-len("/**)")]
            self.assertFalse(real == root or real.startswith(root + "/"), f"{rule} denies the working directory")

    def test_the_author_is_started_with_the_settings(self):
        t = run.load_type("docs-fix")
        run.invoke_agent(run._heal(), "claude", self.wt, self.pf, t, 60)
        argv, s = self.given()
        self.check(s, self.wt)
        self.assertEqual(argv[argv.index("--allowedTools") + 1], t["agent_tools"])   # the tool list is unchanged

    def test_the_reviewer_is_started_with_the_settings_and_still_no_tool(self):
        run.invoke_reviewer(run._heal(), "claude", self.pf, self.wt, 60)
        argv, s = self.given()
        self.check(s, self.wt)
        self.assertEqual(argv[argv.index("--tools") + 1], "")
        self.assertNotIn("--allowedTools", argv)


class OneLeakCheck(unittest.TestCase):
    def test_the_factory_check_is_the_heal_loops_and_sees_encodings(self):
        safety = run._safety()
        self.assertEqual(os.path.realpath(safety.__file__),
                         os.path.realpath(os.path.join(run.HEAL_DIR, "agent_safety.py")))
        key = "sk-ant-" + "planted" + "-" * 3 + "z9" * 10
        env = {"ANTHROPIC_API_KEY": key}
        for text in (key, base64.b64encode(b"." + key.encode()).decode(), key.encode().hex()):
            self.assertTrue(run.leaked(["x", text], env))
        self.assertFalse(run.leaked(["clean", None], env))


if __name__ == "__main__":
    unittest.main()
