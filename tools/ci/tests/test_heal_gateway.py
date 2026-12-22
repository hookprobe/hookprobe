# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The optional model gateway in the heal loop: heal.py, triage_run.py and autoheal.yml. The settings and their
validation are tested in tools/factory/tests/test_gateway.py; this file tests that the heal loop uses them,
that a configuration it cannot use starts no agent on another credential, and that a gateway run is recorded
at 0.

No test here starts a model or opens a connection."""
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import yaml

CI = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ROOT = os.path.abspath(os.path.join(CI, "..", ".."))
FACTORY = os.path.join(ROOT, "tools", "factory")
sys.path[:0] = [CI, os.path.join(CI, "heal")]
import classify  # noqa: E402
import heal  # noqa: E402
import importlib.util  # noqa: E402

_SF_SPEC = importlib.util.spec_from_file_location("factory_streamfake", os.path.join(FACTORY, "tests", "streamfake.py"))
SF = importlib.util.module_from_spec(_SF_SPEC)
_SF_SPEC.loader.exec_module(SF)   # stand-in process + stream-json builders, shared with tools/factory/tests
import triage_run  # noqa: E402

GATEWAY = heal.GATEWAY
# Not credentials. Assembled at run time so that no literal in this file has the shape of a key.
FAKE_KEY = "-".join(("sk", "test", "0123456789abcdef"))
FAKE_TOKEN = "-".join(("sk", "or", "test", "fedcba9876543210"))
URL = "https://openrouter.ai/api"
MODEL = "some-vendor/some-model:free"
ON = {"FACTORY_GATEWAY_TOKEN": FAKE_TOKEN, "FACTORY_MODEL_BASE_URL": URL, "FACTORY_MODEL": MODEL}
OFF_ENV = {k: "" for k in ON}
EXPECTED = {
    "ANTHROPIC_BASE_URL": URL, "ANTHROPIC_AUTH_TOKEN": FAKE_TOKEN, "ANTHROPIC_API_KEY": "",
    "ANTHROPIC_MODEL": MODEL, "ANTHROPIC_DEFAULT_OPUS_MODEL": MODEL, "ANTHROPIC_DEFAULT_SONNET_MODEL": MODEL,
    "ANTHROPIC_DEFAULT_HAIKU_MODEL": MODEL, "CLAUDE_CODE_SUBAGENT_MODEL": MODEL,
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "DISABLE_TELEMETRY": "1",
    "CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS": "1", "CLAUDE_CODE_DISABLE_THINKING": "1"}


def autoheal():
    with open(os.path.join(ROOT, ".github", "workflows", "autoheal.yml")) as f:
        text = f.read()
    return text, yaml.safe_load(text)


def decision():
    return classify.classify_text("error[E0599]: no method\nerror: could not compile `x`", "g1")


# ---------------------------------------------------------------- heal.py: the agent call
class Invoke(unittest.TestCase):
    def invoke(self, environ, agent="claude", rc=0, stdout=""):
        seen = {}

        def fake_run(cmd, **kw):
            seen.update(cmd=cmd, env=kw["env"])
            return subprocess.CompletedProcess(cmd, rc, stdout, "")
        with tempfile.TemporaryDirectory() as d:
            pf = os.path.join(d, "p.md")
            with open(pf, "w") as f:
                f.write("PROMPT")
            with patch.dict(os.environ, dict(OFF_ENV, GH_TOKEN="ghs_x", **environ)), \
                    patch.object(heal.subprocess, "run", fake_run), SF.patch_stream(heal.STREAM, stdout, rc, seen=seen):
                return heal.invoke_agent(agent, d, pf, pf, 60), seen

    def test_heal_loaded_the_gateway_module_from_the_trusted_tree_before_any_agent(self):
        self.assertIsNotNone(GATEWAY)
        self.assertEqual(os.path.dirname(os.path.abspath(GATEWAY.__file__)), FACTORY)
        self.assertEqual(heal.GATEWAY_VARIABLES, (GATEWAY.URL_ENV, GATEWAY.MODEL_ENV))
        with open(os.path.join(CI, "heal", "heal.py")) as f:
            src = f.read()
        self.assertLess(src.index('GATEWAY = _factory_module("gateway")'), src.index("def invoke_agent"))

    def test_gateway_mode_gives_the_model_the_gateway_environment_and_an_empty_key(self):
        (rc, _, spend), seen = self.invoke(dict(ON, ANTHROPIC_API_KEY=FAKE_KEY, CI="true"))
        e = seen["env"]
        self.assertEqual({k: e.get(k) for k in EXPECTED}, EXPECTED)
        self.assertNotIn(FAKE_KEY, e.values())                       # the key the job also holds reaches no process
        for name in ("FACTORY_GATEWAY_TOKEN", "FACTORY_MODEL_BASE_URL", "FACTORY_MODEL", "GH_TOKEN"):
            self.assertNotIn(name, e)
        self.assertEqual(list(e.values()).count(FAKE_TOKEN), 1)
        self.assertIs(spend["gateway"], True)

    def test_the_command_line_is_the_same_in_both_modes_and_holds_nothing_of_the_gateway(self):
        _, with_key = self.invoke({"ANTHROPIC_API_KEY": FAKE_KEY, "CI": "true"})
        (_, _, spend), with_gw = self.invoke(dict(ON, CI="true"))
        self.assertEqual(with_key["cmd"], with_gw["cmd"])
        for word in (FAKE_TOKEN, MODEL, URL, "--model"):
            self.assertNotIn(word, with_gw["cmd"])
        self.assertIn("--max-turns", with_gw["cmd"])                  # the run limit holds in both modes (ADR 0085 D6)
        self.assertEqual(with_key["env"]["ANTHROPIC_API_KEY"], FAKE_KEY)
        self.assertFalse((set(EXPECTED) - {"ANTHROPIC_API_KEY"}) & set(with_key["env"]))
        (_, _, spend), _ = self.invoke({"ANTHROPIC_API_KEY": FAKE_KEY, "CI": "true"})
        self.assertEqual((spend["cost_usd"], spend["usage"]), (None, None))   # and the result is what it was

    def test_a_stored_token_without_the_variables_switches_nothing_on(self):
        _, seen = self.invoke({"FACTORY_GATEWAY_TOKEN": FAKE_TOKEN, "ANTHROPIC_API_KEY": FAKE_KEY, "CI": "true"})
        self.assertEqual(seen["env"]["ANTHROPIC_API_KEY"], FAKE_KEY)
        self.assertNotIn(FAKE_TOKEN, seen["env"].values())

    def test_a_configuration_that_is_not_usable_starts_no_process(self):
        for broken in ({"FACTORY_GATEWAY_TOKEN": ""}, {"FACTORY_MODEL": "a/b"}, {"FACTORY_MODEL_BASE_URL": URL + "/v1"}):
            with self.assertRaises(RuntimeError) as cm:
                self.invoke(dict(ON, ANTHROPIC_API_KEY=FAKE_KEY, CI="true", **broken))
            self.assertIn("model gateway", str(cm.exception))
            self.assertNotIn(FAKE_TOKEN, str(cm.exception))

    def test_the_subscription_token_and_the_heal_model_with_the_gateway_off(self):
        sub = "-".join(("sk", "sub", "test", "0011223344556677"))
        _, seen = self.invoke({"CLAUDE_CODE_OAUTH_TOKEN": sub, "ANTHROPIC_API_KEY": "", "CI": "true",
                               "HEAL_AGENT_MODEL": "sonnet"})
        self.assertEqual(seen["env"]["CLAUDE_CODE_OAUTH_TOKEN"], sub)
        self.assertNotIn("ANTHROPIC_API_KEY", seen["env"])
        self.assertEqual(seen["cmd"][seen["cmd"].index("--model") + 1], "sonnet")
        _, seen = self.invoke({"CLAUDE_CODE_OAUTH_TOKEN": sub, "ANTHROPIC_API_KEY": FAKE_KEY, "CI": "true"})
        self.assertEqual(seen["env"]["ANTHROPIC_API_KEY"], FAKE_KEY)    # the key first, and then the key alone
        self.assertNotIn(sub, seen["env"].values())
        self.assertNotIn("--model", seen["cmd"])
        _, seen = self.invoke(dict(ON, CI="true", CLAUDE_CODE_OAUTH_TOKEN=sub, HEAL_AGENT_MODEL="sonnet"))
        self.assertNotIn(sub, seen["env"].values())                     # gateway mode: neither applies
        self.assertNotIn("--model", seen["cmd"])

    def test_a_command_agent_is_given_no_credential(self):
        _, seen = self.invoke(dict(ON, ANTHROPIC_API_KEY=FAKE_KEY, CI="true"), agent="cmd:true")
        self.assertFalse(set(EXPECTED) & set(seen["env"]))
        self.assertNotIn(FAKE_TOKEN, seen["env"].values())

    def test_without_the_module_settings_that_are_present_are_a_refusal_not_a_fallback(self):
        with patch.object(heal, "GATEWAY", None):
            self.assertEqual(heal.gateway_config({}), {"on": False, "problem": ""})
            self.assertEqual(heal.gateway_config({"FACTORY_GATEWAY_TOKEN": FAKE_TOKEN}), {"on": False, "problem": ""})
            for e in ({"FACTORY_MODEL": MODEL}, {"FACTORY_MODEL_BASE_URL": URL}, ON):
                cfg = heal.gateway_config(e)
                self.assertFalse(cfg["on"])
                self.assertIn("could not be loaded", cfg["problem"])
            with self.assertRaises(RuntimeError):
                self.invoke(dict(ON, ANTHROPIC_API_KEY=FAKE_KEY, CI="true"))
            # with nothing set the loop runs as it did before the module existed
            _, seen = self.invoke({"ANTHROPIC_API_KEY": FAKE_KEY, "CI": "true"})
            self.assertEqual(seen["env"]["ANTHROPIC_API_KEY"], FAKE_KEY)


# ---------------------------------------------------------------- heal.py: an attempt through the gateway
class Autofix(unittest.TestCase):
    def autofix(self, environ, spend=None, rc=0, log="agent log"):
        d, state, calls = decision(), {}, []

        def fake_sh(cmd, cwd=None, env=None, timeout=None, check=False):
            j = " ".join(cmd)
            calls.append(j)
            if "--cached --quiet" in j:
                return SimpleNamespace(returncode=1, stdout="", stderr="")
            if "format-patch" in j:
                return SimpleNamespace(returncode=0, stdout="THE PATCH", stderr="")
            if "autofix_guard.py" in j:
                return SimpleNamespace(returncode=0, stdout="  PASS", stderr="")
            return SimpleNamespace(returncode=0, stdout="a" * 40 + "\n", stderr="")

        out = tempfile.TemporaryDirectory()
        self.addCleanup(out.cleanup)
        gho = os.path.join(out.name, "gho")
        args = SimpleNamespace(agent="claude", max_attempts=1, agent_invoked=False, base="HEAD", wt_root=out.name,
                               agent_timeout=5, emit_patch=os.path.join(out.name, "patch"), push=False, pr_base="main")
        invoked = []

        def fake_invoke(*a):
            invoked.append(a)
            return rc, log, dict(spend or {"cost_usd": 3.3, "usage": None}, gateway=True)
        with patch.object(heal, "sh", fake_sh), patch.object(heal, "trusted_snapshot", return_value="s"), \
                patch.object(heal, "read_agent_file", side_effect=[None, "the notes"]), \
                patch.object(heal, "run_gates", return_value=(0, "", "green")), \
                patch.object(heal, "invoke_agent", fake_invoke), \
                patch.dict(os.environ, dict(OFF_ENV, GITHUB_OUTPUT=gho, **environ)):
            res = heal.autofix(d, "log", args, state, out.name)
        outs = {}
        if os.path.exists(gho):
            with open(gho) as f:
                outs = dict(ln.rstrip("\n").split("=", 1) for ln in f)
        meta = None
        if os.path.exists(os.path.join(args.emit_patch, "meta.json")):
            with open(os.path.join(args.emit_patch, "meta.json")) as f:
                meta = json.load(f)
        return res, outs, meta, SimpleNamespace(args=args, state=state, calls=calls, invoked=invoked)

    def test_a_gateway_attempt_is_recorded_at_zero_whatever_the_client_estimated(self):
        res, outs, meta, x = self.autofix(ON)
        self.assertEqual(res["status"], "proposed", res)
        self.assertEqual((res["cost_usd"], meta["cost_usd"]), (0.0, 0.0))
        self.assertEqual((outs["invoked"], outs["gateway"], outs["cost"]), ("true", "true", "0.0000"))
        self.assertEqual(next(iter(x.state.values()))["attempts"], 1)            # a model ran: the attempt is spent

    def test_a_refusal_by_the_gateway_says_so_and_is_still_recorded_at_zero(self):
        res, outs, meta, _ = self.autofix(ON, rc=1, log="API Error: 429 rate limited")
        self.assertEqual((res["status"], res["cost_usd"], meta), ("agent_failed", 0.0, None))
        self.assertIn(GATEWAY.FAILED, res["detail"])
        self.assertIn("429 rate limited", res["detail"])
        self.assertEqual((outs["gateway"], outs["cost"]), ("true", "0.0000"))
        self.assertEqual(res["error"], "API Error: 429 rate limited")   # the one line that says why, kept on its own

    def test_the_api_error_line_is_the_last_one_cut_and_never_a_credential(self):
        self.assertIsNone(heal.api_error("the model wrote this\nand exited"))
        self.assertEqual(heal.api_error("API Error: 500 a\nmore\nAPI Error: 429 b"), "API Error: 429 b")
        self.assertEqual(len(heal.api_error("API Error: " + "x" * 500)), len("API Error: ") + 200)
        with patch.dict(os.environ, {"FACTORY_GATEWAY_TOKEN": "sk-or-v1-" + "a" * 40}):
            self.assertIsNone(heal.api_error("API Error: 401 bad key sk-or-v1-" + "a" * 40))

    def test_a_configuration_that_is_not_usable_starts_nothing_and_spends_no_attempt(self):
        for broken, word in (({"FACTORY_GATEWAY_TOKEN": ""}, "secret FACTORY_GATEWAY_TOKEN is not set"),
                             ({"FACTORY_MODEL": "a/b"}, "does not end with `:free`"),
                             ({"FACTORY_MODEL_BASE_URL": URL + "/v1"}, "not on the allow-list")):
            res, outs, meta, x = self.autofix(dict(ON, ANTHROPIC_API_KEY=FAKE_KEY, CI="true", **broken))
            self.assertEqual(res["status"], "gateway_misconfigured", broken)
            self.assertIn(word, res["detail"])
            self.assertIn("no model was started, no attempt spent", res["detail"])
            self.assertEqual((x.invoked, outs, meta, x.calls), ([], {}, None, []))     # no agent, no worktree, no output
            self.assertIs(x.args.agent_invoked, False)
            self.assertEqual(next(iter(x.state.values()))["attempts"], 0)

    def test_without_the_gateway_an_attempt_is_what_it_was(self):
        res, outs, meta, _ = self.autofix({}, spend={"cost_usd": 1.25, "usage": None})
        self.assertEqual((res["status"], res["cost_usd"], outs["cost"]), ("proposed", 1.25, "1.2500"))
        self.assertNotIn("gateway", outs)


# ---------------------------------------------------------------- triage: the two variables
class Triage(unittest.TestCase):
    def test_unset_or_valid_variables_allow_an_agent(self):
        for e in ({}, {"FACTORY_MODEL_BASE_URL": "", "FACTORY_MODEL": " "}, {"FACTORY_MODEL_BASE_URL": URL, "FACTORY_MODEL": MODEL},
                  {"FACTORY_GATEWAY_TOKEN": FAKE_TOKEN}):
            self.assertEqual(triage_run.gateway_allows(e), (True, ""), e)

    def test_a_bad_variable_allows_none_and_says_which(self):
        for e, word in (({"FACTORY_MODEL_BASE_URL": URL}, "variable FACTORY_MODEL is not set"),
                        ({"FACTORY_MODEL": MODEL}, "variable FACTORY_MODEL_BASE_URL is not set"),
                        ({"FACTORY_MODEL_BASE_URL": "https://evil.example/api", "FACTORY_MODEL": MODEL}, "not on the allow-list"),
                        ({"FACTORY_MODEL_BASE_URL": URL, "FACTORY_MODEL": "a/b"}, "does not end with `:free`")):
            ok, why = triage_run.gateway_allows(e)
            self.assertFalse(ok, e)
            self.assertIn(word, why)
        self.assertIn("FAIL CLOSED", triage_run.gateway_allows.__doc__)
        with patch.dict(sys.modules, {"gateway": None}):             # the module cannot be loaded
            self.assertEqual(triage_run.gateway_allows({}), (True, ""))
            ok, why = triage_run.gateway_allows({"FACTORY_MODEL": MODEL})
            self.assertFalse(ok)
            self.assertIn("could not be checked", why)

    def main(self, environ):
        run = {"name": "ci", "head_branch": "main", "event": "push", "head_sha": "a" * 40, "run_attempt": 1,
               "html_url": "https://example.invalid/run", "repository": {"default_branch": "main"}}
        sig, calls = "test_failure-0123456789ab", []

        def fake_gh(*args, input_text=None):
            calls.append(args)
            if args[:2] == ("api", "repos/o/r/actions/runs/1"):
                return json.dumps(run)
            if args[0] == "api" and "jobs" in args[2]:
                return json.dumps([{"id": 5, "name": "g1 · clippy ratchet + unit tests"}])
            if args[:2] == ("issue", "list"):
                return json.dumps([{"number": 10, "state": "OPEN", "title": f"[ci-autoheal] g1 test_failure ({sig})", "comments": []}])
            return ""

        d = {"category": "test_failure", "action": "autofix", "gate": "g1", "signature": sig, "ids": [],
             "evidence": ["test result: FAILED"], "hits": 1}
        with tempfile.TemporaryDirectory() as t, contextlib.redirect_stdout(io.StringIO()), \
                patch.object(triage_run, "gh", side_effect=fake_gh), \
                patch.object(triage_run, "fetch_job_log", return_value="x"), \
                patch.object(triage_run.classify, "classify_text", return_value=dict(d)), \
                patch.object(triage_run, "autofix_eligible", return_value=True), \
                patch.dict(os.environ, dict(OFF_ENV, GITHUB_OUTPUT=os.path.join(t, "gho"), FACTORY_MAX_USD_PER_MONTH="", **environ)), \
                patch.object(sys, "argv", ["triage_run.py", "--repo", "o/r", "--run-id", "1", "--logs-dir", t]):
            self.assertEqual(triage_run.main(), 0)
            with open(os.path.join(t, "gho")) as f:
                out = dict(ln.rstrip("\n").split("=", 1) for ln in f)
        return out, calls

    def test_triage_emits_model_ok_and_says_why_on_the_issue_when_it_refuses(self):
        out, calls = self.main({})
        self.assertEqual((out["action"], out["model_ok"], out["spend_ok"]), ("autofix", "true", "true"))
        out, calls = self.main({"FACTORY_MODEL_BASE_URL": URL, "FACTORY_MODEL": MODEL})
        self.assertEqual((out["model_ok"], out["spend_ok"]), ("true", "true"))
        out, calls = self.main({"FACTORY_MODEL_BASE_URL": URL, "FACTORY_MODEL": "some-vendor/paid-model"})
        self.assertEqual((out["action"], out["model_ok"], out["spend_ok"], out["issue"]), ("autofix", "false", "not-checked", "10"))
        self.assertFalse([c for c in calls if "issues/comments" in " ".join(c)])   # the month's sum was not read
        posted = [c for c in calls if c[:2] == ("issue", "comment")]
        body = posted[-1][posted[-1].index("--body") + 1]
        self.assertIn("Autofix not attempted (no model was started, no attempt counted)", body)
        self.assertIn("does not end with `:free`", body)
        for word in ("autofix-attempt", "factory-cost", "<!--"):
            self.assertNotIn(word, body)                             # a refusal is not an attempt and carries no cost

    def test_the_kill_switch_stops_the_agent_before_anything_is_read(self):
        # VAE v1 M6: vars.FACTORY_AGENTS=off. Detection and the issue go on; no agent starts (model_ok false),
        # the open pull requests and the month's spend are not read, and the issue says why.
        for value in ("off", "OFF ", "maybe"):
            out, calls = self.main({"FACTORY_AGENTS": value})
            self.assertEqual((out["action"], out["model_ok"], out["proposal_ok"], out["spend_ok"], out["issue"]),
                             ("autofix", "false", "not-checked", "not-checked", "10"), value)
            self.assertFalse([c for c in calls if "issues/comments" in " ".join(c) or "pulls?" in " ".join(c)])
            posted = [c for c in calls if c[:2] == ("issue", "comment")]
            body = posted[-1][posted[-1].index("--body") + 1]
            self.assertIn("Autofix not attempted (no model was started, no attempt counted): kill switch", body)
        self.assertIn("FACTORY_AGENTS=off", self.main({"FACTORY_AGENTS": "off"})[1][-1][-1])
        for value in ("", "on", " On"):
            out, _ = self.main({"FACTORY_AGENTS": value})
            self.assertEqual((out["model_ok"], out["spend_ok"]), ("true", "true"), value)
        with patch.dict(sys.modules, {"run": None}):   # the switch cannot be read: no agent
            self.assertFalse(triage_run.agents_allowed({})[0])

    def test_the_kill_switch_route_in_the_trace(self):
        import heal_trace
        top = {"action": "autofix", "gate": "g1", "category": "test_failure"}
        out = {"action": "autofix", "is_default_branch": "true", "attempts": "0", "model_ok": "false",
               "proposal_ok": "not-checked", "spend_ok": "not-checked"}
        self.assertEqual(heal_trace.route(out, top, {"kill_switch": True, "refusal": "kill switch: FACTORY_AGENTS=off"}),
                         ("kill_switch", "kill switch: FACTORY_AGENTS=off"))
        self.assertEqual(heal_trace.route(out, top, {})[0], "gateway")


# ---------------------------------------------------------------- autoheal.yml, as text and as a script
class Workflow(unittest.TestCase):
    def setUp(self):
        self.text, self.doc = autoheal()
        self.jobs = self.doc["jobs"]

    def test_only_the_model_jobs_hold_a_model_credential(self):
        for jid, job in self.jobs.items():
            b = json.dumps(job)
            self.assertEqual(b.count("secrets.FACTORY_GATEWAY_TOKEN"), 1 if jid in ("agent", "review") else 0, jid)
            self.assertEqual("secrets.ANTHROPIC_API_KEY" in b, jid in ("agent", "review"), jid)
            self.assertEqual("secrets.CLAUDE_CODE_OAUTH_TOKEN" in b, jid in ("agent", "review"), jid)
        self.assertEqual(set(re.findall(r"secrets\.(\w+)", json.dumps(self.jobs["agent"]))),
                         {"ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "FACTORY_GATEWAY_TOKEN"})
        heal_step = next(st for st in self.jobs["agent"]["steps"] if st.get("id") == "heal")
        self.assertEqual([st.get("id") for st in self.jobs["agent"]["steps"] if "FACTORY_GATEWAY_TOKEN" in json.dumps(st)], ["heal"])
        self.assertNotIn("FACTORY_GATEWAY_TOKEN", heal_step["run"])  # read by heal.py from the environment
        self.assertEqual(self.jobs["agent"]["permissions"], {"contents": "read"})
        # triage validates the two variables and holds no secret; regate, propose and record read neither
        self.assertNotIn("secrets.", json.dumps(self.jobs["triage"]))
        self.assertEqual({jid for jid, job in self.jobs.items() if "vars.FACTORY_MODEL" in json.dumps(job)},
                         {"triage", "agent", "review"})

    def test_only_triage_and_the_model_and_pr_jobs_read_the_kill_switch(self):
        # VAE v1 M6: the switch is read where the model path is decided (triage), and again by the jobs past it that
        # start a model or open a pull request (agent, review, propose); nowhere else in this file
        self.assertEqual({jid for jid, job in self.jobs.items() if "FACTORY_AGENTS" in json.dumps(job)},
                         {"triage", "agent", "review", "propose"})
        step = next(st for st in self.jobs["triage"]["steps"] if st.get("id") == "t")
        self.assertEqual(step["env"]["FACTORY_AGENTS"], "${{ vars.FACTORY_AGENTS }}")

    def test_the_agent_starts_only_when_triage_accepted_the_gateway_variables(self):
        self.assertEqual(self.jobs["triage"]["outputs"]["model_ok"], "${{ steps.t.outputs.model_ok }}")
        cond = self.jobs["agent"]["if"]
        self.assertIn("needs.triage.outputs.model_ok == 'true'", cond)
        self.assertIn("needs.triage.outputs.spend_ok == 'true'", cond)
        self.assertNotIn("||", cond)

    def record(self, **env):
        script = self.jobs["record"]["steps"][-1]["run"]
        self.assertNotIn("${{", script)                              # every value arrives through env:
        with tempfile.TemporaryDirectory() as t:
            os.makedirs(os.path.join(t, "bin"))
            gh = os.path.join(t, "bin", "gh")
            with open(gh, "w") as f:
                f.write('#!/bin/bash\nwhile [ $# -gt 0 ]; do if [ "$1" = "--body-file" ]; then cp "$2" "$POSTED"; fi; shift; done\n')
            os.chmod(gh, 0o755)
            e = {"PATH": os.path.join(t, "bin") + os.pathsep + os.environ["PATH"], "RUNNER_TEMP": t,
                 "GITHUB_RUN_ID": "77", "GITHUB_REPOSITORY": "o/r", "ISSUE": "10",
                 "POSTED": os.path.join(t, "posted.md"), "R_AGENT": "success", "R_PROPOSED": "true",
                 "R_REGATE": "success", "R_PROPOSE": "success", "R_COST": "", "R_GATEWAY": ""}
            e.update(env)
            p = subprocess.run(["bash", "-e", "-c", script], env=e, capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            with open(os.path.join(t, "posted.md")) as f:
                return f.read()

    @unittest.skipUnless(shutil.which("bash"), "needs bash")
    def test_the_record_comment_of_a_gateway_attempt_is_zero_and_says_why(self):
        sys.path.insert(0, FACTORY)
        try:
            import cost
            import run as factory_run
        finally:
            sys.path.remove(FACTORY)
        for cost_raw in ("0.0000", "", "7.5", "unreported"):          # whatever arrived: a free model is not charged
            c = self.record(R_GATEWAY="true", R_COST=cost_raw)
            lines = c.splitlines()
            self.assertEqual(lines[:2], [triage_run.ATTEMPT_MARK, "<!-- factory-cost 0.0000 -->"], cost_raw)
            self.assertIn(GATEWAY.COST_TEXT, lines)                  # the same words as a factory run's comment
            self.assertEqual(c.count("<!--"), 2)
            self.assertEqual(cost.read_line(c), (True, 0.0))
            body = {"body": c, "created_at": factory_run.month_start(), "login": factory_run.BOT_LOGIN, "type": "Bot"}
            s = factory_run.month_spend([body], factory_run.month_start(), None, {"heal": 5.0, "factory": 4.0})
            self.assertEqual((s["heal"]["runs"], s["heal"]["unreported"], s["usd_capped"]), (1, 0, 0.0))
        # only the exact word switches it on; anything else is the ordinary rule
        for flag in ("", "True", "1", "true ", "yes"):
            c = self.record(R_GATEWAY=flag, R_COST="")
            self.assertEqual(c.splitlines()[1], "<!-- factory-cost unreported -->", flag)
            self.assertNotIn("free model", c)
        self.assertEqual(self.record(R_GATEWAY="", R_COST="1.5").splitlines()[1], "<!-- factory-cost 1.5 -->")

    def test_it_still_satisfies_the_g0_wiring_rules_and_names_no_host(self):
        sys.path.insert(0, CI)
        import g0_wiring
        self.assertEqual(g0_wiring.check_workflow("autoheal.yml", self.text), [])
        self.assertNotIn("openrouter", self.text)                    # the host is a repository variable, checked in code

    def test_no_literal_here_has_the_shape_of_a_key(self):
        with open(os.path.abspath(__file__), encoding="utf-8") as f:
            text = f.read()
        self.assertNotRegex(text, r"sk-[A-Za-z0-9-]{8,}")
        self.assertNotRegex(text, r"gh[pousr]_[A-Za-z0-9]{8,}")


if __name__ == "__main__":
    unittest.main()
