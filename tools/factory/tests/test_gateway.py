# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The optional model gateway (tools/factory/gateway.py) and its use by run.py and factory.yml: the three
settings, the host allow-list and the free-only rule, the model process environment, the credential scrub, a
cost recorded as 0, and which jobs may hold the token.

No test here starts a model or opens a connection. Where a model process is needed, a shell script named
`claude` on a private PATH stands in for it and writes down the environment it was given."""
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

FACTORY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(os.path.dirname(FACTORY))
sys.path[:0] = [FACTORY, os.path.join(ROOT, "tools", "ci"), os.path.join(ROOT, "tools", "ci", "heal")]
import agentstream  # noqa: E402
import cost  # noqa: E402
import gateway  # noqa: E402
import run  # noqa: E402
from tests import streamfake as sf  # noqa: E402

# Not credentials. Assembled at run time so that no literal in this file has the shape of a key.
FAKE_KEY = "-".join(("sk", "test", "0123456789abcdef"))
FAKE_TOKEN = "-".join(("sk", "or", "test", "fedcba9876543210"))
URL = "https://openrouter.ai/api"
MODEL = "some-vendor/some-model-1.5:free"
ON = {gateway.TOKEN_ENV: FAKE_TOKEN, gateway.URL_ENV: URL, gateway.MODEL_ENV: MODEL}
# The model process environment of gateway mode, spelled out (not taken from gateway.py).
EXPECTED = {
    "ANTHROPIC_BASE_URL": URL, "ANTHROPIC_AUTH_TOKEN": FAKE_TOKEN, "ANTHROPIC_API_KEY": "",
    "ANTHROPIC_MODEL": MODEL, "ANTHROPIC_DEFAULT_OPUS_MODEL": MODEL, "ANTHROPIC_DEFAULT_SONNET_MODEL": MODEL,
    "ANTHROPIC_DEFAULT_HAIKU_MODEL": MODEL, "CLAUDE_CODE_SUBAGENT_MODEL": MODEL,
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "DISABLE_TELEMETRY": "1",
    "CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS": "1", "CLAUDE_CODE_DISABLE_THINKING": "1"}
OFF_ENV = {k: "" for k in gateway.SETTINGS}
DOCS_FIX = run.load_type("docs-fix")
SINCE = "2026-12-01T00:00:00Z"


def env(**kv):
    return dict(ON, **kv)


def comment(body):
    return {"body": body, "created_at": "2026-12-05T10:00:00Z", "login": run.BOT_LOGIN, "type": "Bot"}


def workflow(name):
    with open(os.path.join(ROOT, ".github", "workflows", name)) as f:
        text = f.read()
    return text, yaml.safe_load(text)


def blob(x):
    return json.dumps(x)


# ---------------------------------------------------------------- the settings
class Retries(unittest.TestCase):
    def test_a_failed_call_is_re_sent_twice_in_every_mode(self):
        self.assertEqual(gateway.retry_env(), {"CLAUDE_CODE_MAX_RETRIES": "2"})
        for name in ("run.py", os.path.join("..", "ci", "heal", "heal.py")):
            with open(os.path.join(os.path.dirname(os.path.abspath(gateway.__file__)), name)) as f:
                self.assertEqual(f.read().count(".retry_env()"), 1, name)


class Settings(unittest.TestCase):
    def test_nothing_set_is_off_and_no_problem(self):
        for e in ({}, OFF_ENV, {gateway.URL_ENV: "  ", gateway.MODEL_ENV: None}):
            self.assertEqual(gateway.resolve(e), gateway.OFF)
            self.assertEqual(gateway.variables_problem(e), "")
            self.assertFalse(gateway.configured(e))

    def test_all_three_valid_is_on(self):
        cfg = gateway.resolve(ON)
        self.assertEqual(cfg, {"on": True, "problem": "", "base_url": URL, "model": MODEL, "token": FAKE_TOKEN})
        self.assertEqual(gateway.variables_problem(ON), "")
        # an API key that is also present changes nothing: the variables are the choice
        self.assertTrue(gateway.resolve(env(ANTHROPIC_API_KEY=FAKE_KEY))["on"])
        # surrounding white space (a pasted variable) is not part of a value
        self.assertEqual(gateway.resolve(env(**{gateway.URL_ENV: f" {URL}\n", gateway.MODEL_ENV: f"{MODEL} "})), cfg)

    def test_the_variables_are_the_switch_and_the_secret_alone_is_inert(self):
        # how to switch back: unset the two variables. A stored token then switches nothing on.
        cfg = gateway.resolve({gateway.TOKEN_ENV: FAKE_TOKEN, "ANTHROPIC_API_KEY": FAKE_KEY})
        self.assertEqual(cfg, gateway.OFF)

    def test_a_variable_set_and_the_rest_missing_is_a_problem_that_names_what_is_missing(self):
        for missing in ([gateway.TOKEN_ENV], [gateway.MODEL_ENV], [gateway.URL_ENV],
                        [gateway.TOKEN_ENV, gateway.MODEL_ENV], [gateway.TOKEN_ENV, gateway.URL_ENV]):
            cfg = gateway.resolve(env(**{k: "" for k in missing}))
            self.assertFalse(cfg["on"], missing)
            self.assertIn("incomplete", cfg["problem"])
            for k in missing:
                self.assertIn(f"{gateway.KIND[k]} {k} is not set" if k == missing[-1] else f"{gateway.KIND[k]} {k}",
                              cfg["problem"])
            self.assertIn("does not fall back to another credential", cfg["problem"])
            self.assertEqual((cfg["token"], cfg["base_url"], cfg["model"]), ("", "", ""))

    def test_the_base_url_must_be_an_allow_listed_value_exactly(self):
        self.assertEqual(gateway.ALLOWED_BASE_URLS, ("https://openrouter.ai/api",))
        for bad in (URL + "/v1", URL + "/", "http://openrouter.ai/api", "https://OPENROUTER.ai/api",
                    "https://openrouter.ai", "https://openrouter.ai.evil.example/api", "https://evil.example/api",
                    "https://openrouter.ai/api?x=1", "https://openrouter.ai/api#x", "https://user@openrouter.ai/api",
                    "https://openrouter.ai:444/api", "openrouter.ai/api", "https://openrouter.ai/api https://x"):
            e = env(**{gateway.URL_ENV: bad})
            cfg = gateway.resolve(e)
            self.assertFalse(cfg["on"], bad)
            self.assertIn(f"{gateway.URL_ENV} is not on the allow-list", cfg["problem"], bad)
            self.assertIn("(allowed: https://openrouter.ai/api)", cfg["problem"])
            self.assertEqual(gateway.variables_problem(e), cfg["problem"])       # the job with no secret says the same
            self.assertNotIn("evil", cfg["problem"])                             # the refused value is not repeated

    def test_the_model_must_be_a_plain_id_that_ends_with_free(self):
        for good in (MODEL, "a/b:free", "vendor/model.name_1-2:free", "x:free", "a/b/c:free"):
            self.assertTrue(gateway.resolve(env(**{gateway.MODEL_ENV: good}))["on"], good)
        for bad in ("a/b :free", "a/b;id:free", "a/b$(id):free", "a/b\n:free", "-a/b:free", ":free", "a/b`x`:free",
                    "a/b?x:free", "a b:free", "é/b:free", "a/" + "b" * 120 + ":free", "a/b:free --model x"):
            cfg = gateway.resolve(env(**{gateway.MODEL_ENV: bad}))
            self.assertFalse(cfg["on"], bad)
            self.assertIn(f"{gateway.MODEL_ENV} is not a model id", cfg["problem"], bad)
        for paid in ("a/b", "a/b:FREE", "a/b:free:paid", "a/b:freemium", "a/b:free/x", "vendor/free", "a/b:extended"):
            cfg = gateway.resolve(env(**{gateway.MODEL_ENV: paid}))
            self.assertFalse(cfg["on"], paid)
            self.assertIn("does not end with `:free`", cfg["problem"], paid)
            self.assertIn("it is not a setting", cfg["problem"])
        self.assertEqual(len("a/" + "b" * 113 + ":free"), gateway.MODEL_MAX)
        self.assertTrue(gateway.resolve(env(**{gateway.MODEL_ENV: "a/" + "b" * 113 + ":free"}))["on"])

    def test_the_two_guards_are_constants_and_no_setting_reaches_them(self):
        with open(os.path.join(FACTORY, "gateway.py")) as f:
            src = f.read()
        code = src.split('"""', 2)[2]
        # the environment is read through one helper, for the three settings; nothing else is consulted
        # (and, gateway off, the model name for the factory's direct calls: it reaches neither guard)
        self.assertEqual(sorted(set(re.findall(r'"(FACTORY_[A-Z_]+)"', code))),
                         sorted(gateway.SETTINGS + (gateway.FACTORY_AGENT_MODEL_ENV,)))
        self.assertEqual(code.count("os.environ"), 5)                # the default argument of the five entry points
        self.assertEqual(gateway.FREE_SUFFIX, ":free")
        for extra in ({"FACTORY_ALLOW_PAID_MODELS": "1"}, {"FACTORY_MODEL_ALLOWED_BASE_URLS": "https://evil.example/api"}):
            self.assertFalse(gateway.resolve(env(**{gateway.MODEL_ENV: "a/b"}, **extra))["on"])
            self.assertFalse(gateway.resolve(env(**{gateway.URL_ENV: "https://evil.example/api"}, **extra))["on"])
        # the file is a protected path: an agent cannot change the guards it is held by
        self.assertTrue(any("tools/factory/gateway.py".startswith(p) for p in run.load_protected()))

    def test_a_token_that_could_not_be_scrubbed_or_sent_is_refused_and_never_shown(self):
        for bad in ("short", "x" * 15, "has space " + "x" * 16, "new\nline" + "x" * 16, "x" * 513, "tök" + "x" * 16):
            cfg = gateway.resolve(env(**{gateway.TOKEN_ENV: bad}))
            self.assertFalse(cfg["on"], bad)
            self.assertIn(f"the secret {gateway.TOKEN_ENV} is not in the form of a gateway key", cfg["problem"])
            self.assertNotIn(bad.strip(), cfg["problem"])
            self.assertEqual(cfg["token"], "")
        for e in (ON, env(**{gateway.URL_ENV: "https://evil.example"}), env(**{gateway.MODEL_ENV: "a/b"})):
            self.assertNotIn(FAKE_TOKEN, gateway.resolve(e)["problem"] + gateway.variables_problem(e))
        self.assertGreaterEqual(16, 8)   # run.leaked ignores a credential shorter than 8; a valid token never is
        self.assertIsNone(gateway.TOKEN_RX.fullmatch("x" * 15))

    def test_the_model_process_environment(self):
        self.assertEqual(gateway.model_env(gateway.resolve(ON)), EXPECTED)
        self.assertEqual(gateway.model_env(gateway.resolve(env(ANTHROPIC_API_KEY=FAKE_KEY)))["ANTHROPIC_API_KEY"], "")
        with self.assertRaises(ValueError):
            gateway.model_env(gateway.OFF)
        with self.assertRaises(ValueError):
            gateway.model_env(gateway.resolve(env(**{gateway.MODEL_ENV: "a/b"})))

    def test_check_prints_the_state_and_never_the_token(self):
        for e, rc, word in ((ON, 0, "model gateway: on"), (OFF_ENV, 0, "model gateway: off"),
                            (env(**{gateway.MODEL_ENV: "a/b"}), 1, "REFUSED"), (env(**{gateway.TOKEN_ENV: ""}), 1, "REFUSED")):
            p = subprocess.run([sys.executable, "-I", os.path.join(FACTORY, "gateway.py"), "check"],
                               env=dict({"PATH": os.environ["PATH"]}, **e), capture_output=True, text=True)
            self.assertEqual(p.returncode, rc, p.stdout + p.stderr)
            self.assertIn(word, p.stdout)
            self.assertNotIn(FAKE_TOKEN, p.stdout + p.stderr)

    def test_the_module_cites_its_sources_and_opens_no_connection(self):
        with open(os.path.join(FACTORY, "gateway.py")) as f:
            src = f.read()
        for url in ("https://openrouter.ai/docs/guides/guides/claude-code-integration",
                    "https://code.claude.com/docs/en/llm-gateway.md", "env-vars.md", "model-config.md"):
            self.assertIn(url, src)
        for never in ("urllib", "http.client", "socket", "requests", "subprocess", "curl"):
            self.assertNotIn(never, src.split('"""', 2)[2], never)   # the code, after the module's own description
        self.assertEqual(sorted(set(re.findall(r"^import (\w+)", src, re.M))), ["os", "re", "sys"])
        # `--max-turns` exists (CLI reference; not in `--help`): both callers pass it (ADR 0085 D6), and the
        # module no longer claims that no such option exists
        for path in (os.path.join(FACTORY, "run.py"), os.path.join(ROOT, "tools", "ci", "heal", "heal.py")):
            with open(path) as f:
                self.assertIn('"--max-turns"', f.read(), path)
        self.assertNotIn("No turn limit is set", src)
        self.assertIn("https://code.claude.com/docs/en/cli-reference.md", src)

    def test_no_literal_here_has_the_shape_of_a_key(self):
        for fn in ("gateway.py", os.path.join("tests", "test_gateway.py")):
            with open(os.path.join(FACTORY, fn), encoding="utf-8") as f:
                text = f.read()
            self.assertNotRegex(text, r"sk-[A-Za-z0-9-]{8,}", fn)
            self.assertNotRegex(text, r"gh[pousr]_[A-Za-z0-9]{8,}", fn)


# ---------------------------------------------------------------- the author's model call
class AuthorCall(unittest.TestCase):
    def invoke(self, environ, rc=0, stdout=""):
        seen = {}
        with tempfile.TemporaryDirectory() as d:
            pf = os.path.join(d, "p.md")
            with open(pf, "w") as f:
                f.write("PROMPT")
            with patch.dict(os.environ, dict(OFF_ENV, GH_TOKEN="ghs_x", **environ)), \
                    sf.patch_stream(agentstream, stdout, rc, seen=seen):
                got = run.invoke_agent(run._heal(), "claude", d, pf, DOCS_FIX, 60)
        return got, seen

    def test_gateway_mode_gives_the_model_the_gateway_environment_and_an_empty_key(self):
        (rc, _, spend), seen = self.invoke(dict(ON, ANTHROPIC_API_KEY=FAKE_KEY, CI="true"))
        e = seen["env"]
        self.assertEqual({k: e.get(k) for k in EXPECTED}, EXPECTED)
        self.assertEqual(e["ANTHROPIC_API_KEY"], "")                 # present and empty: the key the job holds is not used
        self.assertNotIn(FAKE_KEY, e.values())
        for name in (gateway.TOKEN_ENV, gateway.URL_ENV, gateway.MODEL_ENV, "GH_TOKEN"):
            self.assertNotIn(name, e)                                # the token arrives under one name only
        self.assertEqual(list(e.values()).count(FAKE_TOKEN), 1)
        self.assertEqual((spend["gateway"], spend["subtype"]), (True, ""))

    def test_the_command_line_is_the_same_in_both_modes(self):
        (_, _, _), with_key = self.invoke({"ANTHROPIC_API_KEY": FAKE_KEY, "CI": "true"})
        (_, _, spend), with_gw = self.invoke(dict(ON, CI="true"))
        self.assertEqual(with_key["cmd"], with_gw["cmd"])
        self.assertIn("--max-budget-usd", with_gw["cmd"])            # harmless, and it stays
        for word in (FAKE_TOKEN, MODEL, URL, "--model"):
            self.assertNotIn(word, with_gw["cmd"])                   # nothing of the gateway is on a command line
        # and with the gateway off, nothing of it is in the environment
        self.assertEqual(with_key["env"]["ANTHROPIC_API_KEY"], FAKE_KEY)
        for k in EXPECTED:
            if k != "ANTHROPIC_API_KEY":
                self.assertNotIn(k, with_key["env"], k)

    def test_a_configuration_that_is_not_usable_starts_nothing_and_never_uses_the_key_instead(self):
        for broken in ({gateway.TOKEN_ENV: ""}, {gateway.MODEL_ENV: "a/b"}, {gateway.URL_ENV: URL + "/v1"},
                       {gateway.MODEL_ENV: ""}):
            with self.assertRaises(RuntimeError) as cm:
                self.invoke(dict(env(**broken), ANTHROPIC_API_KEY=FAKE_KEY, CI="true"))
            self.assertIn("model gateway", str(cm.exception))
            self.assertNotIn(FAKE_TOKEN, str(cm.exception))

    def test_without_an_api_key_the_subscription_token_is_the_one_credential(self):
        sub = "-".join(("sk", "sub", "test", "0011223344556677"))
        _, seen = self.invoke({gateway.SUBSCRIPTION_ENV: sub, "ANTHROPIC_API_KEY": "", "CI": "true"})
        self.assertEqual(seen["env"][gateway.SUBSCRIPTION_ENV], sub)
        self.assertNotIn("ANTHROPIC_API_KEY", seen["env"])
        # with both, the API key alone is handed on
        _, seen = self.invoke({gateway.SUBSCRIPTION_ENV: sub, "ANTHROPIC_API_KEY": FAKE_KEY, "CI": "true"})
        self.assertEqual(seen["env"]["ANTHROPIC_API_KEY"], FAKE_KEY)
        self.assertNotIn(sub, seen["env"].values())
        # outside CI neither is handed on: the logged-in session is used
        _, seen = self.invoke({gateway.SUBSCRIPTION_ENV: sub, "ANTHROPIC_API_KEY": FAKE_KEY, "CI": ""})
        self.assertFalse({sub, FAKE_KEY} & set(seen["env"].values()))
        # and in gateway mode the subscription token reaches no process
        _, seen = self.invoke(dict(ON, CI="true", **{gateway.SUBSCRIPTION_ENV: sub}))
        self.assertNotIn(sub, seen["env"].values())
        self.assertTrue(run.leaked(["x " + sub], {gateway.SUBSCRIPTION_ENV: sub}))   # the scrub knows it

    def test_the_model_setting_names_the_model_with_the_gateway_off_only(self):
        _, seen = self.invoke({gateway.FACTORY_AGENT_MODEL_ENV: "sonnet", "CI": "true", "ANTHROPIC_API_KEY": FAKE_KEY})
        i = seen["cmd"].index("--model")
        self.assertEqual(seen["cmd"][i + 1], "sonnet")
        _, seen = self.invoke({gateway.FACTORY_AGENT_MODEL_ENV: "", "CI": "true", "ANTHROPIC_API_KEY": FAKE_KEY})
        self.assertNotIn("--model", seen["cmd"])                     # unset: the CLI's default
        _, seen = self.invoke(dict(ON, CI="true", **{gateway.FACTORY_AGENT_MODEL_ENV: "sonnet"}))
        self.assertNotIn("--model", seen["cmd"])                     # the gateway names the model
        self.assertEqual(gateway.agent_model("X", {"X": "claude-haiku-5-5"}), ("claude-haiku-5-5", ""))
        for bad in ("a b", "--dangerously-skip-permissions", "a/b", "x" * 65, "$(id)"):
            model, why = gateway.agent_model("X", {"X": bad})
            self.assertEqual(model, "", bad)
            self.assertIn("X is not a model name", why)
            self.assertNotIn(bad, why)                               # the value is never repeated
        self.assertEqual(run.model_route(dict(gateway.OFF))["model"], "cli-default")
        with patch.dict(os.environ, {gateway.FACTORY_AGENT_MODEL_ENV: "haiku", "CI": "true",
                                     gateway.SUBSCRIPTION_ENV: "s" * 20, "ANTHROPIC_API_KEY": ""}):
            r = run.model_route(dict(gateway.OFF))
        self.assertEqual((r["model"], r["credential_scope"]), ("haiku", "subscription_token"))
        # every scope a route can name is one the trace contract accepts (a scope it refuses breaks the trace)
        self.assertIn(r["credential_scope"], run._trace().CREDENTIAL_SCOPES)
        for cred in ({}, {gateway.API_KEY_ENV: "k"}, {gateway.SUBSCRIPTION_ENV: "s"}):
            self.assertIn(gateway.direct_scope(cred), run._trace().CREDENTIAL_SCOPES + ("",))

    def test_a_command_agent_is_given_no_credential_in_either_mode(self):
        seen = {}

        def fake_run(cmd, **kw):
            seen.update(env=kw["env"])
            return subprocess.CompletedProcess(cmd, 0, "", "")
        with tempfile.TemporaryDirectory() as d, patch.dict(os.environ, dict(ON, ANTHROPIC_API_KEY=FAKE_KEY, CI="true")), \
                patch.object(run.subprocess, "run", fake_run):
            run.invoke_agent(run._heal(), "cmd:true", d, os.path.join(d, "p"), DOCS_FIX, 60)
        self.assertFalse(set(EXPECTED) & set(seen["env"]))
        self.assertNotIn(FAKE_TOKEN, seen["env"].values())


class AuthorRun(unittest.TestCase):
    """run_agent with a `claude` on PATH that is a shell script: it writes down its environment, then does
    what the test says."""
    FIX = "sed -i 's/READ.md/README.md/' docs/a.md; echo 'wrong link, fixed' > FACTORY-NOTES.md"

    def go(self, body, environ=None, stdout='{"type":"result","subtype":"success","result":"done","total_cost_usd":7.5}'):
        from tests.test_run import make_repo, issue
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        t = self.tmp.name
        repo, self.emit, gho, bindir = (os.path.join(t, x) for x in ("repo", "emit/patch", "gho", "bin"))
        os.makedirs(repo)
        os.makedirs(bindir)
        make_repo(repo)
        self.seen = os.path.join(t, "seen.env")
        with open(os.path.join(bindir, "claude"), "w") as f:
            f.write(f"#!/bin/sh\nenv > '{self.seen}'\n{body}\ncat <<'STUB_EOF'\n{stdout}\nSTUB_EOF\n")
        os.chmod(os.path.join(bindir, "claude"), 0o755)
        e = dict(ON, ANTHROPIC_API_KEY=FAKE_KEY, CI="true", GITHUB_OUTPUT=gho,
                 PATH=bindir + os.pathsep + os.environ["PATH"])
        e.update(environ or {})
        with patch.dict(os.environ, e):
            res = run.run_agent(DOCS_FIX, issue(), "claude", self.emit, root=repo, wt_root=os.path.join(t, "wt"), timeout=60)
        outs = {}
        if os.path.exists(gho):
            with open(gho) as f:
                outs = dict(ln.rstrip("\n").split("=", 1) for ln in f)
        return res, outs

    def model_env(self):
        with open(self.seen) as f:
            return dict(ln.rstrip("\n").split("=", 1) for ln in f if "=" in ln)

    def test_a_gateway_run_succeeds_and_its_cost_is_zero_whatever_the_client_estimated(self):
        res, outs = self.go(self.FIX)
        self.assertEqual(res["state"], "success", res)
        e = self.model_env()
        self.assertEqual({k: e.get(k) for k in EXPECTED}, EXPECTED)
        self.assertNotIn(FAKE_KEY, e.values())
        self.assertNotIn(gateway.TOKEN_ENV, e)
        # the stand-in reported $7.50; a free model is not charged, and the estimate is not trusted
        self.assertEqual((res["cost_usd"], res["gateway"]), (0.0, True))
        self.assertEqual((outs["invoked"], outs["gateway"], outs["cost"]), ("true", "true", "0.0000"))
        with open(os.path.join(self.emit, "meta.json")) as f:
            self.assertEqual(json.load(f)["cost_usd"], 0.0)

    def test_a_refusal_by_the_gateway_is_blocked_not_flawed_and_still_recorded_at_zero(self):
        for body, stdout, word in (
                ("echo 'API Error: 429 rate limited' >&2; exit 1", "", "exit 1"),
                (self.FIX + "; exit 1", '{"type":"result","subtype":"success","is_error":true,"result":"API Error: 429"}', "exit 1"),
                (self.FIX, '{"type":"result","subtype":"error_during_execution","result":"upstream error"}', "error_during_execution"),
                (self.FIX, '{"type":"result","subtype":"error_max_budget_usd","result":"x","total_cost_usd":3}', "error_max_budget_usd")):
            res, outs = self.go(body, stdout=stdout)
            self.assertEqual(res["state"], "blocked", (body, res))
            self.assertIn(gateway.FAILED, res["reason"])
            self.assertIn(word, res["reason"])
            self.assertTrue(res["invoked"])                          # a model was started: the run is counted
            self.assertEqual((outs["gateway"], outs["cost"]), ("true", "0.0000"))
            self.assertEqual(os.listdir(self.emit), [])

    def test_a_model_that_changes_nothing_is_still_flawed(self):
        res, _ = self.go("true")                                     # it answered, and did not do the task
        self.assertEqual(res["state"], "flawed")
        self.assertIn("changed nothing", res["reason"])

    def test_output_that_holds_the_gateway_token_is_never_kept(self):
        leak = 'echo "the token is $ANTHROPIC_AUTH_TOKEN"'
        for body in (f"{leak} >> docs/a.md", f"{self.FIX}; {leak} >> FACTORY-NOTES.md", f"{leak} > FACTORY-MANUAL.md",
                     f"{leak} > FACTORY-BLOCKED.md", f"{self.FIX}; {leak} >&2", f"{leak} >&2; exit 1"):
            res, outs = self.go(body)
            self.assertEqual(res["state"], "flawed", body)
            self.assertIn("held a credential", res["reason"])
            self.assertNotIn(FAKE_TOKEN, json.dumps(res))
            self.assertEqual(os.listdir(self.emit), [])
            with open(os.path.join(self.emit, os.pardir, "log", "agent.log")) as f:
                self.assertNotIn(FAKE_TOKEN, f.read())
            self.assertNotIn(FAKE_TOKEN, json.dumps(outs))

    def test_the_scrub_covers_both_credentials_in_either_mode(self):
        self.assertEqual(run._safety().CREDENTIAL_ENV,
                         ("ANTHROPIC_API_KEY", gateway.TOKEN_ENV, "ANTHROPIC_AUTH_TOKEN", gateway.SUBSCRIPTION_ENV))
        both = {"ANTHROPIC_API_KEY": FAKE_KEY, gateway.TOKEN_ENV: FAKE_TOKEN}
        for held in (FAKE_KEY, FAKE_TOKEN):
            self.assertTrue(run.leaked(["x", f"a {held} b"], both))
            self.assertTrue(run.leaked([held], {k: v for k, v in both.items() if v == held}))
        self.assertTrue(run.leaked([FAKE_TOKEN], {gateway.TOKEN_ENV: f"  {FAKE_TOKEN}\n"}))   # as it is sent: stripped
        self.assertFalse(run.leaked(["nothing here", None, ""], both))
        self.assertFalse(run.leaked(["short"], {gateway.TOKEN_ENV: "short"}))

    def test_a_configuration_that_is_not_usable_is_blocked_before_anything_is_counted(self):
        for broken, word in (({gateway.TOKEN_ENV: ""}, f"secret {gateway.TOKEN_ENV} is not set"),
                             ({gateway.MODEL_ENV: "a/b"}, "does not end with `:free`"),
                             ({gateway.URL_ENV: URL + "/v1"}, "not on the allow-list"),
                             ({gateway.TOKEN_ENV: "x" * 8}, "not in the form of a gateway key")):
            res, outs = self.go(self.FIX, environ=broken)
            self.assertEqual((res["state"], res["invoked"]), ("blocked", False), broken)
            self.assertIn(word, res["reason"])
            self.assertIn("no model was started", res["reason"])
            self.assertFalse(os.path.exists(self.seen))              # no process was started, on either credential
            self.assertNotIn("invoked", outs)
            self.assertNotIn("cost", outs)
            self.assertFalse(os.path.exists(os.path.join(self.tmp.name, "wt")))

    def test_with_the_variables_unset_the_run_is_what_it_was(self):
        res, outs = self.go(self.FIX, environ={gateway.URL_ENV: "", gateway.MODEL_ENV: ""})
        self.assertEqual(res["state"], "success", res)
        e = self.model_env()
        self.assertEqual(e["ANTHROPIC_API_KEY"], FAKE_KEY)
        self.assertFalse((set(EXPECTED) - {"ANTHROPIC_API_KEY"}) & set(e))
        self.assertNotIn(FAKE_TOKEN, e.values())                     # a stored token alone reaches no process
        self.assertEqual((res["cost_usd"], outs["cost"]), (7.5, "7.5000"))
        self.assertNotIn("gateway", outs)
        self.assertNotIn("gateway", res)


# ---------------------------------------------------------------- the reviewer's model call
class ReviewCall(unittest.TestCase):
    PATCH = ("From 0000000000000000000000000000000000000000 Mon Sep 17 00:00:00 2001\n"
             "Subject: [PATCH] factory(docs-fix): issue #7\n---\n docs/a.md | 2 +-\n\n"
             "diff --git a/docs/a.md b/docs/a.md\n--- a/docs/a.md\n+++ b/docs/a.md\n@@ -1 +1 @@\n-a\n+b\n")
    ANSWER = json.dumps({"verdict": "no-objection", "reasons": [], "notes": "fine"})

    def review(self, environ, stdout=None, rc=0):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        patch_file, self.log, gho = (os.path.join(tmp.name, x) for x in ("factory.patch", "log", "gho"))
        with open(patch_file, "w") as f:
            f.write(self.PATCH)
        seen = {}

        def fake_run(cmd, **kw):
            seen.update(cmd=cmd, env=kw["env"])
            return subprocess.CompletedProcess(cmd, rc, stdout if stdout is not None else json.dumps(
                {"type": "result", "subtype": "success", "result": self.ANSWER, "total_cost_usd": 0.9}), "")
        e = dict(OFF_ENV, ANTHROPIC_API_KEY=FAKE_KEY, CI="true", GITHUB_OUTPUT=gho, FACTORY_REVIEW_BUDGET_USD="")
        e.update(environ)
        with patch.dict(os.environ, e), patch.object(run.subprocess, "run", fake_run):
            r = run.run_review(DOCS_FIX, {"number": 7, "title": "t", "body": "b"}, patch_file, "claude", self.log)
        outs = {}
        if os.path.exists(gho):
            with open(gho) as f:
                outs = dict(ln.rstrip("\n").split("=", 1) for ln in f)
        return r, seen, outs

    def test_the_reviewer_is_reached_through_the_gateway_with_no_tools_and_costs_nothing(self):
        r, seen, outs = self.review(ON)
        self.assertEqual({k: seen["env"].get(k) for k in EXPECTED}, EXPECTED)
        self.assertNotIn(FAKE_KEY, seen["env"].values())
        self.assertNotIn(gateway.TOKEN_ENV, seen["env"])
        self.assertEqual(seen["cmd"][3:7], ["--tools", "", "--strict-mcp-config", "--disable-slash-commands"])
        self.assertEqual((r["state"], r["verdict"], r["cost_usd"], r["gateway"]), ("success", "no-objection", 0.0, True))
        self.assertEqual((outs["invoked"], outs["gateway"], outs["cost"]), ("true", "true", "0.0000"))
        # and the same command line as without the gateway
        r2, seen2, outs2 = self.review({})
        self.assertEqual(seen2["cmd"][3:], seen["cmd"][3:])
        self.assertEqual((seen2["env"]["ANTHROPIC_API_KEY"], r2["cost_usd"], outs2["cost"]), (FAKE_KEY, 0.9, "0.9000"))
        self.assertNotIn("gateway", outs2)

    def test_a_reviewer_the_gateway_refused_is_blocked_and_says_so(self):
        for stdout, rc in (("", 1), (json.dumps({"type": "result", "subtype": "error_during_execution", "result": self.ANSWER}), 0)):
            r, _, outs = self.review(ON, stdout=stdout, rc=rc)
            self.assertEqual((r["state"], r["verdict"]), ("blocked", ""))
            self.assertIn(gateway.FAILED, r["reason"])
            self.assertIn("nothing was proposed", r["reason"])
            self.assertEqual(outs["cost"], "0.0000")

    def test_an_answer_that_holds_the_token_is_not_kept(self):
        stdout = json.dumps({"type": "result", "subtype": "success",
                             "result": json.dumps({"verdict": "no-objection", "reasons": [], "notes": "token " + FAKE_TOKEN})})
        r, _, outs = self.review(ON, stdout=stdout)
        self.assertEqual((r["state"], r["notes"]), ("flawed", ""))
        self.assertIn("held a credential", r["reason"])
        self.assertNotIn(FAKE_TOKEN, json.dumps(r) + json.dumps(outs))
        self.assertFalse(os.path.exists(os.path.join(self.log, "review-answer.txt")))

    def test_a_configuration_that_is_not_usable_reviews_nothing_and_counts_nothing(self):
        for broken in ({gateway.TOKEN_ENV: ""}, {gateway.MODEL_ENV: "a/b"}):
            r, seen, outs = self.review(env(**broken))
            self.assertEqual((r["state"], r["invoked"], r["verdict"]), ("blocked", False, ""))
            self.assertIn("model gateway", r["reason"])
            self.assertIn("nothing was proposed", r["reason"])
            self.assertEqual((seen, outs), ({}, {}))


# ---------------------------------------------------------------- the record and the monthly sum
class Record(unittest.TestCase):
    def c(self, **kv):
        return run.record_comment(kv.pop("state", "success"), "ok", "docs-fix", counted=kv.pop("counted", True), **kv)

    def test_a_gateway_run_is_recorded_at_zero_and_says_why(self):
        for kv in (dict(gateway=True, cost_raw="0.0000"),
                   dict(gateway=True, cost_raw="0.0000", review_invoked=True, review_gateway=True, review_cost_raw="0.0000"),
                   dict(gateway=True, cost_raw=""),                  # a job that died before it wrote a cost
                   dict(gateway=True, cost_raw="9.9900"),            # whatever a client estimated
                   dict(gateway=True, cost_raw="unreported", review_invoked=True, review_gateway=True, review_cost_raw="")):
            c = self.c(**kv)
            lines = c.splitlines()
            self.assertEqual(lines[:2], [run.RUN_MARK, "<!-- factory-cost 0.0000 -->"], kv)
            self.assertIn("- model cost: $0 (free model via gateway). Nothing was charged, so this run does not measure spend", lines)
            self.assertIn(gateway.COST_TEXT, c)
            for never in ("not reported", "of which", "estimate"):
                self.assertNotIn(never, c, never)
            self.assertEqual(cost.read_line(c), (True, 0.0))
            self.assertEqual(c.count("<!--"), 2)
            self.assertEqual(run.count_runs([comment(c)], SINCE), 1)             # the monthly RUN cap still counts it

    def test_the_monthly_dollar_sum_counts_a_gateway_run_at_zero_not_at_its_cap(self):
        caps = {"factory": 4.0, "heal": 5.0}
        free = [comment(self.c(gateway=True, cost_raw="", review_invoked=True, review_gateway=True))] * 50
        s = run.month_spend(free, SINCE, None, caps)
        self.assertEqual((s["factory"]["runs"], s["factory"]["reported"], s["factory"]["unreported"]), (50, 50, 0))
        self.assertEqual((s["usd"], s["usd_capped"]), (0.0, 0.0))
        self.assertEqual(run.usd_cap_reason(s, 1.0), "")
        # the same run without the flag reported nothing: it counts at its cap, as before
        same = [comment(self.c(cost_raw=""))] * 50
        self.assertEqual(run.month_spend(same, SINCE, None, caps)["usd_capped"], 200.0)

    def test_only_a_run_whose_every_model_call_was_free_is_recorded_as_free(self):
        # the author through the gateway, the review on the API key: an ordinary sum, an ordinary sentence
        c = self.c(gateway=True, cost_raw="0.0000", review_invoked=True, review_gateway=False, review_cost_raw="0.4000")
        self.assertEqual(cost.read_line(c), (True, 0.4))
        self.assertNotIn(gateway.COST_TEXT, c)
        self.assertIn("- of which: author $0.00, independent review $0.40", c)
        c = self.c(gateway=True, cost_raw="0.0000", review_invoked=True, review_gateway=False, review_cost_raw="")
        self.assertEqual(cost.read_line(c), (True, None))                        # an unknown part: still `unreported`
        c = self.c(gateway=False, review_invoked=True, review_gateway=True, cost_raw="", review_cost_raw="0.0000")
        self.assertEqual(cost.read_line(c), (True, None))
        # and a run in which no model was started records no cost at all, flag or no flag
        c = self.c(state="blocked", counted=False, gateway=True)
        self.assertNotIn("factory-cost", c)
        self.assertNotIn("model cost", c)

    def test_record_reads_the_flags_from_the_environment_as_exact_words(self):
        base = {"R_TYPE": "docs-fix", "R_CLAIM_RESULT": "success", "R_PROCEED": "true", "R_KEY_OK": "true",
                "R_INVOKED": "true", "R_AGENT_STATE": "blocked", "R_AGENT_REASON": gateway.FAILED + " (exit 1)", "R_COST": ""}
        for flag, want in (("true", (True, 0.0)), ("", (True, None)), ("True", (True, None)), ("true\n<!-- x -->", (True, None)),
                           ("yes", (True, None))):
            posted = []

            def fake_gh(*args):
                with open(args[args.index("--body-file") + 1]) as f:
                    posted.append(f.read())
                return ""
            with patch.dict(os.environ, dict(base, R_GATEWAY=flag)), patch.object(run, "gh", fake_gh), patch("builtins.print"):
                os.environ.pop("GITHUB_OUTPUT", None)
                self.assertEqual(run.main(["record", "--repo", "o/r", "--issue", "7"]), 0)
            self.assertEqual(cost.read_line(posted[0]), want, flag)
            self.assertIn("**Factory run `docs-fix`: blocked**", posted[0])
            self.assertIn(gateway.FAILED, posted[0])
            self.assertEqual(posted[0].count("<!--"), 2, flag)

    def test_a_run_with_no_credential_at_all_says_that_both_are_missing(self):
        st, why = run.final_state({"claim_result": "success", "proceed": "true", "key_ok": "false"})
        self.assertEqual(st, "blocked")
        self.assertIn("ANTHROPIC_API_KEY is not set and no model gateway is configured", why)


# ---------------------------------------------------------------- the claim
class Claim(unittest.TestCase):
    EVENT = {"label": {"name": "factory:docs-fix"}, "sender": {"login": "maintainer"},
             "issue": {"number": 7, "state": "open", "title": "t", "body": "b"}}

    def claim(self, environ):
        calls = []

        def gh(*args):
            calls.append(args)
            if "permission" in args[1]:
                return json.dumps({"permission": "write", "role_name": "write"})
            return ""
        return run.claim(self.EVENT, "o/r", gh_fn=gh, env=environ), calls

    def test_valid_variables_or_none_let_the_claim_proceed(self):
        for e in ({}, {gateway.URL_ENV: URL, gateway.MODEL_ENV: MODEL}):
            res, _ = self.claim(e)
            self.assertEqual((res["proceed"], res["state"]), ("true", ""), e)

    def test_a_bad_variable_is_blocked_here_before_any_job_holds_the_token(self):
        for e, word in (({gateway.URL_ENV: URL}, f"variable {gateway.MODEL_ENV} is not set"),
                        ({gateway.MODEL_ENV: MODEL}, f"variable {gateway.URL_ENV} is not set"),
                        ({gateway.URL_ENV: URL + "/v1", gateway.MODEL_ENV: MODEL}, "not on the allow-list"),
                        ({gateway.URL_ENV: URL, gateway.MODEL_ENV: "a/b"}, "does not end with `:free`")):
            res, calls = self.claim(e)
            self.assertEqual((res["proceed"], res["state"]), ("false", "blocked"), e)
            self.assertIn(word, res["reason"])
            self.assertIn("no model was started", res["reason"])
            self.assertEqual(len(calls), 1)                          # the permission check; the caps were not read
        # an unauthorised labeller is told that, and nothing about the configuration
        res = run.claim(dict(self.EVENT, sender={"login": "visitor"}), "o/r",
                        gh_fn=lambda *a: json.dumps({"permission": "read", "role_name": "read"}),
                        env={gateway.URL_ENV: "https://evil.example"})
        self.assertIn("not authorised", res["reason"])
        self.assertNotIn("gateway", res["reason"])


# ---------------------------------------------------------------- the workflows, as text
class Workflows(unittest.TestCase):
    HOLD = {"factory.yml": ("agent", "review"), "autoheal.yml": ("agent", "review")}

    def test_the_token_is_in_the_model_step_of_the_model_jobs_and_nowhere_else(self):
        for name, holders in self.HOLD.items():
            text, doc = workflow(name)
            for jid, job in doc["jobs"].items():
                b = blob(job)
                self.assertEqual(b.count("secrets." + gateway.TOKEN_ENV), 1 if jid in holders else 0, f"{name}:{jid}")
                self.assertEqual("secrets.ANTHROPIC_API_KEY" in b, jid in holders, f"{name}:{jid}")
                if jid not in holders:
                    self.assertNotIn(gateway.TOKEN_ENV, b, f"{name}:{jid}")
                    continue
                steps = [st for st in job["steps"] if gateway.TOKEN_ENV in blob(st)]
                self.assertEqual(len(steps), 1, f"{name}:{jid}")     # one step: the one that starts the harness
                e = steps[0]["env"]
                self.assertEqual(e[gateway.TOKEN_ENV], "${{ secrets.FACTORY_GATEWAY_TOKEN }}")
                self.assertEqual(e[gateway.URL_ENV], "${{ vars.FACTORY_MODEL_BASE_URL }}")
                self.assertEqual(e[gateway.MODEL_ENV], "${{ vars.FACTORY_MODEL }}")
                self.assertEqual(e["ANTHROPIC_API_KEY"], "${{ secrets.ANTHROPIC_API_KEY }}")
                self.assertNotIn(gateway.TOKEN_ENV, steps[0]["run"])  # read by the harness from the environment
                self.assertEqual(job["permissions"], {"contents": "read"})
                self.assertEqual(e[gateway.SUBSCRIPTION_ENV], "${{ secrets.CLAUDE_CODE_OAUTH_TOKEN }}")
                self.assertNotIn(gateway.SUBSCRIPTION_ENV, steps[0]["run"])
                # the job's secrets are the three model credentials and nothing else
                self.assertEqual(set(re.findall(r"secrets\.(\w+)", b)),
                                 {"ANTHROPIC_API_KEY", gateway.TOKEN_ENV, gateway.SUBSCRIPTION_ENV})

    def test_the_variables_are_read_by_the_model_jobs_and_the_job_that_decides_and_by_no_other(self):
        for name, deciding in (("factory.yml", "claim"), ("autoheal.yml", "triage")):
            _, doc = workflow(name)
            readers = {jid for jid, job in doc["jobs"].items() if "vars.FACTORY_MODEL" in blob(job)}
            self.assertEqual(readers, set(self.HOLD[name]) | {deciding}, name)
            b = blob(doc["jobs"][deciding])
            self.assertNotIn("secrets.", b)                          # it validates the variables; it holds no secret
            for var in (gateway.URL_ENV, gateway.MODEL_ENV):
                self.assertIn("${{ vars.%s }}" % var, b)

    def test_the_key_check_asks_for_any_model_credential_and_holds_no_token(self):
        for name, holders in self.HOLD.items():
            _, doc = workflow(name)
            for jid in holders:
                st = doc["jobs"][jid]["steps"][0]
                self.assertEqual(st["id"], "key")
                self.assertEqual(st["env"], {"K": "${{ secrets.ANTHROPIC_API_KEY }}", "S": "${{ secrets.CLAUDE_CODE_OAUTH_TOKEN }}",
                                             "U": "${{ vars.FACTORY_MODEL_BASE_URL }}", "M": "${{ vars.FACTORY_MODEL }}"})
                self.assertIn('if [ -z "$K$S$U$M" ]', st["run"])
                self.assertNotIn("${{", st["run"])
                for var, ok in (({"K": "k"}, "true"), ({"U": "u"}, "true"), ({"M": "m"}, "true"), ({}, "false"),
                                ({"K": "k", "U": "u", "M": "m"}, "true")):
                    with tempfile.TemporaryDirectory() as t:
                        e = {"PATH": os.environ["PATH"], "GITHUB_OUTPUT": os.path.join(t, "o"), "K": "", "U": "", "M": ""}
                        e.update(var)
                        p = subprocess.run(["bash", "-e", "-c", st["run"]], env=e, capture_output=True, text=True)
                        self.assertEqual(p.returncode, 0, p.stderr)
                        with open(os.path.join(t, "o")) as f:
                            self.assertEqual(f.read(), f"ok={ok}\n", f"{name}:{jid}:{var}")

    def test_the_flag_goes_from_the_model_jobs_to_the_record_job_as_an_output(self):
        _, doc = workflow("factory.yml")
        jobs = doc["jobs"]
        for jid in ("agent", "review"):
            self.assertEqual(jobs[jid]["outputs"]["gateway"], "${{ steps.run.outputs.gateway }}")
        rec = [st for st in jobs["record"]["steps"] if "run.py record" in str(st.get("run", ""))]
        self.assertEqual(len(rec), 1)
        e = rec[0]["env"]
        self.assertEqual(e["R_GATEWAY"], "${{ needs.agent.outputs.gateway }}")
        self.assertEqual(e["R_REVIEW_GATEWAY"], "${{ needs.review.outputs.gateway }}")
        self.assertNotIn("GATEWAY", rec[0]["run"])
        _, heal_doc = workflow("autoheal.yml")
        self.assertEqual(heal_doc["jobs"]["agent"]["outputs"]["gateway"], "${{ steps.heal.outputs.gateway }}")
        self.assertEqual(heal_doc["jobs"]["record"]["steps"][-1]["env"]["R_GATEWAY"], "${{ needs.agent.outputs.gateway }}")

    def test_factory_yml_still_has_no_expression_in_a_script_and_no_host_but_the_listed_one(self):
        text, doc = workflow("factory.yml")
        for job in doc["jobs"].values():
            for st in job["steps"]:
                self.assertNotIn("${{", str(st.get("run", "")))
        for name in self.HOLD:
            self.assertNotIn("openrouter", workflow(name)[0])        # the host is a repository variable, checked in code

    def test_the_readme_says_what_the_operator_needs_to_know(self):
        with open(os.path.join(ROOT, "docs", "factory", "README.md")) as f:
            raw = f.read()
        readme = " ".join(raw.split())
        for must in (
                "### Running on a gateway (OpenRouter free model)",
                "gh secret set FACTORY_GATEWAY_TOKEN # prompts for the value; never put the key on a command line",
                "gh variable set FACTORY_MODEL_BASE_URL --body https://openrouter.ai/api",
                "gh variable set FACTORY_MODEL --body '<vendor>/<model>:free'",
                "gh variable delete FACTORY_MODEL_BASE_URL", "gh variable delete FACTORY_MODEL",
                "even if `ANTHROPIC_API_KEY` is also set", "never falls back to the other credential",
                "Host allow-list", "Free models only", "50 requests a day", "one to three runs a day",
                '"Claude Code with OpenRouter is only guaranteed to work with the Anthropic first-party provider"',
                '"Anthropic ... doesn\'t support routing Claude Code to non-Claude models through any gateway."',
                "may train on prompts", "<!-- factory-cost 0.0000 -->", gateway.COST_TEXT,
                "These runs do not measure spend", "Every live factory run so far used the free model through the gateway, and it drove the agent's tool calls",
                "lists no option that limits the number of turns"):
            self.assertIn(must, readme, must)
        self.assertNotRegex(raw, r"gh secret set FACTORY_GATEWAY_TOKEN[^\n]*(--body|-b |<)")   # never on a command line
        with open(os.path.join(ROOT, "tools", "ci", "README.md")) as f:
            ci = f.read()
        for must in ("FACTORY_GATEWAY_TOKEN", "FACTORY_MODEL_BASE_URL", "`:free`", "Running on a gateway"):
            self.assertIn(must, ci, must)


if __name__ == "__main__":
    unittest.main()
