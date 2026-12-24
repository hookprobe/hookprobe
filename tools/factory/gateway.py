#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Optional model gateway for factory and heal runs: settings, validation, the model process environment.

Shared by tools/factory/run.py, tools/ci/heal/heal.py and tools/ci/heal/triage_run.py. Standard library only;
imports nothing of ours. Trusted code; no model in here, and nothing here opens a network connection.

    gateway.py check        validate the settings in the environment; print the result, never the token

Three settings, all optional. With none set, a run is started exactly as it was before this file existed:

    FACTORY_GATEWAY_TOKEN     repository secret     the gateway key
    FACTORY_MODEL_BASE_URL    repository variable   the gateway's Anthropic-compatible endpoint
    FACTORY_MODEL             repository variable   the model id, which must end with `:free`

Gateway mode is ON only when all three are set and valid, and then it is used even if ANTHROPIC_API_KEY is set
as well: setting the variables is the operator's choice. The two VARIABLES are the switch. With either of them
set, anything short of a complete and valid configuration is a problem: `resolve` returns it and the caller
ends the run `blocked` with that reason. A run never falls back to the other credential on its own. With both
variables unset the gateway is off, whether or not the secret is stored: that is how to switch back.

Two guards are code, not settings, so that changing one is a change a person reviews:

  - the base URL must be one of ALLOWED_BASE_URLS, exactly. The token is sent to that host;
  - the model id must end with FREE_SUFFIX. A free model is not charged, so a mistyped variable cannot start
    a paid run on the gateway account.

What this relies on (read 2026-12-13; nothing below was tried against the gateway, and no model was started):

  https://openrouter.ai/docs/guides/guides/claude-code-integration
    - the Anthropic-compatible base URL is exactly `https://openrouter.ai/api` (not `/api/v1`);
    - the key goes in ANTHROPIC_AUTH_TOKEN, and ANTHROPIC_API_KEY must be explicitly set to the empty string;
    - "Claude Code with OpenRouter is only guaranteed to work with the Anthropic first-party provider";
    - a free model is addressed with a `:free` suffix. The free tier allows 20 requests a minute and 50 a day
      with under 10 credits purchased (1000 a day otherwise).
  https://code.claude.com/docs/en/llm-gateway.md, llm-gateway-connect.md, env-vars.md, model-config.md
    - ANTHROPIC_BASE_URL overrides the endpoint; ANTHROPIC_AUTH_TOKEN is sent as `Authorization: Bearer`;
      ANTHROPIC_API_KEY is sent as `X-Api-Key`, and "in non-interactive mode (-p), the key is always used when
      present", so it has to be empty here;
    - the model is chosen by ANTHROPIC_MODEL, and by ANTHROPIC_DEFAULT_OPUS_MODEL, ANTHROPIC_DEFAULT_SONNET_MODEL,
      ANTHROPIC_DEFAULT_HAIKU_MODEL (the Haiku one is used for background functionality) and
      CLAUDE_CODE_SUBAGENT_MODEL;
    - CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC (any non-empty value), DISABLE_TELEMETRY,
      CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS=1 and CLAUDE_CODE_DISABLE_THINKING=1 (a model name the client does
      not recognise otherwise gets an adaptive-thinking field that some upstreams reject);
    - "Anthropic ... doesn't support routing Claude Code to non-Claude models through any gateway";
    - `total_cost_usd` and `--max-budget-usd` are client-side estimates from a bundled price table. What they
      do for a model id the table does not hold is NOT documented, which is why a gateway run's cost is
      recorded as 0 by the harness and not read from the client.

Every tool step is a request, and the free tier allows 50 a day. Each run is therefore bounded in turns and
tool calls, in gateway mode and out of it (ADR 0085 D6): `--max-turns <n>` is a CLI option, documented in
  https://code.claude.com/docs/en/cli-reference.md
though `claude --help` does not list it (checked in 2.1.319 and 2.1.346 on 2026-12-13; an earlier note here said
no such option existed, which was wrong). The author passes its task type's `max_turns` and the heal agent
HEAL_MAX_TURNS; tools/factory/agentstream.py counts tool calls from the stream and stops the run past its limit.
When the daily allowance runs out anyway, the gateway refuses and the run ends `blocked`.
"""
import os
import re
import sys

TOKEN_ENV = "FACTORY_GATEWAY_TOKEN"
URL_ENV = "FACTORY_MODEL_BASE_URL"
MODEL_ENV = "FACTORY_MODEL"
SETTINGS = (TOKEN_ENV, URL_ENV, MODEL_ENV)
KIND = {TOKEN_ENV: "secret", URL_ENV: "variable", MODEL_ENV: "variable"}

# Exact values. The gateway token is sent to this host, so a new entry is a reviewed code change.
ALLOWED_BASE_URLS = ("https://openrouter.ai/api",)
# Not a setting: only a model that is not charged may be named. Changing this is a reviewed code change.
FREE_SUFFIX = ":free"
MODEL_MAX = 120
MODEL_RX = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/:-]{0,%d}" % (MODEL_MAX - 1))
# Long enough that the credential scrub (run.leaked) always applies to it; no whitespace, nothing a header
# or a log line could be broken with.
TOKEN_RX = re.compile(r"[A-Za-z0-9._~+/=-]{16,512}")

# Every variable that names a model is given the same id: the main loop, the three aliases and subagents.
MODEL_VARS = ("ANTHROPIC_MODEL", "ANTHROPIC_DEFAULT_OPUS_MODEL", "ANTHROPIC_DEFAULT_SONNET_MODEL",
              "ANTHROPIC_DEFAULT_HAIKU_MODEL", "CLAUDE_CODE_SUBAGENT_MODEL")
SWITCHES = ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "DISABLE_TELEMETRY",
            "CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS", "CLAUDE_CODE_DISABLE_THINKING")

# A `:free` model is not charged. The record comment of a gateway run says this, and its cost line is 0.0000.
COST_TEXT = "model cost: $0 (free model via gateway)"
# How a run that stopped on the gateway is described. It ends `blocked`: no judgement of the task was made.
FAILED = "the model gateway refused the request or the model failed"

OFF = {"on": False, "problem": "", "base_url": "", "model": "", "token": ""}

# Gateway OFF. The model is reached directly, with exactly one credential: the API key, or the token of a Claude
# subscription (`claude setup-token`), which the CLI reads from this variable. Neither is sent anywhere but to
# the CLI's own endpoint.
API_KEY_ENV = "ANTHROPIC_API_KEY"
SUBSCRIPTION_ENV = "CLAUDE_CODE_OAUTH_TOKEN"
# Optional: the model the CLI is asked for when the gateway is off (an alias such as `sonnet` or `haiku`, or a
# model id). One setting for the factory's calls and one for the heal agent. Unset: the CLI's default model.
FACTORY_AGENT_MODEL_ENV = "FACTORY_AGENT_MODEL"
HEAL_AGENT_MODEL_ENV = "HEAL_AGENT_MODEL"
AGENT_MODEL_RX = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


def _value(env, name: str) -> str:
    v = env.get(name)
    return v.strip() if isinstance(v, str) else ""


def configured(env=None) -> bool:
    """Did the operator switch the gateway on, by setting either repository variable? (Not: is the
    configuration usable.) The secret alone switches nothing on: unsetting the two variables is the way back."""
    env = os.environ if env is None else env
    return any(_value(env, k) for k in (URL_ENV, MODEL_ENV))


def _incomplete(env, names=SETTINGS) -> str:
    missing = [k for k in names if not _value(env, k)]
    have = [k for k in names if _value(env, k)]
    return ("the model gateway configuration is incomplete: "
            + ", ".join(f"{KIND[k]} {k}" for k in missing) + " is not set, while "
            + ", ".join(have) + f" is. Set all three ({', '.join(SETTINGS)}) or none; the run does not fall "
            "back to another credential")


def variables_problem(env=None) -> str:
    """"" when the two repository VARIABLES are both unset, or both set and valid; otherwise why not. For the
    jobs that hold no secret (factory.yml `claim`, autoheal.yml `triage`): they can refuse a bad gateway
    configuration before a job that holds the token starts. Whether the token exists is not known here."""
    env = os.environ if env is None else env
    url, model = _value(env, URL_ENV), _value(env, MODEL_ENV)
    if not url and not model:
        return ""
    if not url or not model:
        return _incomplete(env, (URL_ENV, MODEL_ENV))
    if url not in ALLOWED_BASE_URLS:
        return (f"the model gateway is refused: {URL_ENV} is not on the allow-list in tools/factory/gateway.py "
                f"(allowed: {', '.join(ALLOWED_BASE_URLS)}). The gateway token is sent to that host, so a new "
                "host is a reviewed code change, not a setting")
    if not MODEL_RX.fullmatch(model):
        return (f"the model gateway is refused: {MODEL_ENV} is not a model id (letters, digits and . _ - / : "
                f"only, starting with a letter or digit, at most {MODEL_MAX} characters)")
    if not model.endswith(FREE_SUFFIX) or len(model) == len(FREE_SUFFIX):
        return (f"the model gateway is refused: {MODEL_ENV} does not end with `{FREE_SUFFIX}`. Only a free model "
                "may be used through the gateway (a guard against accidental charges; it is not a setting)")
    return ""


def resolve(env=None) -> dict:
    """{"on", "problem", "base_url", "model", "token"} from the environment of a job that may hold the token.

    on False, problem ""   neither variable is set: start the model as before (a stored token alone is inert)
    on False, problem set  a variable is set and the whole is not usable: the run ends `blocked`
    on True                all three are present and valid: start the model through the gateway

    The problem text names settings, never the token's value."""
    env = os.environ if env is None else env
    if not configured(env):
        return dict(OFF)
    if not all(_value(env, k) for k in SETTINGS):
        return dict(OFF, problem=_incomplete(env))
    why = variables_problem(env)
    if why:
        return dict(OFF, problem=why)
    token = _value(env, TOKEN_ENV)
    if not TOKEN_RX.fullmatch(token):
        return dict(OFF, problem=f"the model gateway is refused: the secret {TOKEN_ENV} is not in the form of a "
                                 "gateway key (16 to 512 characters, letters, digits and . _ ~ + / = - only)")
    return {"on": True, "problem": "", "base_url": _value(env, URL_ENV), "model": _value(env, MODEL_ENV),
            "token": token}


def model_env(cfg: dict) -> dict:
    """What the MODEL PROCESS is given in gateway mode, and nothing else is: the endpoint, the token as a
    bearer token, an API key that is present and empty, one model id for every role, and four switches."""
    if not cfg.get("on"):
        raise ValueError("gateway mode is not on")
    env = {"ANTHROPIC_BASE_URL": cfg["base_url"], "ANTHROPIC_AUTH_TOKEN": cfg["token"], "ANTHROPIC_API_KEY": ""}
    env.update({k: cfg["model"] for k in MODEL_VARS})
    env.update({k: "1" for k in SWITCHES})
    return env


# How many times the client re-sends a model call that failed (a rate limit, an overloaded or failing
# endpoint). Its own default is 10, with growing waits: a refused run went on re-sending its whole prompt for about
# four minutes (2026-12-21), which spends an allowance that is already used up. Two re-sends cover a brief fault.
RETRY_ENV = "CLAUDE_CODE_MAX_RETRIES"
MODEL_RETRIES = "2"


def retry_env() -> dict:
    """What the MODEL PROCESS is given in every mode, beside its credential: the cap on re-sent calls."""
    return {RETRY_ENV: MODEL_RETRIES}


def direct_credential(env=None, on_request: bool = False) -> dict:
    """Gateway off: {variable: value} for the model process, at most ONE entry. The API key when it is set, else
    the subscription token; both only in CI or when `on_request` (a stray credential in a dev shell must not
    outrank the logged-in session). Empty: the CLI's own local session is used."""
    env = os.environ if env is None else env
    if not (_value(env, "CI") or on_request):
        return {}
    for name in (API_KEY_ENV, SUBSCRIPTION_ENV):
        if _value(env, name):
            return {name: _value(env, name)}
    return {}


def direct_scope(cred: dict) -> str:
    """The credential scope a trace names for direct_credential()'s result. Never the credential."""
    return "api_key" if API_KEY_ENV in cred else "subscription_token" if SUBSCRIPTION_ENV in cred else ""


def agent_model(name: str, env=None) -> tuple:
    """(model, problem) for the setting `name` (FACTORY_AGENT_MODEL_ENV or HEAL_AGENT_MODEL_ENV). ("", "") when
    it is unset: the CLI's default. A value that is not a model name is a problem and no model is started."""
    env = os.environ if env is None else env
    v = _value(env, name)
    if not v:
        return "", ""
    if not AGENT_MODEL_RX.fullmatch(v):
        return "", (f"the model setting is refused: the variable {name} is not a model name (letters, digits and "
                    ". _ - only, starting with a letter or digit, at most 64 characters)")
    return v, ""


def model_flags(model: str) -> list:
    """The CLI option that names the model; nothing when the CLI's default is used."""
    return ["--model", model] if model else []


def failed_reason(rc, subtype: str = "", tail: str = "") -> str:
    """The reason of a gateway run whose model call did not complete."""
    how = f"exit {rc}" + (f", {subtype}" if subtype else "")
    return f"{FAILED} ({how})" + (f": {tail}" if tail else "")


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv != ["check"]:
        print(__doc__.split("\n")[0])
        print("usage: gateway.py check")
        return 2
    cfg = resolve()
    if cfg["problem"]:
        print(f"model gateway: REFUSED: {cfg['problem']}")
        return 1
    if cfg["on"]:
        print(f"model gateway: on ({cfg['base_url']}, model {cfg['model']}; the token is set and is not shown)")
    else:
        print(f"model gateway: off (neither {URL_ENV} nor {MODEL_ENV} is set)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
