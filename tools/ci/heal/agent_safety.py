# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""What a model agent may hand on, and what it may read: shared by the heal loop (tools/ci/heal/heal.py) and the
factory (tools/factory/run.py, which already imports this directory for heal's helpers). Standard library only;
imports nothing of ours. Trusted code; no model in here.

leaked(texts, env)
    Does any text about to leave the job (a patch, notes, a reason, an agent log) hold a model credential that is
    in `env`? The exact value, and the encodings an agent with a shell reaches for first: base64 (standard and
    URL-safe, at any byte offset, wrapped or not), hex (either case, wrapped or not) and percent-encoding. A
    second line only: an agent can always split or encrypt a key. The first line is that the key is not
    readable (below), and the secrets-scan workflow still reads a draft PR.

read_confinement(worktree, ...) / settings(...) / settings_arg(...)
    Claude Code settings that keep the agent's file tools in its worktree, given to the CLI as one
    `--settings <json>` option:

    permissions.blockReadsOutsideWorkingDirectories = true
        "the file tools refuse reads there, apart from files Claude Code itself needs", in every permission mode
        (Claude Code 2.1.257 and later; the workflows pin 2.1.319). The allow-list: the worktree only.
    permissions.deny = Read(//<root>/**), Edit(//<root>/**) for each root below
        The named second line: /proc (every process's environ; the harness holds the key), /sys, /dev, /etc,
        /root, /run, /var, /home, the user's home, $RUNNER_TEMP, the CLI's config directory, $XDG_CONFIG_HOME and
        the trusted checkout that runs the harness. A root that holds the worktree itself is left out (a deny
        rule wins over every allow rule, so it would deny the worktree too); the worktrees live under the system
        temporary directory, outside all of them.

    Syntax and semantics, from https://code.claude.com/docs/en/permissions ("Read and Edit", "How path patterns
    match"): "`//path` | Absolute path from filesystem root | `Read(//Users/alice/secrets/**)`"; `~/path` is from
    the home directory, `/path` is relative to the SETTINGS SOURCE (for --settings JSON, the working directory)
    and `path` / `./path` to the working directory, so only the `//` form is used here. "`Edit` rules apply to
    all built-in tools that edit files. Claude makes a best-effort attempt to apply `Read(path)` deny rules to all
    built-in tools that read files like Grep and Glob." "Rules are evaluated in order: deny, then ask, then
    allow ... An allow rule can't carve an exception out of a deny rule" (so --allowedTools "Read" does not undo
    them). Deny rules "apply when either the requested path or the file it resolves to matches": a symlink to a
    denied file is denied. https://code.claude.com/docs/en/cli-reference: `--settings` takes a "Path to a
    settings JSON file or an inline JSON string"; the permission rules of every level are combined.

    Not shown here: the documentation says nothing of --settings in -p mode specifically, and `claude --help`
    says that in -p mode "Settings files that fail validation are silently ignored". Only a live run shows the
    CLI applies these rules; the unit tests check what the CLI is given.

    What this does NOT stop: a tool that runs code. The heal agent has Bash(python3:*) and Bash(cargo:*), and a
    Python one-liner reads /proc/self/environ whatever the Read rules say. For that agent leaked() is the line
    that holds; the settings close the file tools only.
"""
import base64
import json
import os
import re
import urllib.parse

# The model credentials a factory or heal job may hold: the API key, the gateway token (tools/factory/gateway.py
# TOKEN_ENV) and the variable the model process gets in gateway mode. tools/factory/trace.py keeps the same list
# for its emitter (a test keeps them in step).
CREDENTIAL_ENV = ("ANTHROPIC_API_KEY", "FACTORY_GATEWAY_TOKEN", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN")
SECRET_MIN = 8          # a shorter value is not treated as a credential (trace.py SECRET_MIN, the same rule)
B64_MIN = 8             # the shortest base64 run that is searched for (6 bytes of the value)
_WS = re.compile(r"\s+")


def secret_values(env=None) -> list:
    """The values of the model credentials in `env` (default: this process's environment), as sent: stripped."""
    env = os.environ if env is None else env
    return [v for v in ((env.get(k) or "").strip() for k in CREDENTIAL_ENV) if len(v) >= SECRET_MIN]


def _b64_runs(raw: bytes) -> set:
    """The base64 text that encodes `raw` whatever its offset in a longer encoded stream: for each of the three
    alignments, the characters fixed by `raw` alone (the first group, which mixes in earlier bytes, and a last
    partial group, which mixes in later ones or padding, are dropped). Standard and URL-safe alphabets."""
    out = set()
    for pad in range(3):
        enc = base64.b64encode(b"\0" * pad + raw).decode("ascii")
        full = len(enc) if (pad + len(raw)) % 3 == 0 else len(enc) - 4
        run = enc[4 if pad else 0:full]
        if len(run) >= B64_MIN:
            out.add(run)
            out.add(run.replace("+", "-").replace("/", "_"))
    return out


def forms(value: str) -> tuple:
    """(plain forms, base64 runs) of one credential. Plain forms are searched as they are; base64 runs and the
    hex form also in the text with its whitespace removed (`base64` wraps at 76 columns, `xxd -p` at 60)."""
    raw = value.encode("utf-8")
    plain = {value, raw.hex(), raw.hex().upper(), urllib.parse.quote(value, safe=""),
             urllib.parse.quote_plus(value, safe="")}
    return plain, _b64_runs(raw)


def leaked(texts, env=None) -> bool:
    """Does any of `texts` (str, bytes or None) hold a model credential present in `env`, plainly or encoded
    (module docstring)? Never says which, or where: a caller's reason must not carry any part of the value."""
    vals = secret_values(env)
    if not vals:
        return False
    plain, b64 = set(), set()
    for v in vals:
        p, b = forms(v)
        plain |= p
        b64 |= b
    hexes = {v.encode("utf-8").hex() for v in vals}
    for t in texts:
        if not t:
            continue
        s = t.decode("utf-8", "replace") if isinstance(t, (bytes, bytearray)) else str(t)
        if any(f in s for f in plain):
            return True
        squeezed = _WS.sub("", s)
        if any(r in squeezed for r in b64):
            return True
        if any(h in squeezed.lower() for h in hexes):
            return True
    return False


# ---------------------------------------------------------------- read confinement (S3)
# Roots no agent file tool has any business in. /proc holds every process's environ (the harness holds the key).
SYSTEM_ROOTS = ("/proc", "/sys", "/dev", "/etc", "/root", "/run", "/var", "/home")
# Per-job roots, read from the environment: the home directory (~/.config, ~/.claude, ~/.cargo/credentials),
# the runner's temporary directory (downloaded artifacts, other jobs' files), the CLI's config directory.
ENV_ROOTS = ("HOME", "RUNNER_TEMP", "CLAUDE_CONFIG_DIR", "XDG_CONFIG_HOME")
RULE_TOOLS = ("Read", "Edit")   # Read covers Grep and Glob (best effort); Edit covers Write and NotebookEdit


def _inside(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip("/") + "/")


def denied_roots(worktree: str, trusted_root: str = None, env=None) -> list:
    """The absolute directories (as given and resolved) the agent's file tools are kept out of, for an agent
    working in `worktree`. A root that is the worktree or holds it is left out: it cannot be denied without
    denying the worktree. `trusted_root` is the checkout that runs the harness (with its .git)."""
    env = os.environ if env is None else env
    wts = {os.path.normpath(worktree), os.path.realpath(worktree)}
    cands = list(SYSTEM_ROOTS) + [env.get(k) or "" for k in ENV_ROOTS] + [trusted_root or ""]
    out = []
    for c in cands:
        if not c or not os.path.isabs(c):
            continue
        for r in dict.fromkeys((os.path.normpath(c), os.path.realpath(c))):
            if r != "/" and r not in out and not any(_inside(w, r) for w in wts):
                out.append(r)
    return out


def read_confinement(worktree: str, trusted_root: str = None, env=None) -> list:
    """permissions.deny rules: Read(//<root>/**) and Edit(//<root>/**) for every denied root (`//` + the root
    without its leading slash: the documented absolute-path form)."""
    return [f"{tool}(//{r.lstrip('/')}/**)" for r in denied_roots(worktree, trusted_root, env) for tool in RULE_TOOLS]


def settings(worktree: str, trusted_root: str = None, env=None) -> dict:
    """The settings object given to the CLI. It denies and confines; it allows nothing."""
    return {"permissions": {"blockReadsOutsideWorkingDirectories": True,
                            "deny": read_confinement(worktree, trusted_root, env)}}


def settings_arg(worktree: str, trusted_root: str = None, env=None) -> list:
    """["--settings", <json>]: the confinement as one CLI option. A JSON string, not a file: there is no file for
    anyone to change between writing it and the CLI reading it."""
    return ["--settings", json.dumps(settings(worktree, trusted_root, env), separators=(",", ":"))]
