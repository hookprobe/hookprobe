#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Evaluation fixture of the `mc-ui-test` task type (ADR 0084 Amendment A2, D7). Trusted code; no model in here.

    mc_ui_test.py --base SHA --head SHA --root DIR [--type-file F] [--json]

An mc-ui-test patch ADDS one unit test file for Mission Control's store logic and changes nothing else. The unit
tests are how gate g3 judges the UI, so the patch is judged by what would let it weaken or abuse that gate:

    scope     every changed path is `os/mission-control/tests/unit/<name>.test.ts`, directly in that directory (no
              fixture, no sub-directory), and there is exactly one
    new       the file does not exist at BASE and is a plain file (mode 100644) at HEAD: nothing that exists is
              changed, removed or renamed
    imports   it imports only `node:test`, `node:assert/strict` (or `node:assert`) and modules under
              `os/mission-control/src/` that exist at HEAD, by relative path with the file's extension; at least
              one such module (a test tests the UI's own code); no `require`, no dynamic `import()`
    asserts   it declares at least one test and makes at least one assertion; no skipped, todo or only tests
    inert     it reaches nothing outside itself: no `process`, `globalThis`, `fetch`, `eval`, `Function`,
              `.constructor`, `import.meta`, `WebSocket`, `XMLHttpRequest`

Whether the assertions are the right ones is not judged here: gate g3 runs the test against the source as it is,
the guard refuses an assertion that cannot fail, the reviewer reads it, and a person merges.

Existence and content are read with git from the two commits, never from the file system. Nothing the patch
contains is executed.

Exit 0: every check passed. Exit 4: a check failed (the patch is wrong). Exit 1: the fixture could not reach a
verdict (a tool error). factory.yml judge runs this file from the copy taken BEFORE the patch was applied. It
imports nothing from the repository.
"""
import argparse
import json
import posixpath
import re
import subprocess
import sys

NAME = "mc-ui-test"
CHECKS = ("scope", "new", "imports", "asserts", "inert")
FAIL_EXIT = 4
ERROR_EXIT = 1
UI = "os/mission-control"
UNIT = UI + "/tests/unit/"
SRC = UI + "/src/"
PATH_RX = re.compile(r"^" + re.escape(UNIT) + r"[A-Za-z0-9][A-Za-z0-9._-]{0,80}$")
SUFFIX = ".test.ts"
NODE_ALLOWED = ("node:test", "node:assert/strict", "node:assert")
SRC_EXTS = (".ts", ".tsx")
PROBLEMS_CAP = 20
TEXT_CAP = 160

# Every module specifier of a file, wherever its statement breaks across lines: `... from 'x'`, `import 'x'`.
# _S: what JavaScript allows between two tokens, comments included (`from /* */ 'x'` is an import). _STR: a quoted
# string with the other kind of quote and escapes inside it; a specifier written with either is on no allowed list.
_S = r"(?:[\s\ufeff]|/\*(?:[^*]|\*(?!/))*\*/|//[^\n\r\u2028\u2029]*[\n\r\u2028\u2029])*"
_STR = r"""(['"])(?P<spec>(?:(?!\1)[^\\\n]|\\[\s\S])*)\1"""
FROM_RX = re.compile(r"\bfrom" + _S + _STR)
BARE_IMPORT_RX = re.compile(r"\bimport" + _S + _STR)
DYNAMIC_RX = re.compile(r"\bimport" + _S + r"\(")
REQUIRE_RX = re.compile(r"\brequire" + _S + r"\(")
TEST_RX = re.compile(r"\b(?:test|it)\s*\(")
ASSERT_RX = re.compile(r"\bassert\s*[.(]")
# `only: new Set(...)` is a field of the tested code: as an option of a test it would leave nothing out, because
# `only` counts for nothing without --test-only. `skip` and `todo` have no such case: any value that is true skips.
NOT_RUN_RX = re.compile(r"\.\s*(?:skip|only|todo)\b|\b(?:skip|todo)\s*:|\bonly\s*:(?!\s*new\b)")
INERT = (
    (re.compile(r"\bprocess\b"), "`process`"),
    (re.compile(r"\bglobalThis\b|\bglobal\s*[.\[]"), "the global object"),
    (re.compile(r"\bfetch" + _S + r"\("), "`fetch`"),
    (re.compile(r"\beval" + _S + r"\("), "`eval`"),
    (re.compile(r"\bFunction" + _S + r"\("), "`Function`"),
    (re.compile(r"\.\s*constructor\b|\[\s*['\"]constructor['\"]\s*\]"), "`.constructor`"),
    (re.compile(r"\bimport" + _S + r"\." + _S + r"meta\b"), "`import.meta`"),
    (re.compile(r"\bWebSocket\b|\bXMLHttpRequest\b"), "a network client"),
)


# ---------------------------------------------------------------- pure
def plain(text, cap: int = TEXT_CAP) -> str:
    """Text safe to print in a log or a trace: printable ASCII, cut."""
    out = "".join(ch if 32 <= ord(ch) < 127 else "?" for ch in str(text))
    return out if len(out) <= cap else out[:cap - 1] + "~"


def line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def spec_problem(path: str, spec: str, head_tree) -> str:
    """Why this specifier may not be imported by a unit test at `path` ("" = it may)."""
    if spec in NODE_ALLOWED:
        return ""
    if not spec.startswith("."):
        return "not `node:test`, `node:assert/strict` or a module of the UI source"
    target = posixpath.normpath(posixpath.join(posixpath.dirname(path), spec))
    if not target.startswith(SRC):
        return f"outside the UI source ({SRC})"
    if not target.endswith(SRC_EXTS):
        return "the import must name the file with its extension (.ts or .tsx)"
    if target not in head_tree:
        return "no such file in the UI source"
    return ""


def judge(changes: list, texts: dict, head_tree) -> dict:
    """Pure. The verdict of every check.

    changes: [{path, new, mode}] for every path the patch touches; texts: {path: the file's text at HEAD} for each
    that exists there; head_tree: the paths of HEAD's tree."""
    probs = {c: [] for c in CHECKS}
    judged = {c: 0 for c in CHECKS}
    judged["scope"] = len(changes)
    if len(changes) != 1:
        probs["scope"].append(f"{len(changes)} files changed: the type adds exactly one test file")
    for c in changes:
        p = c["path"]
        if not (PATH_RX.match(p) and p.endswith(SUFFIX)):
            probs["scope"].append(f"{plain(p)}: not a `{UNIT}<name>{SUFFIX}` file directly in that directory")
        judged["new"] += 1
        if not c.get("new"):
            probs["new"].append(f"{plain(p)}: exists at the base (an existing file is changed, removed or renamed)")
        elif c.get("mode") != "100644":
            probs["new"].append(f"{plain(p)}: not a plain file (mode {plain(c.get('mode'), 10)})")
    for p in sorted(texts):
        if not (PATH_RX.match(p) and p.endswith(SUFFIX)):
            continue    # already fails `scope`; the other checks read the new test only
        text = texts[p]
        specs = [(m.start(), m.group("spec")) for rx in (FROM_RX, BARE_IMPORT_RX) for m in rx.finditer(text)]
        tested = 0
        for pos, spec in sorted(set(specs)):
            judged["imports"] += 1
            why = spec_problem(p, spec, head_tree)
            if why:
                probs["imports"].append(f"{plain(p)}:{line_of(text, pos)}: import '{plain(spec, 80)}': {why}")
            elif spec.startswith("."):
                tested += 1
        for rx, what in ((DYNAMIC_RX, "a dynamic `import()`"), (REQUIRE_RX, "`require()`")):
            for m in rx.finditer(text):
                judged["imports"] += 1
                probs["imports"].append(f"{plain(p)}:{line_of(text, m.start())}: {what}")
        if not tested:
            probs["imports"].append(f"{plain(p)}: imports no module of the UI source ({SRC}): it tests nothing of the UI")
        judged["asserts"] += 1
        if not TEST_RX.search(text):
            probs["asserts"].append(f"{plain(p)}: declares no test (`test(...)`)")
        if not ASSERT_RX.search(text):
            probs["asserts"].append(f"{plain(p)}: makes no assertion (`assert...`)")
        for m in NOT_RUN_RX.finditer(text):
            probs["asserts"].append(f"{plain(p)}:{line_of(text, m.start())}: a skipped, todo or only test")
        judged["inert"] += 1
        for rx, what in INERT:
            for m in rx.finditer(text):
                probs["inert"].append(f"{plain(p)}:{line_of(text, m.start())}: uses {what} (a unit test reaches "
                                      "nothing outside itself)")
    checks = {c: {"verdict": "fail" if probs[c] else "pass", "judged": judged[c],
                  "problems": probs[c][:PROBLEMS_CAP], "more": max(0, len(probs[c]) - PROBLEMS_CAP)} for c in CHECKS}
    return {"fixture": NAME, "verdict": "fail" if any(probs.values()) else "pass", "checks": checks}


# ---------------------------------------------------------------- git
def git(root: str, *args) -> str:
    p = subprocess.run(["git", "-c", "core.quotePath=false", "-c", "core.attributesFile=/dev/null", *args], cwd=root,
                       capture_output=True, text=True, errors="replace")
    if p.returncode != 0:
        raise RuntimeError(f"git {args[0]} failed: {plain(p.stderr.strip(), 300)}")
    return p.stdout


def commit(root: str, ref: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9._/^~-]{1,100}", ref) or ref.startswith("-"):
        raise RuntimeError(f"not a commit: {plain(ref)}")
    return git(root, "rev-parse", "--verify", "--quiet", ref + "^{commit}").strip()


def collect(root: str, base: str, head: str) -> tuple:
    """(changes, {path: text at HEAD}, HEAD's tree), read with git only."""
    b, h = commit(root, base), commit(root, head)
    fields = git(root, "diff", "--no-renames", "--no-ext-diff", "--raw", "-z", b, h).split("\0")
    changes = []
    for meta, path in zip(fields[0::2], fields[1::2]):
        modes = meta.lstrip(":").split(" ")[:2]
        changes.append({"path": path, "new": modes[0] == "000000", "mode": modes[1] if len(modes) > 1 else ""})
    head_tree = {p for p in git(root, "ls-tree", "-r", "-z", "--name-only", h).split("\0") if p}
    texts = {c["path"]: git(root, "cat-file", "blob", f"{h}:{c['path']}") for c in changes if c["path"] in head_tree}
    return changes, texts, head_tree


def render(res: dict, base: str, head: str) -> str:
    out = [f"{NAME} evaluation fixture: {plain(base, 40)}..{plain(head, 40)}"]
    for name, c in res["checks"].items():
        out.append(f"  {c['verdict'].upper()} {name} ({c['judged']} judged)")
        out += [f"    {p}" for p in c["problems"]]
        if c["more"]:
            out.append(f"    ... and {c['more']} more")
    out.append(f"verdict: {res['verdict'].upper()}")
    return "\n".join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--base", required=True)
    ap.add_argument("--head", required=True)
    ap.add_argument("--root", required=True, help="the repository (only git reads it)")
    ap.add_argument("--type-file", help="accepted for the common command line; the scope is this file's own")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    try:
        res = judge(*collect(a.root, a.base, a.head))
    except (OSError, ValueError, KeyError, TypeError, RuntimeError) as e:
        if a.json:
            print(json.dumps({"fixture": NAME, "verdict": "error", "error": plain(e, 300), "checks": {}}))
        else:
            print(f"ERROR: {NAME} evaluation fixture: {plain(e, 300)}")
        return ERROR_EXIT
    print(json.dumps(res, sort_keys=True) if a.json else render(res, a.base, a.head))
    return FAIL_EXIT if res["verdict"] == "fail" else 0


if __name__ == "__main__":
    sys.exit(main())
