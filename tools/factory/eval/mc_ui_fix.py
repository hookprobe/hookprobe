#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Evaluation fixture of the `mc-ui-fix` task type (ADR 0084 D3, D7, P2). Trusted code; no model in here.

    mc_ui_fix.py --base SHA --head SHA --root DIR [--type-file F] [--json]

It judges what an mc-ui-fix patch ADDED, and nothing else, so a pattern that was already in the UI never fails a
run. Every check reads the lines the patch adds to the changed files; each is kept narrow so that it does not fire
on the UI as it is written today (the calibration against human commits is in docs/factory/README.md).

    scope    every changed file lies in the type's path scope (`--type-file`: allow minus deny, run.in_scope;
             default os/mission-control/src/**) and is one of the source kinds the UI holds there (SOURCE_EXTS:
             .ts .tsx .astro .css). No .js/.mjs/.json: src has none, and a plain .js file would escape the
             typecheck g3 runs. Belt and braces with `run.py scope`.
    deps     every module specifier an added line imports (`import ... from 'x'`, `export ... from 'x'`, `} from
             'x'` and `import 'x'` on a line that starts the statement; `import('x')`, `require('x')` anywhere;
             CSS `@import`) is one of: relative (`./`, `../`) and
             still inside os/mission-control/src; an alias the project defines (tsconfig.json `compilerOptions.paths`
             at HEAD, e.g. `~/`); a package declared in os/mission-control/package.json at HEAD (dependencies or
             devDependencies, any subpath: `solid-js/web`); an `astro:` virtual module when astro is declared; or a
             specifier the UI already imports somewhere in src at BASE (Node/Astro/Solid built-ins already in use).
             Both settings files are outside the type's scope, so HEAD's are the default branch's. A CSS `@import`
             must be relative. No new dependency gets in through an import.
    network  no added line holds an absolute ws:// or wss:// URL, or an http(s):// URL to a host, except as the
             value of an `href` attribute of a link the operator follows (never on a line with <link, <base,
             <script, <iframe, <use or <image, which load what they name) or of a `placeholder` attribute (text in
             an empty field). Also `navigator.sendBeacon` and a `<script src=` / `<iframe src=` with an absolute or
             protocol-relative URL. Comments are judged too: src holds no URL in a comment today, and stripping
             comments with a pattern would let `'//'; fetch(...)` hide a call. The UI talks only to the device that
             serves it (ADR 0047, standalone by default).
    dom      no added `innerHTML =` / `+=` (DOM or the Solid prop), `outerHTML =`, `insertAdjacentHTML(`,
             `document.write(`, `eval(`, `new Function(`, or Astro `set:html`. Reading `el.innerHTML` is not judged.
             Comments are judged too; the patterns need an assignment or a call, so prose about them does not match.

Existence and settings are read with git (`ls-tree`, `cat-file`) from the commits, never from the file system.
Nothing the patch contains is executed. Problem text is printable ASCII and capped.

Exit 0: every check passed. Exit 4: a check failed (the patch is wrong). Exit 1: the fixture could not reach a
verdict (a tool error). factory.yml judge runs this file from the copy taken BEFORE the patch was applied.
"""
import argparse
import json
import os
import posixpath
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))   # run.py sits beside this directory, in the checkout and the trusted copy
import run  # noqa: E402

NAME = "mc-ui-fix"
CHECKS = ("scope", "deps", "network", "dom")
FAIL_EXIT = 4
ERROR_EXIT = 1
UI = "os/mission-control"
SRC = UI + "/src/"
SOURCE_EXTS = (".ts", ".tsx", ".astro", ".css")
DEFAULT_SCOPE = {"allow": [SRC + "**"], "deny": []}
PROBLEMS_CAP = 20
TEXT_CAP = 160
HUNK_RX = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")

# deps: the specifier forms. The static forms only on a line that is a statement of their own (it starts with
# `import`, `export` or the `}` that closes a multi-line import), so prose like `<p>from "the device"</p>` is not
# read as an import: `import a from 'x'`, `import {a} from 'x'`, `import type ... from`, `export ... from`,
# `} from 'x'`, and `import 'x'` (side effect). The call forms anywhere: `import('x')`, `require('x')`.
_Q = r"""(?P<q>['"`])(?P<spec>[^'"`\n]{1,300})(?P=q)"""
_S = r"(?:\s|/\*(?:[^*]|\*(?!/))*\*/)*"                 # blanks and comments: `from /* */ 'x'` is an import too
SPEC_RXS = (
    re.compile(r"^\s*(?:import|export|\})\b[^'\"`]*?\bfrom" + _S + _Q),
    re.compile(r"^\s*\}" + _S + "from" + _S + _Q),
    re.compile(r"^\s*import" + _S + _Q),                 # import 'x' (side effect)
    re.compile(r"\bimport" + _S + r"\(" + _S + _Q),      # import('x')
    re.compile(r"\brequire" + _S + r"\(" + _S + _Q),     # require('x')
)
CSS_IMPORT_RX = re.compile(r"@import\s+(?:url\(\s*)?(?P<q>['\"]?)(?P<spec>[^'\")\s;]{1,300})(?P=q)")
PKG_RX = re.compile(r"^(@[a-z0-9][\w.-]*/[a-z0-9][\w.-]*|[a-z0-9][\w.-]*)(?:/|$)", re.I)

# network
URL_RX = re.compile(r"(?i)\b(?P<scheme>https?|wss?)://(?P<host>[^\s'\"`<>)/\\]*)")
ATTR_BEFORE_RX = re.compile(r"(?i)\b(?P<attr>href|placeholder)\s*=\s*\{?\s*['\"`]$")
LOADS_RX = re.compile(r"(?i)<\s*(?:link|base|script|iframe|use|image)\b")
NETWORK_RXS = (
    (re.compile(r"\bnavigator\s*\.\s*sendBeacon\b"), "navigator.sendBeacon sends data off the device"),
    (re.compile(r"(?i)<\s*(?:script|iframe)\b[^>]*\bsrc\s*=\s*\{?\s*['\"`]?\s*(?:[a-z][a-z0-9+.-]*:)?//"),
     "a <script>/<iframe> loads from another host"),
)

# dom
DOM_RXS = (
    (re.compile(r"\binnerHTML\s*\+?=(?!=)"), "innerHTML assignment (DOM or the Solid prop)"),
    (re.compile(r"\bouterHTML\s*\+?=(?!=)"), "outerHTML assignment"),
    (re.compile(r"\binsertAdjacentHTML\s*\("), "insertAdjacentHTML"),
    (re.compile(r"\bdocument\s*\.\s*write(?:ln)?\s*\("), "document.write"),
    (re.compile(r"(?<![\w$.])eval\s*\("), "eval("),
    (re.compile(r"\b(?:window|globalThis|self)\s*\.\s*eval\s*\("), "eval("),
    (re.compile(r"\bnew\s+Function\s*\("), "new Function("),
    (re.compile(r"\bset:html\b"), "Astro set:html"),
)


# ---------------------------------------------------------------- pure
def plain(text, cap: int = TEXT_CAP) -> str:
    """Text safe to print in a log or a trace: printable ASCII, cut."""
    out = "".join(ch if 32 <= ord(ch) < 127 else "?" for ch in str(text))
    return out if len(out) <= cap else out[:cap - 1] + "~"


def added_lines(diff: str) -> list:
    """[(line number in the new file, text)] of the `+` lines of a one-file unified diff."""
    out, n, in_hunk = [], 0, False
    for line in diff.split("\n"):      # the newline only: splitlines() would lose text after a form feed (autofix_guard.py)
        line = line.removesuffix("\r")
        m = HUNK_RX.match(line)
        if m:
            n, in_hunk = int(m.group(1)), True
            continue
        if not in_hunk or line.startswith("\\"):
            continue
        if line.startswith("+"):
            out.append((n, line[1:]))
            n += 1
        elif line.startswith(" "):
            n += 1
    return out


def specifiers(path: str, line: str) -> list:
    """The module specifiers one added line imports. CSS files: their @import targets only."""
    if path.endswith(".css"):
        return [m.group("spec") for m in CSS_IMPORT_RX.finditer(line)]
    out = []
    for rx in SPEC_RXS:
        out += [m.group("spec") for m in rx.finditer(line)]
    if path.endswith(".astro"):   # a <style> block of an .astro file may @import too
        out += [m.group("spec") for m in CSS_IMPORT_RX.finditer(line)]
    return list(dict.fromkeys(out))


def package_of(spec: str):
    m = PKG_RX.match(spec)
    return m.group(1) if m else None


def spec_problem(path: str, spec: str, ctx: dict):
    """Why `spec`, imported by `path`, is not allowed (None = it is). ctx: {packages, aliases, used}."""
    if spec.startswith(("./", "../")) or spec in (".", ".."):
        target = posixpath.normpath(posixpath.join(posixpath.dirname(path), spec))
        if not (target + "/").startswith(SRC):
            return "a relative import that leaves os/mission-control/src"
        return None
    if path.endswith(".css"):
        return "a CSS @import that is not relative"
    if any(spec.startswith(a) for a in ctx["aliases"]):
        return None
    if spec in ctx["used"]:
        return None
    if spec.startswith("astro:") and "astro" in ctx["packages"]:
        return None
    pkg = package_of(spec)
    if pkg and pkg in ctx["packages"]:
        return None
    return "not relative, not a project alias, not a package in os/mission-control/package.json, and not already " \
           "imported in src (a new dependency is a person's decision)"


def url_problems(line: str) -> list:
    out = []
    for m in URL_RX.finditer(line):
        host = m.group("host")
        if m.group("scheme").lower().startswith("ws"):
            out.append(f"{m.group('scheme').lower()}:// URL")
            continue
        if not host:
            continue
        before = line[:m.start()]
        a = ATTR_BEFORE_RX.search(before)
        if a and (a.group("attr").lower() == "placeholder" or not LOADS_RX.search(line)):
            continue
        out.append(f"URL to {plain(host, 60)}")
    for rx, why in NETWORK_RXS:
        if rx.search(line):
            out.append(why)
    return out


def dom_problems(line: str) -> list:
    return list(dict.fromkeys(why for rx, why in DOM_RXS if rx.search(line)))


def judge(changed: list, files: dict, ctx: dict, scope: dict = None) -> dict:
    """Pure. The verdict of every check.

    changed: every path the patch touches; files: {path: [(line number, added text)]} for each changed file that
    exists at HEAD; ctx: {packages, aliases, used}; scope: {allow, deny} of the type."""
    scope = scope or DEFAULT_SCOPE
    probs = {c: [] for c in CHECKS}
    judged = {c: 0 for c in CHECKS}
    for path in changed:
        judged["scope"] += 1
        if not run.in_scope(path, scope):
            probs["scope"].append(f"{plain(path)}: outside the type's path scope")
        elif not path.endswith(SOURCE_EXTS):
            probs["scope"].append(f"{plain(path)}: not a UI source file ({' '.join(SOURCE_EXTS)})")
    for path in sorted(files):
        if not (path.startswith(SRC) and path.endswith(SOURCE_EXTS)):
            continue   # anything else already fails `scope`; the other checks read the UI's own source only
        for n, line in files[path]:
            where = f"{plain(path)}:{n}"
            for spec in specifiers(path, line):
                judged["deps"] += 1
                why = spec_problem(path, spec, ctx)
                if why:
                    probs["deps"].append(f"{where}: import '{plain(spec, 80)}': {why}")
            judged["network"] += 1
            probs["network"] += [f"{where}: {w} (the UI talks only to the device that serves it)" for w in url_problems(line)]
            judged["dom"] += 1
            probs["dom"] += [f"{where}: {w} (renders or runs text as code)" for w in dom_problems(line)]
    checks = {c: {"verdict": "fail" if probs[c] else "pass", "judged": judged[c],
                  "problems": probs[c][:PROBLEMS_CAP], "more": max(0, len(probs[c]) - PROBLEMS_CAP)} for c in CHECKS}
    return {"fixture": NAME, "verdict": "fail" if any(probs.values()) else "pass", "checks": checks}


def project_ctx(package_json: str, tsconfig: str, used) -> dict:
    """{packages, aliases, used} from the text of package.json and tsconfig.json (either may be "") and the
    specifiers already imported in src."""
    packages = set()
    if package_json:
        doc = json.loads(package_json)
        for k in ("dependencies", "devDependencies"):
            if isinstance(doc.get(k), dict):
                packages |= set(doc[k])
    aliases = set()
    if tsconfig:
        # tsconfig.json may hold comments and trailing commas; only the `paths` keys are needed
        m = re.search(r'"paths"\s*:\s*\{(?P<body>[^{}]*(?:\{[^{}]*\}[^{}]*)*)\}', tsconfig)
        if m:
            for key in re.findall(r'"([^"\n]+)"\s*:\s*\[', m.group("body")):
                pre = key[:-1] if key.endswith("*") else key
                if pre and not pre.startswith((".", "/")):
                    aliases.add(pre)
    return {"packages": packages, "aliases": aliases, "used": set(used)}


# ---------------------------------------------------------------- git
def git(root: str, *args, ok=(0,)) -> str:
    p = subprocess.run(["git", "-c", "core.quotePath=false", *args], cwd=root, capture_output=True)
    if p.returncode not in ok:
        raise RuntimeError(f"git {args[0]} failed: {plain(p.stderr.decode('utf-8', 'replace').strip(), 300)}")
    return p.stdout.decode("utf-8", "replace")      # bytes, so that no newline is translated


def commit(root: str, ref: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9._/^~-]{1,100}", ref) or ref.startswith("-"):
        raise RuntimeError(f"not a commit: {plain(ref)}")
    return git(root, "rev-parse", "--verify", "--quiet", ref + "^{commit}").strip()


def blob(root: str, rev: str, path: str, tree: set) -> str:
    return git(root, "cat-file", "blob", f"{rev}:{path}") if path in tree else ""


def collect(root: str, base: str, head: str) -> tuple:
    """(changed paths, {path: added lines}, ctx), read with git only."""
    b, h = commit(root, base), commit(root, head)
    changed = [p for p in git(root, "diff", "--no-renames", "--name-only", "-z", b, h).split("\0") if p]
    head_tree = {p for p in git(root, "ls-tree", "-r", "-z", "--name-only", h).split("\0") if p}
    base_src = [p for p in git(root, "ls-tree", "-r", "-z", "--name-only", b, "--", SRC).split("\0") if p]
    used = set()
    for p in base_src:
        if p.endswith(SOURCE_EXTS):
            for line in git(root, "cat-file", "blob", f"{b}:{p}").splitlines():
                used.update(s for s in specifiers(p, line) if not s.startswith("."))
    ctx = project_ctx(blob(root, h, UI + "/package.json", head_tree), blob(root, h, UI + "/tsconfig.json", head_tree),
                      used)
    files = {}
    for path in changed:
        if path not in head_tree:
            continue
        diff = git(root, "diff", "--no-renames", "--no-color", "--no-ext-diff", "-U0", b, h, "--", path)
        files[path] = added_lines(diff)
    return changed, files, ctx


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
    ap.add_argument("--type-file", help="the type's allow/deny for the scope check (default os/mission-control/src/**)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    try:
        scope = None
        if a.type_file:
            with open(a.type_file, encoding="utf-8") as f:
                t = json.load(f)
            scope = {"allow": list(t["allow"]), "deny": list(t["deny"])}
        changed, files, ctx = collect(a.root, a.base, a.head)
        res = judge(changed, files, ctx, scope)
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
