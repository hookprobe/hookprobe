#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Mutation check of the `mc-ui-test` task type (ADR 0084 Amendment A2): can the new unit test fail? No model here.

    mc_ui_mutation.py --root DIR --base SHA --head SHA [--github-output F]   (factory.yml regate)
    mc_ui_mutation.py --root DIR --test os/mission-control/tests/unit/x.test.ts [--show]   (by hand)

A test can pass and assert nothing that matters (`typeof f === 'function'`). So: make single-change copies of the
UI source modules the test imports, run the test file against each as the unit suite runs a file, and require
that some of them fail it.

THIS RUNS THE TEST, which an agent wrote: only in factory.yml regate (no secret, no write token) or by hand on a
file you trust. The judge job never calls it.

How a mutant is chosen:
  * Node strips the types first (`stripTypeScriptTypes`), so no mutant sits in a type; a token scan keeps them out
    of comments, template text and import specifiers.
  * Node's V8 coverage of the run on the unchanged source says which code the test executed. Mutants come from
    executed code INSIDE functions that were called, so the parts of a module the test does not touch cost it
    nothing. Only if that gives fewer than MIN_SITES sites are module-level ones added, and only those in the
    declarations of the names the test imports (a test of one constant table is not judged on the others).
  * A fixed seed picks at most MUTANTS of them. A copy that does not load on its own (a syntax error, a throw at
    import) is discarded: a test that asserts nothing would "catch" it.
The rule (calibrated on os/mission-control/tests/unit/, docs/factory/README.md): PASS when the test passes on the
unchanged source and fails on at least NEED_PERCENT of the loadable mutants, and on at least NEED_CAUGHT of them
(all of them, if there are fewer). A share, not all: some mutants are equivalent to the original (`<` for `<=`
where the two are never equal), and no test can fail on those. No site at all = not shown = refused.

Exit 0 pass, 4 the test is too weak, 1 no verdict (no node, a harness error): every non-zero exit fails the step.
The output is counts and module names only. Which mutants survived is printed with --show and by hand only: it
must not reach a later author run.
"""
import argparse
import json
import os
import random
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

UI = "os/mission-control"
UNIT = UI + "/tests/unit/"
SRC = UI + "/src/"
TEST_RX = re.compile(r"^" + re.escape(UNIT) + r"[A-Za-z0-9][A-Za-z0-9._-]{0,80}\.test\.ts$")
SEED = 84
MUTANTS = 20           # loadable mutants run, at most
MIN_SITES = 4          # fewer executed sites inside functions than this: module-level sites are added
MIN_RUN = 4            # fewer mutants run than this because the time ran out: no verdict
NEED_PERCENT = 30
NEED_CAUGHT = 2
BUDGET_S = 60.0        # for the mutants; one run is cut at RUN_MIN_S..RUN_MAX_S (a mutant that hangs is caught)
RUN_MIN_S, RUN_MAX_S = 10.0, 30.0
WEAK_EXIT, ERROR_EXIT = 4, 1

# (the names a statement imports, or None; the relative specifier)
IMPORT_RX = re.compile(r"""\bimport\s*(?:([^'";()]*?)\s*\bfrom\s*)?(['"])(\.[^'"\\\n]+)\2""")
PUNCT = (">>>=", "===", "!==", ">>>", "**=", "<<=", ">>=", "&&=", "||=", "??=", "...", "=>", "==", "!=", "<=",
         ">=", "&&", "||", "??", "?.", "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "**", "<<", ">>")
SWAP = {"===": "!==", "!==": "===", "==": "!=", "!=": "==", "<": "<=", "<=": "<", ">": ">=", ">=": ">",
        "&&": "||", "||": "&&", "+=": "-=", "-=": "+="}
BINARY = {"+": "-", "-": "+", "*": "/", "/": "*"}
# Words after which `/` starts a regular expression and `+`/`-` is a sign, not an operator between two values.
KEYWORDS = {"return", "typeof", "case", "of", "in", "new", "delete", "void", "throw", "else", "do", "yield", "await",
            "instanceof"}
# A string is changed only where it is a value the code yields, compares or lists, never a specifier or a key.
BEFORE_STRING = {"return", "===", "!==", "==", "!=", "?", ":", "=", "[", ",", "(", "=>", "||", "??", "+"}
TOKEN_RX = re.compile(
    r"(?P<skip>\s+|//[^\n]*|/\*.*?\*/)|(?P<str>'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\")|"
    r"(?P<num>(?:0[xXbBoO][0-9a-fA-F_]+|(?:\d[\d_]*(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?)n?)|"
    r"(?P<name>[^\W\d][\w$]*|\$[\w$]*|#[\w$]+)|(?P<punct>" + "|".join(map(re.escape, PUNCT)) + r"|.)", re.S)
REGEX_RX = re.compile(r"/(?:[^/\\\[\n]|\\.|\[(?:[^\]\\\n]|\\.)*\])+/[a-z]*")
TEMPLATE_RX = re.compile(r"(?:[^`\\$]|\\.|\$(?!\{))*(`|\$\{)", re.S)

STRIP_JS = """import { stripTypeScriptTypes } from 'node:module';
import { readFileSync, writeFileSync } from 'node:fs';
for (const p of process.argv.slice(2)) writeFileSync(p, stripTypeScriptTypes(readFileSync(p, 'utf8')));
"""
LOAD_JS = """import { pathToFileURL } from 'node:url';
await import(pathToFileURL(process.argv[2]).href);
process.exit(0);
"""


class Harness(RuntimeError):
    """No verdict: the fault is not the test's."""


# ---------------------------------------------------------------- pure
def tokens(js: str) -> list:
    """(kind, text, start) of plain JavaScript; comments and white space left out, template text not a token."""
    out, i, braces = [], 0, []   # braces: True = this `{` is a template's `${`

    def template(at):
        m = TEMPLATE_RX.match(js, at)
        if not m:
            raise Harness("a template literal the scan cannot follow")
        if m.group(1) == "${":
            braces.append(True)
            out.append(("punct", "${", m.end() - 2))
        else:
            out.append(("tmpl", "`", m.end() - 1))
        return m.end()

    while i < len(js):
        if js[i] == "`":
            i = template(i + 1)
            continue
        if js[i] == "/" and js[i + 1:i + 2] not in ("/", "*"):
            prev = out[-1] if out else None
            if prev is None or (prev[0] == "punct" and prev[1] not in (")", "]", "}")) or prev[1] in KEYWORDS:
                m = REGEX_RX.match(js, i)
                if m:
                    out.append(("regex", m.group(), i))
                    i = m.end()
                    continue
        m = TOKEN_RX.match(js, i)
        kind, text = m.lastgroup, m.group()
        i = m.end()
        if kind == "skip":
            continue
        if text == "{":
            braces.append(False)
        elif text == "}" and braces and braces.pop():
            i = template(i)
            continue
        out.append((kind, text, m.start()))
    return out


def sites(js: str) -> list:
    """Every single change that could be made: (offset, length, replacement, operator name)."""
    toks = tokens(js)
    out = []
    for n, (kind, text, at) in enumerate(toks):
        prev = toks[n - 1] if n else ("punct", "", 0)
        nxt = toks[n + 1] if n + 1 < len(toks) else ("punct", "", 0)
        value_before = prev[0] in ("num", "str", "tmpl", "regex") or prev[1] in (")", "]") \
            or (prev[0] == "name" and prev[1] not in KEYWORDS)
        new = None
        if kind == "punct":
            if text in SWAP:
                new, op = SWAP[text], "operator"
            elif text in BINARY and value_before:
                new, op = BINARY[text], "operator"
            elif text == "!":
                new, op = "", "negation removed"
        elif kind == "name" and prev[1] not in (".", "?.") and nxt[1] != ":":
            if text in ("true", "false"):
                new, op = "false" if text == "true" else "true", "boolean"
            elif text == "if" and nxt[1] == "(":
                depth = 0
                for later in toks[n + 1:]:
                    depth += {"(": 1, "${": 0, ")": -1}.get(later[1], 0) if later[0] == "punct" else 0
                    if depth == 0:
                        cond = js[nxt[2] + 1:later[2]]
                        out.append((nxt[2] + 1, len(cond), f"!({cond})", "condition negated"))
                        break
        elif kind == "num" and not text.endswith("n"):
            try:
                v = int(text, 0) if not re.search(r"^\d.*[.eE]|^\.", text) else float(text)
            except ValueError:
                continue
            new, op = repr(v + 1), "number"
        elif kind == "str" and prev[1] in BEFORE_STRING and not (nxt[1] == ":" and prev[1] in ("{", ",")):
            new, op = "'~'" if len(text) == 2 else "''", "string"
        if new is not None:
            out.append((at, len(text), new, op))
    return out


def declared_spans(js: str, names) -> list:
    """(start, end) of the top-level `const|let|var NAME ...;` statements for the imported names (None: all)."""
    toks, out, depth, start = tokens(js), [], 0, None
    for n, (kind, text, at) in enumerate(toks):
        if kind == "punct" and text in ("(", "[", "{", "${"):
            depth += 1
        elif kind == "punct" and text in (")", "]", "}"):
            depth -= 1
        elif depth == 0 and text in ("const", "let", "var") and n + 1 < len(toks):
            start = at if names is None or toks[n + 1][1] in names else None
        elif depth == 0 and text == ";" and start is not None:
            out.append((start, at))
            start = None
    return out


def imported(clause) -> set:
    """The exported names an import clause takes; None = the whole module (`* as m`)."""
    if clause is None:
        return set()
    if "*" in clause:
        return None
    return {w.split()[0] for w in clause.strip("{} \n").split(",") if w.split() and w.split()[0] != "type"}


def executed(js: str, functions: list) -> tuple:
    """From V8's coverage of one script: (is this offset executed, is it inside a function that was called).
    Offsets of V8 count UTF-16 units; the sites count characters."""
    units, n = [], 0
    for ch in js:
        units.append(n)
        n += 2 if ord(ch) > 0xFFFF else 1
    ranges = [(r["startOffset"], r["endOffset"], r["count"]) for f in functions for r in f["ranges"]]
    funcs = [f["ranges"][0] for f in functions]
    funcs = [(r["startOffset"], r["endOffset"]) for r in funcs if not (r["startOffset"] == 0 and r["endOffset"] >= n)]

    def ran(at: int) -> bool:
        u = units[at]
        inner = min((r for r in ranges if r[0] <= u < r[1]), key=lambda r: r[1] - r[0], default=None)
        return inner is not None and inner[2] > 0

    def in_function(at: int) -> bool:
        return any(a <= units[at] < b for a, b in funcs)

    return ran, in_function


def choose(per_module: dict, seed: int = SEED) -> list:
    """Pure. The order in which mutants are tried. per_module: {path: [(in_function, site)]} of executed sites."""
    inside = [(p, s) for p in sorted(per_module) for f, s in per_module[p] if f]
    outside = [(p, s) for p in sorted(per_module) for f, s in per_module[p] if not f]
    rng = random.Random(seed)
    rng.shuffle(inside)
    rng.shuffle(outside)
    return inside + outside if len(inside) < MIN_SITES else inside


def rule(caught: int, total: int) -> bool:
    """Pure. Enough of the `total` loadable mutants failed the test."""
    return total > 0 and caught >= min(NEED_CAUGHT, total) and caught * 100 >= NEED_PERCENT * total


# ---------------------------------------------------------------- running
def run(argv: list, cwd: str, env: dict, timeout: float):
    """The exit code, or None on a timeout. The whole process group is ended either way; output is dropped."""
    p = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)
    try:
        return p.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        return None
    finally:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        p.wait()


def scratch_copy(root: str, to: str) -> str:
    """The repository as links, but Mission Control's source and tests as copies that may be rewritten.
    Returns the copy's Mission Control directory."""
    def links(src, dst, but):
        os.makedirs(dst, exist_ok=True)
        for name in os.listdir(src):
            if name not in but:
                os.symlink(os.path.join(src, name), os.path.join(dst, name))

    links(root, to, (".git", "os"))
    links(os.path.join(root, "os"), os.path.join(to, "os"), ("mission-control",))
    ui, out = os.path.join(root, UI), os.path.join(to, UI)
    links(ui, out, ("src", "tests", "dist"))
    for d in ("src", "tests"):
        shutil.copytree(os.path.join(ui, d), os.path.join(out, d))
    return out


def check(root: str, test: str, show: bool = False) -> dict:
    """{result: pass|weak|error, note: counts and names, survivors: [..] only with show}."""
    node = shutil.which("node")
    if not node:
        raise Harness("node is not installed")
    root = os.path.realpath(root)
    if not TEST_RX.match(test) or not os.path.isfile(os.path.join(root, test)):
        raise Harness("not a unit test file of Mission Control")
    with tempfile.TemporaryDirectory(prefix="mc-mutation-") as tmp:
        tmp = os.path.realpath(tmp)
        ui = scratch_copy(root, os.path.join(tmp, "repo"))
        rel = test[len(UI) + 1:]
        with open(os.path.join(ui, rel), encoding="utf-8") as f:
            found = IMPORT_RX.findall(f.read())
        names = {}   # module -> the names the test imports from it
        for clause, _, spec in found:
            m = os.path.normpath(os.path.join(ui, os.path.dirname(rel), spec))
            took, had = imported(clause or None), names.get(m, set())
            names[m] = None if took is None or had is None else had | took
        mods = sorted(m for m in names if m.startswith(os.path.join(ui, "src") + os.sep) and m.endswith(".ts")
                      and os.path.isfile(m) and not os.path.islink(m))
        if not mods:
            raise Harness("the test imports no .ts module of the UI source")
        env = {"PATH": os.environ.get("PATH", ""), "HOME": tmp, "TMPDIR": tmp, "LANG": "C.UTF-8"}
        argv = [node, "--test", rel]

        start = time.monotonic()
        if run(argv, ui, env, RUN_MAX_S * 2) != 0:
            raise Harness("the test does not pass on the unchanged source")
        limit = min(RUN_MAX_S, max(RUN_MIN_S, 5 * (time.monotonic() - start)))
        for name, body in (("strip.mjs", STRIP_JS), ("load.mjs", LOAD_JS)):
            with open(os.path.join(tmp, name), "w", encoding="utf-8") as f:
                f.write(body)
        if run([node, os.path.join(tmp, "strip.mjs"), *mods], ui, env, RUN_MAX_S) != 0:
            raise Harness("Node could not strip the types of a module")
        cov = os.path.join(tmp, "coverage")
        if run(argv, ui, dict(env, NODE_V8_COVERAGE=cov), RUN_MAX_S * 2) != 0:
            raise Harness("the test does not pass on the type-stripped source")
        scripts = {}
        for name in sorted(os.listdir(cov) if os.path.isdir(cov) else []):
            with open(os.path.join(cov, name), encoding="utf-8") as f:
                for s in json.load(f).get("result", []):
                    # the test's own process is the one that called the most
                    had = scripts.get(s["url"])
                    calls = sum(r["count"] for fn in s["functions"] for r in fn["ranges"])
                    if had is None or calls > had[0]:
                        scripts[s["url"]] = (calls, s["functions"])

        source, per_module = {}, {}
        for m in mods:
            with open(m, encoding="utf-8", newline="") as f:
                source[m] = f.read()
            found = [v for u, v in scripts.items() if u.startswith("file://") and u.endswith(m[len(tmp):])]
            if not found:
                raise Harness("no coverage was recorded for a module the test imports")
            ran, in_function = executed(source[m], found[0][1])
            spans = declared_spans(source[m], names[m])
            per_module[m] = [(in_function(s[0]), s) for s in sites(source[m])
                             if ran(s[0]) and (in_function(s[0]) or any(a <= s[0] < b for a, b in spans))]

        total = caught = discarded = 0
        survivors, short, deadline = [], False, time.monotonic() + BUDGET_S
        for m, (at, length, new, op) in choose(per_module):
            if total == MUTANTS:
                break
            if time.monotonic() > deadline:
                short = True
                break
            text = source[m]
            with open(m, "w", encoding="utf-8", newline="") as f:
                f.write(text[:at] + new + text[at + length:])
            if run([node, os.path.join(tmp, "load.mjs"), m], ui, env, limit) != 0:
                discarded += 1
            else:
                total += 1
                if run(argv, ui, env, limit) != 0:
                    caught += 1
                elif show:
                    line = text.count("\n", 0, at) + 1
                    survivors.append(f"{os.path.relpath(m, ui)}:{line}: {op} -> {new[:40]!r}")
            with open(m, "w", encoding="utf-8", newline="") as f:
                f.write(text)
        if short and total < MIN_RUN:
            raise Harness("the time ran out before enough mutants had run")
    names = ", ".join(re.sub(r"[^A-Za-z0-9._-]", "?", os.path.basename(m))[:40] for m in mods[:4])
    note = f"the new test failed on {caught} of {total} single-change copies of {names}; {discarded} did not load"
    if not total:
        note = f"no executed code of {names} could be changed: nothing shows that the test can fail"
    return {"result": "pass" if rule(caught, total) else "weak", "note": note, "caught": caught, "total": total,
            "survivors": survivors}


def added_test(root: str, base: str, head: str) -> str:
    """The one new unit test of base..head."""
    for ref in (base, head):
        if not re.fullmatch(r"[A-Za-z0-9._/^~]{1,100}", ref) or ref.startswith("-"):
            raise Harness("not a commit")
    p = subprocess.run(["git", "-c", "core.quotePath=false", "diff", "--no-renames", "--no-ext-diff", "--name-only",
                        "--diff-filter=A", "-z", base, head, "--"], cwd=root, capture_output=True, text=True)
    names = [n for n in p.stdout.split("\0") if n]
    if p.returncode != 0 or len(names) != 1:
        raise Harness("the change does not add exactly one file")
    return names[0]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root", required=True, help="the checkout, with the change applied")
    ap.add_argument("--test", help="the test file, relative to --root (else: the one file base..head adds)")
    ap.add_argument("--base")
    ap.add_argument("--head", default="HEAD")
    ap.add_argument("--github-output", help="append result= and note= for factory.yml")
    ap.add_argument("--show", action="store_true", help="by hand only: list the mutants the test did not fail on")
    a = ap.parse_args(argv)
    try:
        res = check(a.root, a.test or added_test(a.root, a.base or "", a.head), a.show)
    except Harness as e:
        res = {"result": "error", "note": str(e)}
    except Exception as e:  # noqa: BLE001  (a fault of the harness is a failed check, never a pass)
        res = {"result": "error", "note": f"harness error: {type(e).__name__}"}
    note = "".join(ch if 32 <= ord(ch) < 127 else "?" for ch in res["note"])[:300]
    print(f"mc-ui-test mutation check: {res['result'].upper()}: {note}")
    for line in res.get("survivors", []):
        print(f"  survived {line}")
    if a.github_output:
        with open(a.github_output, "a", encoding="utf-8") as f:
            f.write(f"result={res['result']}\nnote={note}\n")
    return {"pass": 0, "weak": WEAK_EXIT}.get(res["result"], ERROR_EXIT)


if __name__ == "__main__":
    sys.exit(main())
