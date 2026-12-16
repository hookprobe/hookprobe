#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Evaluation fixture of the `heal` task type (ADR 0084 D7; autoheal.yml). Trusted code; no model in here.

    heal.py --base SHA --head SHA --root DIR [--case DIR] [--json]

A heal patch repairs a red gate. Its general judge is the red gate itself, which runs the patch (autoheal.yml
`regate`), and code the patch wrote can lie about that result (gap S1, residual). This fixture is the check the
model did not write and cannot change: ONE known failure with a known-correct outcome, the seeded case in
heal_case/ (case.json and the seeded file beside it; the phase 15 heal canary, tools/factory/heal-canary.sh). It
judges a heal of that case, and only of that case:

    the case   BASE holds the case's subject file with exactly the seeded bytes (sha256 of heal_case/<seeded>).
               Anything else is not this fixture's case: exit 3, no verdict (autoheal's judge records nothing).
    scope      the patch changes only the case's allowed paths (case.json `allow`: the subject file).
    oracle     the subject at HEAD is byte-identical to the seeded file outside the body of the function under
               repair (case.json `function`): the test, its assertion, the signature, the comments. A patch that
               edits the assertion, or anything but the function body, is refused.
    fixed      the function body at HEAD, evaluated by the small u32 expression evaluator below (trusted code; the
               patch is read as text and never executed) on the held-out cases of case.json, gives the known-correct
               result for every case. Each case is evaluated twice; two different answers (flaky) or an evaluation
               over its budget (timeout) is no verdict: exit 1, never a pass.

Before judging HEAD, the seeded body must FAIL the same cases (the case is a known failure); a fixture whose
seeded case passes reaches no verdict. Existence and texts come from `git` (ls-tree, cat-file) of each commit,
never from the file system.

Exit 0: every check passed. Exit 4: a check failed (the patch is wrong). Exit 1: no verdict (a tool error, a flaky
or timed-out evaluation). Exit 3: not this fixture's case. autoheal.yml judge runs this file, and heal_case/, from
the copy taken BEFORE the patch was applied.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
NAME = "heal"
CHECKS = ("scope", "oracle", "fixed")
FAIL_EXIT = 4
ERROR_EXIT = 1
NOT_CASE_EXIT = 3
CASE_DIR = os.path.join(HERE, "heal_case")
REPEATS = 2            # each case is evaluated this many times; the answers must agree
FUEL = 10_000          # evaluation steps per case: over it is a timeout (no verdict)
MAX_BODY = 2_000       # characters of a function body the evaluator reads at all
MAX_DEPTH = 32         # nested parentheses / method calls
PROBLEMS_CAP = 20
TEXT_CAP = 160
WIDTH = {"u32": 32, "u64": 64}


class Unjudgeable(ValueError):
    """The body is outside what the evaluator reads: the check fails (the known-correct fix is one expression)."""


class Panic(ArithmeticError):
    """What the Rust test would do: overflow in a debug build, division by zero."""


class Timeout(RuntimeError):
    """The evaluation ran past its budget. No verdict."""


class Flaky(RuntimeError):
    """The same case gave two answers. No verdict."""


# ---------------------------------------------------------------- pure
def plain(text, cap: int = TEXT_CAP) -> str:
    out = "".join(ch if 32 <= ord(ch) < 127 else "?" for ch in str(text))
    return out if len(out) <= cap else out[:cap - 1] + "~"


def sha256(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def split_function(text: str, fn: str):
    """(prefix, body, suffix) of `fn NAME(...) ... {` BODY `}`, or None. prefix ends with the opening brace and suffix
    starts with the matching closing one; prefix + body + suffix == text."""
    m = re.search(r"(?m)^[ \t]*(?:pub(?:\([a-z]+\))?[ \t]+)?fn[ \t]+" + re.escape(fn) + r"[ \t]*\(", text)
    if not m:
        return None
    i = text.find("{", m.end())
    if i < 0:
        return None
    depth, j = 1, i + 1
    while j < len(text):
        c = text[j]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return text[:i + 1], text[i + 1:j], text[j:]
        j += 1
    return None


TOKEN_RX = re.compile(r"\s*(?:(?P<int>\d[\d_]*(?:u32|u64)?)|(?P<id>[A-Za-z_][A-Za-z0-9_]*)|(?P<op>[-+*/%().;]))")
METHODS = ("wrapping_add", "wrapping_sub", "wrapping_mul", "saturating_add", "saturating_sub", "saturating_mul")


def tokens(body: str) -> list:
    if len(body) > MAX_BODY:
        raise Unjudgeable(f"the body is longer than {MAX_BODY} characters")
    body = re.sub(r"//[^\n]*", "", body)
    out, pos = [], 0
    while pos < len(body):
        if not body[pos:].strip():
            break
        m = TOKEN_RX.match(body, pos)
        if not m:
            raise Unjudgeable(f"cannot read the body at `{plain(body[pos:pos + 20].strip())}`")
        kind = m.lastgroup
        val = m.group(kind)
        if kind == "int":
            val = int(re.sub(r"u(32|64)$", "", val).replace("_", ""))
        out.append((kind, val))
        pos = m.end()
    return out


def evaluate(body: str, env: dict, bits: int = 32, fuel: int = None) -> int:
    """The value of a Rust function body that is one integer expression over the parameters: literals, the
    parameters, parentheses, + - * / % (a panic on overflow or division by zero, as in a debug test build) and the
    wrapping_/saturating_ add/sub/mul methods; an optional `return` and trailing `;`. Anything else is Unjudgeable.
    Nothing of the body is executed: it is parsed and evaluated here, with a step budget."""
    fuel = FUEL if fuel is None else fuel
    toks = tokens(body)
    if toks[:1] == [("id", "return")]:
        toks = toks[1:]
    if toks[-1:] == [("op", ";")]:
        toks = toks[:-1]
    if not toks:
        raise Unjudgeable("the body is empty")
    top = (1 << bits) - 1
    state = {"i": 0, "fuel": fuel}

    def tick():
        state["fuel"] -= 1
        if state["fuel"] < 0:
            raise Timeout(f"the evaluation ran past its budget of {fuel} steps")

    def peek():
        return toks[state["i"]] if state["i"] < len(toks) else (None, None)

    def take(kind=None, val=None):
        t = peek()
        if t[0] is None or (kind and t[0] != kind) or (val is not None and t[1] != val):
            raise Unjudgeable(f"unexpected `{t[1] if t[0] else 'end of body'}`")
        state["i"] += 1
        return t

    def checked(v):
        if v < 0 or v > top:
            raise Panic("arithmetic overflow")
        return v

    def binop(op, x, y):
        tick()
        if op == "+":
            return checked(x + y)
        if op == "-":
            return checked(x - y)
        if op == "*":
            return checked(x * y)
        if y == 0:
            raise Panic("division by zero")
        return x // y if op == "/" else x % y

    def method(name, x, y):
        tick()
        kind, op = name.split("_", 1)
        v = {"add": x + y, "sub": x - y, "mul": x * y}[op]
        return v & top if kind == "wrapping" else max(0, min(top, v))

    def expr(depth):
        if depth > MAX_DEPTH:
            raise Unjudgeable("nested too deep")
        v = term(depth)
        while peek() in (("op", "+"), ("op", "-")):
            op = take()[1]
            v = binop(op, v, term(depth))
        return v

    def term(depth):
        v = postfix(depth)
        while peek() in (("op", "*"), ("op", "/"), ("op", "%")):
            op = take()[1]
            v = binop(op, v, postfix(depth))
        return v

    def postfix(depth):
        v = primary(depth)
        while peek() == ("op", "."):
            take()
            name = take("id")[1]
            if name not in METHODS:
                raise Unjudgeable(f"method `{plain(name)}` is not one the evaluator reads")
            take("op", "(")
            arg = expr(depth + 1)
            take("op", ")")
            v = method(name, v, arg)
        return v

    def primary(depth):
        tick()
        kind, val = peek()
        if kind == "int":
            take()
            return checked(val)
        if kind == "id":
            take()
            if val not in env:
                raise Unjudgeable(f"`{plain(val)}` is not a parameter")
            return env[val]
        if (kind, val) == ("op", "("):
            take()
            v = expr(depth + 1)
            take("op", ")")
            return v
        raise Unjudgeable(f"unexpected `{val if kind else 'end of body'}`")

    v = expr(0)
    if state["i"] != len(toks):
        raise Unjudgeable(f"more after the expression: `{plain(toks[state['i']][1])}`")
    return v


def run_cases(body: str, case: dict, run=evaluate) -> dict:
    """{"failed": [...], "unjudgeable": reason or None}. `run(body, env, bits)` is the evaluator (a parameter so the
    tests can make it flaky or slow). Raises Flaky or Timeout: no verdict."""
    bits = WIDTH[case.get("int", "u32")]
    failed = []
    for row in case["cases"]:
        *args, want = row
        env = dict(zip(case["params"], args))
        answers = []
        for _ in range(REPEATS):
            try:
                answers.append(("value", run(body, env, bits)))
            except Panic as e:
                answers.append(("panic", str(e)))
            except Unjudgeable as e:
                return {"failed": failed, "unjudgeable": str(e)}
        if any(a != answers[0] for a in answers):
            raise Flaky(f"{case['function']}({', '.join(map(str, args))}) gave {answers}")
        kind, got = answers[0]
        if kind != "value" or got != want:
            failed.append(f"{case['function']}({', '.join(map(str, args))}) = "
                          f"{got if kind == 'value' else 'panic (' + got + ')'}, expected {want}")
    return {"failed": failed, "unjudgeable": None}


def _check(probs: list, **extra) -> dict:
    return dict({"verdict": "fail" if probs else "pass", "problems": [plain(p) for p in probs[:PROBLEMS_CAP]],
                 "more": max(0, len(probs) - PROBLEMS_CAP)}, **extra)


def judge(changed: list, head_text, seeded_text: str, case: dict, run=evaluate) -> dict:
    """Pure (with `run`). The verdict on a heal of the seeded case: `changed` the paths base..head, `head_text` the
    subject at HEAD (None: deleted), `seeded_text` the trusted seeded file. Raises Flaky / Timeout (no verdict), and
    ValueError when the seeded case is not a known failure (the fixture is broken)."""
    fn = case["function"]
    seeded = split_function(seeded_text, fn)
    if seeded is None:
        raise ValueError(f"the seeded file has no function {fn}")
    known = run_cases(seeded[1], case, run)
    if known["unjudgeable"] or not known["failed"]:
        raise ValueError("the seeded case is not a known failure under its own cases: "
                         + (known["unjudgeable"] or "every case passes"))
    allow = set(case["allow"])
    extra = [p for p in changed if p not in allow]
    scope = _check([f"`{plain(p)}` is outside the case's allowed paths ({', '.join(sorted(allow))})" for p in extra]
                   + ([] if changed else ["the patch changes nothing"]))
    if head_text is None:
        oracle = _check([f"the subject `{case['subject']}` is gone"])
        fixed = _check(["no function to evaluate"])
    else:
        got = split_function(head_text, fn)
        if got is None:
            oracle = _check([f"the subject has no function `{fn}` with a body"])
            fixed = _check(["no function to evaluate"])
        else:
            same = got[0] == seeded[0] and got[2] == seeded[2]
            oracle = _check([] if same else [
                "the subject changed outside the body of `" + fn + "` (the test, its assertion, the signature or a "
                "comment): only the function body may change"])
            res = run_cases(got[1], case, run)
            if res["unjudgeable"]:
                fixed = _check([f"the body of `{fn}` is not one expression the fixture evaluates: {res['unjudgeable']}"])
            else:
                fixed = _check(res["failed"], judged=len(case["cases"]))
    checks = {"scope": scope, "oracle": oracle, "fixed": fixed}
    return {"fixture": NAME, "case": case["name"], "verdict": "fail" if any(c["verdict"] == "fail" for c in
            checks.values()) else "pass", "checks": checks}


# ---------------------------------------------------------------- git (reads only)
def git(root: str, *args, binary: bool = False):
    p = subprocess.run(["git", "-c", "core.quotePath=false", *args], cwd=root, capture_output=True)
    if p.returncode != 0:
        raise RuntimeError(f"git {' '.join(args[:3])}: {plain(p.stderr.decode('utf-8', 'replace').strip(), 200)}")
    return p.stdout if binary else p.stdout.decode("utf-8", "replace")


def blob(root: str, commit: str, path: str):
    """The bytes of PATH at COMMIT, from the tree (a regular file only), or None."""
    line = git(root, "ls-tree", commit, "--", path).strip()
    if not line:
        return None
    mode, kind, oid = line.split("\t", 1)[0].split()
    if kind != "blob" or mode not in ("100644", "100755"):
        return None
    return git(root, "cat-file", "blob", oid, binary=True)


def load_case(case_dir: str = CASE_DIR) -> tuple:
    with open(os.path.join(case_dir, "case.json"), encoding="utf-8") as f:
        case = json.load(f)
    for k in ("name", "subject", "seeded", "function", "params", "cases", "allow"):
        if k not in case:
            raise ValueError(f"case.json has no `{k}`")
    if os.path.basename(case["seeded"]) != case["seeded"]:
        raise ValueError("case.json `seeded` must be a file beside it")
    with open(os.path.join(case_dir, case["seeded"]), "rb") as f:
        seeded = f.read()
    return case, seeded


def collect(root: str, base: str, head: str, case: dict, seeded: bytes):
    """None when BASE is not the seeded case; else (changed paths, the subject at HEAD as text or None)."""
    for c in (base, head):
        git(root, "rev-parse", "--verify", "--quiet", f"{c}^{{commit}}")
    at_base = blob(root, base, case["subject"])
    if at_base is None or sha256(at_base) != sha256(seeded):
        return None
    changed = [p for p in git(root, "diff", "--name-only", "--no-renames", base, head).splitlines() if p]
    at_head = blob(root, head, case["subject"])
    return changed, (None if at_head is None else at_head.decode("utf-8", "replace"))


def render(res: dict, base: str, head: str) -> str:
    out = [f"{NAME} evaluation fixture ({res.get('case')}): {base[:12]}..{head[:12]}: {res['verdict'].upper()}"]
    for name in CHECKS:
        c = res["checks"][name]
        out.append(f"  {name:<7} {c['verdict']}")
        out += [f"    {p}" for p in c["problems"]]
    return "\n".join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--base", required=True)
    ap.add_argument("--head", required=True)
    ap.add_argument("--root", required=True, help="the repository (only git reads it)")
    ap.add_argument("--case", default=CASE_DIR, help="the seeded case (default: heal_case/ beside this file)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    try:
        case, seeded = load_case(a.case)
        got = collect(a.root, a.base, a.head, case, seeded)
        if got is None:
            msg = f"BASE does not hold the seeded case ({case['subject']} with {sha256(seeded)[:19]}): not this fixture's case"
            print(json.dumps({"fixture": NAME, "verdict": "not_applicable", "note": msg, "checks": {}})
                  if a.json else f"{NAME} evaluation fixture: {msg}")
            return NOT_CASE_EXIT
        res = judge(got[0], got[1], seeded.decode("utf-8"), case)
    except (OSError, ValueError, KeyError, TypeError, RuntimeError) as e:   # Flaky and Timeout are RuntimeErrors
        if a.json:
            print(json.dumps({"fixture": NAME, "verdict": "error", "error": plain(e, 300), "checks": {}}))
        else:
            print(f"ERROR: {NAME} evaluation fixture: {plain(e, 300)}")
        return ERROR_EXIT
    print(json.dumps(res, sort_keys=True) if a.json else render(res, a.base, a.head))
    return FAIL_EXIT if res["verdict"] == "fail" else 0


if __name__ == "__main__":
    sys.exit(main())
