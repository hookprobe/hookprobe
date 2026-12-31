#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Evaluation fixture of the `rf-test` task type (ADR 0084 Amendment A6, D7). Trusted code; no model in here.

    rf_test.py --base SHA --head SHA --root DIR [--type-file F] [--json]

An rf-test patch ADDS one test file to one part of the radio code and changes nothing else. Those tests are how gate g1
judges the code, so the patch is judged by what would let it weaken or abuse that gate:

    scope     exactly one changed path, `os/rf/<part>/tests/<name>.rs`, of a part that exists; never rf-fuzz
    new       the file does not exist at BASE and is a plain file (mode 100644) at HEAD
    imports   it uses the part itself and `core`, nothing else: no `std` path, no other crate, no other file
    asserts   it has a `#[test]` and an assertion, and no attribute but `#[test]` and `#[derive(..)]`
    inert     no `unsafe`, no assembler, no foreign function, no macro that reads files or the environment

The text is searched as it is, comments too: a word in a comment can fail a good file, and nothing can hide in one. Rust
allows a comment between any two tokens, so the patterns do too (_S); a comment within a comment is refused.
Whether the assertions matter is judged by rf_test_faults.py, the reviewer and the person who merges.

Existence and content are read with git from the two commits. Nothing the patch contains is executed. Exit 0: every check
passed. 4: a check failed. 1: no verdict. factory.yml judge runs the copy taken BEFORE the patch was applied, with
docs_fix.py, whose helpers it uses, beside it.
"""
import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import docs_fix  # noqa: E402
from docs_fix import plain  # noqa: E402

NAME = "rf-test"
CHECKS = ("scope", "new", "imports", "asserts", "inert")
FAIL_EXIT, ERROR_EXIT = docs_fix.FAIL_EXIT, docs_fix.ERROR_EXIT
PATH_RX = re.compile(r"^os/rf/(?P<part>[a-z][a-z0-9-]{0,40})/tests/[A-Za-z0-9][A-Za-z0-9_-]{0,80}\.rs$")
NOT_A_PART = {"rf-fuzz"}
_S = r"(?:\s|//[^\n]*(?:\n|\Z)|/\*(?:[^*]|\*(?!/))*\*/)*"           # what may stand between two tokens
USE_RX = re.compile(r"\buse\b" + _S + r"(?:::" + _S + r")?(?:r#)?(\{|[A-Za-z_]\w*)")
TEST_RX = re.compile(r"#\[test\]")
ASSERT_RX = re.compile(r"\bassert(?:_eq|_ne)?!\s*[(\[{]")
ATTRIBUTE_RX = re.compile(r"#" + _S + r"(?P<inner>!?)" + _S + r"\[" + _S + r"(?P<name>[^\s\](=]*)")
INERT = (
    (re.compile(r"\bstd\b" + _S + r"(?:::|as\b)"), "imports", "a `std` path"),
    (re.compile(r"\bextern\b"), "imports", "`extern`"),
    (re.compile(r"\bmod\b" + _S + r"(?:r#)?\w+" + _S + r";"), "imports", "another file as a module"),
    (re.compile(r"\bunsafe\b"), "inert", "`unsafe`"),
    (re.compile(r"\b(?:global_|naked_)?asm\b"), "inert", "assembler"),
    # the bare word: `use core::include_str as f` needs no `!`, and a macro of the test can put `std` and `::` together
    (re.compile(r"\b(?:include|include_str|include_bytes|env|option_env)\b"), "inert", "a macro that reads a file or the environment"),
    (re.compile(r"\bmacro_rules\b"), "inert", "a macro of its own"),
    (re.compile(r"/\*(?:[^*/]|\*(?!/)|/(?!\*))*/\*"), "inert", "a comment within a comment"),
)


def judge(changes, texts, head_tree):
    """Pure. changes: [{path, new, mode}] of every path the patch touches; texts: {path: text at HEAD}; head_tree: HEAD's paths."""
    probs = {c: [] for c in CHECKS}
    if len(changes) != 1:
        probs["scope"].append(f"{len(changes)} files changed: the type adds exactly one test file")
    for c in changes:
        p, m = c["path"], PATH_RX.match(c["path"])
        if not m:
            probs["scope"].append(f"{plain(p)}: not an `os/rf/<part>/tests/<name>.rs` file directly in that directory")
        elif m["part"] in NOT_A_PART or f"os/rf/{m['part']}/src/lib.rs" not in head_tree:
            probs["scope"].append(f"{plain(p)}: {m['part']} is not a part whose tests may be added to")
        if not c.get("new"):
            probs["new"].append(f"{plain(p)}: exists at the base (an existing file is changed, removed or renamed)")
        elif c.get("mode") != "100644":
            probs["new"].append(f"{plain(p)}: not a plain file (mode {plain(c.get('mode'), 10)})")
    for p, text in sorted(texts.items()):
        m = PATH_RX.match(p)
        if not m:
            continue                       # fails `scope` already
        own = m["part"].replace("-", "_")

        def at(pos):
            return f"{plain(p)}:{text.count(chr(10), 0, pos) + 1}"
        for u in USE_RX.finditer(text):
            if u[1] not in (own, "core", "super", "self", "crate"):
                probs["imports"].append(f"{at(u.start())}: uses {plain(u[1], 60)}, not the part itself or `core`")
        if not re.search(rf"\b{own}\b", text):
            probs["imports"].append(f"{plain(p)}: does not use {own}: it tests nothing of the part")
        for rx, check, what in INERT:
            probs[check] += [f"{at(x.start())}: {what}" for x in rx.finditer(text)]
        if not TEST_RX.search(text):
            probs["asserts"].append(f"{plain(p)}: has no `#[test]`")
        if not ASSERT_RX.search(text):
            probs["asserts"].append(f"{plain(p)}: makes no assertion")
        for x in ATTRIBUTE_RX.finditer(text):
            if x["inner"] or x["name"] not in ("test", "derive"):
                probs["asserts"].append(f"{at(x.start())}: the attribute {plain(x['name'], 40)}: only `#[test]` and `#[derive(..)]`")
    cap = docs_fix.PROBLEMS_CAP
    checks = {c: {"verdict": "fail" if v else "pass", "judged": len(changes) if c in ("scope", "new") else len(texts),
                  "problems": v[:cap], "more": max(0, len(v) - cap)} for c, v in probs.items()}
    return {"fixture": NAME, "verdict": "fail" if any(probs.values()) else "pass", "checks": checks}


def collect(root, base, head):
    b, h = docs_fix.commit(root, base), docs_fix.commit(root, head)
    fields = docs_fix.git(root, "diff", "--no-renames", "--no-ext-diff", "--raw", "-z", b, h).split("\0")
    changes = [{"path": p, "new": m.lstrip(":").split(" ")[0] == "000000", "mode": m.split(" ")[1]} for m, p in zip(fields[0::2], fields[1::2])]
    tree = {p for p in docs_fix.git(root, "ls-tree", "-r", "-z", "--name-only", h).split("\0") if p}
    return changes, {c["path"]: docs_fix.git(root, "cat-file", "blob", f"{h}:{c['path']}") for c in changes if c["path"] in tree}, tree


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    for name in ("--base", "--head", "--root"):
        ap.add_argument(name, required=True)
    ap.add_argument("--type-file", help="accepted for the common command line; the scope is this file's own")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    try:
        res = judge(*collect(a.root, a.base, a.head))
    except (OSError, ValueError, KeyError, TypeError, IndexError, RuntimeError) as e:
        print(json.dumps({"fixture": NAME, "verdict": "error", "error": plain(e, 300), "checks": {}}) if a.json else f"ERROR: {NAME}: {plain(e, 300)}")
        return ERROR_EXIT
    if a.json:
        print(json.dumps(res, sort_keys=True))
    else:
        for name, c in res["checks"].items():
            print("\n    ".join([f"{c['verdict'].upper()} {name}", *c["problems"]]))
    return FAIL_EXIT if res["verdict"] == "fail" else 0


if __name__ == "__main__":
    sys.exit(main())
