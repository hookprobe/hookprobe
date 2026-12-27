#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Evaluation fixture of the `cleanup` task type (ADR 0084 D3 type 4, D7, D8). Trusted code; no model in here.

    cleanup.py --base SHA --head SHA --root DIR [--type-file F] [--json]

A cleanup patch fixes ONE dead reference that tools/factory/find.py found. It is judged by:

    links, paths, scope, brand   the docs-fix fixture's four checks (tools/factory/eval/docs_fix.py, imported and run, not
                          copied): over the lines the patch adds, no dead link, no dead backticked path, only `.md`
                          files inside the type's scope
    fewer                 over the documents the patch changes, find.py's dead-reference findings at HEAD are strictly
                          fewer than at BASE, and no finding id at HEAD is new (absent at BASE). A patch that swaps one
                          dead path for another, or that changes the document without removing a finding, fails

Existence is decided from `git ls-tree` of each commit and the texts from its blobs (find.py), never from the file
system. Nothing the patch contains is executed.

Exit 0: every check passed. Exit 4: a check failed (the patch is wrong). Exit 1: the fixture could not reach a
verdict (a tool error). factory.yml judge runs this file from the copy taken BEFORE the patch was applied, with
docs_fix.py beside it and find.py and run.py one directory up, copied from the same checkout.
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
# docs_fix.py sits beside this file; find.py and run.py one directory up (the checkout and judge's trusted copy)
for _p in (os.path.dirname(HERE), HERE):
    if _p not in sys.path:
        sys.path.insert(0, _p)
import docs_fix  # noqa: E402
import find  # noqa: E402

NAME = "cleanup"
# Written out, because `run.py types check` reads it without running this file; the docs-fix checks come first and
# are docs_fix's own (checked below, at import).
CHECKS = ("links", "paths", "scope", "brand", "fewer")
if CHECKS[:-1] != docs_fix.CHECKS:
    raise ImportError("cleanup.CHECKS must start with docs_fix.CHECKS")
FAIL_EXIT = docs_fix.FAIL_EXIT
ERROR_EXIT = docs_fix.ERROR_EXIT
DEFAULT_SCOPE = {"allow": ["docs/**"], "deny": ["docs/adr/**", "docs/factory/**", "docs/research/**"]}


def fewer(changed: list, before: list, after: list) -> dict:
    """Pure. The `fewer` check from find.py's findings at BASE and at HEAD, both over the changed documents."""
    docs = set(changed)
    b = [f for f in before if f["file"] in docs]
    h = [f for f in after if f["file"] in docs]
    probs = []
    if len(h) >= len(b):
        probs.append(f"dead references in the changed documents: {len(b)} before, {len(h)} after (a cleanup patch "
                     "must remove at least one and add none)")
    known = {f["id"] for f in b}
    for f in h:
        if f["id"] not in known:
            probs.append(f"{docs_fix.plain(f['file'])}:{f['line']}: the patch adds the dead {f['kind']} "
                         f"`{docs_fix.plain(f['token'])}` (a new finding, id {f['id'][:12]})")
    return {"verdict": "fail" if probs else "pass", "judged": len(b), "problems": probs[:docs_fix.PROBLEMS_CAP],
            "more": max(0, len(probs) - docs_fix.PROBLEMS_CAP)}


def judge(changed: list, docs: dict, tree_files, before: list, after: list, scope: dict = None, brand=None) -> dict:
    """Pure. docs_fix's verdicts, renamed to this fixture, plus `fewer`."""
    res = docs_fix.judge(changed, docs, tree_files, scope or DEFAULT_SCOPE, brand)
    res["fixture"] = NAME
    res["checks"]["fewer"] = fewer(changed, before, after)
    res["verdict"] = "fail" if any(c["verdict"] == "fail" for c in res["checks"].values()) else "pass"
    return res


def collect(root: str, base: str, head: str) -> tuple:
    """docs_fix.collect, and find.py's findings at BASE and at HEAD over the changed documents."""
    changed, docs, files = docs_fix.collect(root, base, head)
    only = set(changed)
    _, before, _ = find.dead_refs(root, base, only)
    _, after, _ = find.dead_refs(root, head, only)
    return changed, docs, files, before, after


def render(res: dict, base: str, head: str) -> str:
    return docs_fix.render(res, base, head).replace(f"{docs_fix.NAME} evaluation fixture", f"{NAME} evaluation fixture", 1)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--base", required=True)
    ap.add_argument("--head", required=True)
    ap.add_argument("--root", required=True, help="the repository (only git reads it)")
    ap.add_argument("--type-file", help="the type's allow/deny for the scope check (default: the cleanup scope)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    try:
        scope = None
        if a.type_file:
            with open(a.type_file, encoding="utf-8") as f:
                t = json.load(f)
            scope = {"allow": list(t["allow"]), "deny": list(t["deny"])}
        changed, docs, files, before, after = collect(a.root, a.base, a.head)
        res = judge(changed, docs, files, before, after, scope, docs_fix.collect_brand(a.root, a.base, docs))
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, docs_fix.re.error) as e:
        if a.json:
            print(json.dumps({"fixture": NAME, "verdict": "error", "error": docs_fix.plain(e, 300), "checks": {}}))
        else:
            print(f"ERROR: {NAME} evaluation fixture: {docs_fix.plain(e, 300)}")
        return ERROR_EXIT
    print(json.dumps(res, sort_keys=True) if a.json else render(res, a.base, a.head))
    return FAIL_EXIT if res["verdict"] == "fail" else 0


if __name__ == "__main__":
    sys.exit(main())
