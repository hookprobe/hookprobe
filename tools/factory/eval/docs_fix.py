#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Evaluation fixture of the `docs-fix` task type (ADR 0084 D3, D7, P2). Trusted code; no model in here.

    docs_fix.py --base SHA --head SHA --root DIR [--type-file F] [--json]

It judges what a docs-fix patch ADDED, and nothing else, so a defect that was already in a document never fails
a run. Over the added lines of the changed `.md` files under docs/ (outside fenced code blocks):

    links   every relative markdown link (`[text](target)`, `[id]: target`) points at a file or directory that
            exists in the HEAD tree. The path part only: a URL with a scheme (http:, https:, mailto:, ...) and a
            bare `#anchor` are not judged; a target is resolved from the document's own directory, `/x` from
            the repository root, and one that climbs out of the repository is dead.
    paths   every backticked token that looks like a repository path (tools/factory/run.py path_candidates,
            imported, not copied) and starts with a top-level directory that exists in the tree (TOP_DIRS)
            exists in the HEAD tree, as a file or a directory. Exempt: a line that says the path is gone
            (EXEMPT_RX: removed, deleted, historical, no longer, not in this repository, git show), and the
            form lesson 0005 prescribes for a path relative to something else, "`P` inside `D`", where D/P
            must exist instead.
    scope   the patch changes only `.md` files inside the type's path scope (`--type-file`; default docs/**).
            Belt and braces with `run.py scope`.

Existence is decided from `git ls-tree` of HEAD, never from the file system, so a symlink or a file outside the
repository cannot answer for a path. Nothing the patch contains is executed.

Exit 0: every check passed. Exit 4: a check failed (the patch is wrong). Exit 1: the fixture could not reach a
verdict (a tool error). factory.yml regate runs this file from the copy taken BEFORE the patch was applied.
"""
import argparse
import json
import os
import posixpath
import re
import subprocess
import sys
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))   # run.py sits beside this directory, in the checkout and the trusted copy
import run  # noqa: E402

NAME = "docs-fix"
CHECKS = ("links", "paths", "scope")
FAIL_EXIT = 4
ERROR_EXIT = 1
TOP_DIRS = ("docs", "os", "tools", "appliance", "onboarding", "hardware", "legacy", ".github")
# Words that say, on the same line, that a path is not expected to exist. Kept small on purpose.
EXEMPT_RX = re.compile(r"(?i)\b(?:remov(?:e|ed|es|al)|delet(?:e|ed|es|ion)|historical|no longer|"
                       r"not in this repository|git show)\b")
CODE_SPAN_RX = re.compile(r"(?<!`)(`+)(?!`)(.+?)(?<!`)\1(?!`)")
INSIDE_RX = re.compile(r"(?<!`)`([^`\n]+)`\s+inside\s+`([^`\n]+)`")
INLINE_LINK_RX = re.compile(r"\]\(\s*(<[^>\n]*>|[^)\s]+)")
REF_DEF_RX = re.compile(r"^\s{0,3}\[[^\]\n]+\]:\s*(<[^>\n]*>|\S+)")
SCHEME_RX = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
FENCE_RX = re.compile(r"^\s{0,3}(`{3,}|~{3,})")
HUNK_RX = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
DEFAULT_SCOPE = {"allow": ["docs/**"], "deny": []}
PROBLEMS_CAP = 20
TEXT_CAP = 160


# ---------------------------------------------------------------- pure
def plain(text, cap: int = TEXT_CAP) -> str:
    """Text safe to print in a log or a trace: printable ASCII, cut."""
    out = "".join(ch if 32 <= ord(ch) < 127 else "?" for ch in str(text))
    return out if len(out) <= cap else out[:cap - 1] + "~"


def fenced_lines(text: str) -> set:
    """1-based numbers of the lines inside a fenced code block, the fence lines included."""
    out, fence = set(), None
    for n, line in enumerate(text.splitlines(), 1):
        m = FENCE_RX.match(line)
        if fence is None:
            if m:
                fence = m.group(1)
                out.add(n)
        else:
            out.add(n)
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence) and not line.strip()[len(m.group(1)):].strip():
                fence = None
    return out


def added_lines(diff: str) -> list:
    """[(line number in the new file, text)] of the `+` lines of a one-file unified diff."""
    out, n, in_hunk = [], 0, False
    for line in diff.splitlines():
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


def code_spans(line: str) -> list:
    return [m.group(2).strip() for m in CODE_SPAN_RX.finditer(line)]


def without_code(line: str) -> str:
    return CODE_SPAN_RX.sub(" ", line)


def link_targets(line: str) -> list:
    """The raw targets of the markdown links on one line, code spans removed first."""
    text = without_code(line)
    out = [m.group(1) for m in INLINE_LINK_RX.finditer(text)]
    m = REF_DEF_RX.match(text)
    if m:
        out.append(m.group(1))
    return out


def resolve_link(doc: str, target: str):
    """The repository path a link target names, "" when it climbs out of the repository, None when it is not
    judged (a URL with a scheme, an anchor, an empty target)."""
    t = target.strip()
    if t.startswith("<") and t.endswith(">"):
        t = t[1:-1].strip()
    if not t or t.startswith("#") or SCHEME_RX.match(t) or t.startswith("//"):
        return None
    t = urllib.parse.unquote(re.split(r"[#?]", t, 1)[0])
    if not t:
        return None
    joined = t.lstrip("/") if t.startswith("/") else posixpath.join(posixpath.dirname(doc), t)
    norm = posixpath.normpath(joined) if joined else "."
    if norm == ".." or norm.startswith("../"):
        return ""
    return norm


def tree_index(files) -> tuple:
    """(files, directories) of a tree listing."""
    fs = set(files)
    ds = {"."}
    for f in fs:
        parts = f.split("/")
        for i in range(1, len(parts)):
            ds.add("/".join(parts[:i]))
    return fs, ds


def exists(path: str, tree: tuple) -> bool:
    p = path.rstrip("/") or "."
    return p in tree[0] or p in tree[1]


def path_tokens(span: str, tree: tuple) -> list:
    """The repository-path candidates in one code span that this fixture judges: path_candidates' rules, a `/`
    in the token, and a first directory that is one of TOP_DIRS and exists in the tree."""
    out = []
    for c in run.path_candidates("", span):
        if "/" not in c:            # a bare word is prose, not a path
            continue
        first = c.split("/", 1)[0]
        if first in TOP_DIRS and first in tree[1]:
            out.append(c)
    return out


def judge(changed: list, docs: dict, tree_files, scope: dict = None) -> dict:
    """Pure. The verdict of every check.

    changed:  every path the patch touches (both sides of a rename);
    docs:     {path: (head text of the document, [(line number, added text)])} for each changed .md under docs/;
    tree_files: the HEAD tree's files; scope: {allow, deny} of the type."""
    scope = scope or DEFAULT_SCOPE
    tree = tree_index(tree_files)
    probs = {c: [] for c in CHECKS}
    judged = {c: 0 for c in CHECKS}
    for path in changed:
        judged["scope"] += 1
        if not path.endswith(".md"):
            probs["scope"].append(f"{plain(path)}: not a .md file (a docs-fix patch changes documents only)")
        elif not run.in_scope(path, scope):
            probs["scope"].append(f"{plain(path)}: outside the type's path scope")
    for doc in sorted(docs):
        text, added = docs[doc]
        fenced = fenced_lines(text)
        for n, line in added:
            if n in fenced:
                continue
            where = f"{plain(doc)}:{n}"
            for target in link_targets(line):
                res = resolve_link(doc, target)
                if res is None:
                    continue
                judged["links"] += 1
                if res == "":
                    probs["links"].append(f"{where}: link ({plain(target)}) climbs out of the repository")
                elif not exists(res, tree):
                    probs["links"].append(f"{where}: link ({plain(target)}) -> {plain(res)} does not exist")
            if EXEMPT_RX.search(line):
                continue
            inside = {m.group(1).strip(): m.group(2).strip().strip("/") for m in INSIDE_RX.finditer(line)}
            for span in code_spans(line):
                for c in path_tokens(span, tree):
                    judged["paths"] += 1
                    base = inside.get(span)
                    if exists(c, tree) or (base and exists(posixpath.join(base, c), tree)):
                        continue
                    probs["paths"].append(f"{where}: `{plain(c)}` does not exist in the tree (a path is written "
                                          "from the repository root, lesson 0005)")
    checks = {c: {"verdict": "fail" if probs[c] else "pass", "judged": judged[c],
                  "problems": probs[c][:PROBLEMS_CAP], "more": max(0, len(probs[c]) - PROBLEMS_CAP)} for c in CHECKS}
    return {"fixture": NAME, "verdict": "fail" if any(probs.values()) else "pass", "checks": checks}


# ---------------------------------------------------------------- git
def git(root: str, *args) -> str:
    p = subprocess.run(["git", "-c", "core.quotePath=false", *args], cwd=root, capture_output=True, text=True,
                       errors="replace")
    if p.returncode != 0:
        raise RuntimeError(f"git {args[0]} failed: {plain(p.stderr.strip(), 300)}")
    return p.stdout


def commit(root: str, ref: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9._/^~-]{1,100}", ref) or ref.startswith("-"):
        raise RuntimeError(f"not a commit: {plain(ref)}")
    return git(root, "rev-parse", "--verify", "--quiet", ref + "^{commit}").strip()


def collect(root: str, base: str, head: str) -> tuple:
    """(changed paths, {doc: (head text, added lines)}, HEAD tree files), read with git only."""
    b, h = commit(root, base), commit(root, head)
    raw = git(root, "diff", "--no-renames", "--name-only", "-z", b, h)
    changed = [p for p in raw.split("\0") if p]
    files = [p for p in git(root, "ls-tree", "-r", "-z", "--name-only", h).split("\0") if p]
    have = set(files)
    docs = {}
    for path in changed:
        if not (path.startswith("docs/") and path.endswith(".md")) or path not in have:
            continue
        diff = git(root, "diff", "--no-renames", "--no-color", "--no-ext-diff", "-U0", b, h, "--", path)
        text = git(root, "cat-file", "blob", f"{h}:{path}")
        docs[path] = (text, added_lines(diff))
    return changed, docs, files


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
    ap.add_argument("--type-file", help="the type's allow/deny for the scope check (default docs/**)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    try:
        scope = None
        if a.type_file:
            with open(a.type_file, encoding="utf-8") as f:
                t = json.load(f)
            scope = {"allow": list(t["allow"]), "deny": list(t["deny"])}
        changed, docs, files = collect(a.root, a.base, a.head)
        res = judge(changed, docs, files, scope)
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
