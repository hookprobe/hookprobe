#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Factory lessons (ADR 0084 D6): validate the lesson files and select the ones a run starts from.

    lessons.py check                         every file under docs/factory/lessons/ is well-formed
    lessons.py match [--all-states] PATH...  lessons whose `paths` globs match any PATH (active only by default)

Deterministic on purpose: no model, no index, no network. The files are the source of truth.
"""
import argparse
import fnmatch
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LESSONS = os.path.join(ROOT, "docs", "factory", "lessons")
STATES = ("candidate", "active", "superseded", "rejected")
REQUIRED = ("id", "title", "status", "date", "paths", "evidence")
LISTS = ("paths", "evidence")
OPTIONAL = ("gate", "signature", "enforced_by", "supersedes")
NAME = re.compile(r"^(\d{4})-[a-z0-9]+(?:-[a-z0-9]+)*\.md$")


def parse(text: str):
    """(front matter dict, body). Front matter: `key: value` lines, or `key:` followed by `  - item` lines."""
    lines = text.split("\n")
    if not lines or lines[0].strip() != "---":
        raise ValueError("no front matter (first line must be ---)")
    try:
        end = lines.index("---", 1)
    except ValueError:
        raise ValueError("front matter is not closed with ---") from None
    fm, key = {}, None
    for ln in lines[1:end]:
        if not ln.strip():
            continue
        item = re.match(r"^\s+-\s+(.*\S)\s*$", ln)
        if item:
            if key is None or not isinstance(fm.get(key), list):
                raise ValueError(f"list item with no list key: {ln!r}")
            fm[key].append(item.group(1))
            continue
        kv = re.match(r"^([a-z_]+):\s*(.*?)\s*$", ln)
        if not kv:
            raise ValueError(f"not `key: value`: {ln!r}")
        key = kv.group(1)
        if key in fm:
            raise ValueError(f"duplicate key {key}")
        fm[key] = [] if (kv.group(2) == "" and key in LISTS) else kv.group(2)
    return fm, "\n".join(lines[end + 1:])


def problems(name: str, text: str) -> list:
    """Every reason this lesson file is not valid (empty list = valid)."""
    m = NAME.match(name)
    if not m:
        return [f"{name}: file name must be NNNN-lower-case-slug.md"]
    try:
        fm, body = parse(text)
    except ValueError as e:
        return [f"{name}: {e}"]
    out = []
    for k in REQUIRED:
        if not fm.get(k):
            out.append(f"{name}: missing or empty `{k}`")
    for k in fm:
        if k not in REQUIRED + OPTIONAL:
            out.append(f"{name}: unknown key `{k}`")
    for k in LISTS:
        if k in fm and not isinstance(fm[k], list):
            out.append(f"{name}: `{k}` must be a list")
    if fm.get("id") and fm["id"] != m.group(1):
        out.append(f"{name}: id {fm['id']} does not match the file name")
    if fm.get("status") and fm["status"] not in STATES:
        out.append(f"{name}: status must be one of {', '.join(STATES)}")
    if fm.get("date") and not re.match(r"^\d{4}-\d{2}-\d{2}$", str(fm["date"])):
        out.append(f"{name}: date must be YYYY-MM-DD")
    if not body.strip():
        out.append(f"{name}: empty body")
    return out


def load(directory: str = LESSONS) -> list:
    """[(name, front matter, body)] for every lesson file, in id order. Invalid files raise in `check`, not here."""
    out = []
    for name in sorted(os.listdir(directory)) if os.path.isdir(directory) else []:
        if not name.endswith(".md"):
            continue
        with open(os.path.join(directory, name), encoding="utf-8") as f:
            text = f.read()
        if problems(name, text):
            continue
        fm, body = parse(text)
        out.append((name, fm, body))
    return out


def glob_match(path: str, pattern: str) -> bool:
    """`dir/**` covers everything under dir; otherwise fnmatch on the repo-relative path."""
    path = path.lstrip("./")
    if pattern.endswith("/**"):
        return path.startswith(pattern[:-2])
    return fnmatch.fnmatchcase(path, pattern)


def match(lessons: list, paths: list, all_states: bool = False) -> list:
    return [(n, fm, b) for n, fm, b in lessons
            if (all_states or fm["status"] == "active")
            and fm["status"] not in ("superseded", "rejected")
            and any(glob_match(p, g) for p in paths for g in fm["paths"])]


def check(directory: str = LESSONS) -> list:
    out, seen = [], {}
    for name in sorted(os.listdir(directory)) if os.path.isdir(directory) else []:
        if not name.endswith(".md"):
            continue
        with open(os.path.join(directory, name), encoding="utf-8") as f:
            out += problems(name, f.read())
        if NAME.match(name):
            num = name[:4]
            if num in seen:
                out.append(f"{name}: id {num} is also used by {seen[num]}")
            seen[num] = name
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check")
    mp = sub.add_parser("match")
    mp.add_argument("--all-states", action="store_true", help="include candidate lessons (never superseded/rejected)")
    mp.add_argument("paths", nargs="+")
    a = ap.parse_args(argv)
    if a.cmd == "check":
        bad = check()
        for b in bad:
            print(f"FAIL: {b}")
        print(f"lessons: {len(load())} valid, {len(bad)} problem(s)")
        return 1 if bad else 0
    for name, fm, body in match(load(), a.paths, a.all_states):
        print(f"## Lesson {fm['id']} ({fm['status']}): {fm['title']}\n{body.strip()}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
