#!/usr/bin/env python3
"""Which parts of g1 and g3 a pull request needs (ADR 0063, 2026-12-28).

Every pull request ran every test: 15 minutes of Conductor tests and a QEMU boot for a change to one document. This
prints the areas a change can affect; tools/ci/gates.sh skips the steps of the others. It only ever applies to a pull
request: a push to main, the nightly and a local `gates.sh g1` run everything, so a wrong answer here is found on main.

  kernel     the heqk crates, onboarding, os/build: clippy ratchet and host tests (g1)
  conductor  os/conductor (g1)
  rf         os/rf (g1)
  factory    the checkpoint test against a real heqk-sign (g1)
  ui         Mission Control and its end-to-end test on the kernel (g3)

How a changed file is placed, in this order; what fits no rule needs EVERY area:
  1. inside a Cargo crate: the areas of every crate that reaches it through `path =` dependencies;
  2. a known place (RULES);
  3. in both cases also every area whose sources name the file: tests read documents and research data by path.

    pr_scope.py --base origin/main [--head HEAD]     -> "conductor rf"   ("none" when nothing is needed)
"""
import argparse
import fnmatch
import os
import subprocess
import sys
import tomllib

AREAS = ("kernel", "conductor", "rf", "factory", "ui")
ALL = frozenset(AREAS)
# A crate's area by where it lives. g3 boots the kernel, so whatever reaches the kernel needs `ui` too.
CRATE_AREAS = (("os/conductor/", {"conductor"}), ("os/rf/", {"rf"}), ("os/kernel/", {"kernel", "ui"}),
               ("os/build/", {"kernel", "factory"}), ("onboarding/", {"kernel"}), ("tools/build/", {"kernel", "ui"}),
               ("os/neuro/", set()), ("tools/fuzz/", set()), ("tools/neuro-research/", {"conductor"}))
# First match wins. An empty set: gate g0 (which always runs in full) is the only one that reads the file.
RULES = (("docs/research/neuro/data/*", {"conductor"}), ("docs/*", set()), ("legacy/*", set()),
         ("brand/*", {"ui"}), ("DESIGN.md", {"ui"}), ("tokens.json", {"ui"}), ("os/mission-control/*", {"ui"}),
         ("tools/brand/*", set()), ("tools/factory/*", {"factory"}), ("tools/neuro-research/*", {"conductor"}),
         # no step of g1 or g3 runs these; build-heqk.yml runs the fuzzers and the detection benchmark
         ("tools/fuzz/*", set()), ("tools/detbench/*", set()), ("tools/intel-data/*", set()), ("tools/shield-lists/*", set()),
         ("tools/flash/*", {"kernel"}), ("os/kernel/*.md", set()), ("os/kernel/*.html", set()),
         ("os/conductor/*.md", set()), ("os/rf/*.md", set()), ("os/neuro/*.md", set()),
         ("README.md", set()), ("CLAUDE.md", set()), ("CONTRIBUTING.md", set()), ("LICENSING.md", set()))
# Where a source that names a changed file counts, and for which areas.
READERS = (("os/conductor", {"conductor"}), ("os/rf", {"rf"}), ("os/kernel", {"kernel", "ui"}), ("onboarding", {"kernel"}),
           ("os/build", {"kernel"}), ("tools/build", {"kernel", "ui"}), ("os/mission-control", {"ui"}))


def git(root, *args) -> str:
    r = subprocess.run(["git", "-C", root, *args], capture_output=True, text=True, errors="replace")
    if r.returncode not in (0, 1) or (r.returncode == 1 and args[0] != "grep"):
        raise RuntimeError(f"git {args[0]}: {r.stderr.strip()[:200]}")
    return r.stdout


def _paths(node):
    """Every `path = "..."` of the dependency tables, wherever they sit (target tables, workspace, patch)."""
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "path" and isinstance(v, str):
                yield v
            else:
                yield from _paths(v)


def crates(root: str) -> dict:
    """{crate dir: set of crate dirs it depends on by path}"""
    out = {}
    for f in git(root, "ls-files", "-z", "*Cargo.toml").split("\0"):
        if not f or f.startswith("legacy/"):
            continue
        d = os.path.dirname(f)
        with open(os.path.join(root, f), "rb") as fh:
            doc = tomllib.load(fh)
        deps = {k: v for k, v in doc.items() if k not in ("lib", "bin", "test", "example", "bench", "package")}
        out[d] = {os.path.normpath(os.path.join(d, p)) for p in _paths(deps)}
    return out


def crate_areas(d: str, graph: dict) -> set:
    """The areas of the crate `d` and of every crate that reaches it."""
    seen, todo = {d}, [d]
    while todo:
        cur = todo.pop()
        for c, deps in graph.items():
            if cur in deps and c not in seen:
                seen.add(c)
                todo.append(c)
    got = set()
    for c in seen:
        got |= next((a for p, a in CRATE_AREAS if (c + "/").startswith(p)), ALL)
    return got


def place(path: str, graph: dict) -> set:
    """Rules 1 and 2 for one file. The document rules come first: a README inside a crate is not its code."""
    for pat, areas in RULES:
        if fnmatch.fnmatchcase(path, pat):
            return set(areas)
    d = os.path.dirname(path)
    while d:
        if d in graph:
            if path[len(d) + 1:].split("/")[0] in ("tests", "benches", "examples"):
                return set(next((a for p, a in CRATE_AREAS if (d + "/").startswith(p)), ALL))   # nobody links these
            # A workspace's manifest, lock and toolchain belong to every member.
            own = os.path.dirname(path) == d and os.path.basename(path) in ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml")
            members = [c for c in graph if c.startswith(d + "/")] if own else []
            return set().union(*(crate_areas(c, graph) for c in [d, *members]))
        d = os.path.dirname(d)
    return set(ALL)


def readers(root: str, paths: list) -> set:
    """Rule 3: the areas whose sources name one of the files. A document counts by its name alone (tests join it to a
    folder), anything else with its folder, and the names every crate has with one folder more."""
    def name(p):
        parts = p.split("/")
        if parts[-1] in ("mod.rs", "lib.rs", "main.rs", "tests.rs", "Cargo.toml", "Cargo.lock"):
            return "/".join(parts[-3:])
        return parts[-1] if parts[0] == "docs" and parts[-1] != "README.md" else "/".join(parts[-2:])
    names = sorted({name(p) for p in paths})
    got = set()
    for i in range(0, len(names), 200):
        args = [x for n in names[i:i + 200] for x in ("-e", n)]
        for f in git(root, "grep", "-lF", *args, "--", *(r for r, _ in READERS)).splitlines():
            if f not in paths and not f.endswith(".md"):
                got |= next(a for r, a in READERS if f.startswith(r + "/"))
    return got


def scope(root: str, paths: list) -> set:
    if not paths:
        return set(ALL)     # an empty list is a question this cannot answer, not a change that needs nothing
    graph = crates(root)
    got = set().union(*(place(p, graph) for p in paths))
    return got if got == ALL else got | readers(root, paths)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", required=True)
    ap.add_argument("--head", default="HEAD")
    ap.add_argument("--root", default=".")
    a = ap.parse_args(argv)
    try:
        # --no-renames: a moved file is a change at both of its places
        names = git(a.root, "diff", "--name-only", "--no-renames", "-z", f"{a.base}...{a.head}")
        got = scope(a.root, [p for p in names.split("\0") if p])
    except Exception as e:  # noqa: BLE001  (an answer that cannot be worked out is "everything")
        print(f"pr_scope: {e}: every area runs", file=sys.stderr)
        got = set(ALL)
    print(" ".join(x for x in AREAS if x in got) or "none")
    return 0


if __name__ == "__main__":
    sys.exit(main())
