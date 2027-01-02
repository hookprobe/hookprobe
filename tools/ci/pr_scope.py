#!/usr/bin/env python3
"""Which checks a pull request needs (ADR 0063, 2026-12-28).

Every pull request ran every test: 15 minutes of Conductor tests and a QEMU boot for a change to one document. This
prints the areas a change can affect; tools/ci/gates.sh and build-heqk.yml skip the steps of the others. It only ever
applies to a pull request: a push to main, the nightly and a local `gates.sh g1` run everything, so a wrong answer
here is found on main.

  kernel     the heqk crates, onboarding, os/build: clippy ratchet and host tests (g1)
  conductor  os/conductor (g1)
  rf         os/rf (g1)
  factory    the checkpoint test against a real heqk-sign (g1)
  ui         Mission Control on its own: types, unit tests, the browser suite on sample data (g3)
  device     Mission Control served by the kernel, in QEMU, to a real browser (g3)
  qemu       validate.sh, the detection benchmark and the shipped flavours (build-heqk.yml)
  fuzz       the parser fuzzers (build-heqk.yml)
  deps       the supply chain: advisories, licences, SBOM (g4)
  tools      the self-tests of the CI and factory tooling (g0)
  brand      the self-tests of the brand tooling (g0; its lint always runs)

How a changed file is placed, in this order; what fits no rule needs EVERY area:
  1. a known place (RULES);
  2. inside a Cargo crate: the areas of every crate that reaches it through `path =` dependencies. An optional
     dependency of the kernel counts for an area only if one of that area's own builds switches it on (BUILDS);
  3. in both cases also every area whose sources name the file outside a comment: tests read documents and research
     data by path.

    pr_scope.py --base origin/main [--head HEAD] [--why]     -> "conductor rf"   ("none" when nothing is needed)
"""
import argparse
import fnmatch
import os
import re
import subprocess
import sys
import tomllib

AREAS = ("kernel", "conductor", "rf", "factory", "ui", "device", "qemu", "fuzz", "deps", "tools", "brand")
ALL = frozenset(AREAS)
HEQK = {"kernel", "device", "qemu"}
# The files of the gates g0 to g4. The QEMU and fuzz jobs are in another workflow and do not read them; the tests check that.
GATES = ALL - {"qemu", "fuzz"}
# A crate's area by where it lives.
# The identity crates are linked by no image yet: the day the kernel depends on one, the graph adds its areas.
CRATE_AREAS = (("os/kernel/site/", {"kernel"}), ("os/kernel/el0-pages/", {"kernel"}), ("tools/build/sitepack/", {"kernel"}),  # no image links the page server yet
               ("os/kernel/certreq/", {"kernel"}), ("os/kernel/rootsecret/", {"kernel"}), ("os/kernel/inbox/", {"kernel"}), ("os/kernel/el0-form/", {"kernel"}),  # the graph adds the areas of what links them
               ("os/kernel/passkey/", {"kernel"}), ("os/kernel/idlog/", {"kernel"}), ("os/kernel/iam/", {"kernel"}),
               ("os/kernel/idhost/", {"kernel"}), ("os/kernel/idsrv/", {"kernel"}), ("os/kernel/idweb/", {"kernel"}), ("os/kernel/idstore/", {"kernel"}),
               ("os/conductor/", {"conductor"}), ("os/rf/", {"rf"}), ("os/kernel/", HEQK),
               ("os/build/", {"kernel", "factory", "qemu"}), ("onboarding/", {"kernel"}),
               # of the host tools, build.rs runs one, g1 runs one, and no check builds the third
               ("tools/build/worker-engine-model/", {"qemu"}), ("tools/build/httplens-parity/", {"kernel"}),
               ("tools/build/htp-probe/", set()),
               # g1 tests Neuro's crates; the servers are built only with the kernel, and the graph adds the areas of what it links
               ("os/neuro/el0-neuro/", {"qemu"}), ("os/neuro/el0-graph/", {"qemu", "device"}), ("os/neuro/neuro-ownnet/", {"rf"}),
               ("os/neuro/graph-refill-check/", {"conductor"}),  # the event store and the graph together; no image links it
               ("os/neuro/", {"kernel"}), ("tools/fuzz/", {"fuzz"}), ("tools/neuro-research/", {"conductor"}))
# First match wins. An empty set: only the steps of g0 that always run read the file.
RULES = (("docs/research/neuro/data/*", {"conductor"}), ("docs/factory/*", {"tools"}), ("docs/adr/*", {"tools"}),
         ("docs/*", set()), ("legacy/*", set()), ("hardware/*", set()), ("assets/*", {"brand"}),
         # brand/dist is what the UI imports; the rest of the brand reaches a screen only through a generated copy,
         # which is a changed file of its own (g0's brand lint refuses a stale one)
         ("brand/dist/made/*", {"brand"}), ("brand/dist/*", {"ui", "brand"}), ("tokens.json", {"ui", "brand"}),
         ("brand/*", {"brand"}), ("DESIGN.md", {"brand"}), ("tools/brand/*", {"brand", "tools"}),
         ("os/mission-control/src/styles/*", {"ui", "brand"}), ("os/mission-control/public/*", {"ui", "brand"}),
         # a self-test of the factory reads every unit test of the UI (test_mc_ui_test.py)
         ("os/mission-control/tests/unit/*", {"ui", "tools"}), ("os/mission-control/*", {"ui", "device"}),
         ("tools/factory/*", {"factory", "tools"}), ("tools/neuro-research/*", {"conductor"}),
         ("tools/fuzz/*", {"fuzz"}), ("tools/detbench/*", {"qemu"}), ("tools/release-gate/*", {"tools"}),
         ("tools/intel-data/*", set()), ("tools/shield-lists/*", set()), ("tools/pi4-wsensor/*", set()),
         ("tools/flash/*", {"kernel"}), ("tools/owner-sign/*", {"kernel"}),
         ("tools/ci/heal/*", {"tools"}), ("tools/ci/tests/*", {"tools"}), ("tools/ci/*.md", {"tools"}),
         # g0 always runs the first seven; the last three are about the supply chain
         *((f"tools/ci/{f}", {"tools"}) for f in ("component_watch.py", "g0_wiring.py", "graph_observe_check.py", "spdx_check.py", "provenance_check.py",
                                                  "release_check.py", "pr_scope.py")),
         *((f"tools/ci/{f}", {"deps", "tools"}) for f in ("lockfiles.txt", "npm_audit_gate.py", "npm-audit-exceptions.txt")),
         ("tools/ci/gates.sh", GATES), (".github/dependabot.yml", {"tools"}),
         # the two workflows that hold the gates; the others start none of these steps
         (".github/workflows/ci.yml", GATES), (".github/workflows/build-heqk.yml", ALL),
         (".github/workflows/*", {"tools"}), (".github/ISSUE_TEMPLATE/*", {"brand"}), (".claude/*", {"tools"}),
         ("os/kernel/validate.sh", {"kernel", "qemu", "tools"}), ("os/kernel/kernel/src/*.html", {"device"}),
         ("os/kernel/tools/mc-e2e*", {"device"}), ("os/kernel/tools/gen-*.py", set()), ("os/kernel/*.html", set()),
         ("tools/ci/*", ALL), ("*.md", set()))
# These also need `deps`, wherever they are; a manifest also `tools` (g0's tests read the crate graph).
DEPS = {"Cargo.toml": {"deps", "tools"}, "Cargo.lock": {"deps"}, "package.json": {"deps"}, "package-lock.json": {"deps"}}
# Where a source that names a changed file counts, and for which areas.
READERS = (("os/conductor", {"conductor"}), ("os/rf", {"rf"}), ("os/kernel", HEQK), ("onboarding", {"kernel"}),
           ("os/build", {"kernel", "qemu"}), ("tools/build", HEQK), ("os/mission-control", {"ui"}),
           ("tools/fuzz", {"fuzz"}), ("tools/detbench", {"qemu"}), ("tools/ci", {"tools"}), ("tools/factory", {"tools"}),
           ("tools/brand", {"brand"}))
COMMENT = re.compile(r"^\s*(//|/?\*|<!--|#(?!\[))")
# The kernel crate, and the files that say with which features each area builds it. A server crate that build.rs
# compiles for one feature is reached only by a build that has it.
KERNEL = "os/kernel/kernel"
BUILDS = {"kernel": ("tools/ci/clippy_ratchet.py",), "device": ("os/kernel/tools/mc-e2e.sh",),
          "qemu": ("os/kernel/validate.sh", "tools/detbench/run.sh", ".github/workflows/build-heqk.yml",
                   "tools/ci/shipping-features.txt")}
SERVERS = {"os/kernel/el0-stor": "storsvc", "os/kernel/el0-iam": "iamsrv", "os/neuro/el0-graph": "graphsrv",
           "os/kernel/el0-ridtap": "ridtap", "os/kernel/el0-apptest": "apps"}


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


def switched_on(doc: dict, features) -> tuple:
    """(every feature that `features` switch on, the optional dependencies they bring in) of one manifest."""
    table, on, deps, todo = doc.get("features", {}), set(), set(), ["default", *features]
    while todo:
        f = todo.pop()
        if f in on:
            continue
        on.add(f)
        if f not in table:
            deps.add(f)                                  # an optional dependency's own feature
        for e in table.get(f, []):
            if e.startswith("dep:"):
                deps.add(e[4:])
            elif "/" in e:
                if "?/" not in e:
                    todo.append(e.split("/")[0])
            else:
                todo.append(e)
    return on, deps


def unused_edges(root: str) -> dict:
    """{area: {(crate, dependency)}}: the path dependencies that none of the area's builds of the kernel switches on.
    An area whose features cannot be read has none, so everything counts for it."""
    out = {}
    with open(os.path.join(root, KERNEL, "Cargo.toml"), "rb") as f:
        doc = tomllib.load(f)
    optional = {k: os.path.normpath(os.path.join(KERNEL, v["path"])) for k, v in doc.get("dependencies", {}).items()
                if isinstance(v, dict) and v.get("optional") and "path" in v}
    for area, files in BUILDS.items():
        asked = set()
        for rel in files:
            with open(os.path.join(root, rel), encoding="utf-8") as f:
                text = "\n".join(ln for ln in f.read().splitlines() if not ln.lstrip().startswith("#"))
            found = [text] if rel.endswith("shipping-features.txt") else \
                re.findall(r"--features[\"', ]+(?:default=\")?([a-z0-9_,;-]+)", text) + \
                re.findall(r'FEATX="([a-z0-9_,-]+)\$\{FEATX', text)        # mc-e2e.sh: what it adds to every build
            if not found:
                asked = None
                break
            asked |= {x for m in found for x in re.split(r"[,;\s]+", m) if x}
        if asked is None:
            out[area] = set()
            continue
        on, deps = switched_on(doc, asked)
        out[area] = {(KERNEL, p) for k, p in optional.items() if k not in deps}
        out[area] |= {(c, None) for c, feature in SERVERS.items() if feature not in on}
    return out


def own_areas(c: str) -> set:
    return next((a for p, a in CRATE_AREAS if (c + "/").startswith(p)), ALL)


def crate_areas(d: str, graph: dict, unused: dict = None) -> set:
    """The areas of the crate `d` and of every crate that reaches it."""
    got = set(own_areas(d))
    for area in AREAS:
        off = (unused or {}).get(area, ())
        seen, todo = {d}, [d]
        while todo and area not in got:
            cur = todo.pop()
            for c, deps in graph.items():
                if cur in deps and c not in seen and (c, cur) not in off and (c, None) not in off:
                    seen.add(c)
                    todo.append(c)
                    if area in own_areas(c):
                        got.add(area)
    return got


def place(path: str, graph: dict, unused: dict = None) -> set:
    """Rules 1 and 2 for one file, and DEPS."""
    return _place(path, graph, unused) | DEPS.get(os.path.basename(path), set())


def _place(path: str, graph: dict, unused: dict) -> set:
    """Rules 1 and 2. The document rules come first: a README inside a crate is not its code."""
    for pat, areas in RULES:
        if fnmatch.fnmatchcase(path, pat):
            return set(areas)
    d = os.path.dirname(path)
    while d:
        if d in graph:
            if path[len(d) + 1:].split("/")[0] in ("tests", "benches", "examples"):
                return set(own_areas(d))   # nobody links these
            # A workspace's manifest, lock and toolchain belong to every member.
            own = os.path.dirname(path) == d and os.path.basename(path) in ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml")
            members = [c for c in graph if c.startswith(d + "/")] if own else []
            return set().union(*(crate_areas(c, graph, unused) for c in [d, *members]))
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
    # a file named by its own hash (the factory's traces): a source that holds the hash is not reading the file
    names = sorted({name(p) for p in paths if not re.fullmatch(r"[0-9a-f]{40,64}", os.path.basename(p))})
    rust = {name(p) for p in paths if p.endswith(".rs")}      # to the tooling's tests a Rust file is an example, never an input
    got = set()
    for i in range(0, len(names), 200):
        args = [x for n in names[i:i + 200] for x in ("-e", n)]
        for hit in git(root, "grep", "-IF", *args, "--", *(r for r, _ in READERS)).splitlines():
            f, _, line = hit.partition(":")
            if f in paths or f.endswith((".md", "/test_pr_scope.py")) or COMMENT.match(line):
                continue
            areas = next(a for r, a in READERS if f.startswith(r + "/"))
            if areas != {"tools"} or any(n in line for n in names if n not in rust):
                got |= areas
    return got


def scope(root: str, paths: list) -> set:
    if not paths:
        return set(ALL)     # an empty list is a question this cannot answer, not a change that needs nothing
    graph, unused = crates(root), unused_edges(root)
    got = set().union(*(place(p, graph, unused) for p in paths))
    return got if got == ALL else got | readers(root, paths)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", required=True)
    ap.add_argument("--head", default="HEAD")
    ap.add_argument("--root", default=".")
    ap.add_argument("--why", action="store_true", help="also print, for each area, up to three files that need it")
    a = ap.parse_args(argv)
    try:
        # --no-renames: a moved file is a change at both of its places
        names = git(a.root, "diff", "--name-only", "--no-renames", "-z", f"{a.base}...{a.head}")
        paths = [p for p in names.split("\0") if p]
        got = scope(a.root, paths)
        if a.why:
            need = {p: scope(a.root, [p]) for p in paths[:200]}
            for x in AREAS:
                files = [p for p in paths[:200] if x in need[p]]
                if files:
                    print(f"  {x:9} {', '.join(files[:3])}{f' and {len(files) - 3} more' if len(files) > 3 else ''}", file=sys.stderr)
    except Exception as e:  # noqa: BLE001  (an answer that cannot be worked out is "everything")
        print(f"pr_scope: {e}: every area runs", file=sys.stderr)
        got = set(ALL)
    print(" ".join(x for x in AREAS if x in got) or "none")
    return 0


if __name__ == "__main__":
    sys.exit(main())
