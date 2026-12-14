#!/usr/bin/env python3
"""G0 SPDX check — every first-party heqk source file states its licence (ADR 0067 D11), and every SPDX header or
package licence field anywhere in the repository names the HookProbe licence and nothing else (ADR 0086).

All first-party HookProbe software is under the HookProbe Home and Research License (LICENSING.md, ADR 0086). Each Rust and assembly source file under
os/kernel must carry `SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0` in its first three lines, so a file
copied out of the tree keeps its licence and a file copied IN from elsewhere stands out: a
different identifier fails here and has to be dealt with in review, not discovered later.

`--fix` adds the header to files that have none. It never rewrites a different identifier.
"""
import argparse
import os
import re
import subprocess
import sys

WANT = "LicenseRef-HookProbe-HRL-1.0"
HEADER = f"// SPDX-License-Identifier: {WANT}\n"
ID = re.compile(r"SPDX-License-Identifier:\s*(\S+)")
EXTS = (".rs", ".s", ".S")
SKIP_DIRS = {"target", ".git", "node_modules"}
# ADR 0086: every SPDX header and package licence field in the repository names WANT. A branch cut before the
# relicensing must not bring another one back (it happened once: tools/factory/tests/test_trace_jobs.py).
# Vendored third-party code keeps its own headers.
VENDORED = ("os/kernel/tools/usbboot/", "os/drivers/firmware/")
# First-party files that carry another licence by design: an eBPF program the Linux kernel loads only under a
# GPL-compatible licence, and the V1 TypeScript SDK published under MIT.
OTHER_BY_DESIGN = ("legacy/v1/core/napse/kernel/xdp_flow_ctrl.c", "legacy/v1/sdk/typescript/package.json")
MANIFEST = re.compile(r'^\s*(?:license\s*=\s*(?:\{\s*text\s*=\s*)?"|"license"\s*:\s*")([^"]*)"', re.M)


def source_files(kernel_root: str) -> list:
    out = []
    for dirpath, dirs, files in os.walk(kernel_root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith("."))
        for f in sorted(files):
            if f.endswith(EXTS):
                out.append(os.path.join(dirpath, f))
    return out


def identifier(text: str):
    """The SPDX identifier in the first three lines, or None."""
    for line in text.splitlines()[:3]:
        m = ID.search(line)
        if m:
            return m.group(1)
    return None


def classify(paths: list) -> tuple:
    """(files with no header, files with a different identifier as (path, id))."""
    none, other = [], []
    for p in paths:
        with open(p, encoding="utf-8", errors="replace") as f:
            ident = identifier(f.read(2048))
        if ident is None:
            none.append(p)
        elif ident != WANT:
            other.append((p, ident))
    return none, other


def tracked_files(root: str) -> list:
    """Every file git tracks under root (so build output and node_modules never count)."""
    out = subprocess.run(["git", "-C", root, "ls-files", "-z"], capture_output=True, check=True).stdout
    return [os.path.join(root, f) for f in out.decode("utf-8", "replace").split("\0") if f]


def foreign(root: str, paths: list) -> list:
    """(path, what) for every first-party file whose SPDX header or package licence field names anything but WANT."""
    bad = []
    for p in paths:
        rel = os.path.relpath(p, root).replace(os.sep, "/")
        if rel.startswith(VENDORED) or rel in OTHER_BY_DESIGN:
            continue
        try:
            with open(p, encoding="utf-8", errors="replace") as f:
                head = f.read(4096)
        except (IsADirectoryError, FileNotFoundError, PermissionError):
            continue
        ident = identifier(head)
        if ident and ident.rstrip(".,;*/") != WANT:
            bad.append((p, f"SPDX header {ident}"))
        name = os.path.basename(p)
        if name in ("Cargo.toml", "package.json", "package-lock.json", "pyproject.toml"):
            with open(p, encoding="utf-8", errors="replace") as f:
                m = MANIFEST.search(f.read())
            if m and m.group(1) != WANT:
                bad.append((p, f"licence field {m.group(1)}"))
    return bad


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", default=".")
    ap.add_argument("--fix", action="store_true", help="add the header to files that have none")
    a = ap.parse_args()
    files = source_files(os.path.join(a.root, "os", "kernel"))
    if not files:
        print("spdx: FAIL found no source files — refusing to call it clean")
        return 1
    none, other = classify(files)
    if a.fix:
        for p in none:
            with open(p, encoding="utf-8") as f:
                body = f.read()
            with open(p, "w", encoding="utf-8") as f:
                f.write(HEADER + body)
        print(f"spdx: added the header to {len(none)} files")
        none = []
    for p in none:
        print(f"spdx: FAIL no SPDX-License-Identifier in the first three lines: {os.path.relpath(p, a.root)}")
    for p, ident in other:
        print(f"spdx: FAIL {os.path.relpath(p, a.root)} declares {ident}, not {WANT}")
    stale = foreign(a.root, tracked_files(a.root))
    for p, what in stale:
        print(f"spdx: FAIL {os.path.relpath(p, a.root)} declares {what}; ADR 0086: use {WANT}")
    if none or other or stale:
        return 1
    print(f"spdx: ok ({len(files)} source files declare {WANT})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
