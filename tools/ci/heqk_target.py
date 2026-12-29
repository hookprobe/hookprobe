#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Does what is meant for heqk still build for heqk's processor?

  heqk_target.py WORKSPACE...    e.g. os/rf os/conductor

The libraries of os/rf and os/conductor are tested on the build host, and most are linked by no image yet. A host test
does not notice a library that no longer builds without an operating system. Every library that says `#![no_std]` is
checked here for the kernel's own target, with the compiler the kernel is pinned to. A new library is covered by that
line alone; a host tool does not have it. `cargo check` only: it says "it builds", not "it works on a device".
"""
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TARGET = "aarch64-unknown-none-softfloat"
# `no_std` for a library, also when only its tests or its `std` feature have the operating system
NO_STD = re.compile(r"^#!\[(?:no_std|cfg_attr\((?:not\((?:test|feature = \"std\")\)|not\(any\([^)]*\)\)), *no_std\))\]", re.M)


def pinned(root=ROOT):
    with open(os.path.join(root, "os/kernel/rust-toolchain.toml"), encoding="utf-8") as f:
        return re.search(r'^channel *= *"([^"]+)"', f.read(), re.M).group(1)


def bare(metadata):
    """The names of the workspace's libraries that say they need no operating system."""
    names = []
    for package in metadata["packages"]:
        if package["id"] not in metadata["workspace_members"]:
            continue
        for target in package["targets"]:
            if "lib" in target["kind"] or "rlib" in target["kind"]:
                with open(target["src_path"], encoding="utf-8") as f:
                    if NO_STD.search(f.read()):
                        names.append(package["name"])
    return sorted(names)


def check(workspace):
    # from the root: os/kernel/.cargo/config.toml would build the core library anew
    manifest = ["--manifest-path", os.path.join(workspace, "Cargo.toml"), "--locked"]
    cargo = ["cargo", "+" + pinned()]
    # a relative one is meant from the workspace, as when cargo runs there
    env = {**os.environ, "CARGO_TARGET_DIR": os.path.join(ROOT, workspace, os.environ.get("CARGO_TARGET_DIR", "target"))}
    found = subprocess.run([*cargo, "metadata", "--format-version", "1", "--no-deps", *manifest], cwd=ROOT, check=True, stdout=subprocess.PIPE)
    names = bare(json.loads(found.stdout))
    if not names:
        print(f"heqk target: {workspace}: no library for heqk found, which cannot be right")
        return False
    done = subprocess.run([*cargo, "check", "--lib", "--target", TARGET, *manifest, *[a for n in names for a in ("-p", n)]], cwd=ROOT, env=env)
    print(f"heqk target: {workspace}: {len(names)} libraries, {'ok' if done.returncode == 0 else 'FAIL'}: {' '.join(names)}")
    return done.returncode == 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    sys.exit(0 if all([check(w) for w in sys.argv[1:]]) else 1)
