#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The kernel's own crates are built with overflow checks; HBoot's are not touched.

os/kernel/Cargo.toml names them one by one ([profile.release.package.X]), because HBoot comes from the same workspace and
its bytes are pinned. A new crate would be forgotten in silence: this fails when a crate of this repository that the
shipping kernel uses is not named, and when a crate that HBoot uses is.

    tools/ci/overflow_checks.py              resolve with cargo
    tools/ci/overflow_checks.py --self-test  the rules themselves, without cargo
"""
import os
import re
import subprocess
import sys
import tomllib

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SHARED = {"boot-abi"}  # ours, and part of HBoot: stays as it is


def crates(text, ours_only):
    out = set()
    for line in text.splitlines():
        m = re.match(r"^(\S+) v\S+(.*)$", line)
        if m and (not ours_only or "(/" in m[2]) and "(proc-macro)" not in m[2]:
            out.add(m[1])
    return out


def problems(named, kernel_ours, hboot_all):
    bad = [f"{c}: a crate of ours in the kernel, without overflow checks" for c in sorted(kernel_ours - SHARED - named)]
    return bad + [f"{c}: named, but HBoot uses it too (its bytes are pinned)" for c in sorted(named & hboot_all)]


def tree(*args):
    p = subprocess.run(["cargo", "tree", "--locked", "-e", "normal", "--prefix", "none", *args], cwd=f"{ROOT}/os/kernel",
                       capture_output=True, text=True)
    if p.returncode:
        raise RuntimeError(f"cargo tree failed: {p.stderr.strip()[-1500:]}")
    return p.stdout


def self_test():
    t = "kernel v0.1.0 (/x/os/kernel/kernel)\nsmoltcp v0.13.1\nm v1.0.0 (proc-macro)\nhal v0.1.0 (/x/hal) (*)\n"
    assert crates(t, True) == {"kernel", "hal"} and crates(t, False) == {"kernel", "hal", "smoltcp"}
    assert not problems({"kernel", "hal"}, {"kernel", "hal", "boot-abi"}, {"hboot", "boot-abi"})
    assert problems({"kernel"}, {"kernel", "hal"}, set()) and problems({"kernel", "sha2"}, {"kernel"}, {"sha2"})


def main():
    self_test()
    if "--self-test" in sys.argv:
        print("overflow-checks: self-test OK")
        return 0
    with open(f"{ROOT}/tools/ci/shipping-features.txt") as f:
        ship = "".join(x.strip() for x in f if not x.startswith("#"))
    with open(f"{ROOT}/os/kernel/Cargo.toml", "rb") as f:
        pk = tomllib.load(f)["profile"]["release"]["package"]
    named = {c for c, v in pk.items() if v.get("overflow-checks") is True}
    ours = crates(tree("-p", "kernel", "--features", ship), True)
    bad = problems(named, ours, crates(tree("-p", "hboot"), False))
    for b in bad:
        print(f"[FAIL] overflow-checks: {b}")
    if not bad:
        print(f"overflow-checks: OK, {len(named)} crates named, all {len(ours - SHARED)} of ours among them")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
