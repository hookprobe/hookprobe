#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""CI gate: HBoot's flat binary must equal the pin in tools/ci/hboot_pin.txt.

Builds HBoot exactly as os/build/make-cm5-heqk-image.sh does (`cargo build -p hboot --release` in os/kernel, with
its pinned toolchain), flattens the ELF the way `objcopy -O binary` does (every PT_LOAD at its physical address,
gaps zero-filled), and compares sha256 + size. A mismatch means every image built from this tree would be refused by
OTA on installed devices. Usage: hboot_identity.py --root <repo> [--target-dir DIR]
"""
import argparse, hashlib, os, struct, subprocess, sys

def flat(elf: bytes) -> bytes:
    assert elf[:4] == b"\x7fELF" and elf[4] == 2 and elf[5] == 1, "ELF64 LE only"
    phoff, = struct.unpack_from("<Q", elf, 0x20)
    phentsize, phnum = struct.unpack_from("<HH", elf, 0x36)
    segs = []
    for i in range(phnum):
        p_type, _f, off, _va, pa, filesz, _ms, _al = struct.unpack_from("<IIQQQQQQ", elf, phoff + i * phentsize)
        if p_type == 1 and filesz:
            segs.append((pa, off, filesz))
    base = min(s[0] for s in segs)
    out = bytearray(max(s[0] + s[2] for s in segs) - base)
    for pa, off, filesz in segs:
        out[pa - base:pa - base + filesz] = elf[off:off + filesz]
    return bytes(out)

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True)
    ap.add_argument("--target-dir", default=None)
    a = ap.parse_args()
    pin = [l.split() for l in open(os.path.join(a.root, "tools/ci/hboot_pin.txt")) if l.strip() and not l.startswith("#")][0]
    want_sha, want_len = pin[0], int(pin[1])
    kdir = os.path.join(a.root, "os/kernel")
    env = dict(os.environ)
    tdir = os.path.abspath(a.target_dir or os.path.join(kdir, "target-hboot-pin"))
    env["CARGO_TARGET_DIR"] = tdir
    subprocess.run(["cargo", "build", "-q", "-p", "hboot", "--release"], cwd=kdir, env=env, check=True)
    elf = None
    for dp, _dn, fn in os.walk(tdir):
        if "hboot" in fn and dp.endswith(os.path.join("release")):
            elf = os.path.join(dp, "hboot")
            break
    if not elf:
        print("hboot-identity: built HBoot ELF not found under", tdir)
        return 1
    b = flat(open(elf, "rb").read())
    got_sha = hashlib.sha256(b).hexdigest()
    if (got_sha, len(b)) == (want_sha, want_len):
        print(f"hboot-identity: OK {len(b)} B {got_sha[:16]}… equals the pin (OTA-compatible)")
        return 0
    print(f"hboot-identity: FAIL built {len(b)} B {got_sha} != pin {want_len} B {want_sha}")
    print("  This tree's HBoot differs from the installed one: every image built from it is refused by OTA")
    print("  ('boot-loader updates are USB-only'). Usual cause: lines added/moved in a crate HBoot links (boot-abi, ...),")
    print("  which shifts panic-location line numbers. Revert that, or declare new items LAST behind a kernel-only feature.")
    print("  Change tools/ci/hboot_pin.txt only for an operator-approved HBoot update.")
    return 1

if __name__ == "__main__":
    sys.exit(main())
