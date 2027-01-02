#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Which boot trust root a build uses, and proof that the image carries that one.

Two roots live side by side: the DEVELOPMENT pair (boot-abi/src/verify.rs, for QEMU and the bench) and the
PRODUCTION pair (boot-abi/src/release_root.rs). HEQK_BOOT_ROOT picks one:

    dev      only with HOOKPROBE_DEBUG_ACCESS=1
    release  the production pair; allowed in a debug image too (to try a unit under it)
    unset    dev with HOOKPROBE_DEBUG_ACCESS=1, else release

    heqk_boot_root.py select                          print dev or release (exit 1: not allowed)
    heqk_boot_root.py image --image F [--keydir D]    check an assembled image (HBoot padded, header, payload)
    heqk_boot_root.py policy-pubkey                   print the public key that signs the settings files of a release

The image check: HBoot holds both public keys of the chosen root; nothing in the image holds a key of the other
root; an image with the production root holds no part of the shared attestation key (F-13); in a release build both of
its keys are on the list of production keys (os/build/heqk-prod-key-fingerprints.txt), so a pair that reached the source
after the boot-key gate ran is refused here; and with --keydir, the pair that signs is the pair HBoot trusts (else no
device could boot the image). Only the public files of the keydir are read.
"""
import argparse
import hashlib
import os
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
SRC = {
    "dev": ("os/kernel/boot-abi/src/verify.rs", "TRUSTED"),
    "release": ("os/kernel/boot-abi/src/release_root.rs", "RELEASE"),
}
KEYS = (("ED25519", "ed25519.pk"), ("SLHDSA", "slhdsa.pk"))
ALLOW = "os/build/heqk-prod-key-fingerprints.txt"
POLICY = "os/build/heqk-release-policy-pubkey.txt"
PAYLOAD_OFFSET = 0x200000  # HBOOT_PAYLOAD_OFFSET (boot-abi)


class Refused(Exception):
    pass


def select(env) -> str:
    debug = env.get("HOOKPROBE_DEBUG_ACCESS", "0") == "1"
    want = env.get("HEQK_BOOT_ROOT", "") or ("dev" if debug else "release")
    if want not in SRC:
        raise Refused(f"HEQK_BOOT_ROOT={want}: dev or release")
    if want == "dev" and not debug:
        raise Refused("HEQK_BOOT_ROOT=dev in a release build: the development root is for HOOKPROBE_DEBUG_ACCESS=1 images")
    return want


def keys(root: str, tree: pathlib.Path = ROOT):
    """The two public keys of `root` as the source has them, or None for a slot that is empty."""
    path, prefix = SRC[root]
    txt = (tree / path).read_text()
    out = []
    for name, _ in KEYS:
        m = re.search(r"^[^/\n]*pub const %s_%s_PUBKEY\s*:[^=]*=\s*(None\s*;|(?:Some\()?\[(.*?)\]\)?\s*;)" % (prefix, name), txt, re.S | re.M)
        if not m:
            raise Refused(f"{prefix}_{name}_PUBKEY not found in {path}")
        if m.group(2) is None:
            out.append(None)
            continue
        try:
            b = bytes(int(t.strip(), 0) for t in re.sub(r"//[^\n]*", "", m.group(2)).split(",") if t.strip())
        except ValueError:
            raise Refused(f"{prefix}_{name}_PUBKEY in {path} is not a plain list of bytes")
        if len(b) != 32:
            raise Refused(f"{prefix}_{name}_PUBKEY in {path}: {len(b)} bytes, expected 32")
        out.append(b)
    return out


def policy_pubkey(tree: pathlib.Path = ROOT) -> str:
    """The public key of a release's settings files. One key has one use: it is no boot key, of neither root."""
    lines = [l.strip() for l in (tree / POLICY).read_text().splitlines() if l.strip() and not l.startswith("#")]
    if len(lines) != 1 or not re.fullmatch(r"[0-9a-f]{64}", lines[0]) or not any(bytes.fromhex(lines[0])):
        raise Refused(f"{POLICY}: one public key of 64 hex digits expected")
    if bytes.fromhex(lines[0]) in keys("dev", tree) + keys("release", tree):
        raise Refused(f"{POLICY}: this key is a boot key as well")
    return lines[0]


def shared_key_parts(tree: pathlib.Path = ROOT):
    """The shared attestation key a development HBoot embeds, in 32-byte parts. Never print these."""
    path = "os/kernel/hboot/src/attest_keys.rs"
    out = []
    for m in re.finditer(r"pub (?:const|static mut) (AK_\w+)\s*:\s*\[u8;\s*(\d+)\]\s*=\s*\[(.*?)\];", (tree / path).read_text(), re.S):
        b = bytes(int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})", m.group(3)))
        if len(b) != int(m.group(2)):
            raise Refused(f"{m.group(1)} in {path}: {len(b)} bytes, expected {m.group(2)}")
        out += [(m.group(1), b[i:i + 32]) for i in range(0, len(b), 32)]
    if len(out) != 5:  # two 64-byte private keys, one 32-byte public key
        raise Refused(f"{path}: the shared attestation key is not laid out as expected ({len(out)} parts)")
    return out


def check_image(root: str, image: bytes, keydir=None, tree: pathlib.Path = ROOT, debug: bool = False) -> str:
    mine = keys(root, tree)
    if None in mine:
        raise Refused("no production boot key pair has been put in (boot-abi/src/release_root.rs)")
    other = [k for k in keys("release" if root == "dev" else "dev", tree) if k is not None]
    if set(mine) & set(other):
        raise Refused("the development and the production root share a key")
    hboot = image[:PAYLOAD_OFFSET]
    for (name, _), k in zip(KEYS, mine):
        if k not in hboot:
            raise Refused(f"HBoot in this image does not hold the {root} root's {name} key: it was built for another root")
    if any(k in image for k in other):
        raise Refused(f"the image holds a key of the other boot root (chosen: {root}): HBoot and payload must be built for one root")
    if root == "release":
        found = sorted({name for name, part in shared_key_parts(tree) if part in image})
        if found:
            raise Refused(f"the image holds the shared attestation key ({', '.join(found)}): HBoot was not built with `release-root`")
        if not debug:
            lines = (tree / ALLOW).read_text().splitlines() if (tree / ALLOW).exists() else []
            allow = {l.split()[0].lower() for l in lines if l.strip() and not l.startswith("#")}
            new = [name for (name, _), k in zip(KEYS, mine) if hashlib.sha256(k).hexdigest() not in allow]
            if new:
                raise Refused(f"the image's {' and '.join(new)} key is not on the list of production keys ({ALLOW})")
    if keydir is not None:
        for (name, f), k in zip(KEYS, mine):
            p = pathlib.Path(keydir) / f
            if not p.is_file():
                raise Refused(f"{f} missing in the signing key directory: cannot tell whether HBoot trusts this pair")
            if p.read_bytes() != k:
                raise Refused(f"the signing pair's {name} key is not the {root} root's: HBoot would refuse this image")
    fp = hashlib.sha256(mine[0] + mine[1]).hexdigest()  # Ed25519 then SLH-DSA, as for the keys in trustkeys.rs
    return f"boot root: {root} fingerprint={fp}; HBoot holds both of its keys, no key of the other root in the image" + ("" if keydir is None else ", signed by that pair")


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("select")
    sub.add_parser("policy-pubkey")
    im = sub.add_parser("image")
    im.add_argument("--image", required=True)
    im.add_argument("--keydir")
    a = ap.parse_args()
    try:
        if a.cmd == "policy-pubkey":
            print(policy_pubkey())
            return 0
        root = select(os.environ)
        if a.cmd == "select":
            print(root)
        else:
            print(check_image(root, pathlib.Path(a.image).read_bytes(), a.keydir, debug=os.environ.get("HOOKPROBE_DEBUG_ACCESS", "0") == "1"))
    except (Refused, OSError) as e:
        print(f"FATAL: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
