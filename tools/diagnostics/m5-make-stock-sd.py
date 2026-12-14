#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""m5-make-stock-sd — build a bootable microSD image for the NanoPi M5 from FriendlyElec's partition-image set
(the `*-images-*.tgz` sets on their HTTP mirror), without root and without their prebuilt `sd_update` binary.

  tools/diagnostics/m5-make-stock-sd.py SET.tgz OUT.img [--sha256 HASH]
  then:  sudo dd if=OUT.img of=/dev/sdX bs=4M conv=fsync status=progress     (X = the card; check with lsblk)

What it does, transparently:
  - reads parameter.txt (mtdparts: size@offset(name) in 512-byte sectors; `-` = grow);
  - creates a GPT with exactly those partitions, in that order (FriendlyElec's command line mounts
    root=/dev/mmcblk0p8 BY INDEX, and their U-Boot finds partitions by GPT NAME), with sgdisk on the image file;
  - writes idbloader.img at sector 64 (RKNS, BootROM), and each <name>.img at its partition's offset;
  - expands Android sparse images (rootfs, userdata) on the fly; a partition without an image stays zero;
  - checks the result: GPT names/offsets/order, ext4 magic in rootfs, idbloader magic.
The grow partition is sized to its image (the OS grows it on first boot). Stdlib + sgdisk only.
"""
import argparse
import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile

SECTOR = 512
SPARSE_MAGIC = 0xED26FF3A


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def parse_parameter(text):
    m = re.search(r"mtdparts=[^:]*:(\S+)", text)
    if not m:
        sys.exit("parameter.txt: no mtdparts")
    parts = []
    for item in m.group(1).split(","):
        pm = re.fullmatch(r"(-|0x[0-9a-fA-F]+)@(0x[0-9a-fA-F]+)\(([A-Za-z0-9_]+)(:grow)?\)", item)
        if not pm:
            sys.exit(f"parameter.txt: cannot parse {item!r}")
        size = None if pm.group(1) == "-" else int(pm.group(1), 16)
        parts.append({"name": pm.group(3), "start": int(pm.group(2), 16), "size": size})
    for a, b in zip(parts, parts[1:]):
        if a["size"] is None or a["start"] + a["size"] > b["start"]:
            sys.exit(f"parameter.txt: {a['name']} overlaps {b['name']} or grows before the end")
    return parts


def sparse_info(path):
    """(is_sparse, expanded_bytes)."""
    with open(path, "rb") as f:
        hdr = f.read(28)
    if len(hdr) == 28 and struct.unpack_from("<I", hdr)[0] == SPARSE_MAGIC:
        blk_sz, total_blks = struct.unpack_from("<II", hdr, 12)
        return True, blk_sz * total_blks
    return False, os.path.getsize(path)


def write_sparse(src, out, offset):
    """Expand an Android sparse image into `out` (opened r+b) at byte `offset`. DONT_CARE and zero FILL chunks
    are skipped: the output file is pre-sized with truncate, so they read back as zeros."""
    with open(src, "rb") as f:
        magic, major, _minor, fhs, chs, blk_sz, total_blks, total_chunks, _ = struct.unpack("<IHHHHIIII", f.read(28))
        if magic != SPARSE_MAGIC or major != 1:
            sys.exit(f"{src}: not an Android sparse v1 image")
        f.seek(fhs)
        pos = 0
        for _ in range(total_chunks):
            ctype, _r, chunk_sz, _total_sz = struct.unpack("<HHII", f.read(12))
            f.seek(chs - 12, 1)
            n = chunk_sz * blk_sz
            if ctype == 0xCAC1:  # RAW
                out.seek(offset + pos)
                left = n
                while left:
                    b = f.read(min(left, 1 << 22))
                    if not b:
                        sys.exit(f"{src}: truncated RAW chunk")
                    out.write(b)
                    left -= len(b)
            elif ctype == 0xCAC2:  # FILL
                fill = f.read(4)
                if fill != b"\0\0\0\0":
                    out.seek(offset + pos)
                    blk = fill * (blk_sz // 4)
                    for _ in range(chunk_sz):
                        out.write(blk)
            elif ctype == 0xCAC3:  # DONT_CARE
                pass
            elif ctype == 0xCAC4:  # CRC32 (not verified; the whole set's sha256 is)
                f.read(4)
            else:
                sys.exit(f"{src}: unknown sparse chunk type {ctype:#x}")
            pos += n
        if pos != blk_sz * total_blks:
            sys.exit(f"{src}: chunks cover {pos} of {blk_sz * total_blks} bytes")


def write_raw(src, out, offset):
    with open(src, "rb") as f:
        out.seek(offset)
        shutil.copyfileobj(f, out, 1 << 22)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("set_tgz")
    ap.add_argument("out_img")
    ap.add_argument("--sha256", help="expected sha256 of SET.tgz (default: SET.tgz.sha256 next to it, if present)")
    a = ap.parse_args()
    if shutil.which("sgdisk") is None:
        sys.exit("needs sgdisk (gdisk package)")

    want = a.sha256
    if not want and os.path.exists(a.set_tgz + ".sha256"):
        want = open(a.set_tgz + ".sha256").read().split()[0]
    if want:
        got = sha256(a.set_tgz)
        if got != want:
            sys.exit(f"{a.set_tgz}: sha256 {got} != expected {want}")
        print(f"ok   set sha256 {got[:16]}…")
    else:
        print("WARN no expected sha256 for the set: not verified")

    with tempfile.TemporaryDirectory(dir=os.path.dirname(os.path.abspath(a.out_img))) as tmp:
        with tarfile.open(a.set_tgz) as t:
            t.extractall(tmp, filter="data")
        dirs = [d for d in os.listdir(tmp) if os.path.isdir(os.path.join(tmp, d))]
        if len(dirs) != 1:
            sys.exit(f"expected one directory in the set, found {dirs}")
        src = os.path.join(tmp, dirs[0])
        parts = parse_parameter(open(os.path.join(src, "parameter.txt")).read())
        print("ok   parameter.txt: " + ", ".join(f"{p['name']}@{p['start']:#x}" for p in parts))

        # size the grow partition to its image; whole disk = last partition end + backup GPT (33 sectors) + 1
        for p in parts:
            img = os.path.join(src, p["name"] + ".img")
            p["img"] = img if os.path.exists(img) else None
            if p["img"]:
                p["sparse"], p["bytes"] = sparse_info(img)
            if p["size"] is None:
                if not p["img"]:
                    sys.exit(f"grow partition {p['name']} has no image to size it from")
                p["size"] = (p["bytes"] + SECTOR - 1) // SECTOR
            if p["img"] and p["bytes"] > p["size"] * SECTOR:
                sys.exit(f"{p['name']}.img ({p['bytes']} B) larger than its partition ({p['size'] * SECTOR} B)")
        total = parts[-1]["start"] + parts[-1]["size"] + 34
        if os.path.exists(a.out_img):
            os.remove(a.out_img)
        with open(a.out_img, "wb") as f:
            f.truncate(total * SECTOR)

        cmd = ["sgdisk", "-a", "1", "-o"]
        for i, p in enumerate(parts, 1):
            cmd += ["-n", f"{i}:{p['start']}:{p['start'] + p['size'] - 1}", "-c", f"{i}:{p['name']}"]
        subprocess.run(cmd + [a.out_img], check=True, stdout=subprocess.DEVNULL)

        with open(a.out_img, "r+b") as out:
            write_raw(os.path.join(src, "idbloader.img"), out, 64 * SECTOR)
            for p in parts:
                if not p["img"]:
                    print(f"ok   {p['name']:9s} @{p['start']:#09x} (no image: left empty)")
                    continue
                (write_sparse if p["sparse"] else write_raw)(p["img"], out, p["start"] * SECTOR)
                print(f"ok   {p['name']:9s} @{p['start']:#09x} {p['bytes'] >> 20:5d} MiB{' (sparse, expanded)' if p['sparse'] else ''}")

    # ---- checks on the result
    pr = subprocess.run(["sgdisk", "-p", a.out_img], check=True, capture_output=True, text=True).stdout
    rows = re.findall(r"^\s*(\d+)\s+(\d+)\s+(\d+)\s+\S+\s+\S+\s+\S+\s+(\S+)\s*$", pr, re.M)
    okgpt = [(int(n), int(s), nm) for n, s, _e, nm in rows] == [(i, p["start"], p["name"]) for i, p in enumerate(parts, 1)]
    print(f"{'ok  ' if okgpt else 'FAIL'} GPT: {len(rows)} partitions, names/offsets/order as parameter.txt")
    with open(a.out_img, "rb") as f:
        f.seek(64 * SECTOR)
        okidb = f.read(4) == b"RKNS"
        root = next(p for p in parts if p["name"] == "rootfs")
        f.seek(root["start"] * SECTOR + 1024 + 0x38)
        okext4 = f.read(2) == b"\x53\xef"
    print(f"{'ok  ' if okidb else 'FAIL'} idbloader RKNS at sector 64")
    print(f"{'ok  ' if okext4 else 'FAIL'} rootfs ext4 superblock magic")
    print(f"image {a.out_img}: {total * SECTOR >> 20} MiB, sha256 {sha256(a.out_img)[:16]}…")
    sys.exit(0 if okgpt and okidb and okext4 else 1)


if __name__ == "__main__":
    main()
