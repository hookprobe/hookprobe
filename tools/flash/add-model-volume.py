#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Add the model volume (p3, MBR type 0xDB) to a CM5 eMMC, touching nothing else.

Design note docs/design/heqk-model-from-emmc-2026-11-30.md, condition C1. Run by the OPERATOR only (Red), with the
CM5 in rpiboot mass-storage mode so its eMMC is a block device on the bench host (the same path used to place the
DTB). The kernel never writes the MBR; this is the one-time step for a card flashed before p3 existed.

What it writes, and nothing else:
  * LBA 0: ONE 16-byte partition entry (the first free slot) for p3. Every other byte of LBA 0 is unchanged.
  * p3's first 64 sectors: two copies of an empty model-volume manifest (no half active), the rest zero.

What it proves (before writing, and again after):
  * LBA 0 is a valid MBR (0x55AA) with p1 (FAT32, type 0x0C) and p2 (DataVolume, type 0xDA), and no p3 yet.
  * p3 starts at the first 1 GiB boundary at or after the end of every existing entry and the keystore window,
    and p3 fits inside the device.
  * sha256 over every sector BEFORE p3 except LBA 0 (p1, p2/DataVolume, the keystore window, the gaps) is the same
    after the write; LBA 0 differs only in the chosen entry.

Usage:
  add-model-volume.py DEVICE_OR_IMAGE                # dry run: prints the plan and the hashes, writes nothing
  add-model-volume.py DEVICE_OR_IMAGE --write --confirm DEVICE_OR_IMAGE
"""
import hashlib
import os
import struct
import sys

SECTOR = 512
ALIGN = 2 * 1024 * 1024  # sectors in 1 GiB
MODEL_HALF = 4 * 1024 * 1024  # sectors in 2 GiB
MAN_SECT = 64
P3_SECT = MAN_SECT + 2 * MODEL_HALF
TYPE_P1, TYPE_P2, TYPE_P3 = 0x0C, 0xDA, 0xDB
KEYSTORE_END = 2048  # LBA 2016..2047 is the keystore window, outside every partition
MAGIC = b"HQMVOL1\0"
HASH_STEP = 8192  # sectors per read (4 MiB)


def fail(msg):
    sys.exit(f"add-model-volume: REFUSED: {msg}")


def entries(mbr):
    out = []
    for i in range(4):
        e = mbr[446 + 16 * i: 446 + 16 * (i + 1)]
        ptype = e[4]
        start, size = struct.unpack_from("<II", e, 8)
        out.append((i, ptype, start, size))
    return out


def manifest_sector():
    """The empty model-volume manifest: magic, version 1, active half 0 (none), generation 0, CRC-free (the
    kernel trusts no field of it: an active half is only used after its own hybrid signature verifies)."""
    s = bytearray(SECTOR)
    s[0:8] = MAGIC
    struct.pack_into("<IIQQQ", s, 8, 1, 0, 0, MODEL_HALF, MAN_SECT)
    return bytes(s)


def dev_sectors(f):
    f.seek(0, os.SEEK_END)
    n = f.tell()
    if n % SECTOR:
        fail(f"size {n} is not a whole number of 512-byte sectors")
    return n // SECTOR


def hash_range(f, lo, hi):
    h = hashlib.sha256()
    lba = lo
    while lba < hi:
        n = min(HASH_STEP, hi - lba)
        f.seek(lba * SECTOR)
        b = f.read(n * SECTOR)
        if len(b) != n * SECTOR:
            fail(f"short read at LBA {lba}")
        h.update(b)
        lba += n
    return h.hexdigest()


def plan(f):
    total = dev_sectors(f)
    f.seek(0)
    mbr = f.read(SECTOR)
    if mbr[510:512] != b"\x55\xaa":
        fail("LBA 0 has no MBR signature (0x55AA)")
    es = entries(mbr)
    used = [e for e in es if e[1] != 0]
    types = [e[1] for e in used]
    if TYPE_P3 in types:
        fail("a model volume (type 0xDB) already exists")
    if TYPE_P1 not in types or TYPE_P2 not in types:
        fail(f"expected p1 type 0x0C and p2 type 0xDA, found {[hex(t) for t in types]}")
    free = [e for e in es if e[1] == 0 and e[2] == 0 and e[3] == 0]
    if not free:
        fail("no free MBR entry")
    end = max([KEYSTORE_END] + [e[2] + e[3] for e in used])
    p3 = (end + ALIGN - 1) // ALIGN * ALIGN
    if p3 + P3_SECT > total:
        fail(f"p3 at LBA {p3} + {P3_SECT} sectors does not fit the device ({total} sectors)")
    if p3 + P3_SECT > 0xFFFFFFFF:
        fail("p3 does not fit 32-bit MBR LBAs")
    return mbr, es, free[0][0], p3, total


def main():
    a = sys.argv[1:]
    if not a or a[0].startswith("-"):
        sys.exit(__doc__)
    path = a[0]
    write = "--write" in a
    if write and not ("--confirm" in a and a[a.index("--confirm") + 1:a.index("--confirm") + 2] == [path]):
        fail("--write needs --confirm <the same device path>")
    with open(path, "r+b" if write else "rb") as f:
        mbr, es, slot, p3, total = plan(f)
        print(f"device {path}: {total} sectors ({total * SECTOR >> 30} GiB)")
        for i, t, s, n in es:
            print(f"  MBR entry {i}: type {t:#04x} start {s} sectors {n}")
        print(f"plan: p3 type 0xDB in entry {slot}, LBA {p3} .. {p3 + P3_SECT} ({P3_SECT} sectors: "
              f"{MAN_SECT} manifest + 2 halves of {MODEL_HALF})")
        before = hash_range(f, 1, p3)
        print(f"sha256 LBA 1..{p3} (p1, p2/DataVolume, keystore window, gaps) BEFORE: {before}")
        if not write:
            print("dry run: nothing written (add --write --confirm <device> to apply)")
            return
        new = bytearray(mbr)
        struct.pack_into("<BBBBBBBBII", new, 446 + 16 * slot, 0, 0xFE, 0xFF, 0xFF, TYPE_P3, 0xFE, 0xFF, 0xFF, p3, P3_SECT)
        man = manifest_sector()
        head = man + man + bytes(SECTOR * (MAN_SECT - 2))
        f.seek(p3 * SECTOR)
        f.write(head)
        f.flush()
        os.fsync(f.fileno())
        f.seek(0)
        f.write(bytes(new))  # the MBR last
        f.flush()
        os.fsync(f.fileno())
        # Read-back.
        f.seek(0)
        back = f.read(SECTOR)
        diff = [i for i in range(SECTOR) if back[i] != mbr[i]]
        lo, hi = 446 + 16 * slot, 446 + 16 * (slot + 1)
        if back != bytes(new) or any(i < lo or i >= hi for i in diff):
            fail("LBA 0 read-back differs outside the p3 entry: CHECK THE CARD")
        f.seek(p3 * SECTOR)
        if f.read(len(head)) != head:
            fail("p3 manifest read-back differs")
        after = hash_range(f, 1, p3)
        print(f"sha256 LBA 1..{p3} AFTER:  {after}")
        if after != before:
            fail("the sectors before p3 CHANGED: CHECK THE CARD")
        print(f"PASS: p3 added in entry {slot} at LBA {p3}; LBA 0 changed only in that entry; "
              "p1, p2/DataVolume and the keystore window unchanged")


if __name__ == "__main__":
    main()
