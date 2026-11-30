#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Add the model volume (p3, MBR type 0xDB) to a CM5 eMMC, touching nothing else.

Design note docs/design/heqk-model-from-emmc-2026-11-30.md, condition C1. Run by the OPERATOR only (Red), with the
CM5 in rpiboot mass-storage mode so its eMMC is a block device on the bench host (the same path used to place the
DTB). The kernel never writes the MBR; this is the one-time step for a card flashed before p3 existed.

What it writes, and nothing else:
  * LBA 0: ONE 16-byte partition entry (the first free slot) for p3. Every other byte of LBA 0 is unchanged.
  * p3's first 64 sectors: two copies of a model-volume manifest, the rest zero. The manifest is empty (no half
    active) unless --model is given.
  * with --model CONTAINER (the phase-1 bench slot only): the container in half A, and the manifest says half A is
    active (generation 1, the container's length).

What it proves:
  * LBA 0 is a valid MBR (0x55AA) with p1 (FAT32, type 0x0C) and p2 (DataVolume, type 0xDA), and no p3 yet.
  * p3 starts at the first 1 GiB boundary at or after the end of every existing entry and the keystore window,
    and fits inside the device.
  * sha256 over every sector BEFORE p3 except LBA 0 (p1, p2/DataVolume, the keystore window, the gaps) is the same
    after the write; LBA 0 differs only in the chosen entry. Every hash and read-back drops the host's cache first
    (BLKFLSBUF + POSIX_FADV_DONTNEED), so it reads the card, not the page cache.
  * The device is a WHOLE disk, none of its partitions is mounted, and its size is the bench eMMC's (or --size-ok).

Usage:
  add-model-volume.py DEVICE                                   # dry run: plan + BEFORE hash, writes nothing
  add-model-volume.py DEVICE --write --confirm DEVICE          # the write, with an immediate read-back
  add-model-volume.py DEVICE --write --confirm DEVICE --model model.container
                                                               # the same, plus the bench gate model in half A
  add-model-volume.py DEVICE --verify --expect-p3 LBA --expect-hash HEX [--expect-model-hash HEX]
                                                               # read-only check after the gadget re-enumerated:
                                                               # THIS mode's PASS is the batch evidence
  Add --size-ok to accept a device whose size is not the bench eMMC's (e.g. an image file in a test).
"""
import fcntl
import hashlib
import os
import stat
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
BENCH_SECTORS = 122_142_720  # the bench CM5's eMMC (flashstub metal log)
BLKFLSBUF = 0x1261


def fail(msg):
    sys.exit(f"add-model-volume: REFUSED: {msg}")


def args():
    a = sys.argv[1:]
    if not a or a[0].startswith("-"):
        sys.exit(__doc__)
    opts = {"path": a[0], "write": False, "verify": False, "size_ok": False}
    i = 1
    while i < len(a):
        k = a[i]
        if k == "--write":
            opts["write"] = True
        elif k == "--verify":
            opts["verify"] = True
        elif k == "--size-ok":
            opts["size_ok"] = True
        elif k in ("--confirm", "--expect-p3", "--expect-hash", "--expect-model-hash", "--model") and i + 1 < len(a):
            opts[k[2:].replace("-", "_")] = a[i + 1]
            i += 1
        else:
            fail(f"unknown argument {k!r}")
        i += 1
    if opts["write"] and opts["verify"]:
        fail("--write and --verify are separate runs")
    if opts["write"] and opts.get("confirm") != opts["path"]:
        fail("--write needs --confirm <the same device path>")
    if opts.get("model") and not opts["write"]:
        fail("--model only goes with --write")
    if opts["verify"] and not (opts.get("expect_p3") and opts.get("expect_hash")):
        fail("--verify needs --expect-p3 LBA and --expect-hash HEX (from the write's output)")
    return opts


def check_device(path, total, size_ok):
    """M2: a whole disk, idle (nothing of it mounted), of the expected size."""
    st = os.stat(path)
    if stat.S_ISBLK(st.st_mode):
        name = os.path.basename(os.path.realpath(path))
        if os.path.exists(f"/sys/class/block/{name}/partition"):
            fail(f"{path} is a PARTITION; give the whole disk")
        parts = {name} | {p for p in os.listdir(f"/sys/block/{name}") if p.startswith(name)}
        devs = {f"/dev/{p}" for p in parts}
        with open("/proc/self/mounts") as m:
            for line in m:
                src = line.split()[0]
                if src in devs or os.path.realpath(src) in devs:
                    fail(f"{src} is MOUNTED ({line.split()[1]}); unmount every partition of {path} first")
    elif not stat.S_ISREG(st.st_mode):
        fail(f"{path} is neither a block device nor an image file")
    if total != BENCH_SECTORS and not size_ok:
        fail(f"{total} sectors is not the bench eMMC's {BENCH_SECTORS} (add --size-ok if that is intended)")


def drop_cache(f):
    """M1: make the next read come from the device, not the host's page cache."""
    f.flush()
    os.fsync(f.fileno())
    if stat.S_ISBLK(os.fstat(f.fileno()).st_mode):
        fcntl.ioctl(f.fileno(), BLKFLSBUF, 0)
    os.posix_fadvise(f.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)


def entries(mbr):
    out = []
    for i in range(4):
        e = mbr[446 + 16 * i: 446 + 16 * (i + 1)]
        start, size = struct.unpack_from("<II", e, 8)
        out.append((i, e[4], start, size))
    return out


def manifest_sector(active=0, gen=0, length=0):
    """The model-volume manifest (HQMVOL1): magic, version 1, active half (0 none, 1 A, 2 B), its generation, half
    size, first half's offset, the active container's length in bytes. The kernel trusts no field of it for
    integrity: an active half is used only after its own signature and every HNX segment verify."""
    s = bytearray(SECTOR)
    s[0:8] = MAGIC
    struct.pack_into("<IIQQQQ", s, 8, 1, active, gen, MODEL_HALF, MAN_SECT, length)
    return bytes(s)


def load_container(path):
    with open(path, "rb") as c:
        b = c.read()
    if b[:8] != b"HQMODEL1":
        fail(f"{path} is not an HQMODEL1 container")
    total = struct.unpack_from("<Q", b, 40)[0]
    if total != len(b) or len(b) > MODEL_HALF * SECTOR:
        fail(f"{path}: declared {total} B, file {len(b)} B, half {MODEL_HALF * SECTOR} B")
    return b


def dev_sectors(f):
    f.seek(0, os.SEEK_END)
    n = f.tell()
    if n % SECTOR:
        fail(f"size {n} is not a whole number of 512-byte sectors")
    return n // SECTOR


def read_at(f, lba, n):
    f.seek(lba * SECTOR)
    b = f.read(n * SECTOR)
    if len(b) != n * SECTOR:
        fail(f"short read at LBA {lba}")
    return b


def hash_range(f, lo, hi):
    drop_cache(f)
    h = hashlib.sha256()
    lba = lo
    while lba < hi:
        n = min(HASH_STEP, hi - lba)
        h.update(read_at(f, lba, n))
        lba += n
    return h.hexdigest()


def plan(f):
    total = dev_sectors(f)
    drop_cache(f)
    mbr = read_at(f, 0, 1)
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


def verify(f, total, expect_p3, expect_hash, expect_model_hash=None):
    """Read-only: the card (cache dropped) holds exactly one p3 entry at the expected LBA with the empty manifest,
    p1/p2 are still there, and the sectors before p3 hash to the value the write printed."""
    drop_cache(f)
    mbr = read_at(f, 0, 1)
    if mbr[510:512] != b"\x55\xaa":
        fail("LBA 0 has no MBR signature")
    es = entries(mbr)
    p3s = [e for e in es if e[1] == TYPE_P3]
    types = [e[1] for e in es if e[1] != 0]
    if len(p3s) != 1 or p3s[0][2] != expect_p3 or p3s[0][3] != P3_SECT:
        fail(f"expected one p3 at LBA {expect_p3} ({P3_SECT} sectors), found {p3s}")
    if TYPE_P1 not in types or TYPE_P2 not in types:
        fail("p1/p2 entries missing after the write")
    others_end = max([KEYSTORE_END] + [e[2] + e[3] for e in es if e[1] not in (0, TYPE_P3)])
    if expect_p3 < others_end or expect_p3 + P3_SECT > total:
        fail("p3 overlaps another entry or runs past the device")
    head = read_at(f, expect_p3, MAN_SECT)
    if head[:SECTOR] != head[SECTOR:2 * SECTOR] or head[:8] != MAGIC:
        fail("the two p3 manifest copies differ or are not HQMVOL1")
    _, active, gen, half, first, length = struct.unpack_from("<IIQQQQ", head, 8)
    model_note = "empty manifest"
    if expect_model_hash:
        if (active, gen, half, first) != (1, 1, MODEL_HALF, MAN_SECT) or not 0 < length <= MODEL_HALF * SECTOR:
            fail(f"manifest is not 'half A active, gen 1': active {active} gen {gen} length {length}")
        drop_cache(f)
        n = (length + SECTOR - 1) // SECTOR
        mh = hashlib.sha256(read_at(f, expect_p3 + MAN_SECT, n)[:length]).hexdigest()
        if mh != expect_model_hash:
            fail(f"the model in half A hashes to {mh}, expected {expect_model_hash}")
        model_note = f"half A active (gen 1), model {length} B sha256 {mh}"
    elif head[:SECTOR] != manifest_sector():
        fail("the p3 manifest is not the empty HQMVOL1 manifest")
    h = hash_range(f, 1, expect_p3)
    if h != expect_hash:
        fail(f"sha256 LBA 1..{expect_p3} is {h}, expected {expect_hash}: CHECK THE CARD")
    print(f"PASS (verify, cache dropped): one p3 at LBA {expect_p3}, {model_note}, p1/p2 present, "
          f"sha256 LBA 1..{expect_p3} = {h} (unchanged)")


def main():
    o = args()
    path = o["path"]
    with open(path, "r+b" if o["write"] else "rb") as f:
        total = dev_sectors(f)
        check_device(path, total, o["size_ok"])
        if o["verify"]:
            verify(f, total, int(o["expect_p3"]), o["expect_hash"], o.get("expect_model_hash"))
            return
        model = load_container(o["model"]) if o.get("model") else None
        mbr, es, slot, p3, total = plan(f)
        print(f"device {path}: {total} sectors ({total * SECTOR >> 30} GiB)")
        for i, t, s, n in es:
            print(f"  MBR entry {i}: type {t:#04x} start {s} sectors {n}")
        print(f"plan: p3 type 0xDB in entry {slot}, LBA {p3} .. {p3 + P3_SECT} ({P3_SECT} sectors: "
              f"{MAN_SECT} manifest + 2 halves of {MODEL_HALF})")
        before = hash_range(f, 1, p3)
        print(f"sha256 LBA 1..{p3} (p1, p2/DataVolume, keystore window, gaps) BEFORE: {before}")
        if not o["write"]:
            print("dry run: nothing written (add --write --confirm <device> to apply)")
            return
        new = bytearray(mbr)
        struct.pack_into("<BBBBBBBBII", new, 446 + 16 * slot, 0, 0xFE, 0xFF, 0xFF, TYPE_P3, 0xFE, 0xFF, 0xFF, p3, P3_SECT)
        man = manifest_sector(1, 1, len(model)) if model else manifest_sector()
        head = man + man + bytes(SECTOR * (MAN_SECT - 2))
        if model:
            # The container first (half A), then the manifest that names it, then the MBR.
            pad = model + bytes((-len(model)) % SECTOR)
            f.seek((p3 + MAN_SECT) * SECTOR)
            f.write(pad)
            drop_cache(f)
        f.seek(p3 * SECTOR)
        f.write(head)
        drop_cache(f)
        f.seek(0)
        f.write(bytes(new))  # the MBR last
        drop_cache(f)
        # Immediate read-back (cache dropped). The evidence is the separate --verify run after re-enumeration.
        back = read_at(f, 0, 1)
        lo, hi = 446 + 16 * slot, 446 + 16 * (slot + 1)
        if back != bytes(new) or any(back[i] != mbr[i] for i in range(SECTOR) if i < lo or i >= hi):
            fail("LBA 0 read-back differs outside the p3 entry: CHECK THE CARD")
        if read_at(f, p3, MAN_SECT) != head:
            fail("p3 manifest read-back differs")
        model_hash = None
        if model:
            drop_cache(f)
            n = (len(model) + SECTOR - 1) // SECTOR
            if read_at(f, p3 + MAN_SECT, n)[:len(model)] != model:
                fail("the model in half A read back differently")
            model_hash = hashlib.sha256(model).hexdigest()
            print(f"model: {len(model)} B in half A (LBA {p3 + MAN_SECT}), sha256 {model_hash}, read back")
        after = hash_range(f, 1, p3)
        print(f"sha256 LBA 1..{p3} AFTER:  {after}")
        if after != before:
            fail("the sectors before p3 CHANGED: CHECK THE CARD")
        print(f"WRITTEN: p3 in entry {slot} at LBA {p3}; LBA 0 changed only in that entry; p1, p2/DataVolume and "
              "the keystore window unchanged (read back, cache dropped)")
        print(f"next, after the gadget re-enumerates: add-model-volume.py {path} --verify --expect-p3 {p3} "
              f"--expect-hash {before}" + (f" --expect-model-hash {model_hash}" if model_hash else ""))


if __name__ == "__main__":
    main()
