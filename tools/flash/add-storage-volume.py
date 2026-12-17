#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Add the CM5 storage volume (MBR type 0xDD) to a CM5 eMMC, touching nothing else; or give it a new label.

Operator decision 2026-12-16: on the CM5 the storage service's volume is an eMMC partition after the model volume
p3. On the bench eMMC the fourth MBR entry was the second model volume (type 0xDC, KR-6); the operator chose to
REPLACE it (`--replace-model2`): the entry keeps its start and size and only its type changes. Run by the OPERATOR
only (Red), with the CM5 in rpiboot mass-storage mode so its eMMC is a block device on the bench host. The kernel
never writes the MBR or the label; it finds the volume by its type (`boot_abi::modelvol::find_store`) and admits
the label's blocks for writing in the eMMC driver (`Emmc::admit_store`).

What it writes, and nothing else:
  * LBA 0: ONE 16-byte partition entry (the 0xDC entry's type byte with --replace-model2, else the first free entry).
    Every other byte of LBA 0 is unchanged.
  * The volume's sector 0: the HQSTORV1 label (id, first data sector 8, blocks of 4096 B to the partition's end).
  * The volume's sectors 1 .. 8 + 8 * 4096: zero (the label's gap and the 4096 blocks the storage engine uses, so
    the first boot finds no store and formats one). The rest of the old volume is left as it was, never read.

What it proves:
  * LBA 0 is a valid MBR with p1 (0x0C), p2 (0xDA) and p3 (0xDB), and no storage volume yet.
  * sha256 over LBA 1 up to the storage volume (p1, p2, the keystore window, p3, the gaps) is the same after the
    write, and LBA 0 differs only in the chosen entry. Every read-back drops the host's cache first.
  * The device is a WHOLE disk, none of its partitions is mounted, and its size is the bench eMMC's (or --size-ok).

Usage:
  add-storage-volume.py DEVICE [--replace-model2]                        dry run: the plan, writes nothing
  add-storage-volume.py DEVICE --write --confirm DEVICE [--replace-model2]
  add-storage-volume.py DEVICE --verify --expect-store LBA --expect-hash HEX   read-only, after re-enumeration and
                                                                              BEFORE anything else writes the card:
                                                                              the hash covers the boot FAT (slot
                                                                              files) and p2, which a slot write or
                                                                              a boot changes (metal 2026-12-16)
  add-storage-volume.py DEVICE --relabel --confirm DEVICE                a new label id and the 16 MiB zeroed
                                                                         again (to run the two-boot gate again)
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
STORE_SECT = 8 * 1024 * 1024  # a new entry: 4 GiB
TYPE_P1, TYPE_P2, TYPE_P3, TYPE_VOL2, TYPE_STORE = 0x0C, 0xDA, 0xDB, 0xDC, 0xDD
KEYSTORE_END = 2048
LABEL = b"HQSTORV1"
FIRST = 8  # the first data sector, counted from the volume's start (4 KiB in: sector 0 is the label)
ENGINE_BLOCKS = 4096  # the storage engine opens at most this many blocks (el0-stor MAX_BLOCKS)
ZERO_SECT = FIRST + 8 * ENGINE_BLOCKS
HASH_STEP = 8192
BENCH_SECTORS = 122_142_720
BLKFLSBUF = 0x1261


def fail(msg):
    sys.exit(f"add-storage-volume: REFUSED: {msg}")


def args():
    a = sys.argv[1:]
    if not a or a[0].startswith("-"):
        sys.exit(__doc__)
    o = {"path": a[0], "write": False, "verify": False, "relabel": False, "size_ok": False, "replace": False}
    i = 1
    while i < len(a):
        k = a[i]
        if k in ("--write", "--verify", "--relabel"):
            o[k[2:]] = True
        elif k == "--size-ok":
            o["size_ok"] = True
        elif k == "--replace-model2":
            o["replace"] = True
        elif k in ("--confirm", "--expect-store", "--expect-hash") and i + 1 < len(a):
            o[k[2:].replace("-", "_")] = a[i + 1]
            i += 1
        else:
            fail(f"unknown argument {k}")
        i += 1
    if sum([o["write"], o["verify"], o["relabel"]]) > 1:
        fail("--write, --verify and --relabel are separate runs")
    if (o["write"] or o["relabel"]) and o.get("confirm") != o["path"]:
        fail("--write / --relabel need --confirm <the same device path>")
    if o["verify"]:
        if not (o.get("expect_store") and o.get("expect_hash")):
            fail("--verify needs --expect-store LBA and --expect-hash HEX (from the write's output)")
        o["expect_store"] = int(o["expect_store"])
    return o


def check_device(path, total, size_ok):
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
    f.flush()
    os.fsync(f.fileno())
    if stat.S_ISBLK(os.fstat(f.fileno()).st_mode):
        fcntl.ioctl(f.fileno(), BLKFLSBUF, 0)
    os.posix_fadvise(f.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)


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


def write_at(f, lba, b):
    f.seek(lba * SECTOR)
    f.write(b)


def hash_range(f, lo, hi):
    drop_cache(f)
    h = hashlib.sha256()
    lba = lo
    while lba < hi:
        n = min(HASH_STEP, hi - lba)
        h.update(read_at(f, lba, n))
        lba += n
    return h.hexdigest()


def entries(mbr):
    return [(i, mbr[446 + 16 * i + 4]) + struct.unpack_from("<II", mbr, 446 + 16 * i + 8) for i in range(4)]


def label(start, size, vid):
    s = bytearray(SECTOR)
    s[0:8] = LABEL
    struct.pack_into("<Q", s, 8, vid)
    struct.pack_into("<QQ", s, 24, FIRST, (size - FIRST) // 8)
    return bytes(s)


def mbr_ok(mbr):
    if mbr[510:512] != b"\x55\xaa":
        fail("LBA 0 has no MBR signature (0x55AA)")
    types = [e[1] for e in entries(mbr) if e[1] != 0]
    for t, n in ((TYPE_P1, "p1 0x0C"), (TYPE_P2, "p2 0xDA"), (TYPE_P3, "p3 0xDB")):
        if types.count(t) != 1:
            fail(f"expected exactly one {n}, found types {[hex(x) for x in types]}")
    return types


def plan(f, replace):
    """(LBA 0, entry index, start, size): where the storage volume goes."""
    total = dev_sectors(f)
    drop_cache(f)
    mbr = read_at(f, 0, 1)
    types = mbr_ok(mbr)
    if TYPE_STORE in types:
        fail("a storage volume (type 0xDD) already exists (--relabel gives it a new label)")
    es = entries(mbr)
    if TYPE_VOL2 in types:
        if not replace:
            fail("the fourth entry is the second model volume (0xDC); --replace-model2 replaces it (operator 2026-12-16)")
        i, _, start, size = next(e for e in es if e[1] == TYPE_VOL2)
    else:
        if replace:
            fail("--replace-model2 given but there is no second model volume (0xDC)")
        free = [e for e in es if e[1] == 0 and e[2] == 0 and e[3] == 0]
        if not free:
            fail("no free MBR entry")
        end = max([KEYSTORE_END] + [e[2] + e[3] for e in es if e[1] != 0])
        i, start, size = free[0][0], (end + ALIGN - 1) // ALIGN * ALIGN, STORE_SECT
    end_others = max([KEYSTORE_END] + [e[2] + e[3] for e in es if e[1] not in (0, TYPE_VOL2)])
    if start < end_others or start + size > total or start + size > 0xFFFFFFFF or size <= ZERO_SECT:
        fail(f"the volume at LBA {start} ({size} sectors) overlaps an entry or does not fit the device")
    return mbr, i, start, size, total


def check_written(f, start, size, vid=None, zeroed=True):
    """The label, and (right after a write) the zeroed run, read from the card (cache dropped). After the engine has
    used the volume its blocks are no longer zero: --verify checks the label only (metal 2026-12-16)."""
    drop_cache(f)
    lab = read_at(f, start, 1)
    if lab[:8] != LABEL or struct.unpack_from("<QQ", lab, 24) != (FIRST, (size - FIRST) // 8):
        fail("the label read back is not the one written")
    if vid is not None and struct.unpack_from("<Q", lab, 8)[0] != vid:
        fail("the label id read back differs")
    z = read_at(f, start + 1, ZERO_SECT - 1) if zeroed else b""
    if z.count(0) != len(z):
        fail(f"sectors 1..{ZERO_SECT} of the volume are not all zero")
    return struct.unpack_from("<Q", lab, 8)[0]


def new_id():
    while True:
        v = struct.unpack("<Q", os.urandom(8))[0]
        if v:
            return v


def write_label(f, start, size):
    vid = new_id()
    write_at(f, start, label(start, size, vid))
    step = 1 << 13
    for lba in range(start + 1, start + ZERO_SECT, step):
        write_at(f, lba, bytes(min(step, start + ZERO_SECT - lba) * SECTOR))
    drop_cache(f)
    return vid


def main():
    o = args()
    flags = os.O_RDWR if (o["write"] or o["relabel"]) else os.O_RDONLY
    with os.fdopen(os.open(o["path"], flags), "r+b" if flags == os.O_RDWR else "rb", buffering=0) as f:
        total = dev_sectors(f)
        check_device(o["path"], total, o["size_ok"])
        if o["verify"]:
            drop_cache(f)
            mbr = read_at(f, 0, 1)
            mbr_ok(mbr)
            st = [e for e in entries(mbr) if e[1] == TYPE_STORE]
            if len(st) != 1 or st[0][2] != o["expect_store"]:
                fail(f"expected one storage volume at LBA {o['expect_store']}, found {st}")
            vid = check_written(f, st[0][2], st[0][3], zeroed=False)
            h = hash_range(f, 1, st[0][2])
            if h != o["expect_hash"]:
                fail(f"sha256 LBA 1..{st[0][2]} is {h}, expected {o['expect_hash']}: CHECK THE CARD")
            print(f"PASS (verify, cache dropped): one storage volume at LBA {st[0][2]} ({st[0][3]} sectors), label id "
                  f"{vid:#018x}, p1/p2/p3 present, sha256 LBA 1..{st[0][2]} = {h} (unchanged)")
            return
        if o["relabel"]:
            mbr = read_at(f, 0, 1)
            mbr_ok(mbr)
            st = [e for e in entries(mbr) if e[1] == TYPE_STORE]
            if len(st) != 1:
                fail("no storage volume (0xDD) to relabel")
            _, _, start, size = st[0]
            before = hash_range(f, 0, start)
            vid = write_label(f, start, size)
            check_written(f, start, size, vid)
            if hash_range(f, 0, start) != before:
                fail("the sectors before the storage volume CHANGED: CHECK THE CARD")
            print(f"relabelled: storage volume at LBA {start}, new label id {vid:#018x}, first {ZERO_SECT} sectors zeroed "
                  f"and read back; LBA 0..{start} unchanged")
            return
        mbr, i, start, size, total = plan(f, o["replace"])
        before = hash_range(f, 1, start)
        what = "replaces the second model volume (0xDC, same start and size)" if o["replace"] else f"new entry {i + 1}"
        print(f"plan: storage volume (0xDD) in MBR entry {i + 1} ({what}) at LBA {start}, {size} sectors; label at its "
              f"sector 0, sectors 1..{ZERO_SECT} zeroed; sha256 LBA 1..{start} BEFORE = {before}")
        if not o["write"]:
            print("dry run: nothing written (add --write --confirm DEVICE)")
            return
        new = bytearray(mbr)
        o0 = 446 + 16 * i
        if o["replace"]:
            new[o0 + 4] = TYPE_STORE
        else:
            new[o0:o0 + 16] = bytes(16)
            new[o0 + 4] = TYPE_STORE
            struct.pack_into("<II", new, o0 + 8, start, size)
        changed = [k for k in range(SECTOR) if new[k] != mbr[k]]
        if not changed or min(changed) < o0 or max(changed) >= o0 + 16:
            fail("the MBR change is not confined to one entry")
        write_at(f, 0, bytes(new))
        vid = write_label(f, start, size)
        if read_at(f, 0, 1) != bytes(new):
            fail("LBA 0 read back differs from what was written")
        check_written(f, start, size, vid)
        after = hash_range(f, 1, start)
        if after != before:
            fail(f"sha256 LBA 1..{start} CHANGED ({before} -> {after}): CHECK THE CARD")
        print(f"written and read back (cache dropped): entry {i + 1} type 0xDD at LBA {start}, label id {vid:#018x}; "
              f"sha256 LBA 1..{start} = {after} (unchanged)")
        print(f"next, after the gadget re-enumerates: add-storage-volume.py {o['path']} --verify --expect-store {start} "
              f"--expect-hash {after}")


if __name__ == "__main__":
    main()
