#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Add the model volume (p3, MBR type 0xDB) to a CM5 eMMC, touching nothing else; stage / activate a model in it.

Design note docs/design/heqk-model-from-emmc-2026-11-30.md, condition C1. Run by the OPERATOR only (Red), with the
CM5 in rpiboot mass-storage mode so its eMMC is a block device on the bench host (the same path used to place the
DTB). The kernel never writes the MBR; this is the one-time step for a card flashed before p3 existed.

What it writes, and nothing else:
  * LBA 0: ONE 16-byte partition entry (the first free slot) for p3. Every other byte of LBA 0 is unchanged.
  * p3's first 64 sectors: two copies of a model-volume manifest, the rest zero. The manifest is empty (no half
    active) unless --model is given.
  * with --model CONTAINER (the phase-1 bench slot only): the container in half A, and the manifest says half A is
    active (generation 1, the container's length).
  * with --model PACKAGE (an HQMSIG1 package from `heqk-sign model ... --gen 1`, for a kernel built with the bench
    feature `modelup`): the whole package in half A (the container 16 sectors in), the manifest as above with the
    CONTAINER's length. The tool does not verify the signature (the kernel does, `heqk-sign model-verify` on the host).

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
  add-model-volume.py DEVICE --stage-model CONTAINER --confirm DEVICE   write the INACTIVE half of an existing p3
                                                                      (read back; the manifest is not changed)
  add-model-volume.py DEVICE --activate --expect-model-hash HEX --confirm DEVICE
                                                                      re-hash the inactive half, then flip the
                                                                      manifest to it (generation + 1)
  (an HNX file is wrapped into an HQMODEL1 container first: tools/flash/hnx-to-container.py)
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
# KR-6 (two resident models): the SECOND model volume (the investigation model), same layout, after the first.
# `--volume2` makes every mode work on it instead of p3 (boot_abi::modelvol::PTYPE_MODEL2).
TYPE_VOL2 = 0xDC
VOL = TYPE_P3  # the volume type this run works on
KEYSTORE_END = 2048  # LBA 2016..2047 is the keystore window, outside every partition
MAGIC = b"HQMVOL1\0"
SIG_MAGIC = b"HQMSIG1\0"  # P4 phase 2: a signed package = 16-sector HQMSIG1 block + the container
SIG_BYTES = 16 * SECTOR
HASH_STEP = 8192  # sectors per read (4 MiB)
BENCH_SECTORS = 122_142_720  # the bench CM5's eMMC (flashstub metal log)
BLKFLSBUF = 0x1261


def fail(msg):
    sys.exit(f"add-model-volume: REFUSED: {msg}")


def args():
    a = sys.argv[1:]
    if not a or a[0].startswith("-"):
        sys.exit(__doc__)
    opts = {"path": a[0], "write": False, "verify": False, "size_ok": False, "activate": False}
    i = 1
    while i < len(a):
        k = a[i]
        if k == "--write":
            opts["write"] = True
        elif k == "--verify":
            opts["verify"] = True
        elif k == "--size-ok":
            opts["size_ok"] = True
        elif k == "--activate":
            opts["activate"] = True
        elif k == "--volume2":
            global VOL
            VOL = TYPE_VOL2
        elif k in ("--confirm", "--expect-p3", "--expect-hash", "--expect-model-hash", "--model", "--stage-model") and i + 1 < len(a):
            opts[k[2:].replace("-", "_")] = a[i + 1]
            i += 1
        else:
            fail(f"unknown argument {k!r}")
        i += 1
    modes = [m for m in ("write", "verify", "activate") if opts[m]] + (["stage"] if opts.get("stage_model") else [])
    if len(modes) > 1:
        fail(f"{' and '.join(modes)} are separate runs")
    if (opts.get("stage_model") or opts["activate"]) and opts.get("confirm") != opts["path"]:
        fail("--stage-model / --activate need --confirm <the same device path>")
    if opts["activate"] and not opts.get("expect_model_hash"):
        fail("--activate needs --expect-model-hash HEX (the staged container's sha256, from --stage-model)")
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
    """(bytes for half A, the manifest's length = the container's). A bare HQMODEL1 container, or an HQMSIG1 package
    (block + container): then the bytes are the whole package and the length is the container's."""
    with open(path, "rb") as c:
        b = c.read()
    cont = b[SIG_BYTES:] if b[:8] == SIG_MAGIC else b
    if b[:8] == SIG_MAGIC:
        glen, clen = struct.unpack_from("<QQ", b, 8)
        if glen == 0 or clen != len(cont) or hashlib.sha256(cont).digest() != b[24:56]:
            fail(f"{path}: an HQMSIG1 package whose header does not match its container")
        if glen != 1:
            fail(f"{path}: the package is generation {glen}; this tool writes generation 1 (re-sign with --gen 1)")
    if cont[:8] != b"HQMODEL1":
        fail(f"{path} is not an HQMODEL1 container (or an HQMSIG1 package of one)")
    total = struct.unpack_from("<Q", cont, 40)[0]
    if total != len(cont) or len(b) > MODEL_HALF * SECTOR:
        fail(f"{path}: declared {total} B, container {len(cont)} B, file {len(b)} B, half {MODEL_HALF * SECTOR} B")
    return b, len(cont)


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
    if VOL in types:
        fail(f"a model volume (type {VOL:#04x}) already exists")
    if VOL == TYPE_VOL2 and TYPE_P3 not in types:
        fail("--volume2 needs the first model volume (type 0xDB) to exist")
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
    p3s = [e for e in es if e[1] == VOL]
    types = [e[1] for e in es if e[1] != 0]
    if len(p3s) != 1 or p3s[0][2] != expect_p3 or p3s[0][3] != P3_SECT:
        fail(f"expected one p3 at LBA {expect_p3} ({P3_SECT} sectors), found {p3s}")
    if TYPE_P1 not in types or TYPE_P2 not in types:
        fail("p1/p2 entries missing after the write")
    # The first volume may have the second after it; the second lies after everything else, the first included.
    others_end = max([KEYSTORE_END] + [e[2] + e[3] for e in es if e[1] not in (0, VOL) and (VOL == TYPE_VOL2 or e[1] != TYPE_VOL2)])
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
        skip = 16 if read_at(f, expect_p3 + MAN_SECT, 1)[:8] == SIG_MAGIC else 0  # a signed package: the container
        mh = hashlib.sha256(read_at(f, expect_p3 + MAN_SECT + skip, n)[:length]).hexdigest()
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


def existing_p3(f):
    """(p3 start LBA, manifest copy 0, copy 1, active half 1|2, generation) of the EXISTING model volume."""
    mbr = read_at(f, 0, 1)
    if mbr[510:512] != b"\x55\xaa":
        fail("LBA 0 has no MBR signature")
    p3s = [e for e in entries(mbr) if e[1] == VOL]
    if len(p3s) != 1:
        fail(f"expected exactly one model volume (type {VOL:#04x}), found {len(p3s)}")
    _, _, start, size = p3s[0]
    if size != P3_SECT:
        fail(f"p3 is {size} sectors, not {P3_SECT}")
    head = read_at(f, start, 2)
    c0, c1 = head[:SECTOR], head[SECTOR:]
    if c0 != c1 or c0[:8] != MAGIC:
        fail("the two manifest copies differ or are not HQMVOL1")
    _, active, gen, half, first, length = struct.unpack_from("<IIQQQQ", c0, 8)
    if (half, first) != (MODEL_HALF, MAN_SECT) or active not in (1, 2):
        fail(f"unexpected manifest: active {active} half {half} first {first}")
    return start, c0, active, gen, length


def half_lba(p3, half):
    return p3 + MAN_SECT + (half - 1) * MODEL_HALF


def stage(f, path, container_path):
    """Write a container into the INACTIVE half of an existing p3 and read it back (cache dropped). The manifest
    is NOT changed: the active half keeps serving until `--activate`."""
    p3, man, active, gen, _ = existing_p3(f)
    inactive = 3 - active
    model, clen = load_container(container_path)
    if clen != len(model):
        fail("--stage-model takes a bare HQMODEL1 container; a signed HQMSIG1 package goes over the kernel model upload "
             "(model-begin .. model-activate, bench feature modelup)")
    mh = hashlib.sha256(model).hexdigest()
    before = hash_range(f, 1, p3)
    lba = half_lba(p3, inactive)
    print(f"stage: p3 at LBA {p3}, half {'AB'[active - 1]} active (gen {gen}); writing {len(model)} B into half "
          f"{'AB'[inactive - 1]} at LBA {lba}, sha256 {mh}")
    pad = (-len(model)) % SECTOR
    f.seek(lba * SECTOR)
    step = 1 << 22
    for o in range(0, len(model), step):
        f.write(model[o:o + step])
    if pad:
        f.write(bytes(pad))
    drop_cache(f)
    n = (len(model) + SECTOR - 1) // SECTOR
    h = hashlib.sha256()
    left, at = len(model), lba
    while left > 0:
        k = min(1 << 13, (left + SECTOR - 1) // SECTOR)
        b = read_at(f, at, k)
        h.update(b[:min(left, k * SECTOR)])
        left -= k * SECTOR
        at += k
    if h.hexdigest() != mh:
        fail("staged container read-back differs: CHECK THE CARD")
    if read_at(f, p3, 2) != man + man:
        fail("the manifest changed during staging: CHECK THE CARD")
    if hash_range(f, 1, p3) != before:
        fail("the sectors before p3 CHANGED: CHECK THE CARD")
    print(f"STAGED: half {'AB'[inactive - 1]} holds {len(model)} B sha256 {mh} (read back, cache dropped); the manifest "
          f"still names half {'AB'[active - 1]}; p1/p2/DataVolume unchanged. Next: --activate --expect-model-hash {mh}")


def activate(f, expect_hash):
    """Flip the manifest to the inactive half after re-hashing it (cache dropped): generation + 1."""
    p3, man, active, gen, _ = existing_p3(f)
    inactive = 3 - active
    lba = half_lba(p3, inactive)
    head = read_at(f, lba, 1)
    if head[:8] != b"HQMODEL1":
        fail(f"half {'AB'[inactive - 1]} does not start with an HQMODEL1 container")
    length = struct.unpack_from("<Q", head, 40)[0]
    if not 0 < length <= MODEL_HALF * SECTOR:
        fail(f"half {'AB'[inactive - 1]}: container length {length} out of range")
    h, left, at = hashlib.sha256(), length, lba
    while left > 0:
        k = min(1 << 13, (left + SECTOR - 1) // SECTOR)
        b = read_at(f, at, k)
        h.update(b[:min(left, k * SECTOR)])
        left -= k * SECTOR
        at += k
    if h.hexdigest() != expect_hash:
        fail(f"half {'AB'[inactive - 1]} sha256 {h.hexdigest()} != expected {expect_hash}")
    new = manifest_sector(inactive, gen + 1, length)
    f.seek(p3 * SECTOR)
    f.write(new + new)
    drop_cache(f)
    if read_at(f, p3, 2) != new + new:
        fail("manifest read-back differs: CHECK THE CARD")
    print(f"ACTIVATED: half {'AB'[inactive - 1]} (gen {gen + 1}, {length} B, sha256 {expect_hash}); half "
          f"{'AB'[active - 1]} kept as the previous model")


def main():
    o = args()
    if o.get("stage_model") or o["activate"]:
        with open(o["path"], "r+b") as f:
            check_device(o["path"], dev_sectors(f), o["size_ok"])
            if o["activate"]:
                activate(f, o["expect_model_hash"])
            else:
                stage(f, o["path"], o["stage_model"])
        return
    path = o["path"]
    with open(path, "r+b" if o["write"] else "rb") as f:
        total = dev_sectors(f)
        check_device(path, total, o["size_ok"])
        if o["verify"]:
            verify(f, total, int(o["expect_p3"]), o["expect_hash"], o.get("expect_model_hash"))
            return
        model, mlen = load_container(o["model"]) if o.get("model") else (None, 0)
        mbr, es, slot, p3, total = plan(f)
        print(f"device {path}: {total} sectors ({total * SECTOR >> 30} GiB)")
        for i, t, s, n in es:
            print(f"  MBR entry {i}: type {t:#04x} start {s} sectors {n}")
        print(f"plan: model volume type {VOL:#04x} in entry {slot}, LBA {p3} .. {p3 + P3_SECT} ({P3_SECT} sectors: "
              f"{MAN_SECT} manifest + 2 halves of {MODEL_HALF})")
        before = hash_range(f, 1, p3)
        print(f"sha256 LBA 1..{p3} (p1, p2/DataVolume, keystore window, gaps) BEFORE: {before}")
        if not o["write"]:
            print("dry run: nothing written (add --write --confirm <device> to apply)")
            return
        new = bytearray(mbr)
        struct.pack_into("<BBBBBBBBII", new, 446 + 16 * slot, 0, 0xFE, 0xFF, 0xFF, VOL, 0xFE, 0xFF, 0xFF, p3, P3_SECT)
        man = manifest_sector(1, 1, mlen) if model else manifest_sector()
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
            model_hash = hashlib.sha256(model[len(model) - mlen:]).hexdigest()  # the container's (what --verify hashes)
            print(f"model: {len(model)} B in half A (LBA {p3 + MAN_SECT}), container {mlen} B sha256 {model_hash}, read back")
        after = hash_range(f, 1, p3)
        print(f"sha256 LBA 1..{p3} AFTER:  {after}")
        if after != before:
            fail("the sectors before p3 CHANGED: CHECK THE CARD")
        print(f"WRITTEN: p3 in entry {slot} at LBA {p3}; LBA 0 changed only in that entry; p1, p2/DataVolume and "
              "the keystore window unchanged (read back, cache dropped)")
        print(f"next, after the gadget re-enumerates: add-model-volume.py {path} {'--volume2 ' if VOL == TYPE_VOL2 else ''}--verify --expect-p3 {p3} "
              f"--expect-hash {before}" + (f" --expect-model-hash {model_hash}" if model_hash else ""))


if __name__ == "__main__":
    main()
