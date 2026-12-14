#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""m5-mkloader — pack an RK3576 USB-maskrom loader that boots MAINLINE code from RAM, with open tools only.

The RK3576 BootROM's USB download (what FriendlyElec's Windows RKDevTool does) is, verified against their own
MiniLoaderAll.bin (docs/design/heqk-nanopi-m5-maskrom-usb-2026-12-13.md):
  0x471 #1  an RKNS v2 header (2 KiB) describing image 0 = the DDR blob and image 1 = the 0x472 payload,
            each with a SHA-256 over its zero-padded sectors, a header SHA-256 at 0x600, and the "boot1"
            word at 0x60 (0x100 = rkbin's 1 GHz hrtimer; 0 for our mainline chain, which runs at 24 MHz);
  0x471 #2  the DDR blob, plain;
  0x472     the payload, plain (FriendlyElec: their usbplug; us: mainline U-Boot's SPL + FIT).
No RC4: the container's rc4Flag = 1 (= RC4 disabled) and its entries are stored plain.

The header comes from the pinned mainline `mkimage -T rksd` (it reproduces FriendlyElec's UsbHead byte for
byte, see --selftest); this tool only slices it and writes the "LDR " container that `rkdeveloptool db` sends
as stored, with Rockchip's CRC32 (MSB-first, polynomial 0x04C10DB7, init 0) appended.

  m5-mkloader.py --ddr u-boot-rockchip-usb471.bin --payload u-boot-rockchip-usb472.bin --out m5-maskrom.bin
  m5-mkloader.py --selftest ~/heqk-m5-bench/vendor/friendlywrt25-images-20280806.tgz
"""
import argparse
import datetime
import hashlib
import os
import struct
import subprocess
import sys
import tarfile
import tempfile

MKIMAGE = os.path.expanduser("~/heqk-m5-bench/fw/mkimage")
SECTOR = 512
HDR_SIZE = 102          # rk_boot_header, packed
ENT_SIZE = 57           # rk_boot_entry, packed
ENTRY_471, ENTRY_472 = 1, 2
CHIP_RK3576 = 0x33353736  # "6753" little-endian, as rkbin writes it


def _crc_table():
    t = []
    for i in range(256):
        c = i << 24
        for _ in range(8):
            c = ((c << 1) ^ 0x04C10DB7) if c & 0x80000000 else (c << 1)
        t.append(c & 0xFFFFFFFF)
    return t


_TAB = _crc_table()


def rk_crc32(data):
    acc = 0
    for b in data:
        acc = ((acc << 8) & 0xFFFFFFFF) ^ _TAB[(acc >> 24) ^ b]
    return acc


def rkns_image(ddr, payload, boot1=0):
    """Run mkimage -T rksd (RK3576, header v2) and return (head, ddr_padded, payload_padded)."""
    with tempfile.TemporaryDirectory() as d:
        a, b, out = (os.path.join(d, n) for n in ("ddr.bin", "pay.bin", "out.img"))
        open(a, "wb").write(ddr)
        open(b, "wb").write(payload)
        subprocess.run([MKIMAGE, "-n", "rk3576", "-T", "rksd", "-d", f"{a}:{b}", out], check=True,
                       stdout=subprocess.DEVNULL)
        img = bytearray(open(out, "rb").read())
    if img[:4] != b"RKNS":
        sys.exit("mkimage did not produce an RKNS v2 header")
    if boot1:
        img[0x60:0x64] = struct.pack("<I", boot1)
        img[0x600:0x620] = hashlib.sha256(bytes(img[:0x600])).digest()
    ents = []
    for i in range(2):
        so = struct.unpack_from("<I", img, 0x78 + 88 * i)[0]
        cnt, off = so >> 16, so & 0xFFFF
        ents.append(bytes(img[off * SECTOR:(off + cnt) * SECTOR]))
    head = bytes(img[:2048])
    # self-check: every hash in the header matches the slices we will send
    for i, data in enumerate(ents):
        if img[0x78 + 88 * i + 24:0x78 + 88 * i + 56] != hashlib.sha256(data).digest():
            sys.exit(f"image {i} hash mismatch in the generated header")
    if head[0x600:0x620] != hashlib.sha256(head[:0x600]).digest():
        sys.exit("header hash mismatch")
    return head, ents[0], ents[1]


def ldr_container(entries471, entries472, when=None):
    """entries: list of (name, data, delay_ms). Returns the LDR container bytes incl. the CRC32 tail."""
    when = when or datetime.datetime.now()
    n471, n472 = len(entries471), len(entries472)
    off471 = HDR_SIZE
    off472 = off471 + n471 * ENT_SIZE
    offldr = off472 + n472 * ENT_SIZE
    hdr = struct.pack("<IHII", 0x2052444C, HDR_SIZE, 0x0100, 0x01030000)
    hdr += struct.pack("<HBBBBB", when.year, when.month, when.day, when.hour, when.minute, when.second)
    hdr += struct.pack("<I", CHIP_RK3576)
    hdr += struct.pack("<BIB", n471, off471, ENT_SIZE)
    hdr += struct.pack("<BIB", n472, off472, ENT_SIZE)
    hdr += struct.pack("<BIB", 0, offldr, ENT_SIZE)
    hdr += struct.pack("<BB", 0, 1)  # signFlag 0, rc4Flag 1 (= RC4 disabled, entries stored plain)
    hdr += b"\0" * (HDR_SIZE - len(hdr))
    assert len(hdr) == HDR_SIZE
    data_off = offldr
    table, blobs = b"", b""
    for etype, group in ((ENTRY_471, entries471), (ENTRY_472, entries472)):
        for name, data, delay in group:
            nm = name.encode("utf-16le")[:40].ljust(40, b"\0")
            table += struct.pack("<BI", ENT_SIZE, etype) + nm + struct.pack("<III", data_off, len(data), delay)
            blobs += data
            data_off += len(data)
    body = hdr + table + blobs
    return body + struct.pack("<I", rk_crc32(body))


def parse_ldr(buf):
    """Minimal parser mirroring rkdeveloptool's checks: CRC tail, tag, rc4Flag, entries."""
    if struct.unpack_from("<I", buf, len(buf) - 4)[0] != rk_crc32(buf[:-4]):
        return None, "CRC mismatch"
    if struct.unpack_from("<I", buf, 0)[0] not in (0x544F4F42, 0x2052444C):
        return None, "bad tag"
    n471, o471, s471, n472, o472, s472 = struct.unpack_from("<BIBBIB", buf, 25)
    rc4 = buf[44]
    out = []
    for grp, n, o, s in (("471", n471, o471, s471), ("472", n472, o472, s472)):
        for k in range(n):
            e = o + k * s
            name = buf[e + 5:e + 45].decode("utf-16le").split("\0")[0]
            doff, dsz, dly = struct.unpack_from("<III", buf, e + 45)
            out.append((grp, name, buf[doff:doff + dsz], dly))
    return (rc4, out), None


def selftest(vendor_tgz):
    with tarfile.open(vendor_tgz) as t:
        ldr = t.extractfile([m for m in t.getmembers() if m.name.endswith("MiniLoaderAll.bin")][0]).read()
    ok = True
    parsed, err = parse_ldr(ldr)
    print(f"{'ok  ' if parsed else 'FAIL'} Rockchip CRC32 (0x04C10DB7, MSB-first) verifies the vendor MiniLoaderAll{'' if parsed else ': ' + err}")
    ok &= parsed is not None
    rc4, ents = parsed
    by = {(g, n): (d, dl) for g, n, d, dl in ents}
    vhead = by[("471", "UsbHead")][0]
    vddr = next(d for (g, n), (d, _) in by.items() if g == "471" and "ddr" in n.lower())
    vplug = next(d for (g, n), (d, _) in by.items() if g == "472")
    print(f"ok   vendor container: rc4Flag={rc4} (1 = disabled), 471 = UsbHead + DDR, 472 = usbplug")
    head, ddr, plug = rkns_image(vddr, vplug, boot1=0x100)
    same = head == vhead and ddr == vddr and plug == vplug
    print(f"{'ok  ' if same else 'FAIL'} mkimage-built RKNS v2 header (boot1=0x100) == vendor UsbHead, byte for byte; slices == vendor entries")
    ok &= same
    ours = ldr_container([("UsbHead", head, 1), ("ddr", ddr, 1)], [("usbplug", plug, 0)])
    p2, err2 = parse_ldr(ours)
    rt = p2 is not None and [(g, n, d, dl) for g, n, d, dl in p2[1]] == \
        [("471", "UsbHead", vhead, 1), ("471", "ddr", vddr, 1), ("472", "usbplug", vplug, 0)]
    print(f"{'ok  ' if rt else 'FAIL'} our LDR container round-trips (CRC, rc4Flag=1, entries/delays as the vendor's){'' if rt else ': ' + str(err2)}")
    ok &= rt
    return ok


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ddr")
    ap.add_argument("--payload")
    ap.add_argument("--out")
    ap.add_argument("--boot1", type=lambda s: int(s, 0), default=0,
                    help="RKNS boot1 word at 0x60 (default 0: 24 MHz timer, the mainline chain; rkbin uses 0x100)")
    ap.add_argument("--selftest", metavar="VENDOR_SET_TGZ")
    a = ap.parse_args()
    if not os.path.exists(MKIMAGE):
        sys.exit(f"needs the pinned mkimage at {MKIMAGE} (tools/build/m5-firmware-build.sh)")
    if a.selftest:
        sys.exit(0 if selftest(a.selftest) else 1)
    if not (a.ddr and a.payload and a.out):
        ap.error("--ddr, --payload and --out are required (or --selftest)")
    head, ddr, pay = rkns_image(open(a.ddr, "rb").read(), open(a.payload, "rb").read(), a.boot1)
    blob = ldr_container([("UsbHead", head, 1), ("ddr", ddr, 1)], [("uboot", pay, 0)])
    open(a.out, "wb").write(blob)
    p, err = parse_ldr(blob)
    if not p:
        sys.exit(f"generated loader does not parse: {err}")
    print(f"{a.out}: {len(blob)} B, 471 = RKNS head + DDR ({len(ddr)} B), 472 = payload ({len(pay)} B), boot1={a.boot1:#x}, "
          f"sha256 {hashlib.sha256(blob).hexdigest()[:16]}…")


if __name__ == "__main__":
    main()
