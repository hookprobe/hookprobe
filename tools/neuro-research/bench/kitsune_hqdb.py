#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 60 (M1a): one Kitsune capture -> one HQDB1 detbench corpus with PER-FRAME labels.

tools/detbench/pcap2hqdb.py labels whole files; Kitsune labels each frame (labels CSV, one row per frame in frame
order, last column 0 = benign, else attack). This writes the same HQDB1 format (os/kernel/kernel/src/detbench.rs)
with label 0 = "benign" and label 1 = the attack class, so the kernel's per-label alert counts split by the frame
that fired them.

Kitsune frames are truncated to 200 bytes for privacy. detbench replays whole frames, so each truncated frame is
zero-padded to its original length: headers intact, payload zero (DET-01's metadata-only rule, hdrstrip.py).
Frames whose original length exceeds 1518 bytes, or under 14, are skipped (as pcap2hqdb) and counted.
Timestamps keep their real spacing (the kernel replays from the first frame). Frames stay in capture order (the
labels are by frame index); a frame stamped earlier than the one before it gets the previous time (counted as
ts_clamped), so the detectors' clock never runs backwards. Classic pcap and pcapng are both read.

Input: a classic pcap or pcapng, and the labels CSV.
The row count must equal the frame count, or the tool stops.
Usage: kitsune_hqdb.py OUT.img CLASS capture.pcap labels.csv
"""
import csv, json, struct, sys


def frames_ng(f):
    """pcapng: Section Header, Interface Description (link type, if_tsresol) and Enhanced / Simple Packet blocks.
    Little- or big-endian sections; only Ethernet interfaces are accepted."""
    ifs, e = [], "<"
    while True:
        h = f.read(8)
        if len(h) < 8:
            return
        btype = struct.unpack("<I", h[:4])[0]
        if btype == 0x0A0D0D0A:
            bom = f.read(4)
            e = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            blen = struct.unpack(e + "I", h[4:8])[0]
            f.read(blen - 12); ifs = []
            continue
        btype, blen = struct.unpack(e + "II", h)
        body = f.read(blen - 8)
        if btype == 1:                                   # IDB
            link = struct.unpack(e + "H", body[:2])[0]
            res, o = 6, 8
            while o + 4 <= len(body) - 4:
                code, ln = struct.unpack(e + "HH", body[o:o + 4])
                if code == 0:
                    break
                if code == 9 and ln >= 1:
                    res = body[o + 4]
                o += 4 + ln + (-ln % 4)
            if link != 1:
                sys.exit("pcapng interface link type %d, need Ethernet (1)" % link)
            ifs.append(res)
        elif btype == 6:                                 # EPB
            iid, hi, lo, incl, orig = struct.unpack(e + "IIIII", body[:20])
            t = (hi << 32) | lo
            r = ifs[iid] if iid < len(ifs) else 6
            us = t // (10 ** ((r & 0x7F) - 6)) if not (r & 0x80) and (r & 0x7F) >= 6 else (t * 10 ** (6 - (r & 0x7F)) if not (r & 0x80) else t * 1_000_000 >> (r & 0x7F))
            yield us, body[20:20 + incl], orig
        elif btype == 3:                                 # SPB (no timestamp)
            orig = struct.unpack(e + "I", body[:4])[0]
            yield 0, body[4:4 + min(orig, len(body) - 8)], orig


def frames(path):
    with open(path, "rb") as f:
        d = f.read(24)
        if d[:4] == b"\x0a\x0d\x0d\x0a":
            f.seek(0)
            yield from frames_ng(f)
            return
        magic = struct.unpack("<I", d[:4])[0]
        if magic in (0xa1b2c3d4, 0xa1b23c4d):
            e = "<"
        elif magic in (0xd4c3b2a1, 0x4d3cb2a1):
            e = ">"
        else:
            sys.exit(f"{path}: not a classic pcap")
        nano = magic in (0xa1b23c4d, 0x4d3cb2a1)
        if struct.unpack(e + "I", d[20:24])[0] != 1:
            sys.exit(f"{path}: not Ethernet")
        while True:
            h = f.read(16)
            if len(h) < 16:
                return
            s, frac, incl, orig = struct.unpack(e + "IIII", h)
            yield s * 1_000_000 + (frac // 1000 if nano else frac), f.read(incl), orig


def labels(path):
    out = []
    with open(path, newline="") as f:
        for i, row in enumerate(csv.reader(f)):
            if not row:
                continue
            try:
                out.append(1 if float(row[-1]) != 0 else 0)
            except ValueError:
                if i == 0:
                    continue
                raise
    return out


def main():
    out, cls, pcap, lab = sys.argv[1:5]
    L = labels(lab)
    body = bytearray()
    n = {"frames": 0, "written": 0, "padded": 0, "skipped_len": 0, "benign": 0, "attack": 0, "ts_clamped": 0}
    last = 0
    with open(out + ".tmp", "wb") as o:
        o.write(bytes(512))
        for i, (ts, fr, orig) in enumerate(frames(pcap)):
            n["frames"] += 1
            if i >= len(L):
                continue
            if orig > 1518 or orig < 14:
                n["skipped_len"] += 1
                continue
            if len(fr) < orig:
                fr = fr + bytes(orig - len(fr)); n["padded"] += 1
            li = L[i]
            if ts < last:                    # capture order kept (labels are by frame index); time never runs back
                ts = last; n["ts_clamped"] += 1
            last = ts
            n["attack" if li else "benign"] += 1
            body += struct.pack("<QBBH", ts, li, 0, len(fr)) + fr
            n["written"] += 1
            if len(body) > 1 << 24:
                o.write(body); body = bytearray()
        o.write(body)
        size = o.tell() - 512
        o.write(bytes(-size % 512)); o.write(bytes(1 << 20))
    if n["frames"] != len(L):
        import os; os.remove(out + ".tmp")
        sys.exit(f"label rows {len(L)} != frames {n['frames']}: alignment failed, no corpus written")
    hdr = bytearray(512)
    hdr[:8] = b"HQDB1\0\0\0"
    hdr[8:16] = struct.pack("<Q", n["written"])
    hdr[16] = 2
    for i, name in enumerate(("benign", cls[:15])):
        hdr[64 + i * 16:64 + i * 16 + len(name.encode())] = name.encode()
    with open(out + ".tmp", "r+b") as o:
        o.write(hdr)
    import os; os.replace(out + ".tmp", out)
    print(json.dumps(dict(n, label_rows=len(L), out=out)))


if __name__ == "__main__":
    main()
