#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 94 section 9: a SYNTHETIC zip shaped like the archive (all 34 classes, 3 benign files, a README, a directory
entry, one pcapng member), for the mechanics check only. Never the real archive.
Usage: m94_synth.py OUT.zip <bench dir>"""
import struct, zipfile, sys, io
sys.path.insert(0, sys.argv[2]); from ciciot_select import CLASSES
PI = bytes.fromhex("dca632c9e6f4"); DEV = bytes.fromhex("020000000001"); GW = bytes.fromhex("020000000002")
def ip(src, dst, proto, l4):
    tot = 20 + len(l4)
    return struct.pack(">BBHHHBBH4s4s", 0x45, 0, tot, 0, 0, 64, proto, 0, bytes(src), bytes(dst)) + l4
def tcp(sp, dp, flags): return struct.pack(">HHIIBBHHH", sp, dp, 0, 0, 0x50, flags, 1024, 0, 0)
def udp(sp, dp, n): return struct.pack(">HHHH", sp, dp, 8 + n, 0) + bytes(n)
def eth(dst, src, payload): return dst + src + b"\x08\x00" + payload
def frames(kind):
    t = 1_700_000_000_000_000; out = []
    for i in range(3000):        # background: a device talking to the gateway, 1 frame / 10 ms
        out.append((t + i * 10_000, eth(GW, DEV, ip([192,168,1,10], [192,168,1,1], 17, udp(5000, 53, 40)))))
    if kind == "syn":
        for i in range(20000):   # Pi SYN flood at 1 frame / 50 us to one victim, many ports
            out.append((t + i * 50, eth(DEV, PI, ip([192,168,1,50], [192,168,1,10], 6, tcp(40000 + i % 20000, 80, 0x02)))))
    out.sort(key=lambda x: x[0]); return out
def pcap(fr):
    b = io.BytesIO(); b.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for ts, f in fr: b.write(struct.pack("<IIII", ts // 10**6, ts % 10**6, len(f), len(f)) + f)
    return b.getvalue()
def pcapng(fr):
    b = io.BytesIO()
    shb = struct.pack("<IIIHHq", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1) + struct.pack("<I", 28); b.write(shb)
    idb = struct.pack("<IIHHI", 1, 20, 1, 0, 65535) + struct.pack("<I", 20); b.write(idb)
    for ts, f in fr:
        pad = -len(f) % 4; bl = 32 + len(f) + pad
        b.write(struct.pack("<IIIIIII", 6, bl, 0, ts >> 32, ts & 0xffffffff, len(f), len(f)) + f + bytes(pad) + struct.pack("<I", bl))
    return b.getvalue()
with zipfile.ZipFile(sys.argv[1], "w", zipfile.ZIP_DEFLATED) as z:
    z.writestr("PCAP/README.txt", "synthetic")
    z.writestr(zipfile.ZipInfo("PCAP/Benign/"), "")
    for c, cat in CLASSES:
        n = 3 if cat == "Benign" else 1
        for k in range(n):
            kind = "syn" if c == "DDoS-SYN_Flood" else "bg"
            fr = frames(kind)
            data = pcapng(fr) if c == "DoS-UDP_Flood" else pcap(fr)
            z.writestr("PCAP/%s/%s%d.pcap" % (c, c, k), data)
