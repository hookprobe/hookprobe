#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 99 section 9: a SYNTHETIC zip with the 17 member names doc 99 selects, plus a listing.tsv and a "spent"
selection.json shaped like doc 94's, for the mechanics check only. Never the real archive.
Shapes: an ICMP flood (rule 135), a flagless TCP flood (201 -> 134), a SYN flood (301/130), a LAN-to-LAN UDP flood
(132, 3,000 frames/s for 6 s), the others from a Pi MAC at 1,500 frames/s for 4 s; every other member is background only.
Usage: m99_synth.py <out dir> <bench dir>"""
import csv, io, json, os, struct, sys, zipfile
sys.path.insert(0, sys.argv[2]); from m99_select import TARGETS
PI = bytes.fromhex("dca632c9e6f4"); DEV = bytes.fromhex("020000000001"); GW = bytes.fromhex("020000000002")
def ip(src, dst, proto, l4):
    return struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 0, 0, 64, proto, 0, bytes(src), bytes(dst)) + l4
def tcp(sp, dp, flags): return struct.pack(">HHIIBBHHH", sp, dp, 0, 0, 0x50, flags, 1024, 0, 0)
def udp(sp, dp, n): return struct.pack(">HHHH", sp, dp, 8 + n, 0) + bytes(n)
def icmp(t): return bytes([t, 0, 0, 0, 0, 1, 0, 1]) + bytes(32)
def eth(dst, src, payload): return dst + src + b"\x08\x00" + payload
def frames(kind):
    t = 1_700_000_000_000_000; out = []
    for i in range(3000):
        out.append((t + i * 10_000, eth(GW, DEV, ip([192,168,1,10], [192,168,1,1], 17, udp(5000, 53, 40)))))
    v, a = [192,168,1,10], [192,168,1,50]
    n, step = (18000, 333) if kind == "udp" else (6000, 666)   # the UDP flood must pass rule 132's 2,000/s for 3 s
    for i in range(n):
        ts = t + 1_000_000 + i * step
        if kind == "icmp":
            out.append((ts, eth(DEV, PI, ip(a, v, 1, icmp(8)))))
        elif kind == "tcp0":
            out.append((ts, eth(DEV, PI, ip(a, v, 6, tcp(40000 + i % 20000, 1 + i % 1000, 0x00)))))
        elif kind == "syn":
            out.append((ts, eth(DEV, PI, ip(a, v, 6, tcp(40000 + i % 20000, 80, 0x02)))))
        elif kind == "udp":
            out.append((ts, eth(DEV, PI, ip(a, v, 17, udp(40000 + i % 20000, 1 + i % 1000, 64)))))
    out.sort(key=lambda x: x[0]); return out
def pcap(fr):
    b = io.BytesIO(); b.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for ts, f in fr: b.write(struct.pack("<IIII", ts // 10**6, ts % 10**6, len(f), len(f)) + f)
    return b.getvalue()
KIND = {"DDoS-ICMP_Flood": "icmp", "DDoS-TCP_Flood": "tcp0", "DoS-TCP_Flood": "tcp0", "DDoS-SYN_Flood": "syn",
        "DDoS-UDP_Flood": "udp"}
out = sys.argv[1]; os.makedirs(out, exist_ok=True)
rows, spent = [], []
with zipfile.ZipFile(os.path.join(out, "PCAP.zip"), "w", zipfile.ZIP_DEFLATED) as z:
    for cls, role in TARGETS:
        d = "Benign_Final" if cls == "BenignTraffic" else cls
        for k in ("", "1", "2"):                         # "" is doc 94's spent member, 2 the highest-numbered pick
            name = "%s/%s%s.pcap" % (d, cls, k)
            z.writestr(name, pcap(frames(KIND.get(cls, "bg") if k == "2" else "bg")))
            if k == "":
                spent.append({"class": cls, "member": name})
for i in zipfile.ZipFile(os.path.join(out, "PCAP.zip")).infolist():
    cls = i.filename.split("/")[1].rsplit(".", 1)[0].rstrip("0123456789")
    rows.append({"name": i.filename, "bytes": i.file_size, "compressed": i.compress_size, "method": i.compress_type,
                 "class": cls})
with open(os.path.join(out, "listing.tsv"), "w", newline="") as f:
    w = csv.DictWriter(f, ["name", "bytes", "compressed", "method", "class"], delimiter="\t"); w.writeheader(); w.writerows(rows)
json.dump({"selection": spent}, open(os.path.join(out, "selection.json"), "w"))
print(os.path.getsize(os.path.join(out, "PCAP.zip")))
