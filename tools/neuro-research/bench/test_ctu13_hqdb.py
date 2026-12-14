#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 62 §7 (M1b-2): synthetic test for ctu13_hqdb.py. Run: python3 -I test_ctu13_hqdb.py"""
import datetime, json, os, struct, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from test_iot23_hqdb import ip, write_pcap, labels_in, arp  # noqa: E402

BOT, R1, R2 = "147.32.0.10", "198.51.100.7", "203.0.113.9"
T0 = 1_313_000_000.0                      # pcap time (UTC); binetflow is written 2 h ahead (local wall time)


def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack(">%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def frame(src, dst, proto, sp=0, dp=0, payload=b"hello!"):
    if proto == 6:
        l4 = struct.pack(">HHIIBBHHH", sp, dp, 1, 0, 0x50, 0x02, 1024, 0, 0) + payload
        co = 16
    elif proto == 17:
        l4 = struct.pack(">HHHH", sp, dp, 8 + len(payload), 0) + payload
        co = 6
    else:
        l4 = bytes([8, 0, 0, 0, 0, 1, 0, 1]) + payload
        co = None
    s, d = ip(src), ip(dst)
    if co is not None:
        c = csum(s + d + struct.pack(">BBH", 0, proto, len(l4)) + l4)
        l4 = l4[:co] + struct.pack(">H", c) + l4[co + 2:]
    h = bytearray(bytes([0x45, 0]) + struct.pack(">HHHBBH", 20 + len(l4), 1, 0, 64, proto, 0) + s + d)
    h[10:12] = struct.pack(">H", csum(bytes(h)))
    return bytes(12) + b"\x08\x00" + bytes(h) + l4


def checks_ok(fr):
    h = fr[14:34]
    if csum(h) != 0:
        return False
    p = h[9]
    if p in (6, 17):
        l4 = fr[34:]
        return csum(h[12:20] + struct.pack(">BBH", 0, p, len(l4)) + l4) == 0
    return True


def row(t, dur, proto, a, ap, b, bp, label):
    st = (datetime.datetime(1970, 1, 1) + datetime.timedelta(seconds=t + 7200)).strftime("%Y/%m/%d %H:%M:%S.%f")
    return "%s,%s,%s,%s,%s,   ->,%s,%s,S_,0,0,2,120,60,%s\n" % (st, dur, proto, a, ap, b, bp, label)


def run(extra=()):
    d = tempfile.mkdtemp()
    with open(d + "/f.binetflow", "w") as f:
        f.write("StartTime,Dur,Proto,SrcAddr,Sport,Dir,DstAddr,Dport,State,sTos,dTos,TotPkts,TotBytes,SrcBytes,Label\n")
        f.write(row(T0, 2.0, "tcp", BOT, 1030, R1, 25, "flow=From-Botnet-V42-TCP-Attempt-SPAM"))
        f.write(row(T0 + 1, 0.5, "udp", BOT, 1031, R2, 53, "flow=From-Botnet-V42-UDP-DNS"))
        f.write(row(T0 + 2, 1.0, "tcp", BOT, 1032, R2, 8080, "flow=From-Botnet-V42-TCP-CC16-HTTP-Not-Encrypted"))
        f.write(row(T0 + 3, 1.0, "icmp", BOT, "0x0008", R1, "0x0000", "flow=Background-Established-cmpgw-CVUT"))
        f.write(row(T0 + 4, 1.0, "tcp", BOT, 1033, R1, 80, "flow=From-Normal-V42-Grill"))
    items = [(T0 + 0.1, frame(BOT, R1, 6, 1030, 25)), (T0 + 1.9, frame(R1, BOT, 6, 25, 1030)),
             (T0 + 1.2, frame(BOT, R2, 17, 1031, 53)), (T0 + 2.5, frame(R2, BOT, 6, 8080, 1032)),
             (T0 + 3.5, frame(R1, BOT, 1)), (T0 + 4.2, frame(BOT, R1, 6, 1033, 80)),
             (T0 + 9.0, frame(BOT, R1, 6, 1030, 25)), (T0 + 9.1, arp())]
    write_pcap(d + "/c.pcap", sorted(items, key=lambda x: x[0]))
    out = subprocess.run([sys.executable, "-I", HERE + "/ctu13_hqdb.py", d + "/c.img", d + "/c.pcap", d + "/f.binetflow", *extra],
                         capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout), d


def frames_in(img):
    with open(img, "rb") as f:
        h = f.read(512); n = struct.unpack("<Q", h[8:16])[0]
        res = []
        for _ in range(n):
            _ts, _li, _z, ln = struct.unpack("<QBBH", f.read(12)); res.append(f.read(ln))
    return res


def test_labels_and_auto_tz():
    j, d = run()
    assert j["offset_s"] == 7200, j
    assert labels_in(d + "/c.img") == ["bot-spam", "bot-dns", "bot-spam", "bot-cc", "background", "benign", "unmatched", "unmatched"], labels_in(d + "/c.img")


def test_remap_keeps_checksums():
    j, d = run(("--remap", "147.32.0.0/16=10.32.0.0/16"))
    frs = frames_in(d + "/c.img")
    ipf = [f for f in frs if f[12:14] == b"\x08\x00"]
    assert j["remapped"] == len(ipf) == 7, j
    assert all(checks_ok(f) for f in ipf)
    assert all(ip("10.32.0.10") in (f[26:30], f[30:34]) for f in ipf)
    assert labels_in(d + "/c.img")[:6] == ["bot-spam", "bot-dns", "bot-spam", "bot-cc", "background", "benign"]


if __name__ == "__main__":
    for k, f in sorted(globals().items()):
        if k.startswith("test_"):
            f(); print("ok", k)
