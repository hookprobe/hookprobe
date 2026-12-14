#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 62 (M1b): synthetic test for iot23_hqdb.py (documentation addresses only). Run: python3 -I test_iot23_hqdb.py"""
import json, os, struct, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))

A, B, C = "192.0.2.10", "198.51.100.7", "203.0.113.9"


def ip(s):
    return bytes(int(x) for x in s.split("."))


def frame(src, dst, proto, sp=0, dp=0):
    l4 = struct.pack(">HH", sp, dp) + bytes(16) if proto in (6, 17) else bytes(8)
    iph = bytes([0x45, 0]) + struct.pack(">H", 20 + len(l4)) + bytes(5) + bytes([proto]) + bytes(2) + ip(src) + ip(dst)
    return bytes(12) + b"\x08\x00" + iph + l4


def arp():
    return bytes(12) + b"\x08\x06" + bytes(28)


def write_pcap(path, items):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for t, fr in items:
            f.write(struct.pack("<IIII", int(t), int((t % 1) * 1e6), len(fr), len(fr)) + fr)


def write_conn(path, rows):
    cols = ("ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto service duration orig_bytes resp_bytes conn_state "
            "local_orig local_resp missed_bytes history orig_pkts orig_ip_bytes resp_pkts resp_ip_bytes").split()
    with open(path, "w") as f:
        f.write("#fields\t" + "\t".join(cols) + "\ttunnel_parents   label   detailed-label\n")
        for ts, o, op, r, rp, pr, dur, lab, det in rows:
            v = [str(ts), "C", o, str(op), r, str(rp), pr, "-", dur] + ["-"] * 11
            f.write("\t".join(v) + "\t-   %s   %s\n" % (lab, det))


def run(rows, items, extra=()):
    d = tempfile.mkdtemp()
    write_pcap(d + "/c.pcap", items); write_conn(d + "/c.log", rows)
    out = subprocess.run([sys.executable, "-I", HERE + "/iot23_hqdb.py", d + "/c.img", d + "/c.pcap", d + "/c.log", *extra],
                         capture_output=True, text=True)
    return out, d


def labels_in(img):
    with open(img, "rb") as f:
        h = f.read(512); n = struct.unpack("<Q", h[8:16])[0]; k = h[16]
        names = [h[64 + 16 * i:80 + 16 * i].rstrip(b"\0").decode() for i in range(k)]
        out = []
        for _ in range(n):
            ts, li, _z, ln = struct.unpack("<QBBH", f.read(12)); f.read(ln); out.append(names[li])
    return out


ROWS = [(100.0, A, 4000, B, 23, "tcp", "2.0", "Malicious", "PartOfAHorizontalPortScan"),
        (100.5, A, 5000, C, 53, "udp", "-", "Benign", "-"),
        (200.0, A, 0, B, 0, "icmp", "1.0", "Malicious", "C&C")]


def test_match_both_directions_and_icmp():
    items = [(100.1, frame(A, B, 6, 4000, 23)), (101.9, frame(B, A, 6, 23, 4000)),   # in the TCP connection, both ways
             (100.5, frame(A, C, 17, 5000, 53)),                                       # zero-duration UDP, same time
             (200.4, frame(B, A, 1)),                                                  # ICMP, ports ignored
             (150.0, frame(A, B, 6, 4000, 23)),                                        # same tuple, outside any connection
             (150.1, arp())]
    out, d = run(ROWS, items)
    assert out.returncode == 0, out.stderr
    assert labels_in(d + "/c.img") == ["scan", "scan", "benign", "cc", "unmatched", "unmatched"], labels_in(d + "/c.img")


def test_cap_and_unknown_label():
    items = [(100.1 + i * 0.01, frame(A, B, 6, 4000, 23)) for i in range(5)]
    out, d = run(ROWS, items, ("--max-frames", "3"))
    j = json.loads(out.stdout)
    assert j["written"] == 3 and j["over_cap"] == 2
    out, _ = run(ROWS + [(1.0, A, 1, B, 2, "tcp", "-", "Malicious", "Brand-New")], items)
    assert out.returncode != 0 and "unknown IoT-23 label" in out.stderr + out.stdout


if __name__ == "__main__":
    for k, f in sorted(globals().items()):
        if k.startswith("test_"):
            f(); print("ok", k)
