#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 119 section 4.1: made-up slow port scans for the replay, to find the edges of rule 113's slow tier (40 closed ports in 30 minutes).

Usage: slow_ports.py make DIR           one recording per case; use --stagger 6000 with tools/detbench/pcap2hqdb.py
       slow_ports.py check REPORT.md    alerts of rule 113 per case, against what the code says"""
import os, struct, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gap_cases as G
# case: (ports, seconds between them, how the target answers, does the code say that it fires?)
CASES = {"benign": (0, 1, "", False), "closed-45-12s": (45, 12, "closed", True), "closed-40-12s": (40, 12, "closed", True), "closed-39-12s": (39, 12, "closed", False),
         "closed-60-29s": (60, 29, "closed", True), "closed-60-60s": (60, 60, "closed", False), "silent-200-12s": (200, 12, "silent", False), "fast-200-silent": (200, .02, "silent", False)}


def make(d):
    os.makedirs(d, exist_ok=True)
    for k, (n, (ports, gap, how, _)) in enumerate(CASES.items()):
        me, mac, to, tm = "10.99.0.%d" % (20 + k), bytes([2, 0, 0, 0, 1, k]), "10.99.0.%d" % (200 + k), bytes([2, 0, 0, 0, 2, k])
        F = [(0, G.ip(me, "93.184.216.34", 6, G.tcp(40000, 443, 1, 0, 2), mac, G.GW)), (0.5, G.ip(to, "93.184.216.34", 6, G.tcp(40000, 443, 1, 0, 2), tm, G.GW))]
        for i in range(ports):
            F.append((1 + i * gap, G.ip(me, to, 6, G.tcp(50000, 100 + i, 7, 0, 2), mac, tm)))
            if how == "closed": F.append((1.001 + i * gap, G.ip(to, me, 6, G.tcp(100 + i, 50000, 0, 8, 0x14), tm, mac)))
        with open(os.path.join(d, n + ".pcap"), "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
            for t, p in F: f.write(struct.pack("<IIII", 1767225600 + int(t), int(t % 1 * 1e6), len(p), len(p)) + p)
    print(" ".join("%s:%s" % (n, os.path.join(d, n + ".pcap")) for n in CASES))


if __name__ == "__main__":
    A = sys.argv[1:]
    if len(A) == 2 and A[0] == "make": make(A[1])
    elif len(A) == 2 and A[0] == "check":
        T = G.tables(open(A[1]).read()); bad = 0
        for n, c in CASES.items():
            g = [t.get(113, {}).get(n, 0) for t in T]; ok = all((x > 0) == c[3] for x in g); bad += not ok
            print("%-16s %3d ports, %5.2f s apart, %-7s rule 113: %s  code says %-5s %s; other rules %s" % (n, *c[:3], g, "alert" if c[3] else "quiet", "ok" if ok else "DIFFERENT", sorted({q for t in T for q, x in t.items() if x.get(n) and q != 113})))
        raise SystemExit(1 if bad else 0)
    else: raise SystemExit(__doc__)
