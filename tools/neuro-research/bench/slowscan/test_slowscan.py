# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Self-test of slowscan on made-up frames. Usage: test_slowscan.py <slowscan binary>"""
import random, struct, subprocess, sys

def fr(s, d, sp, dp, fl):
    ip = lambda a: bytes(int(x) for x in a.split("."))
    return b"\0" * 12 + b"\x08\0" + struct.pack(">BBHHHBBH", 0x45, 0, 40, 0, 0, 64, 6, 0) + ip(s) + ip(d) + struct.pack(">HHIIBBHHH", sp, dp, 0, 0, 0x50, fl, 0, 0, 0)

def run(fs, *a):
    b = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    for t, f in fs:
        b += struct.pack("<IIII", int(t), int(t % 1 * 1e6), len(f), len(f)) + f
    o = subprocess.run([sys.argv[1], "t", *a], input=b, capture_output=True, check=True).stdout.decode()
    m = {}
    for l in o.splitlines():
        c = l.split("\t")
        if c[0] == "M":
            m[c[4], int(c[5])] = max(m.get((c[4], int(c[5])), 0), int(c[6]))
    return m, o

def rules(o):
    return {(c[2], int(c[4])): int(c[5]) for c in (l.split("\t") for l in o.splitlines()) if c[0] == "R"}

T, L = 86400 * 100 + 1000, "192.168.1.5"
pub = lambda i: f"8.{i >> 16 & 255}.{i >> 8 & 255}.{i & 255}"
# 20 new targets a minute for 90 minutes: 60 s ~20, 10 min ~200, 1 h ~1200
m, _ = run([(T + i * 3, fr(L, pub(i), 1024 + i, 23, 2)) for i in range(1800)])
assert 18 <= m["sweep60", 23] <= 21 and 195 <= m["sweep600", 23] <= 201 and 1190 <= m["sweep3600", 23] <= 1201, m
assert not any(k[0] == "dial3600" for k in m), m
assert rules(_) == {("slow", 23): 9}, rules(_)  # one alert in each 10 min window; 20 a minute stays under rule 133
# the same, all answered: nothing
fs = []
for i in range(600):
    fs += [(T + i * 3, fr(L, pub(i), 1024 + i, 443, 2)), (T + i * 3 + .1, fr(pub(i), L, 443, 1024 + i, 0x12))]
m, o = run(fs)
assert m == {} and rules(o) == {}
# 100 targets in 50 s: both rules
assert rules(run([(T + i / 2, fr(L, pub(i), 9, 23, 2)) for i in range(100)])[1]) == {("r133", 23): 1, ("slow", 23): 1}
# 25 targets: neither
assert rules(run([(T + i, fr(L, pub(i), 9, 23, 2)) for i in range(25)])[1]) == {}
# one dead server called every 30 s for 2 h, each call sending 3 SYNs: 1 h reading ~120, no sweep
fs = [(T + i * 30 + k, fr(L, "9.9.9.9", 2000 + i, 6667, 2)) for i in range(240) for k in (0, 1, 3)]
m, _ = run(fs)
assert 118 <= m["dial3600", 6667] <= 121 and len(m) == 1, m
# refused calls (RST) count as failed
m, _ = run([x for i in range(100) for x in ((T + i * 30, fr(L, "9.9.9.9", 2000 + i, 81, 2)), (T + i * 30 + .1, fr("9.9.9.9", L, 81, 2000 + i, 0x14)))])
assert 95 <= m["dial3600", 81] <= 100, m
# LAN targets, multicast and inbound SYNs are not counted
assert run([(T + i, fr(L, f"192.168.1.{i + 10}", 1, 23, 2)) for i in range(200)] + [(T + 300 + i, fr(pub(i), L, 5, 23, 2)) for i in range(200)] + [(T + 600 + i, fr(L, f"239.0.0.{i}", 5, 23, 2)) for i in range(200)])[0] == {}
# a backwards jump: no window spans it
fs = [(T + 9000 + i, fr(L, pub(i), 7, 23, 2)) for i in range(40)] + [(T + i, fr(L, pub(100 + i), 7, 23, 2)) for i in range(40)]
m, o = run(fs)
assert m["sweep3600", 23] == 40 and "time_jumps=1" in o, (m, o)
# --local makes a public range the inside; --before-day cuts
fs = [(T + i, fr("147.32.84.165", pub(i), 7, 25, 2)) for i in range(50)]
assert run(fs)[0] == {} and run(fs, "--local", "147.32.")[0]["sweep600", 25] == 50 and "kept=0" in run(fs, "--local", "147.32.", "--before-day", "100")[1]
assert "kept=0" in run(fs, "--local", "147.32.", "--from-day", "101")[1] and "kept=50" in run(fs, "--from-day", "100")[1]
# damaged frames never crash
r = random.Random(1)
run([(T, bytes(r.randrange(256) for _ in range(r.randrange(80)))) for _ in range(30000)] + [(T, fr(L, pub(1), 1, 1, 2)[: r.randrange(55)]) for _ in range(30000)])
print("PASS")
