# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 127: self-test of quietports.rs on made-up captures, with a second counter in Python on random traffic.
Usage: python3 test_quietports.py <binary>"""
import collections, random, struct, subprocess, sys
B, T0 = sys.argv[1], 1_700_006_400
ip = lambda s: bytes(map(int, s.split("."))); mac = lambda s: b"\2\0\0\0\0" + bytes([int(s.split(".")[-1])]); N = iter(range(1 << 30))
def frame(s, d, sp, dp, fl, m=None):
    return mac(d) + (m or mac(s)) + b"\x08\0" + struct.pack(">BBHHHBBH", 69, 0, 40, next(N) & 0xffff, 0, 64, 6, 0) + ip(s) + ip(d) + struct.pack(">HHIIBBHHH", sp, dp, next(N), 0, 0x50, fl, 1000, 0, 0)
def six(s, d, sp, dp, fl, m): return b"\2" * 6 + m + b"\x86\xdd" + struct.pack(">IHBB", 6 << 28, 20, 6, 64) + bytes.fromhex(s) + bytes.fromhex(d) + struct.pack(">HHIIBBHHH", sp, dp, next(N), 0, 0x50, fl, 1000, 0, 0)
def run(rows, link=1):
    rows = sorted(rows, key=lambda r: r[0]); o = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, link)
    for t, f in rows: u = round((T0 + t) * 1e6); o += struct.pack("<IIII", u // 10**6, u % 10**6, len(f), len(f)) + f
    p = subprocess.run([B, "x"], input=o, capture_output=True); assert p.returncode == 0, p.stderr
    r = [l.split("\t") for l in p.stdout.decode().splitlines()]
    return [l[2:] for l in r if l[0] == "A"], {(int(l[2]) - T0 // 86400, l[3]): list(map(int, l[4:])) for l in r if l[0] == "D"}, dict(x.split("=") for x in r[-1][2].split())
H, V, W = "192.168.1.5", "192.168.1.9", "192.168.1.10"
def scan(n, gap, t=0, s=H, d=V, how=None, p0=100, m=None):
    r = [(t + i * gap, frame(s, d, 50000, p0 + i, 2, m)) for i in range(n)]
    return r + ([(t + i * gap + .01, frame(d, s, p0 + i, 50000, {"rst": 0x14, "synack": 0x12}[how])) for i in range(n)] if how else [])
a = lambda rows, **k: len(run(rows, **k)[0])
assert a(scan(39, 1)) == 0 and a(scan(40, 1)) == 1 and a(scan(200, .02)) == 1 and a(scan(200, 12)) == 2                    # 40 min: once, and again after 30
assert a(scan(100, 1, how="rst")) == a(scan(100, 1, how="synack")) == 0
assert a(scan(60, 46.2)) == 0 and a(scan(60, 46)) == 1                                                                 # 40 ports need 39 gaps: under 1,800 s up to 46.1 s
assert a(scan(30, 1) + scan(30, 1, 60, d=W)) == 0 and a(scan(30, 1) * 1 + scan(30, 1, 60)) == 0                         # two targets; the same ports again
assert a(scan(20, 1) + scan(20, 1, 60, s="192.168.1.6", p0=300)) == 0 and a(scan(20, 1) + scan(20, 1, 60, s="192.168.1.6", p0=300, m=mac(H))) == 1   # the hardware address decides
assert a(scan(100, 1, d="45.1.0.7")) == 0 and a([(t, f[14:]) for t, f in scan(40, 1)], link=101) == 1
late = scan(40, 1) + [(39.5 + 4, frame(V, H, 100, 50000, 0x14))]; assert a(late) == 1 and a(scan(39, 1) + [(50, frame(V, H, 100, 50000, 0x12)), (60, frame(H, V, 50000, 999, 2))]) == 0
again = scan(39, 1) + scan(39, 1, 100, how="rst") + scan(1, 1, 200, p0=900); x = run(again); assert not x[0] and x[1][0, H][5:] == [39, 39], x   # answered on a second try (intel-data's case)
assert a(scan(39, 1) + scan(39, 1, 100) + scan(1, 1, 200, p0=900)) == 1
x = run(scan(20, 1) + scan(20, 1, 60, s="192.168.1.6", p0=300, m=mac(H)))[0]; assert len(x) == 1 and x[0][0] == "192.168.1.6" and x[0][2:] == ["40", "2", "20"], x
assert run(scan(1, 1) + scan(1, 1, 1) + scan(1, 1, 3) + scan(1, 1, 7))[1][0, H][3:5] == [3, 3]                            # waits, not ports
L, M = "fe80" + "00" * 13 + "05", "fe80" + "00" * 13 + "09"; v6 = [(i, six(L, M, 50000, 100 + i, 2, mac(H))) for i in range(40)]
x = run(v6 + [(0, frame(H, "45.1.0.7", 1, 2, 2))]); assert len(x[0]) == 1 and x[0][0][0] == H and x[2]["v6_tries"] == "40"
d = run(scan(39, 1) + [(5, frame(H, V, 50001, 100, 2))] + [(100 + i, x[1]) for i in range(1) for x in [scan(1, 1, how="rst")[1]]])[1][0, H]; assert d[3:5] == [40, 40], d
r = random.Random(1); alerts = 0
for _ in range(200):                                                                      # a second counter, written the slow way
    rows, tries = [], []; gap = r.choice([.3, 5, 30, 60]); t = 0.0
    for i in range(r.randint(30, 260)):
        t += r.random() * 2 * gap + 4 / 40; s, d2, p = r.choice([H, W]), V, r.randint(1, r.choice([45, 60, 400])); ans = r.random() < r.choice([0, .3])
        rows.append((t, frame(s, d2, 50000, p, 2))); tries.append((round(t, 6), s, p, ans))
        if ans: rows.append((t + .001, frame(d2, s, p, 50000, 0x14)))
    want, day = [], collections.Counter()
    for s in (H, W):
        busy, q, said = {}, [], -1e9                                                      # a port already waiting for an answer is no new try
        for t, x2, p, ans in tries:
            if x2 != s: continue
            if p in busy and t - busy[p][0] < 3: busy[p][1] = busy[p][1] or ans; continue
            busy[p] = [t, ans]; q.append((t, p, busy[p]))
        ev = sorted([(t + 3, 0, t, p, b) for t, p, b in q] + [(t + .001, 1, t, p, None) for t, x2, p, ans in tries if x2 == s and ans]); live = {}
        for when, kind, t, p, b in ev:
            if kind == 1:
                live.pop(p, None)
                continue
            if b[1]: continue
            live[p] = t; live = {k: v for k, v in live.items() if t - v < 1800}
            if len(live) >= 40 and t - said >= 1800: said = t; want.append((s, round(T0 + t, 3), len(live)))
    got = [(g[0], round(float(g[1]), 3), int(g[2])) for g in run(rows)[0]]; near = lambda A, B2: len(A) == len(B2) and all(x[0] == y[0] and abs(x[1] - y[1]) < .002 and x[2] == y[2] for x, y in zip(sorted(A), sorted(B2)))
    assert near(got, want), (got, want); alerts += len(want)
print("PASS, random captures with", alerts, "alerts"); assert alerts > 50
