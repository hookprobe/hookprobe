# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Self-test of doc 114 §7's tools on made-up captures. Usage: test_answered.py <answered>"""
import os, struct, subprocess, sys, tempfile

HERE, P, A = os.path.dirname(os.path.abspath(__file__)), "192.168.1.5", 19410 * 86400 + 30000  # 08:20:00
ip4 = lambda a: bytes(map(int, a.split(".")))


def ip(s, d, proto, b, tag=b""): return b"\0" * 12 + tag + b"\x08\0" + struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(b), 0, 0, 64, proto, 0) + ip4(s) + ip4(d) + b
def seg(s, d, sp, dp, fl, seq=7, ack=0, b=b""): return ip(s, d, 6, struct.pack(">HHIIBBHHH", sp, dp, seq, ack, 0x50, fl, 0, 0, 0) + b)
def syn(d, sp, seq=7, dp=443): return seg(P, d, sp, dp, 2, seq)
def back(d, sp, fl=0x12, seq=7, dp=443, b=b""): return seg(d, P, dp, sp, fl, 1, seq + 1, b)
def udp(s, d, sp, dp, b=b"xx"): return ip(s, d, 17, struct.pack(">HHHH", sp, dp, 8 + len(b), 0) + b)
def unreach(d, sp): return ip("192.168.1.1", P, 1, b"\3\1\0\0\0\0\0\0" + syn(d, sp)[14:])


def run(fs, chop=0, spoil=0):
    b = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    for t, f in sorted(fs, key=lambda x: x[0]): b += struct.pack("<IIII", int(A + t), round((A + t) % 1 * 1e6), len(f), len(f)) + f
    x = subprocess.run([os.path.abspath(sys.argv[1]), "android-01", P], input=b[:len(b) - chop], capture_output=True)
    if x.returncode: return x.stderr.decode(), "", []
    rows = [r.split("\t") for r in x.stdout.decode().splitlines()]
    with tempfile.TemporaryDirectory() as t:
        open(t + "/answered-android-01.tsv", "wb").write(x.stdout); open(t + "/answered-iphone-01.tsv", "w").write("S\tiphone-01\tframes=0\n")
        open(t + "/F", "w").write(f"android-01 {len(fs) + spoil}\niphone-01 0\n")
        y = subprocess.run([sys.executable, "-I", HERE + "/answered.py", t, t + "/F"], capture_output=True, text=True)
    return y.stderr, y.stdout, rows


def want(name, fs, steps=None, alerts=None, text=()):
    """steps: 10 s step -> the nine counts; every other step must be absent. alerts: (port, start, alert) from 08:20:00."""
    err, out, rows = run(fs)
    got = {int(r[2]) - A // 10: tuple(map(int, r[3:])) for r in rows if r[0] == "M"}
    al = [(int(r[2]), float(r[3]) - A, float(r[4]) - A) for r in rows if r[0] == "R"]
    bad = err or steps is not None and got != steps or alerts is not None and al != alerts or [x for x in text if x not in out]
    if bad or any(x in out for x in ("192.168", "45.1.")): print("FAIL", name, bad, "\ngot", got, al, "\n" + out[:1500]); sys.exit(1)


D = "45.1.0.7"
want("answered", [(0, syn(D, 1)), (9.9, back(D, 1))], {0: (1, 1, 0, 0, 0, 0, 0, 0, 1)})
want("too late, but life", [(0, syn(D, 1)), (10.1, back(D, 1))], {0: (1, 0, 0, 0, 0, 0, 0, 0, 0), 1: (0,) * 8 + (1,)})
want("another attempt's answer", [(0, syn(D, 1)), (1, back(D, 1, seq=9))], {0: (1, 0, 0, 0, 0, 0, 0, 0, 1)})
want("repeats", [(t, syn(D, 1)) for t in (0, 1, 3, 7, 170)], {0: (1,) + (0,) * 8})
want("the same numbers later", [(0, syn(D, 1)), (185, syn(D, 1))], {0: (1,) + (0,) * 8, 18: (1,) + (0,) * 8})
want("refused, once", [(0, syn(D, 1)), (1, back(D, 1, 0x14)), (2, back(D, 1, 0x14)), (3, unreach(D, 1)), (4, syn(D, 2)), (5, unreach(D, 2))], {0: (2, 0, 1, 1, 0, 0, 0, 0, 0)})
want("udp", [(0, udp(P, D, 1, 443)), (1, udp(D, P, 443, 1)), (2, udp(D, P, 443, 1)), (3, udp(P, D, 2, 443)), (14, udp(D, P, 443, 2))], {0: (0, 0, 0, 0, 2, 1, 0, 0, 2), 1: (0,) * 8 + (1,)})
want("a udp reply in the next step", [(3, udp(P, D, 1, 443)), (12, udp(D, P, 443, 1))], {0: (0, 0, 0, 0, 1, 1, 0, 0, 0), 1: (0,) * 8 + (1,)})
want("a udp flow that never rests", [(100 * i, udp(P, D, 1, 443)) for i in range(4)] + [(421, udp(P, D, 1, 443))], {0: (0, 0, 0, 0, 1, 0, 0, 0, 0), 42: (0, 0, 0, 0, 1, 0, 0, 0, 0)})
want("a server's own udp flow", [(0, udp(D, P, 443, 1)), (1, udp(D, P, 443, 1)), (2, udp(P, D, 1, 443))], {0: (0,) * 8 + (2,)})
dns = lambda s, i: [(i, udp(P, s, 5300, 53, struct.pack(">H", i))), (i + .5, udp(s, P, 53, 5300, struct.pack(">H", i)))]
want("dns, private and public, is no life", dns("192.168.1.1", 1) + dns("8.8.8.8", 2) + dns("8.8.8.8", 3)[:1], {0: (0, 0, 0, 0, 0, 0, 3, 2, 0)})
want("life on an old connection", [(0, back(D, 1, 0x18, b=b"x")), (1, back(D, 1, 0x10, b=b"x", dp=5223)), (2, udp(D, P, 443, 1))], {0: (0,) * 8 + (3,)})
want("no life", [(0, back(D, 1, 0x10)), (1, back(D, 1, 0x11)), (2, back(D, 1, 0x14)), (3, back(D, 1, 0x10) + b"\0" * 6), (4, back("192.168.1.1", 1, 0x18, b=b"x")), (5, unreach(D, 9)), (6, udp("192.168.1.1", P, 99, 98))], {})
want("not the phone's", [(0, syn("192.168.7.1", 1)), (1, seg("192.168.1.9", D, 1, 443, 2)), (2, seg(D, "192.168.1.9", 443, 1, 0x12)), (3, udp(P, "224.0.0.251", 5353, 5353)), (4, seg(P, D, 22, 5, 0x12))], {})
want("one vlan tag", [(0, (lambda f: f[:12] + b"\x81\0\0\5" + f[12:])(syn(D, 1)))], {0: (1,) + (0,) * 8})
burst = [(2 * i, syn(f"45.1.{i}.7", 6000 + i)) for i in range(40)]
want("alert at the 32nd address", burst, alerts=[(443, 0, 62)], text=["08:21:02 android port 443, window from 08:20:00", "  08:20:10     5    0   0   0 |   0   0 |   0   0 |     0", "  08:21    10    0", "\n  08:22:00 ", "minute\n  07:21 ", "\n  09:21 "])
want("whole minutes", [(t + 20, f) for t, f in burst], alerts=[(443, 20, 82)], text=["\n  08:20    20    0", "\n  08:21    20    0"])
want("an answered address does not count", burst + [(.5, back("45.1.0.7", 6000))], alerts=[(443, 0, 64)])
want("a new window after 600 s", burst[:31] + [(600, syn("45.1.31.7", 1))], alerts=[])
want("one alert a window, the next after it", burst + [(t + 700, f) for t, f in burst], alerts=[(443, 0, 62), (443, 700, 762)])
ten = [x for i in range(20) for x in [(i, syn(D, 100 + i))] + ([(i + .1, back(D, 100 + i))] if i < 3 else [])]
want("share by slot, rounded up", ten, text=["android  0 0 1 0 0 0 0 0 0 0 0"])
want("19 attempts are left out", ten[:-1], text=["android  0 0 0 0 0 0 0 0 0 0 0"])
if "cut inside its last packet" not in run(burst, chop=3)[0] or "packet count differs" not in run(burst, spoil=1)[0]: sys.exit("FAIL cut file or wrong count")
print("doc 114 §7 self-test: PASS")
