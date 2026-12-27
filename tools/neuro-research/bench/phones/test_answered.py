# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Self-test of doc 114 §7's tools on made-up captures. Usage: test_answered.py <answered>"""
import os, struct, subprocess, sys, tempfile

HERE, P, DAY = os.path.dirname(os.path.abspath(__file__)), "192.168.1.5", 19410
A = DAY * 86400 + 30000  # the alert day; the attack-like burst starts here
ip4 = lambda a: bytes(map(int, a.split(".")))


def ip(s, d, proto, b, tag=b""):
    h = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(b), 0, 0, 64, proto, 0) + ip4(s) + ip4(d) + b
    return b"\0" * 12 + tag + b"\x08\0" + h
def syn(d, sp, seq=7, dp=443, s=P): return ip(s, d, 6, struct.pack(">HHIIBBHHH", sp, dp, seq, 0, 0x50, 2, 0, 0, 0))
def back(d, sp, fl=0x12, seq=7, dp=443): return ip(d, P, 6, struct.pack(">HHIIBBHHH", dp, sp, 1, seq + 1, 0x50, fl, 0, 0, 0))
def udp(s, d, sp, dp, b=b"xx"): return ip(s, d, 17, struct.pack(">HHHH", sp, dp, 8 + len(b), 0) + b)
def unreach(d, sp, seq=7): return ip("192.168.1.1", P, 1, b"\3\1\0\0\0\0\0\0" + syn(d, sp, seq)[14:])
def cap(fs):
    o = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    for t, f in sorted(fs, key=lambda x: x[0]): o += struct.pack("<IIII", int(t), round(t % 1 * 1e6), len(f), len(f)) + f
    return o


def burst(n=40, ok=0, u=20, uok=0, t=A):
    """n connections to new addresses, 2 s apart, the first `ok` answered; u UDP flows, `uok` replied."""
    r = []
    for i in range(n):
        d = f"45.1.{i}.7"
        r += [(t + 2 * i, syn(d, 6000 + i))] + ([(t + 2 * i + .1, back(d, 6000 + i))] if i < ok else [])
    for i in range(u):
        d = f"46.1.{i}.7"
        r += [(t + 20 + 2 * i, udp(P, d, 7000 + i, 443))] + ([(t + 20.1 + 2 * i, udp(d, P, 443, 7000 + i))] if i < uok else [])
    return r
def normal(days=1, ok=20, n=20, slots=144):
    """The days before: `slots` ten-minute slots a day, n attempts each to one server, ok of them answered."""
    r = []
    for s in range(days * slots):
        t = (DAY - days) * 86400 + 600 * s
        for i in range(n):
            q = s * 100 + i
            r += [(t + i, syn("47.0.0.1", 5000, q))] + ([(t + i + .1, back("47.0.0.1", 5000, seq=q))] if i < ok else [])
    return r


def run(android, iphone, spoil=0, chop=0, at=(62, 62)):
    with tempfile.TemporaryDirectory() as t:
        F = ""
        for l, fs in (("android-01", android), ("iphone-01", iphone)):
            b = cap(fs)
            x = subprocess.run([os.path.abspath(sys.argv[1]), l, P], input=b[:len(b) - chop], capture_output=True)
            if x.returncode: return x.returncode, x.stderr.decode()
            open(f"{t}/answered-{l}.tsv", "wb").write(x.stdout); F += f"{l} {len(fs) + spoil}\n"
        open(t + "/F", "w").write(F)
        x = subprocess.run([sys.executable, "-I", HERE + "/answered.py", t, t + "/F", str(A + at[0]), str(A + at[1])], capture_output=True, text=True)
        assert not any(w in x.stdout for w in ("192.168", "45.1.", "46.1.", "47.0.")), "an address in the output"
        return x.returncode, x.stdout + x.stderr


def has(name, got, *want):
    miss = [w for w in want if w not in got[1]]
    if miss: print(f"FAIL {name}: missing {miss}\n{got[1][:1500]}"); sys.exit(1)


quiet = normal() + burst()
O, S = "RESULT: OUTAGE-LIKE", "RESULT: SOME SERVERS ANSWER"
N = "RESULT: NOT EXPLAINED"
has("dead link", run(quiet, quiet), O, "deciding period 08:20 to 08:21", "tcp answered 0/40 (0%)", "udp replied 0/20 (0%)", "median answered 100%", "144 ten-minute slots")
has("one phone only", run(quiet, normal() + burst(40, 0, 20, 10)), N, "'iphone': 'SOME ANSWER'")
has("udp still replies", run(*[normal() + burst(40, 0, 20, 3)] * 2), S, "udp replied 3/20 (15%)")
has("udp at the limit", run(*[normal() + burst(40, 0, 20, 2)] * 2), O)
has("too little udp", run(*[normal() + burst(40, 0, 9, 9)] * 2), O, "SILENT (tcp only)")
mixed = normal() + burst() + [x for i in range(5) for x in ((A + 40 + i, syn("48.0.0.1", 9000 + i)), (A + 40.2 + i, back("48.0.0.1", 9000 + i)))]
has("tcp partly answered", run(mixed, mixed), S, "tcp answered 5/45 (11%)")
# the good minutes before the link dies are in the window, not in the deciding period; the times follow from the address map, worked out apart
late = normal() + [(t - 300, f) for t, f in burst(30, 30, 0)] + [(t, f) for t, f in burst(75, 0, 20)[30:75]] + [(A + 70 + i, udp(P, f"46.2.{i}.7", 7100 + i, 443)) for i in range(12)]
late += [(A - 290, syn("52.0.0.1", 9100))]  # one early failure does not start the deciding period
g = run(late, late, at=(122, 122)); has("link dies inside the window", g, O, "deciding period 08:21 to 08:22", "window from 08:15", "whole window:    tcp answered 30/76 (39%)")
# repeats, refusals, late answers
rep = quiet + [(A + 2 * i + 1, syn(f"45.1.{i}.7", 6000 + i)) for i in range(40)]
has("a repeated SYN counts once", run(rep, rep, at=(62, 62)), O, "tcp answered 0/40")
ref = quiet + [(A + 2 * i + .5, back(f"45.1.{i}.7", 6000 + i, 0x14)) for i in range(10)] + [(A + 2 * i + .5, unreach(f"45.1.{i}.7", 6000 + i)) for i in range(5, 15)]
has("refused, once each", run(ref, ref), O, "refused 15 ")
slow_ = quiet + [(A + 2 * i + 10.5, back(f"45.1.{i}.7", 6000 + i)) for i in range(3)]
has("an answer after 10 s is none", run(slow_, slow_, at=(68, 68)), O, "tcp answered 0/40")
wrong = quiet + [(A + 2 * i + .5, back(f"45.1.{i}.7", 6000 + i, seq=99)) for i in range(3)]
has("an answer to another attempt is none", run(wrong, wrong, at=(68, 68)), O, "tcp answered 0/40")
# baseline
has("poor baseline", run(*[normal(ok=15) + burst()] * 2), N, "NO BASELINE", "median answered 75%")
has("few baseline slots", run(*[normal(slots=29) + burst()] * 2), N, "29 ten-minute slots", "NO BASELINE")
has("thin slots are left out", run(*[normal(n=19, ok=19) + burst()] * 2), N, "0 ten-minute slots")
has("the alert's own day is no baseline", run(*[burst() + [(t + 86400, f) for t, f in normal() if t + 86400 > A + 900]] * 2), N, "0 ten-minute slots")
# what is no public attempt
lan = quiet + [(A + 30 + i, syn(f"192.168.7.{i}", 8000 + i)) for i in range(9)] + [(A + 30 + i, udp(P, "224.0.0.251", 5353 + i, 5353)) for i in range(9)] + [(A + 31 + i, syn("49.0.0.1", 8100, i, s="192.168.1.9")) for i in range(9)] + [(A + 30 + i + j, udp("50.0.0.1", P, 443, 8200 + i)) for i in range(9) for j in (0, 1)]
lan += [(A + 2 * i + .1, ip(f"45.1.{i}.7", "192.168.1.9", 6, back(f"45.1.{i}.7", 6000 + i)[34:])) for i in range(9)]  # answers to another client
lan += [(A + 40 + i, ip(P, f"53.0.{i}.1", 6, struct.pack(">HHIIBBHHH", 22, 8300 + i, 7, 1, 0x50, 0x12, 0, 0, 0))) for i in range(9)]  # the phone answers a caller
has("LAN, multicast, another client, a server's own flow", run(lan, lan), O, "tcp answered 0/40", "udp replied 0/20")
idle = quiet + [(A - 600 + 100 * i, udp(P, "51.0.0.1", 7500, 443)) for i in range(8)]
has("a flow that never rests starts once, before", run(idle, idle), O, "udp replied 0/20")
dns = quiet + [(A + 20 + i, udp(P, "192.168.1.1", 5300, 53, struct.pack(">H", i) + b"q")) for i in range(6)] + [(A + 20.2 + i, udp("192.168.1.1", P, 53, 5300, struct.pack(">H", i) + b"a")) for i in range(4)]
has("dns is counted apart", run(dns, dns), O, "dns answered 4/6 (67%)", "udp replied 0/20")
tag = [(t, f[:12] + b"\x81\0\0\5" + f[12:]) for t, f in quiet]
has("one vlan tag", run(tag, tag), O, "tcp answered 0/40")
two = quiet + burst(40, 0, 0, t=A + 700); has("a later alert is listed", run(two, two), O, "later alert 08:32")
for name, g, w in (("wrong count", run(quiet, quiet, spoil=1), "packet count differs"), ("cut file", run(quiet, quiet, chop=5), "cut inside its last packet"),
                   ("other alert time", run(quiet, quiet, at=(90, 62)), "is not the known one"), ("no alert", run(normal(), quiet), "")):
    if g[0] == 0 or w not in g[1]: print("FAIL", name, g); sys.exit(1)
print("doc 114 §7 self-test: PASS")
