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
def data(d, sp, b=b"x", fl=0x18, dp=443): return ip(d, P, 6, struct.pack(">HHIIBBHHH", dp, sp, 1, 1, 0x50, fl, 0, 0, 0) + b)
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
has("dead link", run(quiet, quiet), O, "deciding period 08:20:14 to 08:21:02", "deciding period: tcp answered 0/30 (0%)", "a sign of life 0/4 (0%)", "'android': 'SILENT TOO'", "udp replied 0/20 (0%)", "median answered 100%", "144 ten-minute slots")
has("one phone only", run(quiet, normal() + burst(40, 0, 20, 10)), N, "'iphone': 'SOME ANSWER'")
has("udp still replies", run(*[normal() + burst(40, 0, 20, 3)] * 2), S, "udp replied 3/20 (15%)")
has("few udp flows, none replied", run(*[normal() + burst(40, 0, 9, 0)] * 2), O, "udp replied 0/9")
has("few udp flows, one replied", run(*[normal() + burst(40, 0, 9, 1)] * 2), S, "udp replied 1/9")
def plus(*x): return quiet + list(x)
def every(f, a=0, b=70, k=1): return [(A + i, f(i)) for i in range(a, b, k)]
mixed = plus(*[x for i in range(5) for x in ((A + 40 + i, syn("48.0.0.1", 9000 + i)), (A + 40.2 + i, back("48.0.0.1", 9000 + i)))])
has("tcp partly answered", run(mixed, mixed), S, "tcp answered 5/35 (14%)")
inedge = plus(*[x for i in range(4) for x in ((A + 20 + i, syn("48.0.0.1", 9000 + i)), (A + 20.2 + i, back("48.0.0.1", 9000 + i)))])
has("answered only at the edge", run(inedge, inedge), S, "tcp answered 4/34 (12%)", "a sign of life 0/4")
# signs of life on connections opened before
for name, x in (("open connection", every(lambda i: data("54.0.0.1", 9200))), ("another port", every(lambda i: data("54.0.0.1", 9200, dp=5223), k=10)), ("one packet", [(A + 40, data("54.0.0.1", 9200))]),
                ("late SYN-ACK", [(A + 40, data("54.0.0.1", 9200, b"", 0x12))]), ("old udp flow", [(A - 500 + 50 * i, udp(P, "55.0.0.1", 7600, 443)) for i in range(12)] + every(lambda i: udp("55.0.0.1", P, 443, 7600), k=10)),
                ("public dns", every(lambda i: udp("56.0.0.1", P, 53, 5400, struct.pack(">H", i) + b"a"), k=10))):
    has("life: " + name, run(plus(*x), plus(*x)), S, "SOME ANSWER")
none = plus(*every(lambda i: data("54.0.0.1", 9200, b"", 0x10)), *every(lambda i: data("54.0.0.1", 9200, b"", 0x11)), *every(lambda i: data("54.0.0.1", 9200, b"", 0x14)),
            *every(lambda i: data("54.0.0.1", 9200, b"", 0x10) + b"\0" * 6), *every(lambda i: data("192.168.1.1", 9200)), *every(lambda i: udp("192.168.1.1", P, 53, 5300, struct.pack(">H", i) + b"a")), *every(lambda i: unreach("57.0.0.1", 9999)))
has("no life: bare ACK, FIN, RST, padding, LAN, own dns, icmp", run(none, none), O, "a sign of life 0/4")
edge = plus(*every(lambda i: data("54.0.0.1", 9200), 0, 30)); has("packets under way when the link dies", run(edge, edge), O, "a sign of life 0/4")
edge = plus(*every(lambda i: data("54.0.0.1", 9200), 0, 31)); has("one step later is life", run(edge, edge), S, "a sign of life 1/4")
fast = lambda t=A: normal() + [(t + i / 2, syn(f"45.1.{i}.7", 6000 + i)) for i in range(40)]
two_steps = normal() + [(A + i, syn(f"45.1.{i}.7", 6000 + i)) for i in range(40)]
has("two steps are too short", run(two_steps, two_steps, at=(31, 31)), N, "'android': 'TOO FEW'", "a sign of life 0/2")
has("too short to tell", run(fast(), fast(), at=(15.5, 15.5)), N, "'android': 'TOO FEW'", "'iphone': 'TOO FEW'")
# the other phone in the same minutes
later = lambda k: normal() + burst(t=A + 2400) + [x for i in range(k) for x in ((A + 20 + i / 2, syn("58.0.0.1", 9300 + i)), (A + 20.1 + i / 2, back("58.0.0.1", 9300 + i)))]
early = lambda k: quiet + [x for i in range(k) for x in ((A + 2420 + i / 2, syn("58.0.0.1", 9300 + i)), (A + 2420.1 + i / 2, back("58.0.0.1", 9300 + i)))]
has("the other phone was served", run(early(60), later(60), at=(62, 2462)), N, "'android': 'SILENT', 'iphone': 'SILENT'", "'android': 'UP', 'iphone': 'UP'")
has("served in one of the two periods", run(early(60), later(0), at=(62, 2462)), N, "'android': 'CANNOT TELL', 'iphone': 'UP'")
has("both other phones asleep", run(early(0), later(0), at=(62, 2462)), N, "'android': 'CANNOT TELL', 'iphone': 'CANNOT TELL'")
tried = later(0) + [(A + 20 + i, syn("58.0.0.1", 9300 + i)) for i in range(5)]
has("one other phone tried in vain", run(early(0), tried, at=(62, 2462)), O, "'android': 'SILENT TOO', 'iphone': 'CANNOT TELL'")
has("silent, but served in the other period", run(early(60), tried, at=(62, 2462)), N, "'android': 'SILENT TOO', 'iphone': 'UP'")
vain = early(0) + [(A + 2420 + i, syn("58.0.0.1", 9300 + i)) for i in range(5)]
alive = later(0) + [(A + 40 + i, data("54.0.0.1", 9200)) for i in range(20)]
has("the other phone only had an open connection", run(vain, alive, at=(62, 2462)), N, "'android': 'UP', 'iphone': 'SILENT TOO'")
edgeudp = later(0) + [(A + 20, udp(P, "59.0.0.1", 7700, 443)), (A + 20.1, udp("59.0.0.1", P, 443, 7700))]
has("the other phone got one udp reply", run(vain, edgeudp, at=(62, 2462)), N, "'android': 'UP', 'iphone': 'SILENT TOO'")
tried = later(0) + [(A + 20 + i, syn("58.0.0.1", 9300 + i)) for i in range(4)]
has("four tries are too few", run(early(0), tried, at=(62, 2462)), N, "'android': 'CANNOT TELL'")
# the good minutes before the link dies are in the window, not in the deciding period; the times follow from the address map, worked out apart
late = normal() + [(t - 300, f) for t, f in burst(30, 30, 0)] + [(t, f) for t, f in burst(75, 0, 20)[30:75]] + [(A + 70 + i, udp(P, f"46.2.{i}.7", 7100 + i, 443)) for i in range(12)]
late += [(A - 290, syn("52.0.0.1", 9100))]  # one early failure does not start the deciding period
g = run(late, late, at=(122, 122)); has("link dies inside the window", g, O, "deciding period 08:21:12 to 08:22:02", "window from 08:15", "whole window: tcp answered 30/66 (45%)")
# repeats, refusals, late answers
rep = quiet + [(A + 2 * i + k, syn(f"45.1.{i}.7", 6000 + i)) for i in range(40) for k in (1, 3, 7, 15)]
has("a repeated SYN counts once", run(rep, rep), O, "deciding period: tcp answered 0/30")
ref = quiet + [(A + 2 * i + .5, back(f"45.1.{i}.7", 6000 + i, 0x14)) for i in range(10)] + [(A + 2 * i + .5, unreach(f"45.1.{i}.7", 6000 + i)) for i in range(5, 15)]
has("refused, once each", run(ref, ref), N, "whole window: tcp answered 0/35 (0%) | refused 15/35", "'android': 'REFUSED'")
has("one phone silent, one refused", run(quiet, ref), N, "'android': 'SILENT', 'iphone': 'REFUSED'")
few = quiet + [(A + 2 * i + .5, unreach(f"45.1.{i}.7", 6000 + i)) for i in range(20, 23)]
has("three of 30 refused", run(few, few), O, "refused 3/30 (10%)")
late2 = quiet + [(A + 2 * i + 10.5, back(f"45.1.{i}.7", 6000 + i)) for i in range(20, 23)]
has("an answer after 10 s is none, but a sign of life", run(late2, late2, at=(68, 68)), S, "deciding period: tcp answered 0/3")
wrong = quiet + [(A + 2 * i + .5, back(f"45.1.{i}.7", 6000 + i, seq=99)) for i in range(20, 23)]
has("an answer to another attempt is none", run(wrong, wrong, at=(68, 68)), S, "deciding period: tcp answered 0/3")
# baseline
has("poor baseline", run(*[normal(ok=15) + burst()] * 2), N, "NO BASELINE", "median answered 75%")
has("few baseline slots", run(*[normal(slots=29) + burst()] * 2), N, "29 ten-minute slots", "NO BASELINE")
has("thin slots are left out", run(*[normal(n=19, ok=19) + burst()] * 2), N, "0 ten-minute slots")
has("the alert's own day is no baseline", run(*[burst() + [(t + 86400, f) for t, f in normal() if t + 86400 > A + 900]] * 2), N, "0 ten-minute slots")
# what is no public attempt
lan = quiet + [(A + 30 + i, syn(f"192.168.7.{i}", 8000 + i)) for i in range(9)] + [(A + 30 + i, udp(P, "224.0.0.251", 5353 + i, 5353)) for i in range(9)] + [(A + 31 + i, syn("49.0.0.1", 8100, i, s="192.168.1.9")) for i in range(9)] + [(A + 30 + i + j, udp("50.0.0.1", P, 443, 8200 + i)) for i in range(9) for j in (0, 1)]
lan += [(A + 2 * i + .1, ip(f"45.1.{i}.7", "192.168.1.9", 6, back(f"45.1.{i}.7", 6000 + i)[34:])) for i in range(9)]  # answers to another client
lan += [(A + 40 + i, ip(P, f"53.0.{i}.1", 6, struct.pack(">HHIIBBHHH", 22, 8300 + i, 7, 1, 0x50, 0x12, 0, 0, 0))) for i in range(9)]  # the phone answers a caller
has("LAN, multicast, another client, a server's own flow", run(lan, lan), S, "deciding period: tcp answered 0/30", "udp replied 0/20")
idle = quiet + [(A - 595 + 30 * i, udp(P, "51.0.0.1", 7500, 443)) for i in range(24)]
has("a flow that never rests starts once, before", run(idle, idle), O, "udp replied 0/20")
dns = quiet + [(A + 20 + i, udp(P, "192.168.1.1", 5300, 53, struct.pack(">H", i) + b"q")) for i in range(6)] + [(A + 20.2 + i, udp("192.168.1.1", P, 53, 5300, struct.pack(">H", i) + b"a")) for i in range(4)]
has("dns is counted apart", run(dns, dns), O, "dns answered 4/6 (67%)", "udp replied 0/20", "sign of life 0/4")
tag = [(t, f[:12] + b"\x81\0\0\5" + f[12:]) for t, f in quiet]
has("one vlan tag", run(tag, tag), O, "tcp answered 0/30")
two = quiet + burst(40, 0, 0, t=A + 700); has("a later alert is listed", run(two, two), O, "later alert 08:32, from 08:31: tcp answered 0/30")
for name, g, w in (("wrong count", run(quiet, quiet, spoil=1), "packet count differs"), ("cut file", run(quiet, quiet, chop=5), "cut inside its last packet"),
                   ("other alert time", run(quiet, quiet, at=(90, 62)), "is not the known one"), ("no alert", run(normal(), quiet), "")):
    if g[0] == 0 or w not in g[1]: print("FAIL", name, g); sys.exit(1)
print("doc 114 §7 self-test: PASS")
