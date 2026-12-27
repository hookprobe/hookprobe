# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 115: self-test of bulk.rs on made-up captures, plus a second counter in Python on random traffic.
Usage: python3 test_bulk.py <bulk binary>"""
import random, struct, subprocess, sys

B, T0 = sys.argv[1], 1_700_000_000 - 1_700_000_000 % 86400
ip = lambda s: bytes(map(int, s.split(".")))
def frame(src, dst, port=443, size=1500, proto=6, flags=0x10, ident=0, ttl=64, tag=False, length=None, seq=0):
    l4 = struct.pack(">HHIIBBHHH", 40000, port, seq, 0, 0x50, flags, 1000, 0, 0) if proto == 6 else struct.pack(">HHHH", 40000, port, size - 20, 0) + struct.pack(">I", seq)
    h = struct.pack(">BBHHHBBH", 0x45, 0, size if length is None else length, ident, 0, ttl, proto, 0) + ip(src) + ip(dst)
    return b"\2" * 12 + (b"\x81\0\0\5" if tag else b"") + b"\x08\0" + h + l4
def pcap(rows, link=1, ng=False):
    if not ng:
        return struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, link) + b"".join(struct.pack("<IIII", int(t), round(t % 1 * 1e6), len(f), len(f)) + f for t, f in rows)
    o = struct.pack("<IIIHHqI", 0x0a0d0d0a, 28, 0x1a2b3c4d, 1, 0, -1, 28) + struct.pack("<IIHHII", 1, 20, link, 0, 0, 20)
    for t, f in rows:
        u, pad = round(t * 1e6), f + b"\0" * (-len(f) % 4)
        o += struct.pack("<IIIIIII", 6, 32 + len(pad), 0, u >> 32, u & 0xffffffff, len(f), len(f)) + pad + struct.pack("<I", 32 + len(pad))
    return o
def run(rows, **k):
    p = subprocess.run([B, "x"], input=pcap(rows, **k), capture_output=True)
    assert p.returncode == 0, p.stderr
    r = [l.split("\t") for l in p.stdout.decode().splitlines()]
    return [(l[2], l[3], round(float(l[4]) - T0, 3)) for l in r if l[0] == "A"], [l for l in r if l[0] == "D"], dict(x.split("=") for x in r[-1][2].split())
H, W, W2 = "192.168.1.5", "45.1.0.7", "45.1.0.8"
S = iter(range(1, 1 << 31))
up = lambda t, n, dst=W, step=0.0, src=H, size=50000, **k: [(T0 + t + i * step, frame(src, dst, size=size, seq=next(S), **k)) for i in range(n)]
syn = lambda t, i, port=445, src=H, **k: [(T0 + t, frame(src, f"192.168.1.{i}", port, 60, flags=k.get("flags", 2), seq=next(S)))]
fail = 0
def check(name, got, want):
    global fail
    if got != want: fail += 1; print("FAIL", name, got, want)
rules = lambda rows, **k: [a[0] for a in run(rows, **k)[0]]
# 118, one minute: over 50,000,000 bytes, not at it
check("at 50 MB", rules(up(0, 1000)), [])
check("over 50 MB", rules(up(0, 1001)), ["118m"])
check("two servers add up", rules(up(0, 600) + up(1, 401, W2)), ["118m"])
check("udp", rules(up(0, 1001, proto=17)), ["118m"])
check("vlan", rules(up(0, 1001, tag=True)), ["118m"])
check("cooked", rules([(t, b"\0" * 14 + f[12:]) for t, f in up(0, 1001)], link=113), ["118m"])
check("raw ip", rules([(t, f[14:]) for t, f in up(0, 1001)], link=101), ["118m"])
check("pcapng", rules(up(0, 1001), ng=True), ["118m"])
check("inside to inside", rules(up(0, 1001, "192.168.1.9")), [])
check("download", rules(up(0, 1001, H, src=W)), [])
check("172.32 is outside", rules(up(0, 1001, "172.32.0.1")), ["118m"])
check("172.31 is inside", rules(up(0, 1001, "172.31.0.1")), [])
check("window restarts at 60 s", rules(up(0, 600) + up(60, 600)), [])
check("still the window at 59.9 s", rules(up(0, 600) + up(59.9, 600)), ["118m"])
check("once a window, again in the next", rules(up(0, 2002) + up(61, 1001)), ["118m", "118m"])
check("two devices", rules(up(0, 600) + up(1, 600, src="192.168.1.6")), [])
check("a copy with a lower TTL counts once", rules([x for t, f in up(0, 600) for x in ((t, f), (t, f[:22] + b"\x3f" + f[23:]))]), [])
check("copies counted", run([x for t, f in up(0, 5) for x in ((t, f), (t, f[:22] + b"\x3f" + f[23:]))])[2]["copies"], "5")
# 118, slow: over 100,000,000 bytes to one address in 900 s, each minute under 50 MB. The first frame of a minute is not counted.
slow = lambda n, dst=lambda i: W: [x for i in range(n) for x in up(i * 61, 201, dst(i))]
check("slow at 100 MB", rules(slow(10)), [])          # the pair window starts with the second frame: 10 x 200 x 50 kB
check("slow over", rules(slow(10) + up(612, 0) + up(9 * 61 + 5, 1)), ["118s"])
check("slow, two servers", rules(slow(14, lambda i: W if i % 2 else W2)), [])
check("slow window ends", rules([x for i in range(10) for x in up(i * 110, 201)]), [])
edge = lambda t: up(0, 1) + up(1, 900) + up(61, 1) + up(62, 900) + up(900, 1) + up(t, 300)
check("slow window at 900 s", rules(edge(901)), [])
check("slow window just before", rules(edge(900.9)), ["118s"])
check("camera, 1 Mbit/s", rules(up(0, 2400, step=0.375, size=50000)), ["118s"])
check("camera, 0.8 Mbit/s", rules(up(0, 1800, step=0.5, size=50000)), [])
# 117: more than 5 inside addresses on an admin port in 300 s
check("5 peers", rules([x for i in range(5) for x in syn(i, 10 + i)]), [])
check("6 peers", rules([x for i in range(6) for x in syn(i, 10 + i)]), ["117"])
check("6 peers, mixed ports", rules([x for i, p in enumerate((22, 445, 3389, 5900, 5985, 5986)) for x in syn(i, 10 + i, p)]), ["117"])
check("itself is no peer", rules([x for i in range(5) for x in syn(i, 10 + i)] + syn(9, 5)), [])
check("port 80", rules([x for i in range(9) for x in syn(i, 10 + i, 80)]), [])
check("same peer", rules([x for i in range(9) for x in syn(i, 10)]), [])
check("syn-ack", rules([x for i in range(9) for x in syn(i, 10 + i, flags=0x12)]), [])
check("300 s", rules([x for i in range(6) for x in syn(i * 60, 10 + i)]), [])
check("299 s", rules([x for i in range(6) for x in syn(i * 59.8, 10 + i)]), ["117"])
# the day table
a, d, s = run(up(5, 3) + up(86400 + 5, 2) + syn(1300, 9))
check("days", [l[2:] for l in d], [[str(T0 // 86400), H, "2", "4", "150000", "150000", "100000", "1", "1", "0"], [str(T0 // 86400 + 1), H, "1", "2", "100000", "100000", "50000", "0", "0", "0"]])
check("frames", (s["frames"], s["cut"], s["len0"]), ("6", "0", "0"))
# events: one per rule and device in 300 s while it fires (intel-data's two cases)
events = lambda rows: sum(l.startswith("E\t") for l in subprocess.run([B, "x"], input=pcap(rows), capture_output=True, check=True).stdout.decode().splitlines())
check("3 Mbit/s for 2 h", (len(rules(up(0, 45000, step=0.16, size=60000))), events(up(0, 45000, step=0.16, size=60000))), (8, 24))
check("8 Mbit/s for 30 min", events(up(0, 30000, step=0.06, size=60000)), 6)
# bytes to multicast, broadcast and 169.254 are the internet to the kernel, and named apart
check("multicast", rules(up(0, 1001, "239.1.1.1")), ["118ml"])
check("169.254", rules(up(0, 1001, "169.254.1.1")), ["118ml"])
check("mixed", rules(up(0, 600) + up(1, 401, "255.255.255.255")), ["118ml"])
check("mostly the internet", rules(up(0, 10, "239.1.1.1") + up(1, 1001)), ["118m"])
check("two multicast minutes", rules(up(0, 1001, "239.1.1.1") + up(61, 1001, "239.1.1.1")), ["118ml", "118ml"])
check("slow multicast", rules(up(0, 2400, "239.1.1.1", step=0.375)), ["118sl"])
check("local bytes apart", [(l[6], l[11]) for l in run(up(0, 3) + up(1, 2, "239.1.1.1"))[1]], [("150000", "100000")])
# IPv6: the direction by hardware address, and rule 117 by both ends' hardware addresses
M = lambda i: bytes([2, 0, 0, 0, 0, i])
def six(t, sm, dm, sa, da, port=443, flags=0x10, body=980):
    return (T0 + t, dm + sm + b"\x86\xdd" + struct.pack(">IHBB", 0x60000000, 20 + body, 6, 64) + sa + da + struct.pack(">HHIIBBHHH", 40000, port, next(S), 0, 0x50, flags, 0, 0, 0) + b"\0" * min(body, 40))
G, G2, LL = b"\x20" + b"\1" * 15, b"\x2a" + b"\2" * 15, b"\xfe\x80" + b"\0" * 14
four = lambda t, i, dst=W: (T0 + t, M(99) + M(i) + frame(f"192.168.1.{i}", dst, size=100, seq=next(S))[12:])
s6 = lambda rows: {k: int(v) for k, v in run(rows)[2].items() if k.startswith("v6")}
check("ipv6 upload", s6([four(0, 5), six(1, M(5), M(99), G, G2)])["v6_up"], 1040)
check("ipv6 download", (lambda x: (x["v6_up"], x["v6_down"]))(s6([four(0, 5), six(1, M(99), M(5), G2, G)])), (0, 1040))
check("ipv6 unclear", s6([six(1, M(5), M(99), G, G2)])["v6_unclear"], 1040)
sweep6 = lambda n, port=445, flags=2, same=False: [four(0, 5)] + [six(1 + i, M(5), M(10 if same else 10 + i), LL, LL, port, flags, 0) for i in range(n)]
check("117 over ipv6, neighbours without a name", run(sweep6(9))[0], [("117u", H, 6.0)])
named = [four(0, i) for i in [5] + list(range(10, 20))]
check("117 over ipv6, neighbours with a name", run(named + sweep6(9)[1:])[0], [("117", H, 6.0)])
# intel-data's cases: 5 neighbours tried before and after they are named; 5 silent ones over both
check("named halfway", [a[0] for a in run(sweep6(5) + [four(7, 10 + i) for i in range(5)] + [six(8 + i, M(5), M(10 + i), LL, LL, 445, 2, 0) for i in range(5)])[0]], ["117u"])
check("silent neighbours over both", [a[0] for a in run(sweep6(5) + [x for i in range(5) for x in syn(8 + i, 10 + i)])[0]], ["117u"])
# a forwarded copy does not make the router a client
fwd = lambda x: (x[0], M(98) + M(99) + x[1][12:22] + b"\x3f" + x[1][23:])
check("copy from the router", (lambda x: (x["v6_down"], x["v6_unclear"]))(s6((lambda a: [a, fwd(a)])(four(1, 5)) + [six(2 + i, M(99), M(5), G2, G, body=1140) for i in range(6)])), (7200, 0))
check("117 over ipv6, 5 peers", run(sweep6(5))[0], [])
check("117 over ipv6, one peer", run(sweep6(9, same=True))[0], [])
check("117 over ipv6, port 80", run(sweep6(9, 80))[0], [])
check("117 over ipv6, syn-ack", run(sweep6(9, flags=0x12))[0], [])
check("117, one device over both", [a[0] for a in run([four(0, 5)] + [four(0, 10)] + syn(1, 10) + [six(2 + i, M(5), M(10 + i), LL, LL, 445, 2, 0) for i in range(5)])[0]], [])
check("117, both together", [a[0] for a in run([four(0, 5)] + [four(0, 10)] + syn(1, 10) + [six(2 + i, M(5), M(10 + i), LL, LL, 445, 2, 0) for i in range(6)])[0]], ["117u"])
check("ipv6 without hardware addresses", (lambda x: (x["v6_admin"], x["v6_admin_lost"]))({k: int(v) for k, v in run([(t, f[14:]) for t, f in sweep6(9)], link=101)[2].items()}), (9, 9))
check("hardware addresses", sorted(tuple(l.split("\t")[2:]) for l in subprocess.run([B, "x"], input=pcap([four(0, 5), four(1, 5), four(2, 6)]), capture_output=True).stdout.decode().splitlines() if l[0] == "H"), [("020000000005", H, "2"), ("020000000006", "192.168.1.6", "1")])
# a file that ends inside its last packet: like the file without that packet, one more counted as cut (doc 115 section 6)
for ng in (False, True):
    raw, short = pcap(up(0, 1001), ng=ng), pcap(up(0, 1000), ng=ng)
    out = lambda b: (lambda p: (p.returncode, sorted(p.stdout.decode().splitlines())))(subprocess.run([B, "x"], input=b, capture_output=True))
    want = (0, sorted(l.replace(" cut=1000 ", " cut=1001 ") for l in out(short)[1]))
    check(f"cut={ng}", [out(raw[:n])[0] for n in (len(raw) - 1, len(raw) - 30, len(short) + 17)], [0, 0, 0])
    check(f"cut file, pcapng {ng}", [[l for l in out(raw[:n])[1] if l[0] != "S"] == [l for l in want[1] if l[0] != "S"] for n in (len(raw) - 1, len(raw) - 30, len(short) + 17)], [True] * 3)
    cuts = lambda b: next(int(l.split(" cut=")[1].split()[0]) for l in out(b)[1] if l[0] == "S")
    check(f"cut counted, pcapng {ng}", cuts(raw[:-30]) - cuts(short), 1)
check("length 0", run(up(0, 2, length=0))[2]["len0"], "2")


def second(rows):
    """Written apart from bulk.rs, over (time, source, destination, port, bytes, syn)."""
    out, minute, pair, lat = [], {}, {}, {}
    ins = lambda x: x.startswith("192.168.")
    for t, s, d, port, n, is_syn in rows:
        if not ins(s): continue
        if ins(d):
            if is_syn and port in (22, 445, 3389, 5900, 5985, 5986) and s != d:
                if s not in lat or t - lat[s][0] >= 300: lat[s] = [t, set(), 0]
                lat[s][1].add(d)
                if len(lat[s][1]) > 5 and not lat[s][2]: lat[s][2] = 1; out.append(("117", s, round(t - T0, 3)))
            continue
        if s not in minute or t - minute[s][0] >= 60: minute[s] = [t, n, 0]; continue
        minute[s][1] += n
        if minute[s][1] > 50e6:
            if not minute[s][2]: minute[s][2] = 1; out.append(("118m", s, round(t - T0, 3)))
            continue
        if (s, d) not in pair or t - pair[s, d][0] >= 900: pair[s, d] = [t, n, 0]; continue
        pair[s, d][1] += n
        if pair[s, d][1] > 100e6 and not pair[s, d][2]: pair[s, d][2] = 1; out.append(("118s", s, round(t - T0, 3)))
    return out


tot = 0
for k in range(150):
    R = random.Random(k); t, rows = T0 + R.random() * 80000, []
    rate = R.choice((0.02, 0.1, 0.3, 1.5))
    for _ in range(4000):
        t = round(t + R.expovariate(1 / rate), 6)
        s = R.choice((H, "192.168.1.6", W)); d = R.choice((W, W2, "192.168.1.%d" % R.randrange(5, 14)))
        if s == d: continue
        rows.append((t, s, d, R.choice((22, 445, 80, 443)), R.choice((60, 1500, 60000, 65000)), R.random() < 0.3))
    want = second(rows)
    got = run([(t, frame(s, d, p, n, flags=2 if y else 16, seq=next(S))) for t, s, d, p, n, y in rows], ng=k % 2 == 1)[0]
    tot += len(want)
    if got != want: fail += 1; print("FAIL random", k, len(got), len(want)); break
print("self-test", "FAIL" if fail else "PASS", f"| 150 random captures, {tot} alerts, two counters equal" if not fail else "")
sys.exit(bool(fail))
