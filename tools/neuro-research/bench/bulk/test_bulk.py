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
check("camera, 1 Mbit/s", rules(up(0, 2400, step=0.375, size=50000)), ["118s"])
check("camera, 0.8 Mbit/s", rules(up(0, 1800, step=0.5, size=50000)), [])
# 117: more than 5 inside addresses on an admin port in 300 s
check("5 peers", rules([x for i in range(5) for x in syn(i, 10 + i)]), [])
check("6 peers", rules([x for i in range(6) for x in syn(i, 10 + i)]), ["117"])
check("6 peers, mixed ports", rules([x for i, p in enumerate((22, 445, 3389, 5900, 5985, 5986)) for x in syn(i, 10 + i, p)]), ["117"])
check("port 80", rules([x for i in range(9) for x in syn(i, 10 + i, 80)]), [])
check("same peer", rules([x for i in range(9) for x in syn(i, 10)]), [])
check("syn-ack", rules([x for i in range(9) for x in syn(i, 10 + i, flags=0x12)]), [])
check("300 s", rules([x for i in range(6) for x in syn(i * 60, 10 + i)]), [])
check("299 s", rules([x for i in range(6) for x in syn(i * 59.8, 10 + i)]), ["117"])
# the day table
a, d, s = run(up(5, 3) + up(86400 + 5, 2) + syn(1300, 9))
check("days", [l[2:] for l in d], [[str(T0 // 86400), H, "2", "4", "150000", "150000", "100000", "1", "1"], [str(T0 // 86400 + 1), H, "1", "2", "100000", "100000", "50000", "0", "0"]])
check("frames", (s["frames"], s["cut"], s["len0"]), ("6", "0", "0"))
v6 = b"\2" * 12 + b"\x86\xdd" + struct.pack(">IHBB", 0x60000000, 1000, 6, 64) + b"\x20" + b"\1" * 15 + b"\x2a" + b"\2" * 15 + b"\0" * 20
check("ipv6 bytes", run([(T0, v6)] * 2)[2]["ipv6_up_bytes"], "2080")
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
