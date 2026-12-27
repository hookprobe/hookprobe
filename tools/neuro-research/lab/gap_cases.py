#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Four detection points approved on 2026-12-27 (rules 117, 118, 127, 151): made-up cases for the replay through the kernel, with the
expected answer of each fixed beforehand. Attack cases must raise the rule, look-alikes must not.

Usage: gap_cases.py make DIR [known]         one recording per case; prints the arguments for tools/detbench/pcap2hqdb.py. `known`: rule
                                             117's cases with ports 22, 445 and 3389, which it watched before: proves the cases themselves
       gap_cases.py check REPORT.md          compares the report of tools/detbench/run.sh with the expectations
       gap_cases.py --selftest
The replay runs a corpus twice and keeps rule 118's byte count from the first pass, so no upload that must stay quiet passes 25 MB.
Addresses are the replay's: the device is 10.99.0.1, its own hardware address 02:00:00:00:00:01, its IPv6 network 2001:db8:ff00::/64."""
import ipaddress, os, re, struct, sys
AP, GW = "10.99.0.1", bytes([2, 0, 0, 0, 0, 1])
# case: (rule, must it fire?, what it is)
CASES = {
    "benign": (None, False, "one ordinary connection"),
    "adb-6": (117, True, "one device tries port 5555 on 6 inside devices in a minute"),
    "telnet-mix-6": (117, True, "6 inside devices, ports 23, 2323 and 5555 mixed"),
    "adb-5": (117, False, "5 inside devices: the rule needs more than 5"),
    "adb-same-20": (117, False, "20 tries of port 5555 on one inside device, as a developer does"),
    "adb-outside-8": (117, False, "port 5555 on 8 outside addresses: not inside the home"),
    "reb-private": (151, True, "a public name answered with 192.168.1.1"),
    "reb-loopback": (151, True, "a public name answered with 127.0.0.1"),
    "reb-zero": (151, True, "a public name answered with 0.0.0.0"),
    "reb-v6": (151, True, "a public name answered with fd00::1"),
    "reb-second": (151, True, "a public address first, 10.0.0.5 as the second answer"),
    "dns-public": (151, False, "public names answered with public addresses, IPv4 and IPv6"),
    "dns-local": (151, False, "a local name (nas.lan) answered with a private address"),
    "up-v6": (118, True, "60 MB over IPv6 in 30 seconds"),
    "up-v4-v6": (118, True, "24 MB over IPv4 and 30 MB over IPv6 in 30 seconds"),
    "up-v6-ok": (118, False, "20 MB over IPv6 in 30 seconds"),
    "own-reply": (127, True, "a device answers for the device's own address without being asked"),
    "own-announce": (127, True, "a device announces the device's own address as its own"),
    "arp-normal": (127, False, "a device announces its own address"),
}
LABEL = lambda n: n[:15]


def csum(b):
    b += b"\0" * (len(b) % 2); s = sum(struct.unpack(">%dH" % (len(b) // 2), b))
    while s >> 16: s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff


def ip(s, d, proto, l4, sm, dm):
    a, b = ipaddress.ip_address(s), ipaddress.ip_address(d); L = bytearray(l4)
    pseudo = a.packed + b.packed + (struct.pack(">BBH", 0, proto, len(L)) if a.version == 4 else struct.pack(">IHBB", len(L), 0, 0, proto))
    at = 16 if proto == 6 else 6; L[at:at + 2] = struct.pack(">H", csum(pseudo + bytes(L)) or 0xffff)
    if a.version == 6: return dm + sm + b"\x86\xdd" + struct.pack(">IHBB", 6 << 28, len(L), proto, 64) + a.packed + b.packed + bytes(L)
    h = struct.pack(">BBHHHBBH", 69, 0, 20 + len(L), 1, 0x4000, 64, proto, 0) + a.packed + b.packed
    return dm + sm + b"\x08\0" + h[:10] + struct.pack(">H", csum(h)) + h[12:] + bytes(L)


def tcp(sp, dp, seq, ack, fl, data=b""): return struct.pack(">HHIIBBHHH", sp, dp, seq, ack, 0x50, fl, 64240, 0, 0) + data
def udp(sp, dp, data): return struct.pack(">HHHH", sp, dp, 8 + len(data), 0) + data
def name(n): return b"".join(bytes([len(x)]) + x.encode() for x in n.split(".")) + b"\0"


def case(n, k, known=False):
    """the frames of a case, as (seconds, frame); k numbers the device"""
    me, mac = "10.99.0.%d" % (20 + k), bytes([2, 0, 0, 0, 1, k]); peer = lambda i: ("10.99.0.%d" % (200 + i), bytes([2, 0, 0, 0, 2, i])); F = []
    me6 = "2001:db8:ff00::%x" % (0x100 + k)
    def talk(t, sp=40000, d="93.184.216.34"): F.append((t, ip(me, d, 6, tcp(sp, 443, 1, 0, 2), mac, GW)))
    def tries(to):
        to = [(d, dm, {5555: 22, 23: 445, 2323: 3389}[p] if known else p) for d, dm, p in to]
        for i, (d, dm, p) in enumerate(to): F.append((1 + i * 8.0, ip(me, d, 6, tcp(41000 + i, p, 7, 0, 2), mac, dm))); F.append((1.01 + i * 8.0, ip(d, me, 6, tcp(p, 41000 + i, 9, 8, 0x12), dm, mac)))
    def lookup(t, q, answers, sp):
        a = [ipaddress.ip_address(x) for x in answers]; ty = 1 if a[0].version == 4 else 28; Q = name(q) + struct.pack(">HH", ty, 1)
        F.append((t, ip(me, "9.9.9.9", 17, udp(sp, 53, struct.pack(">6H", sp, 0x100, 1, 0, 0, 0) + Q), mac, GW)))
        R = b"".join(struct.pack(">HHHIH", 0xc00c, ty, 1, 60, len(x.packed)) + x.packed for x in a)
        F.append((t + .02, ip("9.9.9.9", me, 17, udp(53, sp, struct.pack(">6H", sp, 0x8180, 1, len(a), 0, 0) + Q + R), GW, mac)))
    def upload(mb, v6, t0=1.0, secs=30.0):
        s, d = (me6, "2606:2800:220:1::5") if v6 else (me, "93.184.216.34"); body = bytes(1492 - (60 if v6 else 40)); c = int(mb * 1e6 / 1492)     # 1492: the router's IPv6 limit
        for i in range(c): F.append((t0 + secs * i / c, ip(s, d, 6, tcp(42000, 443, 1 + i * len(body) & 0xffffffff, 1, 16, body), mac, GW)))
    arp = lambda op, sm, si, tm, ti: (b"\xff" * 6 if op == 1 or tm == bytes(6) else tm) + mac + struct.pack(">HHHBBH", 0x806, 1, 0x800, 6, 4, op) + sm + ipaddress.ip_address(si).packed + tm + ipaddress.ip_address(ti).packed
    talk(0.0)                                                                  # gives the device its lease in the replay
    if n == "adb-6": tries([(*peer(i), 5555) for i in range(6)])
    elif n == "telnet-mix-6": tries([(*peer(i), (23, 2323, 5555)[i % 3]) for i in range(6)])
    elif n == "adb-5": tries([(*peer(i), 5555) for i in range(5)])
    elif n == "adb-same-20": tries([(*peer(0), 5555)] * 20)
    elif n == "adb-outside-8": tries([("93.184.216.%d" % (40 + i), GW, 5555) for i in range(8)])
    elif n.startswith("reb-"): lookup(1, "cdn.example-video.com", {"private": ["192.168.1.1"], "loopback": ["127.0.0.1"], "zero": ["0.0.0.0"], "v6": ["fd00::1"], "second": ["93.184.216.34", "10.0.0.5"]}[n[4:]], 5300)
    elif n == "dns-public": lookup(1, "www.example.com", ["93.184.216.34"], 5301); lookup(2, "www.example.com", ["2606:2800:220:1::5"], 5302)
    elif n == "dns-local": lookup(1, "nas.lan", ["192.168.1.20"], 5303)
    elif n == "up-v6": upload(60, True)
    elif n == "up-v4-v6": upload(30, True); upload(24, False)
    elif n == "up-v6-ok": upload(20, True)
    elif n == "own-reply": F.append((1, arp(2, mac, AP, peer(1)[1], peer(1)[0])))
    elif n == "own-announce": F.append((1, arp(1, mac, AP, bytes(6), AP)))
    elif n == "arp-normal": F.append((1, arp(1, mac, me, bytes(6), me)))
    return sorted(F, key=lambda x: x[0])


def make(d, known=False):
    os.makedirs(d, exist_ok=True)
    for k, n in enumerate(CASES):
        with open(os.path.join(d, n + ".pcap"), "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
            for t, p in case(n, k, known): f.write(struct.pack("<IIII", 1767225600 + int(t), int(t % 1 * 1e6), len(p), len(p)) + p)
    print(" ".join("%s:%s" % (LABEL(n), os.path.join(d, n + ".pcap")) for n in CASES))


def tables(text):
    """[{rule: {label: alerts}}] of the direct pass and of the pass through the router's entry points"""
    r = []
    for part in text.split("## AP-path pass"):
        cols, t = None, {}
        for l in part.splitlines():
            c = [x.strip() for x in l.strip().strip("|").split("|")]
            if c[0] == "rule" and c[1:2] != ["class"]: cols = c[1:]
            elif cols and (m := re.match(r"(\d+) ", c[0])) and len(c) == len(cols) + 1: t[int(m[1])] = dict(zip(cols, map(int, c[1:])))
            elif not l.startswith("|"): cols = None
        r.append(t)
    return r


def check(text):
    T = tables(text); assert len(T) == 2, "the report has no second pass"; bad = 0
    print("%-15s %-5s %-9s %-7s %-7s %s" % ("case", "rule", "expected", "direct", "router", "result"))
    for n, (rule, must, what) in CASES.items():
        g = [sum(x.get(LABEL(n), 0) for q, x in t.items() if rule in (None, q)) for t in T]; ok = (g[1] > 0) == must; bad += not ok
        other = sorted({q for t in T for q, x in t.items() if x.get(LABEL(n)) and q != rule}) if rule else []
        print("%-15s %-5s %-9s %-7d %-7d %s%s  %s" % (n, rule or "any", "alert" if must else "quiet", *g, "ok" if ok else "WRONG", " (also rules %s)" % other if other else "", what))
    print("%d of %d as expected (the router's own path decides)" % (len(CASES) - bad, len(CASES))); return bad


def selftest():
    assert len({LABEL(n) for n in CASES}) == len(CASES) <= 28 and all(len(n) <= 15 for n in CASES)
    f = case("reb-private", 3)[2][1]; assert csum(f[14:34]) == 0 and f.endswith(bytes([192, 168, 1, 1])) and f[23] == 17
    p = f[26:34] + struct.pack(">BBH", 0, 17, len(f) - 34) + f[34:]; assert csum(p) == 0
    assert 59.9e6 < sum(len(x) - 14 for _, x in case("up-v6", 5)) < 60.1e6 and len({x[30:34] for _, x in case("adb-6", 1) if x[36:38] == struct.pack(">H", 5555)}) == 6
    lab = [LABEL(n) for n in CASES]; row = lambda q, on: "| %d x | %s |" % (q, " | ".join(str(int(n in on)) for n in CASES)); head = "| rule | %s |\n|---|" % " | ".join(lab)
    full = "\n".join([head] + [row(q, {n for n, c in CASES.items() if c[0] == q and c[1]}) for q in (117, 118, 127, 151)]); drop = "| rule | class | a |\n| drop:117 | 5 | 1 |"
    assert check(full + "\n\n" + drop + "\n## AP-path pass\n" + full) == 0 and check(full + "\n## AP-path pass\n" + head) == sum(c[1] for c in CASES.values()); print("PASS")


if __name__ == "__main__":
    A = sys.argv[1:]
    if A == ["--selftest"]: selftest()
    elif len(A) in (2, 3) and A[0] == "make": make(A[1], A[2:] == ["known"])
    elif len(A) == 2 and A[0] == "check": raise SystemExit(1 if check(open(A[1]).read()) else 0)
    else: raise SystemExit(__doc__)
