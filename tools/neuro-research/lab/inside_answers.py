#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Rule 151 (a public name answered with an inside address): ordinary lookups that get such an answer, and look-alikes that must still be
reported. Made-up recordings for the replay through the kernel, in the form of gap_cases.py; the real names and answers were asked from
public DNS servers on 2026-12-28 (doc 119, section 5.3).

Usage: inside_answers.py make DIR | check REPORT.md | --selftest"""
import ipaddress, os, struct, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gap_cases as G  # noqa: E402
HEX = "0123456789abcdef0123456789abcdef"
# Harmless, but reported on purpose (HomePods, 2026-12-28): a rule that keeps them quiet would let an attacker through (doc 119, section 5.3)
KNOWN = ("plex-own", "mail-list", "filter-v4", "filter-v6")
# case: (is it an attack or a look-alike that must be reported?, name, answers, what it is)
CASES = {
    "win-test": (False, "dns.msftncsi.com", ["fd3e:4f5a:5b81::1"], "Windows tests its connection; this is Microsoft's fixed answer"),
    "win-other": (True, "dns.msftncsi.com", ["fd00::1"], "the same name with another inside address"),
    "win-sub": (True, "a.dns.msftncsi.com.evil-made-up.com", ["fd3e:4f5a:5b81::1"], "a name that only contains Microsoft's"),
    "plex-own": (False, "192-168-1-10.%s.plex.direct" % HEX, ["192.168.1.10"], "a Plex app looks up the media server at home"),
    "plex-other": (True, "192-168-1-10.%s.plex.direct" % HEX, ["192.168.1.1"], "a Plex name whose answer is not the address in the name"),
    "mail-list": (False, "2.0.0.127.zen.spamhaus.org", ["127.0.0.2"], "a mail server asks a block list about an address; 127.0.0.2 means 'listed'"),
    "filter-v4": (False, "ads.example-ads.com", ["0.0.0.0"], "a filtering DNS service (AdGuard, Cloudflare for Families) blocks a name"),
    "filter-v6": (False, "ads.example-ads.com", ["::"], "the same over IPv6"),
    "plain": (True, "cdn.example-video.com", ["192.168.1.1"], "the attack itself, as in gap_cases.py"),
}


def case(n, k):
    must, q, ans, _ = CASES[n]; me, mac = "10.99.0.%d" % (60 + k), bytes([2, 0, 0, 0, 3, k]); a = [ipaddress.ip_address(x) for x in ans]; ty = 1 if a[0].version == 4 else 28; Q = G.name(q) + struct.pack(">HH", ty, 1)
    R = b"".join(struct.pack(">HHHIH", 0xc00c, ty, 1, 60, len(x.packed)) + x.packed for x in a)
    return [(0.0, G.ip(me, "93.184.216.34", 6, G.tcp(40000, 443, 1, 0, 2), mac, G.GW)),
            (1.0, G.ip(me, "9.9.9.9", 17, G.udp(5300, 53, struct.pack(">6H", 7, 0x100, 1, 0, 0, 0) + Q), mac, G.GW)),
            (1.02, G.ip("9.9.9.9", me, 17, G.udp(53, 5300, struct.pack(">6H", 7, 0x8180, 1, len(a), 0, 0) + Q + R), G.GW, mac))]


def make(d):
    os.makedirs(d, exist_ok=True)
    for k, n in enumerate(CASES):
        with open(os.path.join(d, n + ".pcap"), "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
            for t, p in case(n, k): f.write(struct.pack("<IIII", 1767225600 + int(t), int(t % 1 * 1e6), len(p), len(p)) + p)
    print(" ".join("%s:%s" % (n, os.path.join(d, n + ".pcap")) for n in CASES))


def check(text):
    T = G.tables(text); assert len(T) == 2, "the report has no second pass"; bad = acc = 0
    for n, (must, q, ans, what) in CASES.items():
        got = T[1].get(151, {}).get(n, 0); ok = (got > 0) == must; known = not ok and n in KNOWN; bad += not ok and not known
        print("%-11s wanted %-6s got %-6s %-5s %s" % (n, "report" if must else "quiet", "report" if got else "quiet", "ok" if ok else "known" if known else "WRONG", what)); acc += known
    print("%d of %d as wanted, %d harmless ones reported on purpose, %d wrong (the router's own path)" % (len(CASES) - bad - acc, len(CASES), acc, bad)); return bad


def selftest():
    f = case("win-test", 0)[2][1]; assert f.endswith(ipaddress.ip_address("fd3e:4f5a:5b81::1").packed) and G.csum(f[14:34]) == 0 and G.csum(f[26:34] + struct.pack(">BBH", 0, 17, len(f) - 34) + f[34:]) == 0
    row = lambda on: "| rule | %s |\n|---|\n| 151 x | %s |" % (" | ".join(CASES), " | ".join(str(int(n in on)) for n in CASES)); good = row({n for n, c in CASES.items() if c[0]})
    assert check(good + "\n## AP-path pass\n" + good) == 0 and check(good + "\n## AP-path pass\n" + row(set(CASES))) == 1 and check(good + "\n## AP-path pass\n" + row(set())) == 4 and set(KNOWN) < {n for n, c in CASES.items() if not c[0]}; print("PASS")


if __name__ == "__main__":
    A = sys.argv[1:]
    if A == ["--selftest"]: selftest()
    elif len(A) == 2 and A[0] == "make": make(A[1])
    elif len(A) == 2 and A[0] == "check": raise SystemExit(1 if check(open(A[1]).read()) else 0)
    else: raise SystemExit(__doc__)
