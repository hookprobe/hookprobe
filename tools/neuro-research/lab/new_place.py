#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 122: how much do devices send to a destination within 24 hours of the first contact? Counts only.

Usage: new_place.py read <pcap dir> <cut.tsv> <out dir> dev|all [--workers 8]   ("dev": no frame from the cut on is used)
       new_place.py choose <out dir> <cut.tsv>             development part: every kind and X, and the choice of section 4
       new_place.py test <out dir> <cut.tsv> KIND X_MB     set-aside part, one pair
       new_place.py one <pcap> <device address>            a lab capture: bytes sent per outside address
       new_place.py --selftest
"""
import bisect, collections, glob, json, multiprocessing as mp, os, struct, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import unsw_to_d1 as u  # noqa: E402
KINDS, XS, LEARN_H, NEW_H, BAR, BAR1 = ("ip", "net", "name"), (1, 2, 5, 10, 20, 50), 72, 24, 0.01, 0.14


def ends(fr, lt):
    """(outside address or None, IP bytes, is IPv4) of a frame's destination."""
    i, et = 12, fr[12:14]
    while et in (b"\x81\x00", b"\x88\xa8"): i += 4; et = fr[i:i + 2]
    ip = fr[i + 2:]
    if et == b"\x08\x00" and len(ip) >= 20: d, n = ip[16:20], struct.unpack(">H", ip[2:4])[0]
    elif et == b"\x86\xdd" and len(ip) >= 40: d, n = ip[24:40], 40 + struct.unpack(">H", ip[4:6])[0]
    else: return None, 0
    d = bytes(d)
    if u.is_local(d) or u.is_bcast_mcast(d) or d == bytes(len(d)): return None, 0
    return d, n


def scan(path, mac, keep):
    """-> {(address hex, hour): bytes}, [(ts, address hex, name)], sorted hours with a sent frame"""
    vol, dns, hours = collections.Counter(), set(), set()
    with open(path, "rb") as f:
        for ts, fr, lt in u.packets(f):
            if not keep(ts): continue
            h = int(ts // 3600)
            if fr[6:12] == mac:
                hours.add(h); d, n = ends(fr, lt)
                if d is not None: vol[d.hex(), h] += n
            elif fr[0:6] == mac:
                p = u.parse(fr, lt)
                if p and p[5] == 17 and p[6] == 53:
                    q = u.dns_question(p[9])
                    if q and q[2]:
                        for a in u.dns_answers(p[9]): dns.add((int(ts // 60), a.hex(), u.registered_domain(q[3].lower())))
    return vol, sorted(dns), sorted(hours)


def _one(a):
    path, cut, out, part = a; name = os.path.basename(path).split(".")[0]
    vol, dns, hours = scan(path, bytes.fromhex(name.rsplit("_", 1)[1]), (lambda t: t // 86400 < cut) if part == "dev" else (lambda t: True))
    json.dump(dict(vol=[[a, h, n] for (a, h), n in sorted(vol.items())], dns=dns, hours=hours), open(os.path.join(out, name + ".json"), "w"))
    return name, len(vol), len(hours)


def places(d, kind):
    """[(first hour, bytes in the first NEW_H hours, destination)]"""
    names = collections.defaultdict(list)
    for m, a, n in d["dns"]: names[a].append((m, n))
    net = lambda a: a[:6] + "/24" if len(a) == 8 else a[:12] + "/48"
    def key(a, h):
        if kind == "ip": return a
        if kind == "name" and a in names:
            v = names[a]; i = bisect.bisect_left(v, ((h + 1) * 60, ""))
            if i: return v[i - 1][1]
        return net(a)
    by = collections.defaultdict(collections.Counter)
    for a, h, n in d["vol"]: by[key(a, h)][h] += n
    return [(min(c), sum(n for h, n in c.items() if h < min(c) + NEW_H), k) for k, c in by.items()]


def days(d, lo, hi):
    s = d["hours"][0] + LEARN_H if d["hours"] else 0
    return len({h // 24 for h in d["hours"] if h >= s and lo <= h // 24 < hi})


def alerts(d, kind, x, lo, hi):
    if not d["hours"]: return []
    s = d["hours"][0] + LEARN_H
    return [(h, n, k) for h, n, k in places(d, kind) if h >= s and lo <= h // 24 < hi and n >= x * 1e6]


def sane(d):
    """Without the frames of a wrong clock (before 2016; the recordings start in 2016): they would end the learning time before it began."""
    z = 16801 * 24
    return dict(vol=[v for v in d["vol"] if v[1] >= z], dns=[x for x in d["dns"] if x[0] >= z * 60], hours=[h for h in d["hours"] if h >= z])


def load(out, cut):
    r = {}
    for f in sorted(glob.glob(out + "/*.json")):
        d = json.load(open(f)); r[os.path.basename(f)[:-5]] = sane(d); n = len(d["hours"]) - len(r[os.path.basename(f)[:-5]]["hours"])
        if n: print("wrong clock, left out: %s, %d hours" % (os.path.basename(f).split("_")[0], n))
    return r


def cuts(p): return {l.split("\t")[0]: int(l.split("\t")[1]) for l in open(p).read().splitlines()[1:]}


def judge(dev, rng, kind, x):
    """(alerts, rate, worst device's rate, worst device, passes)"""
    tot = dd = 0; worst = (0, "-")
    for n, d in dev.items():
        a, y = len(alerts(d, kind, x, *rng(n))), days(d, *rng(n)); tot += a; dd += y
        if y: worst = max(worst, (a / y, n.split("_")[0]))
    r = tot / dd if dd else 0
    return tot, r, worst[0], worst[1], dd > 0 and r <= BAR and worst[0] <= BAR1


def choose(dev, rng):
    print("devices %d, device-days after learning %d" % (len(dev), sum(days(d, *rng(n)) for n, d in dev.items())))
    best = None
    for k in KINDS:
        print("%s: destinations first met after learning: %d" % (k, sum(len(alerts(d, k, 0, *rng(n))) for n, d in dev.items())))
        ok = None
        for x in XS:
            t, r, w, who, p = judge(dev, rng, k, x)
            print("  >= %2d MB: %4d alerts, %.4f per device-day, worst device %.3f (%s) %s" % (x, t, r, w, who, "meets both" if p else ""))
            if p and ok is None: ok = x
        if ok is not None and ok <= 20 and (best is None or ok < best[1]): best = (k, ok)
    print("CHOICE:", "%s, %d MB" % best if best else "none up to 20 MB: the idea fails")
    return best


def selftest():
    T = 1000 * 24
    def D(vol, dns=()): return dict(vol=vol, dns=[list(x) for x in dns], hours=list(range(T, T + 240)))
    a, b, c = "01020304", "01020399", "05060708"
    d = D([[a, T, 9e6], [b, T + 100, 3e6], [c, T + 100, 2e6], [c, T + 123, 2e6], [c, T + 124, 9e6]], [(T * 60, a, "x.com"), (T * 60, c, "x.com")])
    g = lambda k, x: sorted(n for _, n, _ in alerts(d, k, x, 0, 1 << 40))
    assert g("ip", 1) == [3e6, 4e6] and g("net", 1) == [4e6] and g("name", 1) == [3e6], (g("ip", 1), g("net", 1), g("name", 1))
    assert g("ip", 5) == [] and days(d, 0, 1 << 40) == 7 and days(d, 1005, 1007) == 2
    assert choose({"cam_1": d}, lambda n: (0, 1 << 40)) == ("ip", 5)
    w = sane(dict(vol=[[a, 5, 1], [a, 17000 * 24, 9e6]], dns=[(9, a, "x.com")], hours=[5, 15000 * 24, 17000 * 24]))
    assert w == dict(vol=[[a, 17000 * 24, 9e6]], dns=[], hours=[17000 * 24])
    fr = b"\1" * 6 + b"\2" * 6 + b"\x08\x00" + bytes([0x45, 0]) + struct.pack(">H", 1000) + bytes(12) + bytes([8, 8, 8, 8]) + bytes(20)
    assert ends(fr, 1) == (b"\x08\x08\x08\x08", 1000) and ends(fr[:30] + bytes([10, 0, 0, 1]) + bytes(20), 1) == (None, 0)
    v6 = b"\1" * 12 + b"\x86\xdd" + bytes([0x60, 0, 0, 0]) + struct.pack(">H", 60) + bytes([6, 64]) + bytes(16) + bytes.fromhex("2a00" + "11" * 14)
    assert ends(v6, 1)[1] == 100 and ends(v6[:38] + b"\xff\x02" + bytes(14), 1) == (None, 0)
    print("PASS")


if __name__ == "__main__":
    A = sys.argv[1:]
    if A[0] == "--selftest": selftest()
    elif A[0] == "read":
        C = cuts(A[2]); os.makedirs(A[3], exist_ok=True); w = int(A[A.index("--workers") + 1]) if "--workers" in A else 8
        assert A[4] in ("dev", "all")
        ps = sorted(glob.glob(A[1] + "/**/*.pcap*", recursive=True), key=os.path.getsize, reverse=True)
        jobs = [(p, C[os.path.basename(p).split(".")[0]], A[3], A[4]) for p in ps if os.path.basename(p).split(".")[0] in C]
        with mp.Pool(w) as p: r = list(p.imap_unordered(_one, jobs, 1))
        print("files %d, with a cut %d, read %d" % (len(ps), len(C), len(r))); assert len(r) == len(C)
    elif A[0] == "choose": C = cuts(A[2]); choose(load(A[1], C), lambda n: (0, C[n]))
    elif A[0] == "test":
        C = cuts(A[2]); dev = load(A[1], C); rng = lambda n: (C[n], 1 << 40)
        t, r, w, who, p = judge(dev, rng, A[3], int(A[4]))
        print("device-days %d; %s, >= %s MB: %d alerts, %.4f per device-day (bar %s), worst device %.3f %s (bar %s): %s" % (
            sum(days(d, *rng(n)) for n, d in dev.items()), A[3], A[4], t, r, BAR, w, who, BAR1, "PASS" if p else "FAIL"))
    elif A[0] == "one":
        v = collections.Counter()
        with open(A[1], "rb") as f:
            for ts, fr, lt in u.packets(f):
                if fr[12:14] == b"\x08\x00" and ".".join(map(str, fr[26:30])) == A[2]:
                    d, n = ends(fr, lt)
                    if d is not None: v[d.hex()] += n
        print(A[2], {k: "%.1f MB" % (n / 1e6) for k, n in v.most_common(3)})
