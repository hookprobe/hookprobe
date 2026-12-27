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
KINDS, XS = ("ip", "net", "host", "name"), (1, 2, 5, 10, 20, 50)
LEARN, NEW, FORGET, BAR, BAR1 = 72 * 60, 24 * 60, 30 * 1440, 0.01, 0.14     # minutes; alerts per device-day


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
    """-> {(address hex, minute): bytes}, [(minute, address hex, full name)], sorted minutes with a sent frame"""
    vol, dns, hours = collections.Counter(), set(), set()
    with open(path, "rb") as f:
        for ts, fr, lt in u.packets(f):
            if not keep(ts): continue
            h = int(ts // 60)
            if fr[6:12] == mac:
                hours.add(h); d, n = ends(fr, lt)
                if d is not None: vol[d.hex(), h] += n
            elif fr[0:6] == mac:
                p = u.parse(fr, lt)
                if p and p[5] == 17 and p[6] == 53:
                    q = u.dns_question(p[9])
                    if q and q[2]:
                        for a in u.dns_answers(p[9]): dns.add((int(ts // 60), a.hex(), q[3].lower().rstrip(".")))
    return vol, sorted(dns), sorted(hours)


def _one(a):
    path, cut, out, part = a; name = os.path.basename(path).split(".")[0]
    vol, dns, hours = scan(path, bytes.fromhex(name.rsplit("_", 1)[1]), (lambda t: t // 86400 < cut) if part == "dev" else (lambda t: True))
    json.dump(dict(vol=[[a, h, n] for (a, h), n in sorted(vol.items())], dns=dns, mins=hours), open(os.path.join(out, name + ".json"), "w"))
    return name, len(vol), len(hours)


def places(d, kind, forget=None):
    """[(first minute, bytes in the first NEW minutes, destination)], in the order of time.

    A name counts only from the minute of its answer on. A destination whose address the device used before, under any
    name or none, is as old as that address. With `forget`, a destination unused for that long is new again."""
    names = collections.defaultdict(list); host = {}
    for m, a, n in sorted(map(tuple, d["dns"])): names[a].append(m); host[a, m] = n
    first, last, got, used, out = {}, {}, collections.Counter(), {}, []
    for a, m, n in sorted(d["vol"], key=lambda v: (v[1], v[0])):
        k = a
        if kind != "ip":
            k = a[:6] + "/24" if len(a) == 8 else a[:12] + "/48"; i = bisect.bisect_right(names[a], m) if a in names else 0
            if kind != "net" and i: k = host[a, names[a][i - 1]]; k = u.registered_domain(k) if kind == "name" else k
        if forget and k in last and m - last[k] >= forget: out.append((first[k], got[k], k)); del first[k]; got[k] = 0
        if forget and a in used and m - used[a][1] >= forget: del used[a]
        if a not in used: used[a] = [m, m]
        if k not in first: first[k] = min(m, used[a][0]) if kind != "ip" else m
        if m < first[k] + NEW: got[k] += n
        last[k] = m; used[a][1] = m
    return out + [(first[k], got[k], k) for k in first]


def days(d, lo, hi):
    s = d["mins"][0] + LEARN if d["mins"] else 0
    return len({m // 1440 for m in d["mins"] if m >= s and lo <= m // 1440 < hi})


def alerts(d, kind, x, lo, hi, forget=None):
    if not d["mins"]: return []
    s = d["mins"][0] + LEARN
    return [(m, n, k) for m, n, k in places(d, kind, forget) if m >= s and lo <= m // 1440 < hi and n >= x * 1e6]


def sane(d):
    """Without the frames of a wrong clock (before 2016; the recordings start in 2016): they would end the learning time before it began."""
    z = 16801 * 1440
    return dict(vol=[v for v in d["vol"] if v[1] >= z], dns=[x for x in d["dns"] if x[0] >= z], mins=[h for h in d["mins"] if h >= z])


def load(out, cut):
    r = {}
    for f in sorted(glob.glob(out + "/*.json")):
        d = json.load(open(f)); r[os.path.basename(f)[:-5]] = sane(d); n = len(d["mins"]) - len(r[os.path.basename(f)[:-5]]["mins"])
        if n: print("wrong clock, left out: %s, %d minutes" % (os.path.basename(f).split("_")[0], n))
    return r


def cuts(p): return {l.split("\t")[0]: int(l.split("\t")[1]) for l in open(p).read().splitlines()[1:]}


def judge(dev, rng, kind, x, forget=None):
    """(alerts, rate, worst device's rate, worst device, passes)"""
    tot = dd = 0; worst = (0, "-")
    for n, d in dev.items():
        a, y = len(alerts(d, kind, x, *rng(n), forget)), days(d, *rng(n)); tot += a; dd += y
        if y: worst = max(worst, (a / y, n.split("_")[0]))
    r = tot / dd if dd else 0
    return tot, r, worst[0], worst[1], dd > 0 and r <= BAR and worst[0] <= BAR1


def extra(dev, rng, kind, x, cut=None):
    """The reported lines: how many destinations, what forgetting costs, what falls between the two parts."""
    c = sorted(len(places(d, kind)) for d in dev.values())
    print("  destinations by %s over the whole time read: %d in all, per device median %d, most %d; addresses in all %d" % (kind, sum(c), c[len(c) // 2], c[-1], sum(len(places(d, "ip")) for d in dev.values())))
    t, r, w, who, _ = judge(dev, rng, kind, x, FORGET)
    print("  if a destination unused for 30 days is forgotten: %d alerts, %.4f per device-day, worst device %.3f (%s)" % (t, r, w, who))
    if cut:
        b = [(n, k) for n, d in dev.items() for m, _, k in places(d, kind) if cut[n] * 1440 - NEW <= m < cut[n] * 1440]
        big = sum(g >= x * 1e6 for n, d in dev.items() for m, g, _ in places(d, kind) if cut[n] * 1440 - NEW <= m < cut[n] * 1440)
        print("  first met in the last 24 hours before the cut, judged in neither part: %d destinations, %d of them with %s MB or more" % (len(b), big, x))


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
    if best: extra(dev, rng, *best)
    print("CHOICE:", "%s, %d MB" % best if best else "none up to 20 MB: the idea fails")
    return best


def selftest():
    T, H = 17000 * 1440, 60
    def D(vol, dns=()): return dict(vol=[[a, T + m, n] for a, m, n in vol], dns=[(T + m, a, n) for m, a, n in dns], mins=list(range(T, T + 40 * 1440, 60)))
    a, b, c = "01020304", "01020399", "05060708"
    g = lambda d, k, x=1, f=None: sorted(n for _, n, _ in alerts(d, k, x, 0, 1 << 40, f))
    d = D([[a, 0, 9e6], [b, 100 * H, 3e6], [c, 100 * H, 2e6], [c, 123 * H, 2e6], [c, 124 * H, 9e6]], [(0, a, "a.example.com"), (0, c, "b.example.com")])
    assert g(d, "ip") == [3e6, 4e6] and g(d, "net") == [4e6] and g(d, "host") == [3e6, 4e6] and g(d, "name") == [3e6], [g(d, k) for k in KINDS]
    assert days(d, 0, 1 << 40) == 37 and days(d, 17005, 17007) == 2
    e = D([[c, 100 * H, 5e6]], [(100 * H + 1, c, "late.com")])
    assert places(e, "host")[0][2] == "050607/24"                        # an answer after the frame is not used
    e = D([[c, 0, 1e3], [c, 100 * H, 6e6]], [(99 * H, c, "cam.example.com")])
    assert g(e, "name") == [] and g(e, "host") == []                     # an address used before stays known
    e = D([[c, 0, 1e3], [c, 31 * 1440, 6e6]], [(0, c, "y.com")])
    assert g(e, "name") == [] and g(e, "name", 1, FORGET) == [6e6]       # forgotten after 30 days without use
    e = D([[c, 100 * H, 1e3], [c, 125 * H, 50e6]])
    assert g(e, "ip") == []                                              # the blind spot: small first, the theft a day later
    assert g(D([[c, 71 * H, 9e6]]), "ip") == [] and g(D([[c, 72 * H, 9e6]]), "ip") == [9e6]
    assert choose({"cam_1": D([[c, 100 * H, 4e6]])}, lambda n: (0, 1 << 40)) == ("ip", 5)   # one alert in 37 days is above the bar
    w = sane(dict(vol=[[a, 5, 1], [a, T, 9e6]], dns=[(9, a, "x.com")], mins=[5, 15000 * 1440, T]))
    assert w == dict(vol=[[a, T, 9e6]], dns=[], mins=[T])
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
        for n, d in dev.items():
            for m, g, k in alerts(d, A[3], int(A[4]), *rng(n)): print("  %s: %.1f MB" % (n.split("_")[0], g / 1e6))
        extra(dev, rng, A[3], int(A[4]), C)
    elif A[0] == "one":
        v = collections.Counter()
        with open(A[1], "rb") as f:
            for ts, fr, lt in u.packets(f):
                if fr[12:14] == b"\x08\x00" and ".".join(map(str, fr[26:30])) == A[2]:
                    d, n = ends(fr, lt)
                    if d is not None: v[d.hex()] += n
        print(A[2], {k: "%.1f MB" % (n / 1e6) for k, n in v.most_common(3)})
