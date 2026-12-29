#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 141: what does it cost to keep a destination "new" for longer than a day? Counts only, on the saved tables of doc 122.

Usage: new_place_wait.py count <tables dir> <cut.tsv>     every W, the void check first, the outcome of section 4 last
       new_place_wait.py --selftest
A destination stays new for W days after the device's first frame to it. Alert: one per device and destination, when the bytes sent
in any 24 hours that lie inside those W days reach X. With W = 1 this is doc 122's count, and the program stops if it is not."""
import bisect, collections, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import new_place as P, unsw_to_d1 as u  # noqa: E402
WS, XS, KIND, X = (1, 2, 3, 7, 14, 30), (1, 2, 5), "host", 1


def peak(v):
    """the most bytes in any 1,440 minutes of [(minute, bytes)], sorted by minute"""
    best = s = j = 0
    for i, (m, n) in enumerate(v):
        s += n
        while v[j][0] <= m - P.NEW: s -= v[j][1]; j += 1
        best = max(best, s)
    return best


def places(d, kind, w):
    """[(first minute, most bytes in any 24 hours inside the first w days, destination)]: doc 122's `places` with a longer new time,
    and a memory that never forgets."""
    names = collections.defaultdict(list); host = {}
    for m, a, n in sorted(map(tuple, d["dns"])): names[a].append(m); host[a, m] = n
    first, got, used = {}, collections.defaultdict(list), {}
    for a, m, n in sorted(d["vol"], key=lambda v: (v[1], v[0])):
        k = a
        if kind != "ip":
            k = a[:6] + "/24" if len(a) == 8 else a[:12] + "/48"; i = bisect.bisect_right(names[a], m) if a in names else 0
            if kind != "net" and i: k = host[a, names[a][i - 1]]; k = u.registered_domain(k) if kind == "name" else k
        if a not in used: used[a] = m
        if k not in first: first[k] = min(m, used[a]) if kind != "ip" else m
        if m < first[k] + w * P.NEW: got[k].append((m, n))
    return [(first[k], peak(got[k]), k) for k in first]


def judge(dev, rng, kind, x, w):
    """(alerts, device-days, rate, worst device's rate, worst device, keeps both bars)"""
    tot = dd = 0; worst = (0, "-")
    for n, d in dev.items():
        if not d["mins"]: continue
        s, (lo, hi) = d["mins"][0] + P.LEARN, rng(n)
        a = sum(m >= s and lo <= m // 1440 < hi and g >= x * 1e6 for m, g, _ in places(d, kind, w)); y = P.days(d, lo, hi); tot += a; dd += y
        if y: worst = max(worst, (a / y, n.split("_")[0]))
    r = tot / dd if dd else 0
    return tot, dd, r, worst[0], worst[1], dd > 0 and r <= P.BAR and worst[0] <= P.BAR1


def count(dev, C):
    parts = (("whole time", lambda n: (0, 1 << 40)), ("development part", lambda n: (0, C[n])), ("set-aside part", lambda n: (C[n], 1 << 40)))
    for what, rng in parts:                                                     # void check: W = 1 is doc 122
        for k in ("host", "name"):
            for x in XS:
                a, b = judge(dev, rng, k, x, 1), P.judge(dev, rng, k, x)
                assert (a[0], a[2], a[3], a[4]) == b[:4], ("VOID: W = 1 is not doc 122's count", what, k, x, a, b)
    t = judge(dev, parts[2][1], KIND, X, 1); assert (t[0], t[1]) == (2, 1053), ("VOID: not doc 122's test result", t)
    print("void check held: W = 1 gives doc 122's counts in all three parts, 2 alerts in 1,053 device-days in the set-aside part")
    keep = {}
    for what, rng in parts:
        print(what)
        for k in ("host", "name"):
            for x in XS:
                for w in WS:
                    t, dd, r, wr, who, ok = judge(dev, rng, k, x, w)
                    if what == "whole time" and k == KIND and x == X: keep[w] = ok
                    print("  %-4s >= %d MB, new for %2d days: %4d alerts in %d device-days, %.4f per device-day, worst device %.3f (%s) %s" % (k, x, w, t, dd, r, wr, who, "keeps both bars" if ok else ""))
    best = 1
    for w in WS[1:]:
        if not keep[w]: break
        best = w
    print("OUTCOME: " + ("A LONGER NEW TIME BREAKS THE BARS AT 1 MB (2 days already)" if best == 1 else "IN THIS ESTIMATE %d DAYS KEEP BOTH BARS%s" % (best, "" if best == WS[-1] else ", %d DAYS DO NOT" % WS[WS.index(best) + 1])))


def selftest():
    import random
    T = 17000 * 1440; M = 1000000
    def D(vol, dns=()): return dict(vol=[[a, T + m, n] for a, m, n in vol], dns=[(T + m, a, n) for m, a, n in dns], mins=list(range(T, T + 60 * 1440, 60)))
    home = [("0a000001", h * 60, 100) for h in range(0, 60 * 24, 6)]; d5 = 5 * 1440
    hit = lambda d, w, x=1: judge({"a_1": d}, lambda n: (0, 1 << 40), "host", x, w)[0]
    assert peak([]) == 0 and peak([(0, 5), (1439, 5), (1440, 5)]) == 10 and peak([(0, 5), (1440, 5)]) == 5
    patient = D(home + [("5db8d822", d5, 60), ("5db8d822", d5 + 25 * 60, 8 * M)])
    assert [hit(patient, w) for w in (1, 2, 3)] == [0, 1, 1], "25 h later: outside the first day, inside the first two"
    assert [hit(D(home + [("5db8d822", d5, 60), ("5db8d822", d5 + 49 * 60, 8 * M)]), w) for w in (2, 3)] == [0, 1]
    assert hit(D(home + [("5db8d822", d5, 60), ("5db8d822", d5 + 23 * 60, 8 * M)]), 1) == 1
    drip = D(home + [("5db8d822", d5 + i * 1440, 100000) for i in range(30)]); assert [hit(drip, w) for w in WS] == [0] * 6
    split = D(home + [("5db8d822", d5, 600000), ("5db8d822", d5 + 30 * 60, 600000)]); assert [hit(split, w) for w in (1, 2, 3)] == [0, 0, 0]
    near = D(home + [("5db8d822", d5, 600000), ("5db8d822", d5 + 20 * 60, 300000), ("5db8d822", d5 + 30 * 60, 800000)])
    assert [hit(near, w) for w in (1, 2)] == [0, 1], "hours 20 and 30 lie in one 24 hours inside 2 days"
    assert hit(D(home + [("0a000001", d5, 8 * M)]), 30) == 0 and hit(D(home + [("5db8d822", 1440, 60), ("5db8d822", d5, 8 * M)]), 30) == 0, "known or met while learning"
    r = random.Random(7)
    for _ in range(40):
        ad = ["%08x" % (0x5db8d800 + i) for i in range(12)]
        d = D(home + [(r.choice(ad), r.randrange(60 * 1440), r.choice((500, 400000, 2 * M))) for _ in range(300)], [(r.randrange(60 * 1440), r.choice(ad), r.choice(("a.x.com", "b.x.com", "c.y.net"))) for _ in range(30)])
        for k in P.KINDS:
            assert sorted(places(d, k, 1)) == sorted(P.places(d, k)), k
            g = [sum(g >= M for _, g, _ in places(d, k, w)) for w in WS]; assert g == sorted(g), "a longer new time never loses an alert"
    print("PASS")


if __name__ == "__main__":
    A = sys.argv[1:]
    if A[0] == "--selftest": selftest()
    else: C = P.cuts(A[2]); count(P.load(A[1], C), C)
