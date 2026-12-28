#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 128: in how many different hours of its first day does a device contact a place it never used before? Counts only; no place is printed.

Input is what new_place.py read saved (per device: bytes sent to each address and minute, and its DNS answers). What a place is, what new
means, the learning time and the device-days are those of doc 122, taken from new_place.py.
Usage: call_home.py choose <dev dir> <cut.tsv>          development part: every kind and H, and the choice of section 4
       call_home.py test <all dir> <cut.tsv> KIND H     set-aside part, one pair
       call_home.py model                               made-up call-homes: how often each H would see them
       call_home.py --selftest"""
import bisect, collections, os, random, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import new_place as N  # noqa: E402
KINDS, HS = ("net", "host", "name"), (4, 6, 8, 12, 18, 24)


def fresh(d, kind):
    """[(first minute, sorted minutes at which each further hour of the first 24 was reached, place)]: an hour is 60 minutes counted from the
    first contact, so 24 at most. Which places are new is new_place.places' own order of checks."""
    names = collections.defaultdict(list); host = {}
    for m, a, n in sorted(map(tuple, d["dns"])): names[a].append(m); host[a, m] = n
    first, hours, used = {}, {}, {}
    for a, m, n in sorted(d["vol"], key=lambda v: (v[1], v[0])):
        k = a[:6] + "/24" if len(a) == 8 else a[:12] + "/48"; i = bisect.bisect_right(names[a], m) if a in names else 0
        if kind != "net" and i: k = host[a, names[a][i - 1]]; k = N.u.registered_domain(k) if kind == "name" else k
        used.setdefault(a, m)
        if k not in first: first[k] = min(m, used[a]); hours[k] = {}
        if m < first[k] + N.NEW: hours[k].setdefault((m - first[k]) // 60, m)
    return [(first[k], sorted(hours[k].values()), k) for k in first]


def alerts(d, kind, h, lo, hi):
    """minutes of the alerts: a place first met after the learning time and in the days lo <= day < hi reaches h hours"""
    if not d["mins"]: return []
    s = d["mins"][0] + N.LEARN
    return sorted(t[h - 1] for m, t, _ in fresh(d, kind) if m >= s and lo <= m // 1440 < hi and len(t) >= h)


def judge(dev, rng, kind, h):
    tot = dd = 0; worst = (0, "-"); who = {}
    for n, d in dev.items():
        a, y = len(alerts(d, kind, h, *rng(n))), N.days(d, *rng(n)); tot += a; dd += y
        if a: who[n.split("_")[0]] = a
        if y: worst = max(worst, (a / y, n.split("_")[0]))
    r = tot / dd if dd else 0
    return tot, dd, r, worst, who, dd > 0 and r <= N.BAR and worst[0] <= N.BAR1


def last_day(d, kind, h, cut):
    """(places first met after learning in the last 24 hours before the cut, how many of them reach h hours): judged in full by neither part"""
    if not d["mins"]: return 0, 0
    s, c = d["mins"][0] + N.LEARN, cut * 1440
    x = [len(t) for m, t, _ in fresh(d, kind) if m >= s and c - N.NEW <= m < c]
    return len(x), sum(n >= h for n in x)


def short(dev, rng):
    y = {n: N.days(d, *rng(n)) for n, d in dev.items()}
    return "devices where one alert alone passes the bar of %s (1 to 7 days): %d; without any day: %d" % (N.BAR1, sum(0 < v <= 7 for v in y.values()), sum(v == 0 for v in y.values()))


def choose(dev, rng):
    best = None; print("devices %d, device-days after learning %d" % (len(dev), sum(N.days(d, *rng(n)) for n, d in dev.items())))
    for k in KINDS:
        new = sum(len(alerts(d, k, 1, *rng(n))) for n, d in dev.items()); ok = None; print("%s: new places after learning %d" % (k, new))
        for h in HS:
            t, dd, r, w, who, p = judge(dev, rng, k, h); print("  %2d hours: %4d alerts, %.4f per device-day, worst %.3f (%s) %s" % (h, t, r, w[0], w[1], "meets both" if p else "")); ok = h if p and ok is None else ok
        if ok and (best is None or ok < best[1]): best = (k, ok)
    print(short(dev, rng))
    if best: print("first met in the last 24 hours before the cut, by the chosen kind: %d places" % sum(last_day(d, best[0], best[1], rng(n)[1])[0] for n, d in dev.items()))
    print("CHOICE:", "%s, %d hours" % best if best else "none, the idea fails"); return best


def test(dev, rng, kind, h):
    t, dd, r, w, who, p = judge(dev, rng, kind, h)
    print("devices %d, device-days %d; %s, %d hours: %d alerts, %.4f per device-day (bar %s), worst %.3f %s (bar %s): %s" % (len(dev), dd, kind, h, t, r, N.BAR, w[0], w[1], N.BAR1, "PASS" if p else "FAIL")); print("  alerts by device:", who); print("  " + short(dev, rng))
    x = [last_day(d, kind, h, rng(n)[0]) for n, d in dev.items()]
    print("  first met in the last 24 hours before the cut, judged in full by neither part: %d places, %d of them reach %d hours" % (sum(a for a, _ in x), sum(b for _, b in x), h)); return p


def model(runs=2000):
    """a call every `mean` minutes on average, each gap drawn evenly from mean x (1 - j) to mean x (1 + j); awake: hours of the day the device is on"""
    r = random.Random(128); print("share of made-up call-homes that reach H hours in the first day\n%-34s%s" % ("mean gap, spread, hours awake", "".join("%7d" % h for h in HS)))
    for mean, j, awake in ((10, .5, 24), (60, 0, 24), (60, .5, 24), (60, 1, 24), (120, .5, 24), (240, .5, 24), (480, .5, 24), (60, .5, 8), (120, .5, 8)):
        c = collections.Counter()
        for _ in range(runs):
            t, seen = 0.0, set()
            while t < 1440:
                if t % 1440 < awake * 60: seen.add(int(t // 60))
                t += max(1, r.uniform(mean * (1 - j), mean * (1 + j)))
            for h in HS: c[h] += len(seen) >= h
        print("%-34s%s" % ("%d min, +-%d%%, %d h" % (mean, j * 100, awake), "".join("%6.0f%%" % (100 * c[h] / runs) for h in HS)))


def selftest():
    T, H = 17000 * 1440, 60; a, b, c = "01020304", "01020399", "05060708"
    D = lambda vol, dns=(): dict(vol=[[x, T + m, 100] for x, m in vol], dns=[(T + m, x, n) for m, x, n in dns], mins=list(range(T, T + 40 * 1440, 60)))
    g = lambda d, k, h: [m - T for m in alerts(d, k, h, 0, 1 << 40)]
    d = D([(c, 100 * H + i * 60) for i in range(6)]); assert g(d, "net", 6) == [105 * H] and g(d, "net", 7) == []
    assert g(D([(c, 100 * H + i) for i in range(60)]), "net", 2) == [] and g(D([(c, 100 * H), (c, 101 * H)]), "net", 2) == [101 * H]      # an hour full of contacts is one
    assert g(D([(c, 100 * H), (c, 124 * H - 1), (c, 124 * H), (c, 130 * H)]), "net", 2) == [124 * H - 1] and g(D([(c, 100 * H), (c, 124 * H)]), "net", 2) == []   # 24 hours, no more
    assert g(D([(c, 0)] + [(c, 100 * H + i * 60) for i in range(9)]), "net", 1) == [] and g(D([(c, 71 * H + i * 60) for i in range(9)]), "net", 1) == []         # known; first met while learning
    two = D([(a, 100 * H), (b, 101 * H), (c, 102 * H)], [(99 * H, a, "x.example.com"), (99 * H, b, "y.example.com"), (99 * H, c, "x.example.com")])
    assert g(two, "net", 2) == [101 * H] and g(two, "host", 2) == [102 * H] and g(two, "name", 3) == [102 * H] and g(two, "host", 3) == []
    assert g(D([(c, 0)] + [(c, 100 * H + i * 60) for i in range(9)], [(99 * H, c, "late.example.com")]), "host", 1) == []                         # an address used before stays known
    r = lambda n: (0, 1 << 40); assert choose({"cam_1": d}, r) == ("net", 8) and test({"cam_1": d}, r, "net", 8) and not test({"cam_1": d}, r, "net", 6)
    e = D([(c, 235 * H + i * 60) for i in range(20)]); cut = 17010                                    # met 5 hours before the cut, used for 20 hours
    assert len(alerts(e, "net", 12, 0, cut)) == 1 and alerts(e, "net", 12, cut, 1 << 40) == [] and last_day(e, "net", 12, cut) == (1, 1)
    e["vol"] = [v for v in e["vol"] if v[1] < cut * 1440]; assert alerts(e, "net", 12, 0, cut) == [] and last_day(e, "net", 12, cut) == (1, 0)
    assert last_day(D([(c, 215 * H)]), "net", 1, cut) == (0, 0) and last_day(D([(c, 216 * H)]), "net", 1, cut) == (1, 1) and last_day(D([(c, 240 * H)]), "net", 1, cut) == (0, 0)
    assert last_day(D([(c, 50 * H)]), "net", 1, 17002) == (0, 0)                                       # met while learning
    assert ": 1; without any day: 1" in short({"a_1": D([]), "b_2": D([])}, lambda n: (0, 17010) if n == "a_1" else (0, 17002))
    import json  # the places and their first minutes are those of new_place.places
    q = random.Random(5)
    for _ in range(300):
        ad = ["%08x" % (0x01010100 + q.randrange(6) * 77) for _ in range(5)]; v = [(q.choice(ad), q.randrange(9000)) for _ in range(60)]; e = D(sorted(set(v)), [(q.randrange(9000), q.choice(ad), "h%d.d%d.com" % (q.randrange(3), q.randrange(3))) for _ in range(12)])
        for k in KINDS: assert sorted((m, p) for m, _, p in fresh(e, k)) == sorted((m, p) for m, _, p in N.places(e, k)), json.dumps(e)[:300]
    print("PASS")


if __name__ == "__main__":
    A = sys.argv[1:]
    if A == ["--selftest"]: selftest()
    elif A == ["model"]: model()
    elif len(A) in (3, 5) and A[0] in ("choose", "test"):
        C = N.cuts(A[2]); dev = N.load(A[1], C); assert set(dev) == set(C)
        if A[0] == "choose":
            assert all(v[1] // 1440 < C[n] for n, d in dev.items() for v in d["vol"]), "the folder holds days after the cut"; choose(dev, lambda n: (0, C[n]))
        else: test(dev, lambda n: (C[n], 1 << 40), A[3], int(A[4]))
    else: sys.exit(__doc__)
