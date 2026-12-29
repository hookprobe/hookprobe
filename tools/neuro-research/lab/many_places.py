#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 124: how many different outside places does a device really talk to? Counts only; no place is printed.

Input is what lab/new_place.py read saved: per device, bytes sent to each address and minute, and its DNS answers.
Usage: many_places.py dev <out dir> <cut.tsv>              highest harmless readings and the limits by the rule of section 4
       many_places.py test <out dir> <cut.tsv> KIND W=N,...  days from the cut on, one run
       many_places.py all <out dir> <cut.tsv> KIND W=N,...   the same over the whole time of every device (doc 138)
       many_places.py --selftest
MANY_PLACES_TALK=N in the environment sets the bytes from which a place counts (500, the study's; doc 138 uses 1)."""
import bisect, collections, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import new_place as N  # noqa: E402
KINDS, WINDOWS, TALK, FLOOR, TOP, BAR = ("ip", "net", "host", "name"), (10, 60, 1440), int(os.environ.get("MANY_PLACES_TALK", "500")), 10, 100, 0.01   # minutes; bytes


def keyed(d, kind, lo, hi):
    """[(minute, place, bytes)] in order of time, days lo <= day < hi"""
    names = collections.defaultdict(list); host = {}
    for m, a, n in sorted(map(tuple, d["dns"])): names[a].append(m); host[a, m] = n
    out = []
    for a, m, n in sorted(d["vol"], key=lambda v: (v[1], v[0])):
        if not lo <= m // 1440 < hi: continue
        k = a
        if kind != "ip":
            k = a[:6] + "/24" if len(a) == 8 else a[:12] + "/48"; i = bisect.bisect_right(names[a], m) if a in names else 0
            if kind != "net" and i: k = host[a, names[a][i - 1]]; k = N.u.registered_domain(k) if kind == "name" else k
        out.append((m, k, n))
    return out


def windows(ev, w):
    """[(start, [minute at which each place passed TALK bytes])], a window starts at its first contact"""
    out, sent, s = [], None, None
    for m, k, n in ev:
        if s is None or m - s >= w: s = m; sent = collections.Counter(); out.append((s, []))
        if sent[k] < TALK <= sent[k] + n: out[-1][1].append(m)
        sent[k] += n
    return out


def days(d, lo, hi): return len({m // 60 for m in d["mins"] if lo <= m // 1440 < hi}) / 24


def dev(D, rng):
    print("devices %d, device-days (hours with a sent frame / 24) %.1f" % (len(D), sum(days(d, *rng(n)) for n, d in D.items())))
    best = None
    for k in KINDS:
        E = {n: keyed(d, k, *rng(n)) for n, d in D.items()}; lim = {}
        for w in WINDOWS:
            top = sorted(((max([len(x) for _, x in windows(e, w)] or [0]), n.split("_")[0]) for n, e in E.items()), reverse=True)
            x = max(FLOOR, 2 * top[0][0]); lim.update({w: x} if x <= TOP else {})
            print("  %-4s %4d min: highest %s -> limit %d%s" % (k, w, top[:4], x, "" if x <= TOP else ", dropped"))
        score = (-len(lim), sum(lim.values()), KINDS.index(k))
        if lim and (best is None or score < best[0]): best = (score, k, lim)
    print("CHOICE:", "%s %s" % (best[1], ",".join("%d=%d" % x for x in best[2].items())) if best else "none, the idea fails")
    return best and best[1:]


def test(D, rng, kind, lim):
    tot = 0; dd = sum(days(d, *rng(n)) for n, d in D.items()); top = collections.Counter()
    for n, d in D.items():
        e = keyed(d, kind, *rng(n)); hrs = set()
        for w, x in lim.items():
            for _, p in windows(e, w):
                top[w] = max(top[w], len(p))
                if len(p) >= x: hrs.add(sorted(p)[x - 1] // 60)
        tot += len(hrs)
        if hrs: print("  %s: alert hours %d, in %.1f days" % (n.split("_")[0], len(hrs), days(d, *rng(n))))
    ok = dd > 0 and tot / dd <= BAR
    print("devices %d, device-days %.1f, alert hours %d, %.4f per device-day (bar %s), highest readings %s: %s" % (len(D), dd, tot, tot / max(dd, 1e-9), BAR, dict(top), "PASS" if ok else "FAIL"))
    return ok


def selftest():
    T = 17000 * 1440; a = lambda i: "%08x" % (0x01000000 + i * 256)
    D = lambda vol, dns=(): dict(vol=[[x, T + m, n] for x, m, n in vol], dns=[(T + m, x, n) for m, x, n in dns], mins=list(range(T, T + 2880, 60)))
    c = lambda d, k, w: [len(x) for _, x in windows(keyed(d, k, 0, 1 << 40), w)]
    d = D([(a(i), i % 10, 600) for i in range(30)] + [(a(99), 5, 499)], [(0, a(i), "h%d.example.com" % i) for i in range(20)])
    assert c(d, "ip", 10) == [30] and c(d, "net", 10) == [30] and c(d, "host", 10) == [30] and c(d, "name", 10) == [11]
    assert c(D([(a(1), 0, 499), (a(1), 3, 1), (a(2), 10, 900)]), "ip", 10) == [1, 1]          # bytes add up; ten minutes later is a new window
    assert c(D([(a(1), 0, 300), (a(1), 10, 300)]), "ip", 10) == [0, 0]
    r = lambda n: (0, 1 << 40)
    assert test({"tv_1": d}, r, "ip", {10: 31}) and not test({"tv_1": d}, r, "ip", {10: 30}) and test({"tv_1": d}, lambda n: (17001, 1 << 40), "ip", {10: 30})
    assert dev({"tv_1": d}, r) == ("name", {10: 22, 60: 22, 1440: 22}) and days(d, 0, 1 << 40) == 2
    print("PASS")


if __name__ == "__main__":
    A = sys.argv[1:]
    if A[0] == "--selftest": selftest()
    else:
        C = N.cuts(A[2]); D = N.load(A[1], C); assert len(D) == len(C)
        if A[0] == "dev": dev(D, lambda n: (0, C[n]))
        else: test(D, lambda n: (0 if A[0] == "all" else C[n], 1 << 40), A[3], {int(x.split("=")[0]): int(x.split("=")[1]) for x in A[4].split(",")})
