#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 124: how many different outside places does a device really talk to? Counts only; no place is printed.

Input is what lab/new_place.py read saved: per device, bytes sent to each address and minute, and its DNS answers.
Usage: many_places.py dev <out dir> <cut.tsv>              highest harmless readings and the limits by the rule of section 4
       many_places.py test <out dir> <cut.tsv> KIND W=N,...  days from the cut on, one run
       many_places.py slide <out dir> <cut.tsv> KIND LIMIT   doc 138: the most different places in ANY 24 hours (1,441 minutes), the whole time of every device
       many_places.py --selftest
MANY_PLACES_TALK=N in the environment sets the bytes from which a place counts (500, the study's; doc 138 uses 1)."""
import bisect, collections, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import new_place as N  # noqa: E402
KINDS, WINDOWS, TALK, FLOOR, TOP, BAR = ("ip", "net", "host", "name"), (10, 60, 1440), int(os.environ.get("MANY_PLACES_TALK", "500")), 10, 100, 0.01   # minutes; bytes


def keyed(d, kind, lo, hi, every=False, before=True):
    """[(minute, place, bytes)] in order of time, days lo <= day < hi. every: an address answered with several names in one minute counts
    under each of them, and an address that got an answer in the very minute of the traffic also counts under the names it had before that
    minute, or under its network if it had none (doc 138; before=False leaves that second part out); otherwise under the last name, as in doc 124."""
    names = collections.defaultdict(list); host = {}; more = collections.defaultdict(list)
    for m, a, n in sorted(map(tuple, d["dns"])): names[a].append(m); host[a, m] = n; more[a, m].append(n)
    out = []
    for a, m, n in sorted(d["vol"], key=lambda v: (v[1], v[0])):
        if not lo <= m // 1440 < hi: continue
        k = a
        if kind != "ip":
            k = a[:6] + "/24" if len(a) == 8 else a[:12] + "/48"; i = bisect.bisect_right(names[a], m) if a in names else 0
            if kind != "net" and i:
                if every:
                    last = names[a][i - 1]; ks = {N.u.registered_domain(x) if kind == "name" else x for x in more[a, last]}
                    if before and last == m:                     # answered within this very minute: frames before the answer went under what held before it
                        j = bisect.bisect_left(names[a], m)
                        ks |= {N.u.registered_domain(x) if kind == "name" else x for x in more[a, names[a][j - 1]]} if j else {k}
                    for x in sorted(ks): out.append((m, x, n))
                    continue
                k = host[a, names[a][i - 1]]; k = N.u.registered_domain(k) if kind == "name" else k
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


def slide(ev, lim, w=1441):
    """(the most different places in any w minutes, the hours in which the count of the w minutes before reaches lim). A place counts in
    a minute in which the device sent it at least TALK bytes. Covers every possible start of a window, also one that starts at an answer.
    w is 1441: the tables hold minutes, and 86,400 seconds that start in the middle of a minute touch 1,441 different minutes."""
    ev = [(m, k) for m, k, n in ev if n >= TALK]; cnt, top, hrs, i = collections.Counter(), 0, set(), 0
    for j, (m, k) in enumerate(ev):
        cnt[k] += 1
        while ev[i][0] <= m - w:
            cnt[ev[i][1]] -= 1
            if not cnt[ev[i][1]]: del cnt[ev[i][1]]
            i += 1
        if j + 1 == len(ev) or ev[j + 1][0] != m:              # read once the whole minute is in
            top = max(top, len(cnt))
            if len(cnt) >= lim: hrs.add(m // 60)
    return top, hrs


def call(strict, plain, rate, lim):
    """the outcome of doc 138, section 4: strict and plain are the highest readings with and without the rule for an answer inside the minute"""
    if strict < lim: return "SETTLED"
    if plain < lim: return "NOT DECIDED: the tables' minutes are too coarse"
    return "BAR HELD, NOT SETTLED" if rate <= BAR else "NOT SETTLED"


def sliding(D, kind, lim):
    """Two counts side by side: strict (an answer inside the minute of the traffic also counts what held before it; a true upper bound) and
    plain (only the newest names; what a device that looks up and connects within a minute really does)."""
    dd = sum(days(d, 0, 1 << 40) for d in D.values()); res = {}
    for label, before in (("strict", True), ("plain", False)):
        tot, tops = 0, []
        for n, d in D.items():
            top, hrs = slide(keyed(d, kind, 0, 1 << 40, every=True, before=before), lim); tops.append(top); tot += len(hrs)
            if hrs: print("  %s, %s: alert hours %d, highest %d, in %.1f days" % (label, n.split("_")[0], len(hrs), top, days(d, 0, 1 << 40)))
        tops.sort(reverse=True); res[label] = (tops, tot)
        print("%s, %s, from %d byte(s): devices %d, device-days %.1f, highest readings %s, devices at %d or more: %d, alert hours %d, %.4f per device-day (bar %s)"
              % (kind, label, TALK, len(D), dd, tops[:5], lim, sum(1 for t in tops if t >= lim), tot, tot / max(dd, 1e-9), BAR))
    c = call(res["strict"][0][0], res["plain"][0][0], res["strict"][1] / max(dd, 1e-9), lim); print("%s: %s" % (kind, c)); return c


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
    global TALK
    own, TALK = TALK, 500                                   # the cases of doc 124 are written for 500 bytes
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
    TALK = own
    # doc 138: one unanswered contact, then 30 places from minute 1000 and 30 more from 1500. A window from the first contact reads 31;
    # a window that starts at the first answer would read 60, and so does the count over any 24 hours
    ev = [(0, "x", 60)] + [(1000 + i, "a%d" % i, 60) for i in range(30)] + [(1500 + i, "b%d" % i, 60) for i in range(30)]
    assert max(len(p) for _, p in windows([(m, k, TALK) for m, k, _ in ev], 1440)) == 31 and slide([(m, k, TALK) for m, k, _ in ev], 48) == (60, {25})
    assert slide([(0, "a", TALK), (1439, "b", TALK), (1440, "c", TALK)], 3)[0] == 3                    # 1,441 minutes: 0 to 1440 can lie in one 86,400 seconds
    assert slide([(0, "a", TALK), (1440, "b", TALK), (1441, "c", TALK)], 3)[0] == 2                    # minute 0 has left by minute 1441
    assert slide([(5, "a", TALK), (5, "b", TALK), (5, "c", TALK)], 3) == (3, {0}) and slide([(5, "a", TALK - 1)], 1) == (0, set())
    d2 = {"dns": [(1, "aaaaaaaa", "one.example.com"), (1, "aaaaaaaa", "two.example.org")], "vol": [("aaaaaaaa", 2, 600)], "mins": [2]}
    assert [k for _, k, _ in keyed(d2, "name", 0, 9, every=True)] == ["example.com", "example.org"] and len(keyed(d2, "name", 0, 9)) == 1   # two names in one minute
    d3 = {"dns": [(1, "aaaaaaaa", "old.example.com"), (5, "aaaaaaaa", "new.example.org"), (7, "bbbbbbbb", "first.example.net")],
          "vol": [("aaaaaaaa", 5, 600), ("aaaaaaaa", 6, 600), ("bbbbbbbb", 7, 600)], "mins": [5]}
    k3 = [(m, k) for m, k, _ in keyed(d3, "name", 0, 9, every=True)]                                   # a new name inside the minute of the traffic
    assert k3 == [(5, "example.com"), (5, "example.org"), (6, "example.org"), (7, "bbbbbb/24"), (7, "example.net")], k3
    assert [(m, k) for m, k, _ in keyed(d3, "name", 0, 9, every=True, before=False)] == [(5, "example.org"), (6, "example.org"), (7, "example.net")]
    assert (call(47, 30, 0, 48), call(48, 47, 9, 48), call(60, 48, 0.01, 48), call(60, 50, 0.02, 48)) == ("SETTLED", "NOT DECIDED: the tables' minutes are too coarse", "BAR HELD, NOT SETTLED", "NOT SETTLED")
    print("PASS")


if __name__ == "__main__":
    A = sys.argv[1:]
    if A[0] == "--selftest": selftest()
    else:
        C = N.cuts(A[2]); D = N.load(A[1], C); assert len(D) == len(C)
        if A[0] == "dev": dev(D, lambda n: (0, C[n]))
        elif A[0] == "slide": sliding(D, A[3], int(A[4]))
        else: test(D, lambda n: (C[n], 1 << 40), A[3], {int(x.split("=")[0]): int(x.split("=")[1]) for x in A[4].split(",")})
