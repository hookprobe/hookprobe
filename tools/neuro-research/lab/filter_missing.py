#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 130: would a home's own advert filter that answers "this name does not exist" set off the missing-names rule (doc 123)? Counts only.

A name counts as blocked by the list and rules of doc 129 (filter_answers.py); every blocked lookup is taken as one NXDOMAIN from upstream.
The rule is doc 123's, from failed_names.py: 20 different registered domains in 10 minutes, 20 in an hour, 26 in a day.
Usage: filter_missing.py score <list.txt> <kind>:<file> ...    files as in filter_answers.py
       filter_missing.py --selftest"""
import collections, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import failed_names as F, filter_answers as A, new_place as N  # noqa: E402
LIM = {600: 20, 3600: 20, 86400: 26}


def one(asks, S):
    """asks [(second, name)] of one device -> (alerts by window, alerts a reader sees: hours with at least one, highest count by window)"""
    f = sorted((t, F.domain(n)) for t, n in asks if F.domain(n) and A.blocked(n, S)); a = F.alerts(f, LIM); top = {}
    for w in LIM:
        best, j = 0, 0; cur = collections.Counter()
        for i, (t, d) in enumerate(f):                       # the highest number of different domains in any span of w seconds
            cur[d] += 1
            while t - f[j][0] >= w:
                cur[f[j][1]] -= 1
                if not cur[f[j][1]]: del cur[f[j][1]]
                j += 1
            best = max(best, len(cur))
        top[w] = best
    return {w: sum(x == w for _, x in a) for w in LIM}, len({int(t // 3600) for t, _ in a}), top


def line(name, days, r):
    print("%-28s device-days %7.2f | alerts by window %s | hours with an alert %d (%.2f a device-day) | highest %s" % (name, days, "/".join(str(r[0][w]) for w in LIM), r[1], r[1] / days if days else 0, "/".join(str(r[2][w]) for w in LIM)))


def score(lst, items):
    S, odd = A.rules(open(lst, encoding="utf-8", errors="replace")); print("limits %s; list %s, %d lines not used" % (LIM, [len(x) for x in S], odd))
    for it in items:
        kind, path = it.split(":", 1); name = os.path.basename(path).split(".")[0]
        if kind == "office":
            if name not in A.DAYS: sys.exit("%s: the file must be named after its weekday" % path)
            by = collections.defaultdict(list)
            for l in open(path):
                k, t, d, n, _ = l.rstrip("\n").split("\t")
                if k == "Q" and d in A.OFFICE and (name, d) not in A.TAKEN: by[d].append((float(t), n))
            for d in sorted(by, key=lambda x: int(x.split(".")[-1])): line("%s %s" % (name, d), len({int(t // 3600) for t, _ in by[d]}) / 24, one(by[d], S))
        else:
            d = N.sane(json.load(open(path))); line(name.split("_")[0], len({m // 60 for m in d["mins"]}) / 24, one(sorted({(m * 60, n) for m, _, n in d["dns"]}), S))


def selftest():
    S, _ = A.rules(["||blk%d-made-up.com^" % i for i in range(40)] + ["||one-made-up.com^"]); s = lambda n, gap, h="www", a=0: [(a + i * gap, "%s.blk%d-made-up.com" % (h, i)) for i in range(n)]
    assert one(s(19, 1), S) == ({600: 0, 3600: 0, 86400: 0}, 0, {600: 19, 3600: 19, 86400: 19})
    assert one(s(20, 1), S) == ({600: 1, 3600: 1, 86400: 0}, 1, {600: 20, 3600: 20, 86400: 20})
    assert one(s(26, 3000), S)[0] == {600: 0, 3600: 0, 86400: 1} and one(s(20, 1) + [(i, "ok%d.com" % i) for i in range(50)], S)[2][600] == 20
    assert one([(i, "h%d.one-made-up.com" % i) for i in range(500)], S)[2] == {600: 1, 3600: 1, 86400: 1}
    assert one(s(10, 1) + s(10, 1, a=600), S)[2][600] == 10 and one([(0, "www.blk1-made-up.com"), (599, "www.blk2-made-up.com"), (600, "www.blk3-made-up.com")], S)[2][600] == 2; print("PASS")


if __name__ == "__main__":
    a = sys.argv[1:]
    if a == ["--selftest"]: selftest()
    elif len(a) >= 3 and a[0] == "score": score(a[1], a[2:])
    else: sys.exit(__doc__)
