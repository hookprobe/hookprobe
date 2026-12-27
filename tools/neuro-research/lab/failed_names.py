#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 123: how many different registered domains does a device ask for that do not exist? Counts only; no name is printed.

Usage: failed_names.py dev <events.tsv>...             highest harmless readings and the limits by the rule of section 4
       failed_names.py test W=N[,W=N] <events.tsv>...  one run with fixed limits; W is a window in seconds
       failed_names.py lab W=N[,W=N] <pcap> <client>   a lab capture
       failed_names.py --selftest
Events are doc 61's (bench/d1fix_run.py): source, host, role, time, name, answer code, type."""
import collections, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import unsw_to_d1 as u  # noqa: E402
WINDOWS, FLOOR, TOP, BAR_HOME, BAR_PC = (600, 3600, 86400), 10, 100, 0.01, 0.14
OWN = {"arpa", "local", "lan", "home", "internal", "localdomain", "corp", "intranet", "workgroup", "invalid", "test", "example", "localhost"}


def domain(name):
    n = name.lower().rstrip(".")
    if "." not in n or n.rsplit(".", 1)[1] in OWN: return None
    return u.registered_domain(n)


def windows(fails, w):
    """fails: [(time, domain)] in order -> [(start, {domain: time first seen})], each window starting at its first failure"""
    out = []
    for t, d in fails:
        if not out or t - out[-1][0] >= w: out.append((t, {}))
        out[-1][1].setdefault(d, t)
    return out


def load(paths):
    """-> {(kind, source, host): ([(time, domain)] failed, hours with a lookup, lookups)}"""
    r = {}
    for p in paths:
        for l in open(p, encoding="utf-8", errors="replace"):
            f = l.rstrip("\n").split("\t")
            if len(f) != 7: continue
            kind = "home" if f[2] == "benign" else "computer" if f[2] == "normal" else "bot"
            e = r.setdefault((kind, f[0], f[1]), ([], set(), [0])); t = float(f[3]); e[1].add(int(t // 3600)); e[2][0] += 1
            if f[5] == "NXDOMAIN":
                d = domain(f[4])
                if d: e[0].append((t, d))
    for e in r.values(): e[0].sort()
    return r


def alerts(fails, lim):
    """[(time, window)] of the alerts, all windows"""
    out = []
    for w, n in lim.items():
        for s, ds in windows(fails, w):
            if len(ds) >= n: out.append((sorted(ds.values())[n - 1], w))
    return sorted(out)


def dev(paths):
    r = load(paths); lim = {}
    for k in ("home", "computer", "bot"):
        x = [e for (kk, _, _), e in r.items() if kk == k]
        print("%s: %d devices, %.1f device-days (hours with a lookup / 24; %d started days), %d lookups, %d failed that count" % (k, len(x), sum(len(e[1]) for e in x) / 24, sum(len({h // 24 for h in e[1]}) for e in x), sum(e[2][0] for e in x), sum(len(e[0]) for e in x)))
    for w in WINDOWS:
        top = {k: sorted((max([len(d) for _, d in windows(e[0], w)] or [0]) for (kk, _, _), e in r.items() if kk == k), reverse=True) for k in ("home", "computer", "bot")}
        n = max(FLOOR, 2 * max(top["home"] + top["computer"])); keep = n <= TOP
        if keep: lim[w] = n
        print("window %5d s: highest per device, homes %s, computers %s, bots %s -> limit %d%s" % (w, top["home"][:4], top["computer"][:6], top["bot"][:4], n, "" if keep else ", dropped"))
    print("LIMITS:", ",".join("%d=%d" % x for x in lim.items()) or "none, the idea fails")
    return lim


def test(lim, paths):
    r = load(paths); ok = True
    for k, bar in (("home", BAR_HOME), ("computer", BAR_PC), ("bot", None)):
        x = {n: e for n, e in r.items() if n[0] == k}
        if not x: continue
        dd = sum(len(e[1]) for e in x.values()) / 24; started = sum(len({h // 24 for h in e[1]}) for e in x.values())
        al = {n: {int(t // 3600) for t, _ in alerts(e[0], lim)} for n, e in x.items()}; tot = sum(map(len, al.values())); rate = tot / dd if dd else 0
        top = {w: max([len(d) for e in x.values() for _, d in windows(e[0], w)] or [0]) for w in WINDOWS}
        print("%s: %d devices, %.1f device-days (hours with a lookup / 24; %d started days), alert hours %d (%.4f per device-day%s), devices with an alert %d, highest readings %s" % (
            k, len(x), dd, started, tot, rate, "" if bar is None else ", bar %.2f: %s" % (bar, "PASS" if dd and rate <= bar else "FAIL"), sum(bool(a) for a in al.values()), top))
        if bar is not None: ok &= dd > 0 and rate <= bar
        for n, a in al.items():
            if a: print("  %s %s: %d alert hours, by window %s" % (n[1], n[2].split("_")[0], len(a), dict(collections.Counter(w for _, w in alerts(x[n][0], lim)))))
        if k == "bot":
            for s in sorted({n[1] for n in x}): print("  %s: %d bots, caught %d" % (s, sum(n[1] == s for n in x), sum(bool(a) for n, a in al.items() if n[1] == s)))
    return ok


def lab(lim, path, client):
    fails, asked, first = [], set(), None; c = bytes(map(int, client.split(".")))
    with open(path, "rb") as f:
        for ts, fr, lt in u.packets(f):
            p = u.parse(fr, lt)
            if not p or p[5] != 17 or 53 not in (p[6], p[7]): continue
            q = u.dns_question(p[9])
            if not q: continue
            if not q[2] and bytes(p[3]) == c: asked.add(q[3].lower()); first = first or ts
            elif q[2] and bytes(p[4]) == c and q[1] == 3 and domain(q[3]): fails.append((ts, domain(q[3])))
    al = alerts(sorted(fails), lim)
    print("names asked %d, different domains that do not exist %d; %s" % (len(asked), len({d for _, d in fails}),
          "ALERT after %.0f s (window %d s), windows alerting %d" % (al[0][0] - first, al[0][1], len(al)) if al else "no alert"))
    return al


def selftest():
    assert domain("a.b.Example.com.") == domain("example.com") and domain("qwertyuiop") is None and domain("x.LAN") is None and domain("4.3.2.1.in-addr.arpa") is None
    f = [(float(i), "d%d.com" % (i % 12)) for i in range(0, 1200)]
    assert [len(d) for _, d in windows(f, 600)] == [12, 12] and len(windows(f, 3600)) == 1
    assert alerts(f, {600: 12}) == [(11.0, 600), (611.0, 600)] and alerts(f, {600: 13}) == []
    assert alerts([(0, "a.com"), (599.9, "b.com"), (600, "c.com")], {600: 3}) == [] and alerts([(0, "a.com"), (1, "a.com"), (2, "b.com")], {600: 2}) == [(2, 600)]
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        p = td + "/e.tsv"
        with open(p, "w") as o:
            for i in range(30): o.write("ctuX\tnormal0\tnormal\t%d\tn%d.com\t%s\tA\n" % (i * 10, i, "NXDOMAIN" if i < 7 else "SERVFAIL"))
            for i in range(60): o.write("ctuX\tbot0\tbot\t%d\tn%d.com\tNXDOMAIN\tA\n" % (i, i))
            for i in range(9): o.write("unsw\tCam_1\tbenign\t%d\tsame.com\tNXDOMAIN\tA\n" % i)
        assert dev([p]) == {600: 14, 3600: 14, 86400: 14}
        assert test({600: 14}, [p]) and not test({600: 7}, [p])
        assert load([p])["home", "unsw", "Cam_1"][1] == {0}
    print("PASS")


if __name__ == "__main__":
    A = sys.argv[1:]; L = lambda s: {int(a.split("=")[0]): int(a.split("=")[1]) for a in s.split(",")}
    if A[0] == "--selftest": selftest()
    elif A[0] == "dev": dev(A[1:])
    elif A[0] == "test": print("RESULT", "PASS" if test(L(A[1]), A[2:]) else "FAIL")
    elif A[0] == "lab": lab(L(A[1]), A[2], A[3])
