#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""An ad and tracker list from our own visits (follow.mjs), without anyone else's list. Plan: docs/research/neuro/134.

  own_list.py split SITES A B                 two halves by the sum of the name
  own_list.py make VISITS... --least K --out NAMES
  own_list.py score VISITS... --names NAMES --free BLOCK ALLOW --reference BLOCK ALLOW
  own_list.py --selftest
"""
import collections, hashlib, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gate as G
SECOND = {"co", "com", "org", "gov", "ac", "net", "edu", "gob", "nom"}
KEEP = {"text/css"}


def home(n):
    p = n.split("."); k = 3 if len(p) > 2 and len(p[-1]) == 2 and p[-2] in SECOND else 2
    return ".".join(p[-k:])


def read(files): return [r for f in files for r in map(json.loads, open(f)) if home(r[0]) != home(r[1])]


def propose(rows, least):
    """names called from LEAST unrelated sites that follow a visitor or only collect, and that never bring what a page needs"""
    site, follow, tiny, total, need = (collections.defaultdict(x) for x in (set, lambda: collections.defaultdict(set), int, int, bool))
    for s, h, dest, status, mime, size, sent, _ in rows:
        site[h].add(home(s)); total[h] += 1
        for c in sent: follow[h][c].add(home(s))
        tiny[h] += status == 204 or dest in ("beacon", "ping") or (mime.startswith("image/") and 0 <= size <= 100) or (status == 200 and size == 0)
        need[h] |= mime in KEEP or "font" in mime or dest in ("font", "style", "video", "audio", "track") or (mime.startswith(("image/", "video/", "audio/")) and size > 5000)
    return sorted(h for h in site if len(site[h]) >= least and not need[h] and (any(len(v) >= 2 for v in follow[h].values()) or tiny[h] * 2 >= total[h]))


def stop(n, L): return G.verdict(n, L) == "blocked"


def score(rows, names, free, ref):
    hosts = {r[1] for r in rows}; own = (set(names), set()); listed = [r[1] for r in rows if stop(r[1], ref)]
    f = sum(stop(h, free) for h in listed); o = sum(stop(h, free) or stop(h, own) for h in listed)
    return {"sites": len({r[0] for r in rows}), "outside names": len(hosts), "requests": len(rows), "listed requests": len(listed), "free list stops": f, "free and own stop": o}


def selftest():
    r = lambda s, h, dest="image", st=200, m="image/gif", z=43, c=(): [s, h, dest, st, m, z, list(c), []]
    rows = [r("a.com", "t.x.io"), r("b.com", "t.x.io"), r("a.com", "f.g.io", "font", 200, "font/woff2", 9000), r("b.com", "f.g.io", "beacon"),
            r("a.com", "c.y.io", "script", 200, "text/javascript", 900, ["1"]), r("b.com", "c.y.io", "script", 200, "text/javascript", 900, ["1"]),
            r("a.com", "l.z.io", "script", 200, "text/javascript", 900, ["2"]), r("b.com", "l.z.io", "script", 200, "text/javascript", 900, ["3"]), r("a.com", "one.w.io"), r("a.com", "one.w.io")]
    assert propose(rows, 2) == ["c.y.io", "t.x.io"], propose(rows, 2)
    assert propose(rows, 3) == [] and "one.w.io" in propose(rows, 1)
    assert home("a.b.co.uk") == "b.co.uk" and home("x.y.com") == "y.com" and home("sport.ro") == "sport.ro"
    x = score(rows, ["y.io"], ({"x.io"}, set()), ({"x.io", "y.io"}, set())); assert (x["listed requests"], x["free list stops"], x["free and own stop"]) == (4, 2, 4)
    print("PASS")


def main(a):
    if a == ["--selftest"]: return selftest()
    def opt(k, n=1):
        i = a.index(k); v = a[i + 1:i + 1 + n]; del a[i:i + 1 + n]; return v
    if a[0] == "split":
        s = sorted(set(open(a[1]).read().split()), key=lambda n: hashlib.sha256(n.encode()).digest()); m = len(s) // 2
        for f, part in ((a[2], s[:m]), (a[3], s[m:])): open(f, "w").write("\n".join(sorted(part)) + "\n"); print(f, len(part))
    elif a[0] == "make":
        k, o = int(opt("--least")[0]), opt("--out")[0]; n = propose(read(a[1:]), k); open(o, "w").write("\n".join(n) + "\n"); print(len(n), "names")
    elif a[0] == "score":
        n, f, r = open(opt("--names")[0]).read().split(), G.lists(*opt("--free", 2)), G.lists(*opt("--reference", 2)); rows = read(a[1:]); x = score(rows, n, f, r)
        x["own names"], x["of these in the reference"], x["of these new to the free list"] = len(n), sum(stop(h, r) for h in n), sum(not stop(h, f) for h in n); print(json.dumps(x, indent=1))
    else: sys.exit(__doc__)


if __name__ == "__main__": main(sys.argv[1:]) if len(sys.argv) > 1 else sys.exit(__doc__)
