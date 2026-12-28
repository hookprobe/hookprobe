#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 133: does a name model taught from last year's block lists find the names added since?  next_block.py OLD_DIR PHIUSIIL_CSV FULL_BLOCK FULL_ALLOW RECORDED.json OUT.json

RECORDED.json: {"office": [names], "tv": [...], "home": [...]}. Limits and pass marks are fixed in doc 133."""
import csv, hashlib, json, os, sys, zlib
import numpy as np
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../shield-lists"))
import build_list as B
import gate as G

BITS, PASSES, SEED, FA = 18, 5, 133, 0.001
LISTS = ("adservers", "adaway", "sb")
strip = lambda n: n[4:] if n.startswith("www.") else n


def rows(names):
    out = []
    for n in names:
        s = "^" + strip(n) + "$"
        out.append(np.array(sorted({zlib.crc32(s[i:i + k].encode()) & ((1 << BITS) - 1) for k in (3, 4, 5) for i in range(len(s) - k + 1)}), np.int64))
    return out


def teach(pos, neg):
    X = rows(pos) + rows(neg); y = np.r_[np.ones(len(pos)), np.zeros(len(neg))]
    c = np.where(y == 1, .5 / len(pos), .5 / len(neg)) * len(y)
    w, g, b, rng = np.zeros(1 << BITS), np.full(1 << BITS, 1e-6), 0.0, np.random.default_rng(SEED)
    for _ in range(PASSES):
        for i in rng.permutation(len(y)):
            x = X[i]; d = 1 / np.sqrt(len(x)); p = 1 / (1 + np.exp(-np.clip(w[x].sum() * d + b, -30, 30))); e = (p - y[i]) * c[i]
            v = e * d; g[x] += v * v; w[x] -= .2 * v / np.sqrt(g[x]); b -= .005 * e
    return lambda names: np.array([w[x].sum() / np.sqrt(len(x)) + b for x in rows(names)])


def main(old, table, block, allow, rec, out):
    P = lambda l, a: B.read(os.path.join(old, l + "." + a))[0]
    had = {l: P(l, "old") for l in LISTS}; H = set().union(*had.values())
    new = {l: {n for n in P(l, "new") if not any(p in H for p in B.ups(n))} for l in LISTS}
    good = set()
    with open(table, encoding="utf-8-sig", newline="") as f:
        for r in csv.DictReader(f):
            if r["label"] == "1" and B.NAME.fullmatch(d := strip(r["Domain"].lower().rstrip("."))): good.add(d)
    good = {d for d in good if not any(p in H for p in B.ups(d))}
    odd = lambda n: hashlib.sha256(n.encode()).digest()[-1] & 1
    tn, fn = sorted(n for n in good if not odd(n)), sorted(n for n in good if odd(n))
    score = teach(sorted(H), tn); s = np.sort(score(fn)); limit = float(s[-int(len(s) * FA) - 1])
    L = G.lists(block, allow); R = {k: sorted({n for n in v if n.count(".") and G.verdict(n, L) == "passed"}) for k, v in json.load(open(rec)).items()}
    hit = lambda names: (int((score(sorted(names)) > limit).sum()) if names else 0, len(names))
    N = set().union(*new.values()); A = sorted(set().union(*R.values()))
    res = {"taught": [len(H), len(tn)], "limit": limit, "ordinary odd half": hit(fn), "new": hit(N), "new by list": {l: hit(v) for l, v in new.items()}, "unlisted recorded": hit(A), "by recording": {k: hit(v) for k, v in R.items()}}
    f, a = res["new"], res["unlisted recorded"]; res["verdict"] = "PASS" if f[0] >= .2 * f[1] and a[0] <= FA * a[1] else "FAIL"
    json.dump({**res, "stopped recorded names": [n for n, v in zip(A, score(A)) if v > limit]}, open(out, "w"), indent=1); print(json.dumps(res, indent=1))


if __name__ == "__main__":
    if len(sys.argv) != 7: sys.exit(__doc__)
    main(*sys.argv[1:])
