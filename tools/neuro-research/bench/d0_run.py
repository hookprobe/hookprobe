#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 61 §4, step D0: flow-level DNS features (DNA v2a) on dev, one run.

Inputs (made by d0_prep.sh with dna_v2a.py): v2a vectors for the IoT-23 and CTU-13 window builds, and for the
12 homes (spent, evaluation only). Harness checks first; any mismatch voids the run before a result is printed.
  H1  dev: the first 32 features of every dev window equal the doc 58 files (pinned), same window set.
  H2  homes: the first 32 features equal the M4 homes file (pinned), same window set.
  H3  homes: the frozen S1 model on those 32 features gives M4's 735 / 175145.
Then:
  A  leave-one-capture-out S1 (class-balanced logreg, threshold at training-benign FPR 1%), v1-28 vs v2a-35
  B  source confound: IoT-23 benign vs CTU-13 benign, leave-one-capture-out AUC, integer boosted trees (gbt_fixed;
     LightGBM, used by confound.py, is not installed: disclosed in doc 61 before the run)
  C  homes: S1 fitted on all dev, v1-28 vs v2a-35, false alerts per device-day (never used for fitting)
Usage: d0_run.py --iot23 A.jsonl --ctu13 B.jsonl --homes H.jsonl --ref-iot23 iot23_dev.jsonl
                 --ref-ctu13 ctu13_dev.jsonl --ref-homes homes.jsonl
"""
import argparse, hashlib, json, math, os, sys
import numpy as np
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE); sys.path.insert(0, os.path.dirname(HERE))
import bench as b, m3_run as m3, gbt_fixed as T  # noqa: E402
from s1_apply import load_model  # noqa: E402
from dna_v2a import FEATURES  # noqa: E402

REF_PINS = {"iot23_dev.jsonl": "198fc01628c57081b0008067d43402426c1bc5c9e4aad16f53a79967d4429bdc",
            "ctu13_dev.jsonl": "af6599bad42d2b982b573095a45657a896f8fe98d7ce60d4f14ad5e96ed6fb0f",
            "homes.jsonl": "9be55bc233df2d2d7ba04b1170d731a24373019af0338d105b6570c04044149f"}
V1 = list(m3.NOCTX)                       # the 28 non-context v1 features S1 uses
NEW = list(range(32, 39))
V2A = V1 + NEW


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for blk in iter(lambda: f.read(1 << 20), b""):
            h.update(blk)
    return h.hexdigest()


def rows(path, dev_only):
    out = []
    for line in open(path):
        r = json.loads(line)
        if r.get("n_events", 0) < 3 or (dev_only and r.get("split") != "dev"):
            continue
        out.append(r)
    return out


def same32(new, ref):
    a = {r["window_id"]: r["x"][:32] for r in new}
    c = {r["window_id"]: r["x"] for r in ref}
    return set(a) == set(c) and all(a[k] == c[k] for k in a), len(a), len(c)


def mcnemar(a, c):
    n = a + c
    return 1.0 if n == 0 else min(1.0, 2 * sum(math.comb(n, i) for i in range(0, min(a, c) + 1)) / 2 ** n)


def part_a(X, y, grp):
    n = len(y)
    P = {k: np.zeros(n, bool) for k in ("v1", "v2a")}
    S = {k: np.zeros(n) for k in P}
    for cap in sorted(set(grp)):
        te, tr = grp == cap, grp != cap
        for k, cols in (("v1", V1), ("v2a", V2A)):
            s_tr, s_te = b.logreg(X[tr][:, cols], y[tr], X[tr][:, cols]), b.logreg(X[tr][:, cols], y[tr], X[te][:, cols])
            S[k][te] = s_te; P[k][te] = s_te > m3.thr_at(s_tr, y[tr])
    mal, ben = y == 1, y == 0
    print("\n| features | recall | held-out benign FPR | false alerts / device-day | AUC | captures with a malicious window caught |")
    print("|---|---|---|---|---|---|")
    res = {}
    caps_mal = sorted({c for c, m in zip(grp, mal) if m})
    for k in ("v1", "v2a"):
        caught = sum(1 for c in caps_mal if P[k][(grp == c) & mal].any())
        rec, fpr = P[k][mal].mean(), P[k][ben].mean()
        res[k] = (rec, 24 * fpr, caught)
        print("| %s | %d/%d = %.3f | %.4f | %.3f | %.3f | %d/%d |" % (
            "v1-28" if k == "v1" else "v2a-35", P[k][mal].sum(), mal.sum(), rec, fpr, 24 * fpr, b.auc(S[k], y), caught, len(caps_mal)))
    print("\nper held-out capture (malicious windows): recall v1-28 / v2a-35")
    for cap in caps_mal:
        sel = (grp == cap) & mal
        print("  %-40s %d/%d / %d/%d" % (cap, P["v1"][sel].sum(), sel.sum(), P["v2a"][sel].sum(), sel.sum()))
    win = int((P["v2a"][mal] & ~P["v1"][mal]).sum()); loss = int((~P["v2a"][mal] & P["v1"][mal]).sum())
    print("McNemar malicious (v2a only caught %d, v1 only %d): p = %.4f" % (win, loss, mcnemar(win, loss)))
    (r1, f1, c1), (r2, f2, c2) = res["v1"], res["v2a"]
    g1 = bool((r2 >= r1 + 0.03 or c2 >= c1 + 2) and win > loss)
    g2 = bool(f2 <= f1 + 0.05)
    return (g1, "recall %.3f vs %.3f (+0.03), captures %d vs %d (+2), McNemar wins %d > losses %d" % (r2, r1, c2, c1, win, loss)), \
           (g2, "false alerts/day %.3f vs %.3f (<= +0.05)" % (f2, f1))


def part_b(X, y, grp, src):
    ben = y == 0
    Xb, gb, sb = X[ben], grp[ben], src[ben]
    out = {}
    for name, cols in (("new 7", NEW), ("v1-28", V1), ("v2a-35", V2A)):
        S = np.zeros(len(sb))
        for cap in sorted(set(gb)):
            te = gb == cap
            if len(set(sb[~te])) < 2:
                continue
            m = T.fit(Xb[~te][:, cols], sb[~te])
            S[te] = T.score(m, Xb[te][:, cols])
        out[name] = b.auc(S, sb)
    print("\nbenign windows: IoT-23 %d, CTU-13 %d" % ((sb == 0).sum(), (sb == 1).sum()))
    for k, v in out.items():
        print("  source-confound AUC (leave-one-capture-out), %-7s %.3f" % (k, v))
    return (bool(out["new 7"] <= 0.80), "new-7 confound AUC %.3f (<= 0.80)" % out["new 7"])


def part_c(X, y, Xh, ndev):
    res = {}
    for k, cols in (("v1", V1), ("v2a", V2A)):
        s_tr = b.logreg(X[:, cols], y, X[:, cols]); s_h = b.logreg(X[:, cols], y, Xh[:, cols])
        a = int((s_h > m3.thr_at(s_tr, y)).sum())
        res[k] = 24 * a / len(Xh)
        print("  homes, S1 refit on all dev, %-6s %d/%d device-hours = %.3f false alerts per device-day (%d devices)" % (
            "v1-28" if k == "v1" else "v2a-35", a, len(Xh), res[k], ndev))
    f1, f2 = res["v1"], res["v2a"]
    return (bool(f2 <= f1 + 0.03 and f2 <= 0.14), "homes %.3f vs %.3f (<= +0.03 and <= 0.14)" % (f2, f1))


def main():
    ap = argparse.ArgumentParser()
    for k in ("iot23", "ctu13", "homes", "ref-iot23", "ref-ctu13", "ref-homes"):
        ap.add_argument("--" + k, required=True)
    a = ap.parse_args()
    for p in (a.ref_iot23, a.ref_ctu13, a.ref_homes):
        assert sha(p) == REF_PINS[os.path.basename(p)], "%s is not the pinned reference" % p
    print("references: the doc 58 / M4 pins match")
    print("inputs: iot23 %s, ctu13 %s, homes %s" % (sha(a.iot23)[:16], sha(a.ctu13)[:16], sha(a.homes)[:16]))
    di, dc, h = rows(a.iot23, True), rows(a.ctu13, True), rows(a.homes, False)
    h1i, h1c, h2 = same32(di, rows(a.ref_iot23, False)), same32(dc, rows(a.ref_ctu13, False)), same32(h, rows(a.ref_homes, False))
    s1 = load_model()
    k_h = sum(s1(r["x"][:32]) for r in h)
    h3 = (k_h, len(h)) == (735, 175145)
    print("H1 dev first-32 identical: IoT-23 %s (%d vs %d), CTU-13 %s (%d vs %d)" % (h1i[0], h1i[1], h1i[2], h1c[0], h1c[1], h1c[2]))
    print("H2 homes first-32 identical: %s (%d vs %d)" % h2)
    print("H3 frozen S1 on homes: %d/%d [M4: 735/175145] %s" % (k_h, len(h), "ok" if h3 else "MISMATCH"))
    if not (h1i[0] and h1c[0] and h2[0] and h3):
        print("VERDICT: VOID (harness mismatch; nothing else computed)")
        return
    dev = di + dc
    X = np.array([r["x"] for r in dev], dtype=np.float64)
    y = np.array([r["label"] for r in dev]); grp = np.array([r["capture"] for r in dev])
    src = np.array([0] * len(di) + [1] * len(dc))
    Xh = np.array([r["x"] for r in h], dtype=np.float64)
    assert X.shape[1] == Xh.shape[1] == len(FEATURES) == 39
    print("dev: %d windows, %d malicious, %d captures; homes: %d device-hours" % (len(y), y.sum(), len(set(grp)), len(Xh)))
    print("\nPART A: leave-one-capture-out (dev)")
    g1, g2 = part_a(X, y, grp)
    print("\nPART B: source confound (dev benign)")
    g3 = part_b(X, y, grp, src)
    print("\nPART C: homes (spent, evaluation only)")
    g4 = part_c(X, y, Xh, len({r["window_id"].rsplit("|", 1)[0] for r in h}))
    print("\nGATES")
    for name, (ok, why) in (("G1 recall", g1), ("G2 dev false alerts", g2), ("G3 confound", g3), ("G4 homes", g4)):
        print("  %s: %s  %s" % (name, "PASS" if ok else "FAIL", why))
    print("VERDICT: %s" % ("GO" if all(x[0] for x in (g1, g2, g3, g4)) else "NO-GO"))


if __name__ == "__main__":
    main()
