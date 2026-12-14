#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 58 (L1-0): the ONE development run of the integer tree candidate T1 (gbt_fixed.py) against S1.

Part A, dev (IoT-23 + CTU-13 DEV windows, the S1 training files, hash-checked): leave-one-capture-out as doc 28.
  T1 and the S1 recipe (bench.logreg + m3_run.thr_at, the 28 non-context features) are refit on every fold's training
  captures, thresholded at training-benign FPR 1%, and scored on the held-out capture. Pooled recall, held-out
  benign FPR, false alerts per device-day (FPR x 24), AUC; McNemar (exact, two-sided) on paired decisions.
  Reported only: T2 = T1 on the 28 features + doc 27 per-device deviation (bench.add_device_deviation), and
  "L0 rules AND T1" (bench.rules >= 1 and T1 alert).
Part B, spent cross-lab check (both sets spent by M4, evaluation only, never trained on): T1 fitted once on ALL dev
  windows, frozen, applied with m4_gate's exact rules to Kitsune (gated: Mirai) and the 12 homes. The frozen S1
  artefact is applied in the same loop as a harness check (it must reproduce M4: 4/18 and 735/175145).
Part C: the integer scalar path (score_one_int) equals the vector path on every scored window; table size.

GO iff G1 AND G2 AND G3 AND G4 (doc 58 §4):
  G1 dev: T1 pooled recall >= 0.90 AND T1 held-out benign FPR <= the S1 recipe's on the same folds;
  G2 Kitsune Mirai: T1 recall >= 9/18 (with the same 18 scored windows as M4);
  G3 12 homes: T1 false alerts <= 0.14 per device-day;
  G4 integer: scalar == vector on every window, table <= 16 KiB, a second fit gives the same model digest.
Usage: l1_0_run.py --dev iot23_dev.jsonl,ctu13_dev.jsonl --malware malware.jsonl --homes homes.jsonl --out DIR
"""
import argparse, collections, hashlib, json, math, os, sys
import numpy as np
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bench as b, m3_run as m3, gbt_fixed as T, m4_gate as g4  # noqa: E402
from s1_apply import load_model  # noqa: E402

PINS = {  # doc 58 §2: every input is hash-checked before anything is fitted
    "iot23_dev.jsonl": "198fc01628c57081b0008067d43402426c1bc5c9e4aad16f53a79967d4429bdc",  # regenerated; line order only, see doc 58 §2,
    "ctu13_dev.jsonl": "af6599bad42d2b982b573095a45657a896f8fe98d7ce60d4f14ad5e96ed6fb0f",
    "malware.jsonl": "ba2817cb45408e2c6c2f3569048c693912c390c6b2bf46659a7250c224362c42",
    "homes.jsonl": "9be55bc233df2d2d7ba04b1170d731a24373019af0338d105b6570c04044149f",
}
NOCTX = m3.NOCTX
G2_MIN, G3_MAX, TABLE_MAX = 9, 0.14, 16384


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def mcnemar(a, c):
    """Exact two-sided McNemar on the discordant counts a (only first right), c (only second right)."""
    n, k = a + c, min(a, c)
    if n == 0:
        return 1.0
    return min(1.0, 2 * sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n)


def rate(k, n):
    return "%d/%d = %.3f" % (k, n, k / n) if n else "—"


def part_a(rows, X, y, grp):
    Xn = X[:, NOCTX]
    b.add_device_deviation(rows)
    Xd = np.hstack([Xn, np.array([[r["dev"][i] for i in NOCTX] for r in rows])])
    n = len(y)
    S = {k: np.zeros(n) for k in ("T1", "S1", "T2")}
    P = {k: np.zeros(n, bool) for k in ("T1", "S1", "T2", "RT1")}
    for cap in sorted(set(grp)):
        te, tr = grp == cap, grp != cap
        mt = T.fit(Xn[tr], y[tr]); S["T1"][te] = T.score(mt, Xn[te]); P["T1"][te] = S["T1"][te] > mt["thr_q"]
        s_tr, s_te = b.logreg(Xn[tr], y[tr], Xn[tr]), b.logreg(Xn[tr], y[tr], Xn[te])
        S["S1"][te] = s_te; P["S1"][te] = s_te > m3.thr_at(s_tr, y[tr])
        md = T.fit(Xd[tr], y[tr]); S["T2"][te] = T.score(md, Xd[te]); P["T2"][te] = S["T2"][te] > md["thr_q"]
        P["RT1"][te] = (b.rules(X[tr], y[tr], X[te]) >= 1) & P["T1"][te]
        print("  fold %-40s windows %3d malicious %3d" % (cap, te.sum(), y[te].sum()), flush=True)
    mal, ben = y == 1, y == 0
    print("\n| method | recall | held-out benign FPR | false alerts / device-day | AUC |")
    print("|---|---|---|---|---|")
    for k, name in (("T1", "T1 integer trees (candidate)"), ("S1", "S1 recipe (logreg, refit per fold)"),
                    ("T2", "T2 = T1 + per-device deviation (reported)"), ("RT1", "L0 rules AND T1 (reported)")):
        fpr = P[k][ben].mean()
        print("| %s | %s | %.4f | %.3f | %s |" % (name, rate(int(P[k][mal].sum()), int(mal.sum())), fpr, 24 * fpr,
                                                  "%.3f" % b.auc(S[k], y) if k in S else "—"))
    print("\nper held-out capture (malicious windows): recall T1 / S1")
    for cap in sorted(set(grp)):
        sel = (grp == cap) & mal
        if sel.any():
            print("  %-40s %s / %s" % (cap, rate(int(P["T1"][sel].sum()), int(sel.sum())), rate(int(P["S1"][sel].sum()), int(sel.sum()))))
    am = int((P["T1"][mal] & ~P["S1"][mal]).sum()); cm = int((~P["T1"][mal] & P["S1"][mal]).sum())
    ab = int((~P["T1"][ben] & P["S1"][ben]).sum()); cb = int((P["T1"][ben] & ~P["S1"][ben]).sum())
    print("McNemar malicious (T1 only caught %d, S1 only %d): p = %.4f" % (am, cm, mcnemar(am, cm)))
    print("McNemar benign (T1 only quiet %d, S1 only quiet %d): p = %.4f" % (ab, cb, mcnemar(ab, cb)))
    rec, fpr_t, fpr_s = P["T1"][mal].mean(), P["T1"][ben].mean(), P["S1"][ben].mean()
    return bool(rec >= 0.90 and fpr_t <= fpr_s), "recall %.3f (>= 0.90), FPR %.4f vs S1 %.4f (<=)" % (rec, fpr_t, fpr_s)


def part_b(model, mal_path, home_path):
    s1 = load_model()
    t1 = lambda x: bool(T.alert(model, np.array([x])[:, NOCTX])[0])
    gated = {"T1": [0, 0], "S1": [0, 0]}
    per_cap = collections.defaultdict(lambda: collections.Counter())
    for r in g4.rows(mal_path):
        if r.get("n_events", 0) < 3:
            continue
        is_mal = r.get("attack_pkts_sent", 0) >= 1
        a_t, a_s = t1(r["x"]), s1(r["x"])
        c = per_cap[r["capture"]]
        c["mal" if is_mal else "ben"] += 1
        c["t1_mal" if is_mal else "t1_ben"] += a_t; c["s1_mal" if is_mal else "s1_ben"] += a_s
        if is_mal and g4.source(r) == "kitsune-mirai":
            gated["T1"][0] += 1; gated["T1"][1] += a_t; gated["S1"][0] += 1; gated["S1"][1] += a_s
    print("\n| capture | malicious | T1 detected | S1 detected | benign (bystanders) | T1 alerts | S1 alerts |")
    print("|---|---|---|---|---|---|---|")
    for k in sorted(per_cap):
        c = per_cap[k]
        print("| %s | %d | %d | %d | %d | %d | %d |" % (k, c["mal"], c["t1_mal"], c["s1_mal"], c["ben"], c["t1_ben"], c["s1_ben"]))
    n_h = 0; k_h = {"T1": 0, "S1": 0}; dev = collections.defaultdict(lambda: [0, 0])
    Xh, ids = [], []
    for r in g4.rows(home_path):
        if r.get("n_events", 0) < 3:
            continue
        Xh.append(r["x"]); ids.append(r["window_id"].rsplit("|", 1)[0]); n_h += 1
        k_h["S1"] += s1(r["x"])
    A = T.alert(model, np.array(Xh)[:, NOCTX])
    k_h["T1"] = int(A.sum())
    for d, a in zip(ids, A):
        dev[d][0] += 1; dev[d][1] += int(a)
    worst = sorted(((24 * a / n, d, a, n) for d, (n, a) in dev.items()), reverse=True)[:5]
    (nt, kt), (ns, ks) = gated["T1"], gated["S1"]
    print("\nKitsune Mirai recall: T1 %s (Wilson %.3f-%.3f), S1 %s [harness: M4 had 4/18]" % (
        rate(kt, nt), *g4.wilson(kt, nt), rate(ks, ns)))
    fa_t, fa_s = 24 * k_h["T1"] / n_h, 24 * k_h["S1"] / n_h
    print("12 homes false alerts per device-day: T1 %d/%d = %.3f, S1 %d/%d = %.3f [harness: M4 had 735/175145] over %d devices" % (
        k_h["T1"], n_h, fa_t, k_h["S1"], n_h, fa_s, len(dev)))
    print("worst T1 home devices: %s" % ", ".join("%s %.2f (%d/%d)" % (d, f, a, n) for f, d, a, n in worst))
    harness = (ks, ns, k_h["S1"], n_h) == (4, 18, 735, 175145)
    return (bool(nt == 18 and kt >= G2_MIN), "Kitsune Mirai %d/%d (>= %d/18)" % (kt, nt, G2_MIN)), \
           (bool(fa_t <= G3_MAX), "homes %.3f (<= %.2f)" % (fa_t, G3_MAX)), harness, np.array(Xh)[:, NOCTX]


def part_c(model, Xs, dev_X):
    lo, rng = np.array(model["lo"]), np.array(model["range"])
    bad = 0
    for Z in Xs:
        Q = T.quantise(Z, lo, rng); v = T.score_q(model, Q)
        bad += sum(T.score_one_int(model, [int(x) for x in q]) != int(s) for q, s in zip(Q, v))
    again = T.fit(*dev_X)
    same = T.digest(again) == T.digest(model)
    size = T.table_bytes(model)
    print("\ninteger path: %d windows differ (scalar vs vector); table %d bytes; refit digest %s" % (
        bad, size, "identical" if same else "DIFFERENT"))
    return bool(bad == 0 and size <= TABLE_MAX and same), "differ %d, %d B, refit %s" % (bad, size, same)


def main():
    ap = argparse.ArgumentParser()
    for k in ("dev", "malware", "homes", "out"):
        ap.add_argument("--" + k, required=True)
    a = ap.parse_args()
    paths = a.dev.split(",") + [a.malware, a.homes]
    for p in paths:
        want = PINS[os.path.basename(p)]
        assert sha(p) == want, "%s is not the pinned file" % p
    print("inputs: all %d files match the doc 58 pins" % len(paths))
    rows, X, y, grp = b.load(a.dev.split(","))
    print("dev: %d windows, %d malicious, %d captures" % (len(y), int(y.sum()), len(set(grp))))
    print("\nPART A: leave-one-capture-out (dev)")
    g1 = part_a(rows, X, y, grp)
    model = T.fit(X[:, NOCTX], y)
    os.makedirs(a.out, exist_ok=True)
    mp = os.path.join(a.out, "t1_model.json")
    with open(mp, "w") as f:
        json.dump(model, f, sort_keys=True, separators=(",", ":"))
    print("\nT1 frozen on all dev: digest %s, file sha256 %s, thr_q %d" % (T.digest(model), sha(mp), model["thr_q"]))
    print("\nPART B: spent cross-lab check (one look)")
    g2, g3, harness, Xh = part_b(model, a.malware, a.homes)
    print("\nPART C: integer path")
    g4_ = part_c(model, [X[:, NOCTX], Xh], (X[:, NOCTX], y))
    print("\nGATES")
    for name, (ok, why) in (("G1 dev", g1), ("G2 Kitsune", g2), ("G3 homes", g3), ("G4 integer", g4_)):
        print("  %s: %s  %s" % (name, "PASS" if ok else "FAIL", why))
    print("  harness (frozen S1 reproduces M4): %s" % ("yes" if harness else "NO - run void"))
    if not harness:
        print("VERDICT: VOID (harness mismatch)")
    else:
        print("VERDICT: %s" % ("GO" if all(x[0] for x in (g1, g2, g3, g4_)) else "NO-GO"))


if __name__ == "__main__":
    main()
