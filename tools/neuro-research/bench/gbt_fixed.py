#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 58 (L1-0): gradient-boosted trees that are integer by construction, for an EL0 port (no FP/SIMD in EL0).

Model (all hyperparameters fixed in doc 58 before any real data was scored):
  input   : u8 features, q = clip(rint(255 * (x - lo) / range), 0, 255), lo/range from the TRAINING windows
            (the same quantiser as the frozen S1 integer twin, models/s1);
  trees   : DEPTH 3 (7 split nodes, 8 leaves), N_TREES 64, LR 0.1, logistic loss, class-balanced weights
            (each class sums to 0.5, as bench.logreg), L2 LAMBDA 1.0 on leaf values, MIN_LEAF 5 windows;
            a node goes LEFT iff q[feature] <= t (t in 0..254); exhaustive search over the 256 bins; ties broken by
            the lowest (feature, t), so training is deterministic;
  integer : leaf values scaled by K = 32767 / max|leaf| and rounded to i16; score acc = sum of the 64 leaves (i32);
            alert iff acc > thr_q, thr_q = the training-benign 99th percentile of acc (m3_run.thr_at's rule, FPR 1%).
The integer form IS the model: the threshold is set on integer scores, so there is no float/integer drift to check.
Serialised size: 64 * (7 * 2 + 8 * 2) bytes of tree tables + header.
"""
import hashlib, json, math
import numpy as np

DEPTH, N_TREES, LR, LAMBDA, MIN_LEAF = 3, 64, 0.1, 1.0, 5
NODES, LEAVES = 2 ** DEPTH - 1, 2 ** DEPTH


def quantiser(X):
    lo, hi = X.min(0), X.max(0)
    rng = np.where(hi > lo, hi - lo, 1.0)
    return lo, rng


def quantise(X, lo, rng):
    return np.clip(np.rint(255 * (X - lo) / rng), 0, 255).astype(np.int64)


def _best_split(Q, g, h, idx):
    """-> (gain, feature, t) for the node holding windows idx, or None. Histogram over 256 bins per feature."""
    G, H = g[idx].sum(), h[idx].sum()
    parent = G * G / (H + LAMBDA)
    best = None
    for f in range(Q.shape[1]):
        q = Q[idx, f]
        gb = np.bincount(q, weights=g[idx], minlength=256)
        hb = np.bincount(q, weights=h[idx], minlength=256)
        nb = np.bincount(q, minlength=256)
        gl, hl, nl = np.cumsum(gb)[:255], np.cumsum(hb)[:255], np.cumsum(nb)[:255]
        ok = (nl >= MIN_LEAF) & (len(idx) - nl >= MIN_LEAF)
        if not ok.any():
            continue
        gr, hr = G - gl, H - hl
        gain = gl * gl / (hl + LAMBDA) + gr * gr / (hr + LAMBDA) - parent
        gain = np.where(ok, gain, -np.inf)
        t = int(np.argmax(gain))                      # first maximum -> lowest t on ties
        if gain[t] > 1e-12 and (best is None or gain[t] > best[0] + 1e-12):
            best = (float(gain[t]), f, t)
    return best


def _tree(Q, g, h):
    """Complete binary tree of DEPTH. Node i has children 2i+1, 2i+2; an unsplittable node stores (0, 255), so every
    window goes left and the right subtree is never reached (its leaves get the parent's value)."""
    feat, thr = [0] * NODES, [255] * NODES
    leaf = [0.0] * LEAVES
    members = {0: np.arange(len(Q))}
    for i in range(NODES):
        idx = members.get(i, np.array([], dtype=np.int64))
        s = _best_split(Q, g, h, idx) if len(idx) >= 2 * MIN_LEAF else None
        if s:
            feat[i], thr[i] = s[1], s[2]
        left = idx[Q[idx, feat[i]] <= thr[i]] if len(idx) else idx
        right = idx[Q[idx, feat[i]] > thr[i]] if len(idx) else idx
        members[2 * i + 1], members[2 * i + 2] = left, right
    for j in range(LEAVES):
        p = NODES + j
        idx = members[p]
        while len(idx) == 0 and p > 0:               # empty leaf: value of the nearest non-empty ancestor
            p = (p - 1) // 2
            idx = members[p]
        leaf[j] = float(-g[idx].sum() / (h[idx].sum() + LAMBDA)) if len(idx) else 0.0
    return feat, thr, leaf


def _leaf_index(Q, feat, thr):
    node = np.zeros(len(Q), dtype=np.int64)
    for _ in range(DEPTH):
        f = np.array(feat)[node]; t = np.array(thr)[node]
        node = np.where(Q[np.arange(len(Q)), f] <= t, 2 * node + 1, 2 * node + 2)
    return node - NODES


def fit(X, y):
    """-> model dict (quantiser, integer trees, integer threshold). X float (n, d), y in {0, 1}."""
    y = np.asarray(y, dtype=np.float64)
    lo, rng = quantiser(X)
    Q = quantise(X, lo, rng)
    pos, neg = max(1.0, y.sum()), max(1.0, len(y) - y.sum())
    w = np.where(y == 1, 0.5 / pos, 0.5 / neg) * len(y)   # mean weight 1, so LAMBDA and MIN_LEAF keep their scale
    F = np.zeros(len(y))
    trees = []
    for _ in range(N_TREES):
        p = 1 / (1 + np.exp(-F))
        g, h = w * (p - y), w * p * (1 - p)
        feat, thr, leaf = _tree(Q, g, h)
        leaf = [LR * v for v in leaf]
        F += np.array(leaf)[_leaf_index(Q, feat, thr)]
        trees.append((feat, thr, leaf))
    mx = max(abs(v) for _, _, l in trees for v in l) or 1.0
    K = 32767 / mx
    itrees = [{"f": f, "t": t, "v": [int(round(v * K)) for v in l]} for f, t, l in trees]
    m = {"schema": "hookprobe.neuro.gbt-fixed/1", "doc": "58 (L1-0)",
         "hyper": {"depth": DEPTH, "trees": N_TREES, "lr": LR, "lambda": LAMBDA, "min_leaf": MIN_LEAF},
         "lo": [float(v) for v in lo], "range": [float(v) for v in rng], "trees": itrees}
    acc = score_q(m, Q)
    ben = np.sort(acc[y == 0])
    m["thr_q"] = int(ben[min(len(ben) - 1, int(math.ceil(0.99 * len(ben))) - 1)]) if len(ben) else 0
    m["acc_bound"] = int(sum(max(abs(v) for v in t["v"]) for t in itrees))
    assert m["acc_bound"] < 2 ** 31
    return m


def score_q(m, Q):
    acc = np.zeros(len(Q), dtype=np.int64)
    for t in m["trees"]:
        acc += np.array(t["v"], dtype=np.int64)[_leaf_index(Q, t["f"], t["t"])]
    return acc


def score(m, X):
    """Integer score of float feature rows X (quantised with the model's own lo/range)."""
    return score_q(m, quantise(np.asarray(X, dtype=np.float64), np.array(m["lo"]), np.array(m["range"])))


def alert(m, X):
    return score(m, X) > m["thr_q"]


def score_one_int(m, q):
    """Reference scalar integer path (what a no_std port does): q is a list of u8."""
    acc = 0
    for t in m["trees"]:
        n = 0
        for _ in range(DEPTH):
            n = 2 * n + 1 if q[t["f"][n]] <= t["t"][n] else 2 * n + 2
        acc += t["v"][n - NODES]
    return acc


def table_bytes(m):
    """The EL0 table: per tree 7 x (feature u8, threshold u8) + 8 x i16 leaves; header = d x (lo, range) as i32
    fixed-point is NOT counted here (the quantiser lives with the DNA extractor)."""
    return len(m["trees"]) * (NODES * 2 + LEAVES * 2) + 4


def digest(m):
    return hashlib.sha256(json.dumps(m, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
