#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Synthetic-only tests for gbt_fixed.py (doc 58). No real data. Run: python3 -m unittest test_gbt_fixed (from bench/)."""
import unittest
import numpy as np
import gbt_fixed as T
import l1_0_run as R


def synth(n=400, seed=1):
    r = np.random.default_rng(seed)
    X = r.normal(size=(n, 6)); y = ((X[:, 0] + 0.5 * X[:, 3] > 0.8) | (X[:, 5] > 1.6)).astype(int)
    return X, y


class GBT(unittest.TestCase):
    def test_learns_and_is_deterministic(self):
        X, y = synth()
        m = T.fit(X, y)
        self.assertEqual(T.digest(m), T.digest(T.fit(X, y)))
        Xt, yt = synth(seed=2)
        a = T.alert(m, Xt)
        self.assertGreater(a[yt == 1].mean(), 0.7)
        self.assertLess(a[yt == 0].mean(), 0.1)

    def test_integer_paths_agree_and_bounds(self):
        X, y = synth()
        m = T.fit(X, y)
        Q = T.quantise(X, np.array(m["lo"]), np.array(m["range"]))
        v = T.score_q(m, Q)
        self.assertTrue(all(T.score_one_int(m, list(map(int, q))) == int(s) for q, s in zip(Q, v)))
        for t in m["trees"]:
            self.assertTrue(all(-32768 <= x <= 32767 for x in t["v"]))
            self.assertTrue(all(0 <= x <= 255 for x in t["t"]))
        self.assertLess(m["acc_bound"], 2 ** 31)
        self.assertEqual(T.table_bytes(m), 64 * 30 + 4)

    def test_threshold_is_training_benign_1pct(self):
        X, y = synth(n=1000)
        m = T.fit(X, y)
        fpr = T.alert(m, X)[y == 0].mean()
        self.assertLessEqual(fpr, 0.01 + 1e-9)

    def test_degenerate_inputs(self):
        X = np.zeros((30, 3)); y = np.array([0, 1] * 15)
        m = T.fit(X, y)                     # no split possible: constant score, no crash
        self.assertEqual(len(set(T.score(m, X).tolist())), 1)
        m = T.fit(np.arange(40.0).reshape(-1, 1), np.array([0] * 20 + [1] * 20))
        self.assertTrue(T.alert(m, np.array([[39.0]]))[0])

    def test_out_of_range_inputs_clip(self):
        X, y = synth()
        m = T.fit(X, y)
        T.score(m, np.full((2, 6), 1e9)); T.score(m, np.full((2, 6), -1e9))

    def test_mcnemar(self):
        self.assertEqual(R.mcnemar(0, 0), 1.0)
        self.assertAlmostEqual(R.mcnemar(0, 6), 2 / 64)
        self.assertAlmostEqual(R.mcnemar(5, 5), 1.0)


if __name__ == "__main__":
    unittest.main()


class DryRun(unittest.TestCase):
    """Synthetic end-to-end run of l1_0_run's three parts (no real data, pins not involved)."""
    def test_parts(self):
        import json, os, tempfile
        r = np.random.default_rng(3)
        rows = []
        for c in range(4):
            for h in range(30):
                x = list(r.normal(size=32)); lab = int(x[0] > 0.7)
                rows.append({"capture": "cap%d" % c, "host": "h%d" % (h % 3), "hour": h, "label": lab, "x": x, "n_events": 5})
        X = np.array([q["x"] for q in rows]); y = np.array([q["label"] for q in rows]); g = np.array([q["capture"] for q in rows])
        ok, why = R.part_a(rows, X, y, g)
        self.assertIsInstance(ok, bool)
        d = tempfile.mkdtemp()
        mp, hp = os.path.join(d, "m.jsonl"), os.path.join(d, "h.jsonl")
        with open(mp, "w") as f:
            for i in range(30):
                f.write(json.dumps({"dataset": "kitsune", "capture": "Mirai_pcap", "x": list(r.normal(size=32)), "n_events": 4,
                                    "attack_pkts_sent": i % 2}) + "\n")
        with open(hp, "w") as f:
            for i in range(50):
                f.write(json.dumps({"window_id": "dev%d|%d" % (i % 5, i), "x": list(r.normal(size=32)), "n_events": 3}) + "\n")
        m = T.fit(X[:, R.NOCTX], y)
        g2, g3, harness, Xh = R.part_b(m, mp, hp)
        self.assertFalse(harness)                    # synthetic data cannot reproduce M4
        ok4, _ = R.part_c(m, [X[:, R.NOCTX], Xh], (X[:, R.NOCTX], y))
        self.assertTrue(ok4)
