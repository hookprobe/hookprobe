#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# UNSW time-order re-check (docs/research/neuro/data/unsw-time-order-recheck.md), 2026-12-10.
"""unsw_to_dna one() on original vs time-sorted capture, dev half: window count, duplicate hours, changed vectors."""
import sys, os, json, collections
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [R, R + "/bench"]
import unsw_to_dna as U
orig, srt, lk = sys.argv[1:4]
_, n1, a = U.one((orig, lk, "first")); _, n2, b = U.one((srt, lk, "first"))
def idx(rows):
    d = collections.defaultdict(list)
    for r in rows:
        h = r.pop("hour_index"); r.pop("window_id", None); d[h].append(json.dumps(r, sort_keys=True))
    return d
A, B = idx(a), idx(b)
dupA = sum(len(v) - 1 for v in A.values() if len(v) > 1); dupB = sum(len(v) - 1 for v in B.values() if len(v) > 1)
same = sum(1 for h in B if h in A and A[h] == B[h])
print(json.dumps(dict(device=os.path.basename(orig).split("_")[0], hours_all=[n1, n2], dev_rows=[len(a), len(b)],
    dev_hours=[len(A), len(B)], dup_rows=[dupA, dupB], hours_identical=same,
    hours_only_orig=len(set(A) - set(B)), hours_only_sorted=len(set(B) - set(A)))))
