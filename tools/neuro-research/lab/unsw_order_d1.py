#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# UNSW time-order re-check (docs/research/neuro/data/unsw-time-order-recheck.md), 2026-12-10.
import sys, os, json, subprocess, tempfile
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [R, R + "/bench"]
import d1_run
orig, srt, cut = sys.argv[1], sys.argv[2], int(sys.argv[3])
_, a = d1_run._unsw_one((orig, cut)); _, b = d1_run._unsw_one((srt, cut))
sa, sb = sorted(a), sorted(b)
# hour aggregates of the D1 converter (doc 17), default exact peer key
def conv(p):
    with tempfile.TemporaryDirectory() as t:
        subprocess.run([sys.executable, "-I", R + "/unsw_to_d1.py", p, "--out", t + "/h.jsonl", "--devices", t + "/d.tsv"], check=True, capture_output=True)
        return open(t + "/h.jsonl").read().splitlines()
ha, hb = conv(orig), conv(srt)
print(json.dumps(dict(device=os.path.basename(orig).split("_")[0], lookups=[len(a), len(b)], lookups_identical=sa == sb,
    lookup_diff=len(set(sa) ^ set(sb)), d1_hours=[len(ha), len(hb)], d1_hours_diff=len(set(ha) ^ set(hb)))))
