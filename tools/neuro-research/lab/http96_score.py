#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 96 section 5: the gate table from http96_run.sh's results (aggregates only).
  D1-D3  v4 on the benign slice of Tuesday / Wednesday / Friday: <= 3 incidents each (overall PASS needs all three)
  S1-S3  v4 on the same slices: <= 3 incidents with an H1 signature (the doc 95 fix on its own; reported, not in PASS)
Everything else (v3 on the same slices, both versions on the attack slices) is reported, not gated.
Usage: http96_score.py <results.jsonl> <split.jsonl>"""
import json, sys

BAR = 3
r = {x["label"]: x for x in map(json.loads, open(sys.argv[1]))}
sp = {x["day"]: x for x in map(json.loads, open(sys.argv[2]))}
days = ("Tuesday", "Wednesday", "Friday")
print("# Doc 96 score\n")
print("| day | slice | frames | HTTP requests | v3 incidents | v4 incidents | v4 incidents per rule | v4 signature hits |")
print("|---|---|---|---|---|---|---|---|")
for d in days:
    for s in ("benign", "attack"):
        a, b = r[f"{d}:{s}:v3"], r[f"{d}:{s}:v4"]
        print(f"| {d} | {s} | {sp[d]['frames'][s]} | {b.get('requests', 0)} | {a['incidents']} | {b['incidents']} | "
              f"{b['incidents_by_rule']} | {b['sig_hits']} |")
print("\n| gate | rule | result |\n|---|---|---|")
ok = True
for i, d in enumerate(days, 1):
    n = r[f"{d}:benign:v4"]["incidents"]; p = n <= BAR; ok &= p
    print(f"| D{i} | {d} benign, v4 <= {BAR} incidents | **{'PASS' if p else 'FAIL'}** ({n}) |")
for i, d in enumerate(days, 1):
    n = r[f"{d}:benign:v4"]["incidents_by_rule"]["H1"]
    print(f"| S{i} | {d} benign, v4 H1 incidents <= {BAR} (reported) | {'pass' if n <= BAR else 'fail'} ({n}) |")
print(f"\nOverall: **{'PASS' if ok else 'FAIL'}**")
