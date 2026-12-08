#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 95 section 5: the gate table from http_rules_v3.py's aggregate lines (no addresses in, none out).
  W1  sqli slice: >= 1 incident          W2  xss slice: >= 1 incident
  W3  Monday (all benign): <= 3 incidents
Brute force (bf) and Thursday-other are reported, not gated.
Usage: http95_score.py results.jsonl
"""
import json, sys

r = {d["label"]: d for d in map(json.loads, open(sys.argv[1]))}
print("# Doc 95 score\n")
print("| slice | HTTP requests | responses | 10-min pairs | alert windows (H1..H5) | incidents | signature hits |")
print("|---|---|---|---|---|---|---|")
for k in ("bf", "xss", "sqli", "other", "monday"):
    d = r.get(k, {})
    print("| %s | %s | %s | %s | %s | %s | %s |" % (k, d.get("requests", 0), d.get("responses", 0), d.get("pairs10", "?"),
          d.get("alert_windows", {}), d.get("incidents", "?"), d.get("sig_hits", {})))
inc = lambda k: r.get(k, {}).get("incidents", 0)
g = [("W1", "sqli slice >= 1 incident", inc("sqli") >= 1), ("W2", "xss slice >= 1 incident", inc("xss") >= 1),
     ("W3", "Monday benign <= 3 incidents", "monday" in r and inc("monday") <= 3)]
print("\n| gate | rule | result |\n|---|---|---|")
for a, b, c in g:
    print("| %s | %s | **%s** |" % (a, b, "PASS" if c else "FAIL"))
print("\nOverall: **%s**" % ("PASS" if all(c for _, _, c in g) else "FAIL"))
print("Brute force (reported): %d incident(s)" % inc("bf"))
