#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 97 section 5: the gate table from http97_zip.py's JSON lines (aggregates only).
  R1-R3  v5 on the bf / xss / sqli attack sessions: >= 1 incident each
  P1     v5 on the benign stream: incidents with a private (LAN) source <= max(3, ceil(0.14 x private request sources))
Overall PASS needs R1-R3 and P1. v3/v4 and public-source incidents are reported, not gated.
Usage: http97_score.py <results.jsonl>"""
import json, math, sys

rows = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
r = {x["label"]: x for x in rows if "label" in x}
meta = {k: x[k] for x in rows for k in ("stats", "sessions", "stop") if k in x}
print("# Doc 97 score\n")
print("```\n" + json.dumps(meta, indent=1) + "\n```\n")
if "stop" in meta:
    print(f"STOPPED: {meta['stop']}"); sys.exit(0)
print("| slice | version | HTTP requests | request sources (private) | incidents (private src) | incidents per rule | signature hits |")
print("|---|---|---|---|---|---|---|")
for s in ("bf", "xss", "sqli", "benign"):
    for v in ("v3", "v4", "v5"):
        x = r[f"{s}:{v}"]
        print(f"| {s} | {v} | {x.get('requests', 0)} | {x.get('request_sources', '-')} ({x.get('private_request_sources', '-')}) | "
              f"{x['incidents']} ({x.get('incidents_private_src', '-')}) | {x.get('incidents_by_rule', '-')} | {x['sig_hits']} |")
b = r["benign:v5"]
bar = max(3, math.ceil(0.14 * b["private_request_sources"]))
gates = [(f"R{i}", f"{s} session, v5 >= 1 incident", r[f"{s}:v5"]["incidents"] >= 1, r[f"{s}:v5"]["incidents"])
         for i, s in enumerate(("bf", "xss", "sqli"), 1)]
gates.append(("P1", f"benign, v5 private-source incidents <= {bar} (max(3, ceil(0.14 x {b['private_request_sources']})))",
              b["incidents_private_src"] <= bar, b["incidents_private_src"]))
print("\n| gate | rule | result |\n|---|---|---|")
for g, rule, ok, n in gates:
    print(f"| {g} | {rule} | **{'PASS' if ok else 'FAIL'}** ({n}) |")
print(f"\nOverall: **{'PASS' if all(g[2] for g in gates) else 'FAIL'}**")
