#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 74 rule R0 (reported, not gated): a window with no detection anywhere in its context is answered
`insufficient_evidence` / `observe` without the model. The explainer is not a detector (doc 73 F1: the E2E pipeline
explains detection-free windows, and a model answered 16 of 20 of them malicious).

This script measures what R0 would change: for each subset, verdict in gold without and with R0, and the E2E quiet
windows called malicious without and with R0. It never edits a result file.
Usage: python3 -I rule_r0.py <cases.jsonl> <result-AE.json> [name]"""
import collections, json, sys

R0 = "insufficient_evidence"


def applies(ctx):
    return "det=" not in ctx


def main():
    cases = {c["id"]: c for c in (json.loads(l) for l in open(sys.argv[1], encoding="utf-8") if l.strip())}
    j = json.load(open(sys.argv[2])); R = j["results"] if isinstance(j, dict) else j
    name = sys.argv[3] if len(sys.argv) > 3 else sys.argv[2]
    t = collections.defaultdict(lambda: [0, 0, 0, 0])  # n, applies, in gold before, in gold after
    mal = collections.Counter()
    for r in R:
        c = cases[r["id"]]; s = r["id"].split("-")[0]
        v = r["outputs"][0].get("verdict"); a = applies(c["context"])
        v2 = R0 if a else v
        gold = c.get("gold", {}).get("verdict", [])
        t[s][0] += 1; t[s][1] += a; t[s][2] += v in gold; t[s][3] += v2 in gold
        mal[s, "before"] += v == "malicious"; mal[s, "after"] += v2 == "malicious"
    print("%s: subset n / R0 applies / in gold before -> after / called malicious before -> after" % name)
    for s in sorted(t):
        n, a, b, c2 = t[s]
        print("  %-6s %3d  %3d  %3d -> %3d  %3d -> %3d" % (s, n, a, b, c2, mal[s, "before"], mal[s, "after"]))


if __name__ == "__main__":
    main()
