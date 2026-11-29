#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 60 (M1a): aggregate report from the detbench consoles. Reads only the [DETBENCH] summary lines (counts per
label and rule); the per-hit flow lines are ignored, so no lab address reaches the report.
Usage: m1a_report.py <out dir>
"""
import json, os, re, sys

OUT = sys.argv[1]
caps = sorted(f[:-8] for f in os.listdir(os.path.join(OUT, "raw")) if f.endswith(".console"))
summary, rules_all = [], {}
for c in caps:
    txt = open(os.path.join(OUT, "raw", c + ".console"), errors="replace").read()
    conv = json.load(open(os.path.join(OUT, "work", c, "convert.json")))
    secs = open(os.path.join(OUT, "work", c, "seconds")).read().strip()
    done = "[DETBENCH] DONE" in txt
    fr = {m.group(1): (int(m.group(2)), int(m.group(3))) for m in re.finditer(r"\[DETBENCH\] label=(\S+) frames=(\d+) drops=(\d+)", txt)}
    rules = []
    for m in re.finditer(r'\[DETBENCH\] rule=(\d+) msg="([^"]*)"([^\n]*)', txt):
        cnt = dict((k, int(v)) for k, v in re.findall(r"(\S+)=(\d+)", m.group(3)))
        rules.append((int(m.group(1)), m.group(2), cnt.get("benign", 0), cnt.get(c[:15], 0)))
        rules_all.setdefault((int(m.group(1)), m.group(2)), {})[c] = (cnt.get("benign", 0), cnt.get(c[:15], 0))
    b, a = fr.get("benign", (0, 0)), fr.get(c[:15], (0, 0))   # HQDB1 label names are at most 15 bytes
    summary.append((c, done, conv, secs, b, a, sum(r[2] for r in rules), sum(r[3] for r in rules), rules))

print("# M1a: Kitsune through the real heqk detection pipeline (detbench, QEMU)\n")
print("| capture | replayed | benign frames | attack frames | alerts on attack frames | alerts on benign frames | attack frames dropped | benign frames dropped | skipped (>1518 B) | ts clamped | s |")
print("|---|---|---|---|---|---|---|---|---|---|---|")
for c, done, conv, secs, b, a, fb, fa, _ in summary:
    print("| %s | %s | %d | %d | %d | %d | %d (%.2f%%) | %d (%.3f%%) | %d | %d | %s |" % (
        c, "yes" if done else "**NO**", b[0], a[0], fa, fb, a[1], 100 * a[1] / max(1, a[0]), b[1], 100 * b[1] / max(1, b[0]),
        conv["skipped_len"], conv.get("ts_clamped", 0), secs))
print("\n## Alerts per rule (benign / attack-labelled frames that fired them)\n")
print("| rule | " + " | ".join(c for c, *_ in summary) + " |")
print("|---" * (len(summary) + 1) + "|")
for (rid, msg), per in sorted(rules_all.items()):
    print("| %d %s | " % (rid, msg) + " | ".join("%d / %d" % per[c] if c in per else "—" for c, *_ in summary) + " |")
print("\nCounts are alert EVENTS after the kernel's own deduplication (one per rule and source per 60 s), not frames.")
