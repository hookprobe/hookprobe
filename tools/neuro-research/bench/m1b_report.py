#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 62 (M1b): aggregate report from the detbench consoles. Reads only the [DETBENCH] summary lines (label frame
and drop counts, alerts per rule and label, drops per rule / verdict class and label); per-hit flow lines are
ignored, so no lab address reaches the report. Labels: benign, unmatched (non-IP or no labelled flow), background
(CTU-13's unlabelled campus traffic, doc 62 §7: neither benign nor malicious), and the dataset's classes (everything
else = malicious).
Usage: m1b_report.py <out dir> [title]
"""
import collections, json, os, re, sys

OUT = sys.argv[1]
TITLE = sys.argv[2] if len(sys.argv) > 2 else "M1b: IoT-23 dev captures through the real heqk detection pipeline (detbench, QEMU)"
NOT_MAL = ("benign", "unmatched", "background")
caps = sorted(f[:-8] for f in os.listdir(os.path.join(OUT, "raw")) if f.endswith(".console"))
CLS = {0: "unattributed", 3: "rate-limit (under)", 4: "rate-limit (over)", 5: "frame drop", 6: "confirmed"}


def counts(rest):
    return {k: int(v) for k, v in re.findall(r"(\S+)=(\d+)", rest)}


print("# %s\n" % TITLE)
print("| capture | replayed | benign frames | malicious frames | unmatched | alerts on malicious | alerts on benign | alerts on unmatched | malicious dropped | benign dropped | over cap | s |")
print("|---|---|---|---|---|---|---|---|---|---|---|---|")
rule_rows, drop_rows, cls_rows = collections.defaultdict(dict), collections.defaultdict(dict), {}
tot = collections.Counter()
for c in caps:
    txt = open(os.path.join(OUT, "raw", c + ".console"), errors="replace").read()
    w = os.path.join(OUT, "work", c)
    conv = json.load(open(os.path.join(w, "convert.json")))
    secs = open(os.path.join(w, "seconds")).read().strip() if os.path.exists(os.path.join(w, "seconds")) else "?"
    fr = {m.group(1): (int(m.group(2)), int(m.group(3))) for m in re.finditer(r"\[DETBENCH\] label=(\S+) frames=(\d+) drops=(\d+)", txt)}
    mal = [k for k in fr if k not in NOT_MAL]
    cls_rows[c] = {k: fr[k][0] for k in mal}
    am = ab = au = 0
    for m in re.finditer(r'\[DETBENCH\] rule=(\d+) msg="([^"]*)"([^\n]*)', txt):
        n = counts(m.group(3))
        a_m = sum(n.get(k, 0) for k in mal)
        rule_rows[(int(m.group(1)), m.group(2))][c] = (n.get("benign", 0), a_m, n.get("unmatched", 0))
        am += a_m; ab += n.get("benign", 0); au += n.get("unmatched", 0)
    for m in re.finditer(r"\[DETBENCH\] drop rule=(\d+) class=(\d+)([^\n]*)", txt):
        n = counts(m.group(3))
        drop_rows[(int(m.group(1)), int(m.group(2)))][c] = (n.get("benign", 0), sum(n.get(k, 0) for k in mal), n.get("unmatched", 0))
    b, u = fr.get("benign", (0, 0)), fr.get("unmatched", (0, 0))
    mf, md = sum(fr[k][0] for k in mal), sum(fr[k][1] for k in mal)
    print("| %s | %s | %d | %d | %d | %d | %d | %d | %d (%.2f%%) | %d (%.3f%%) | %d | %s |" % (
        c.replace("CTU-IoT-Malware-Capture-", ""), "yes" if "[DETBENCH] DONE" in txt else "**NO**", b[0], mf, u[0], am, ab, au,
        md, 100 * md / max(1, mf), b[1], 100 * b[1] / max(1, b[0]), conv.get("over_cap", 0), secs))
    tot.update(benign=b[0], mal=mf, am=am, ab=ab, md=md, bd=b[1])
print("| **all** | | %d | %d | | %d | %d | | %d (%.2f%%) | %d (%.3f%%) | | |" % (
    tot["benign"], tot["mal"], tot["am"], tot["ab"], tot["md"], 100 * tot["md"] / max(1, tot["mal"]), tot["bd"], 100 * tot["bd"] / max(1, tot["benign"])))
short = [c.replace("CTU-IoT-Malware-Capture-", "") for c in caps]
print("\n## Malicious frames per IoT-23 class (replayed)\n")
for c, s in zip(caps, short):
    print("- %s: %s" % (s, ", ".join("%s %d" % kv for kv in sorted(cls_rows[c].items(), key=lambda kv: -kv[1])) or "none"))
print("\n## Alerts per rule (benign / malicious / unmatched frames that fired them)\n")
print("| rule | " + " | ".join(short) + " |")
print("|---" * (len(caps) + 1) + "|")
for (rid, msg), per in sorted(rule_rows.items()):
    print("| %d %s | " % (rid, msg) + " | ".join("%d / %d / %d" % per[c] if c in per else "—" for c in caps) + " |")
print("\n## Dropped frames per rule and verdict class (benign / malicious / unmatched), R-M2\n")
print("| rule, class | " + " | ".join(short) + " |")
print("|---" * (len(caps) + 1) + "|")
for (rid, cl), per in sorted(drop_rows.items()):
    print("| %d, %s | " % (rid, CLS.get(cl, cl)) + " | ".join("%d / %d / %d" % per[c] if c in per else "—" for c in caps) + " |")
print("\nAlert counts are EVENTS after the kernel's deduplication (one per rule and source per 60 s), not frames.")
