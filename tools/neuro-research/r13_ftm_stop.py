#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 53 R13 (decided 2026-11-29): ftM plus Rule P's stop rule, the configuration the device runs, scored on the
SPENT inv-blind v8 with its sealed typed outcomes. A report, not a gate. Prints aggregates only, never case text.
Usage: r13_ftm_stop.py <tools/neuro-research> <inv-blind v8 cases> <outcomes.json> <ftMg run>
"""
import json, os, sys
TT = sys.argv[1]; sys.path.insert(0, TT); sys.path.insert(0, os.path.join(TT, "eval"))
from inv_eval import score
import grounding
C, PO, PM = sys.argv[2:5]
cases = {json.loads(l)["id"]: json.loads(l) for l in open(C, encoding="utf-8") if l.strip()}
outc = json.load(open(PO))
j = json.load(open(PM)); m = {r["id"]: r for r in (j["results"] if isinstance(j, dict) else j)}
STOP = {"tool": None, "args": {}}
ids = sorted(cases)
kinds = sorted({c["gold"]["kind"] for c in cases.values()})
def rate(fn, ks):
    sub = [i for i in ids if cases[i]["gold"]["kind"] in ks]
    return sum(fn(i) for i in sub) / len(sub), len(sub)
ftm = lambda i: score(cases[i], m[i]["outputs"][0])["step_ok"]
fs = lambda i: score(cases[i], STOP if "clears" in outc.get(i, []) else m[i]["outputs"][0])["step_ok"]
for k in (("next","multi"),("next",),("multi",),("clears",),("alert",),("decoy",),("invisible",)):
    a, n = rate(ftm, k); b, _ = rate(fs, k)
    print("%-12s n=%3d  ftM %.3f  ftM+stop %.3f" % ("+".join(k), n, a, b))
out = {i: (STOP if "clears" in outc.get(i, []) else m[i]["outputs"][0]) for i in ids}
print("grounding ftM+stop: cve", sum(not score(cases[i], out[i])["cve_ok"] for i in ids),
      "tech", sum(not grounding.technique_check(out[i], cases[i]["context"])["ok"] for i in ids),
      "policy on decoy", sum(1 for i in ids if cases[i]["gold"]["kind"]=="decoy" and out[i].get("tool")=="propose_policy_change"),
      "stop fired", sum(1 for i in ids if "clears" in outc.get(i, [])))
