#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 84 (exploratory): the SPLIT investigator. Generation decides WHETHER to call (GEN's answer is no call -> no
call); the closed set decides WHICH call (otherwise CLS's pick). Built from two stored runs, scored by
inv_eval.score unchanged. Prints counts only.
Usage: python3 -I split84.py <cases> <GEN run.json> <CLS run.json> <out.json>"""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "eval"))
import inv_eval  # noqa: E402
C, G, K, OUT = sys.argv[1:5]
cases = {c["id"]: c for c in (json.loads(l) for l in open(C, encoding="utf-8") if l.strip())}
ld = lambda p: {r["id"]: r for r in (lambda j: j["results"] if isinstance(j, dict) else j)(json.load(open(p)))}
g, k = ld(G), ld(K)
res = []
for i, c in cases.items():
    go = g[i]["outputs"][0]
    o = {"tool": None, "args": {}, "_from": "gen-none"} if go.get("tool") is None else dict(k[i]["outputs"][0], _from="cls")
    res.append({"id": i, "task": "investigate", "lang": c["lang"], "outputs": [o], "score": inv_eval.score(c, o)})
json.dump({"results": res}, open(OUT, "w"), ensure_ascii=False)
inv_eval.report(list(cases.values()), res)
