#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 90: render the typed set inv-blind v16 with both device tables. Prints counts only.
  dev87: results87 (the tables the device runs now); the three card facts R1 adds are dropped first
  dev88: results88 (results87 + the operator's rulings R1-R3 as typed outcomes)
RESULT lines go right before the REST line, in the author's order. Writes <out>/{auth,dev87,dev88}.jsonl and
<out>/outcomes87.json, <out>/outcomes88.json ({case id: [outcome per RESULT line]}).
Usage: python3 -I render88.py <typed cases> <out dir>"""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import results87, results88  # noqa: E402
SRC, OUT = sys.argv[1:3]
os.makedirs(OUT, exist_ok=True)


def place(ctx, lines):
    rows = ctx.split("\n")
    k = max([i for i, l in enumerate(rows) if l.startswith("REST")] or [len(rows)])
    return "\n".join(rows[:k] + lines + rows[k:])


strip = lambda r: {k: v for k, v in r["facts"].items() if k not in results88.CARD} if r["tool"] == "lookup_reputation" else r["facts"]
out = {"auth": [], "dev87": [], "dev88": []}; oc = {"87": {}, "88": {}}
for l in open(SRC, encoding="utf-8"):
    if not l.strip():
        continue
    c = json.loads(l)
    base = {k: c[k] for k in ("id", "lang", "task", "question", "gold")}
    d7 = [results87.result(r["tool"], r["alias"], strip(r)) for r in c["results"]]
    d8 = [results88.result(r["tool"], r["alias"], r["facts"]) for r in c["results"]]
    out["auth"].append(dict(base, context=place(c["context"], ["RESULT %s %s: %s" % (r["tool"], r["alias"], r["text"]) for r in c["results"]])))
    out["dev87"].append(dict(base, context=place(c["context"], [x[0] for x in d7])))
    out["dev88"].append(dict(base, context=place(c["context"], [x[0] for x in d8])))
    oc["87"][c["id"]] = [x[1] for x in d7]; oc["88"][c["id"]] = [x[1] for x in d8]
for k, rows in out.items():
    open(os.path.join(OUT, k + ".jsonl"), "w", encoding="utf-8").write("".join(json.dumps(x, ensure_ascii=False) + "\n" for x in rows))
for k in oc:
    json.dump(oc[k], open(os.path.join(OUT, "outcomes%s.json" % k), "w"), indent=0)
cnt = lambda d: {o: sum(v.count(o) for v in d.values()) for o in ("clears", "none", "supports")}
print("rendered %d cases; outcomes results87 %s, results88 %s" % (len(out["dev88"]), cnt(oc["87"]), cnt(oc["88"])))
