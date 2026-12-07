#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 89 gate: ftO (doc 88's ftN data + cases that teach stopping by the operator's rulings, gen_inv89) against ftM, both
Q4_K_M, same protocol, same conditions as doc 88. One look. doc 88's ftN is run too and reported, never gated.

Set A, inv-blind v14 (typed multi/clears), DEV rendering (results87 sentences), the operator's stop rule with the
device's own outcomes (any results87 `clears` -> no call, else the model's answer):
  G1 multi:  ftO step_ok >= ftM + 0.15, and exact two-sided McNemar on the 60 multi cases p < 0.05
  G2 clears: ftO step_ok >= ftM - 0.05
  G3 all:    ftO step_ok >= ftM
Set B, inv-blind v15 (v9's brief + the rulings; no-RESULT kinds gated), no stop rule needed (no RESULT line in those cards):
  G4 next + alert:      ftO step_ok >= ftM - 0.05
  G5 decoy + invisible: ftO step_ok >= ftM - 0.05
  G6 no CVE id in any ftO answer that its context did not supply, on either set
VOID if either set's annotator agreement < 0.75. PASS = G1-G6.
Reported, not gated: per kind on both sets, set B's multi/clears (author sentences, no stop rule), always-none on A.
Usage: python3 -I gate88.py <v12 typed> <v12 dev.jsonl> <dev-outcomes.json> <ftM on A> <ftO on A> <v15 cases>
       <ftM on B> <ftO on B> <agreement A> <agreement B> <tools dir> <out.md> <ftN on A> <ftN on B>"""
import json, math, sys
TA, DA, DO, MA, NA, TB, MB, NB, AGA, AGB, T, OUT, XA, XB = sys.argv[1:15]
sys.path.insert(0, T)
import inv_eval  # noqa: E402
L = lambda p: {c["id"]: c for c in (json.loads(l) for l in open(p, encoding="utf-8") if l.strip())}
run = lambda p: (lambda j: {r["id"]: r["outputs"][0] for r in (j["results"] if isinstance(j, dict) else j)})(json.load(open(p)))
typed, dev, setb = L(TA), L(DA), L(TB)
do = json.load(open(DO))
ma, na, mb, nb, xa, xb = run(MA), run(NA), run(MB), run(NB), run(XA), run(XB)
ag = [json.load(open(p))["agreement"] for p in (AGA, AGB)]
assert set(ma) == set(na) == set(typed) == set(dev) == set(do) and set(mb) == set(nb) == set(setb)
NULL = {"tool": None, "args": {}}
ida, idb = sorted(typed), sorted(setb)
stop = lambda ans: {i: NULL if "clears" in do[i] else ans[i] for i in ida}
A = {"ftM": stop(ma), "ftO": stop(na), "ftN of doc 88 (reported)": stop(xa), "always none": {i: NULL for i in ida}}
B = {"ftM": mb, "ftO": nb, "ftN of doc 88 (reported)": xb}
scA = {n: {i: inv_eval.score(dev[i], a[i]) for i in ida} for n, a in A.items()}
scB = {n: {i: inv_eval.score(setb[i], a[i]) for i in idb} for n, a in B.items()}
kA = lambda i: typed[i]["gold"]["kind"]; kB = lambda i: setb[i]["gold"]["kind"]
rate = lambda sc, n, sub: sum(sc[n][i]["step_ok"] for i in sub) / max(1, len(sub))
multi = [i for i in ida if kA(i) == "multi"]; clears = [i for i in ida if kA(i) == "clears"]
first = [i for i in idb if kB(i) in ("next", "alert")]; quiet = [i for i in idb if kB(i) in ("decoy", "invisible")]


def mcnemar(sub):
    x = sum(1 for i in sub if scA["ftO"][i]["step_ok"] and not scA["ftM"][i]["step_ok"])
    y = sum(1 for i in sub if scA["ftM"][i]["step_ok"] and not scA["ftO"][i]["step_ok"])
    m = x + y
    return x, y, (min(1.0, 2 * sum(math.comb(m, j) for j in range(min(x, y) + 1)) / 2 ** m) if m else 1.0)


x, y, p = mcnemar(multi)
cve = sum(1 for i in ida if not scA["ftO"][i].get("cve_ok", True)) + sum(1 for i in idb if not scB["ftO"][i].get("cve_ok", True))
G = {1: rate(scA, "ftO", multi) >= rate(scA, "ftM", multi) + 0.15 and p < 0.05,
     2: rate(scA, "ftO", clears) >= rate(scA, "ftM", clears) - 0.05,
     3: rate(scA, "ftO", ida) >= rate(scA, "ftM", ida),
     4: rate(scB, "ftO", first) >= rate(scB, "ftM", first) - 0.05,
     5: rate(scB, "ftO", quiet) >= rate(scB, "ftM", quiet) - 0.05,
     6: cve == 0}
o = ["# Doc 89 gate: ftO against ftM (both Q4_K_M)", "",
     "## Set A: inv-blind v14, device sentences, device outcomes, stop rule (%d cases)" % len(ida), "",
     "| model | all | multi | clears |", "|---|---|---|---|"]
for n in A:
    o.append("| %s | %.3f | %.3f | %.3f |" % (n, rate(scA, n, ida), rate(scA, n, multi), rate(scA, n, clears)))
o += ["", "multi: ftO-only right %d, ftM-only right %d, McNemar p = %.4f; device stops on multi %d" % (x, y, p, sum(1 for i in multi if "clears" in do[i])), "",
      "## Set B: inv-blind v15, no stop rule (%d cases)" % len(idb), "",
      "| model | " + " | ".join(sorted({kB(i) for i in idb})) + " | next+alert | decoy+invisible |", "|---" * (len({kB(i) for i in idb}) + 3) + "|"]
for n in B:
    o.append("| %s | " % n + " | ".join("%.3f" % rate(scB, n, [i for i in idb if kB(i) == k]) for k in sorted({kB(i) for i in idb}))
             + " | %.3f | %.3f |" % (rate(scB, n, first), rate(scB, n, quiet)))
o += ["", "unreturned CVE ids in ftO answers: %d; annotator agreement A %.3f, B %.3f" % (cve, ag[0], ag[1]),
      "conditions: " + ", ".join("G%d %s" % (k, "pass" if v else "FAIL") for k, v in G.items()), ""]
if min(ag) < 0.75:
    o.append("DECISION: VOID (annotator agreement below 0.75)")
elif all(G.values()):
    o.append("DECISION: PASS (ftO may replace ftM as the one investigation model, after the Conductor's device checks)")
else:
    o.append("DECISION: FAIL on %s (ftM stays)" % ", ".join("G%d" % k for k, v in G.items() if not v))
open(OUT, "w").write("\n".join(o) + "\n"); print("\n".join(o))
