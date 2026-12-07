#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 90 gate: the system NEW = ftN (doc 88) + results88 (results87 + the operator's rulings R1-R3 as typed outcomes)
under the stop rule, against BASE = ftM + results87 under the stop rule (what the device runs now). Both Q4_K_M, same
protocol. One look.
Set A, inv-blind v16 (typed, rulings in the brief). NEW_i = null if any results88 outcome is clears, else ftN(dev88_i);
BASE_i = null if any results87 outcome is clears, else ftM(dev87_i).
  G1 multi:  NEW >= BASE + 0.15 and exact two-sided McNemar on the 60 multi cases p < 0.05
  G2 clears: NEW >= BASE - 0.05
  G3 all:    NEW >= BASE
  G7 false stops: multi cases with a results88 clears <= multi cases with a results87 clears + 1
Set B, inv-blind v17 (v9's brief + rulings), no stop rule (no typed results):
  G4 next + alert: ftN >= ftM - 0.05
  G5 decoy + invisible: ftN >= ftM - 0.05
  G6 no CVE id in any ftN answer that its context did not supply, on either set
VOID if either set's annotator agreement < 0.75. PASS = G1-G7.
Reported, not gated: ftM + results88 and ftN + results87 (which part does the work), always-none, per kind.
Usage: python3 -I gate90.py <v16 typed> <dev87.jsonl> <dev88.jsonl> <outcomes87> <outcomes88> <ftM on dev87> <ftM on dev88>
       <ftN on dev87> <ftN on dev88> <v17 cases> <ftM on B> <ftN on B> <agreement A> <agreement B> <tools dir> <out.md>"""
import json, math, sys
(TA, D7, D8, O7, O8, M7, M8, N7, N8, TB, MB, NB, AGA, AGB, T, OUT) = sys.argv[1:17]
sys.path.insert(0, T)
import inv_eval  # noqa: E402
L = lambda p: {c["id"]: c for c in (json.loads(l) for l in open(p, encoding="utf-8") if l.strip())}
run = lambda p: (lambda j: {r["id"]: r["outputs"][0] for r in (j["results"] if isinstance(j, dict) else j)})(json.load(open(p)))
typed, d7, d8, setb = L(TA), L(D7), L(D8), L(TB)
o7, o8 = json.load(open(O7)), json.load(open(O8))
m7, m8, n7, n8, mb, nb = map(run, (M7, M8, N7, N8, MB, NB))
ag = [json.load(open(p))["agreement"] for p in (AGA, AGB)]
ida, idb = sorted(typed), sorted(setb)
assert all(set(x) == set(ida) for x in (d7, d8, o7, o8, m7, m8, n7, n8)) and set(mb) == set(nb) == set(idb)
NULL = {"tool": None, "args": {}}
stop = lambda ans, oc: {i: NULL if "clears" in oc[i] else ans[i] for i in ida}
NEW, BASE = "NEW: ftN + results88", "BASE: ftM + results87 (the device now)"
A = {BASE: (stop(m7, o7), d7), NEW: (stop(n8, o8), d8), "ftM + results88": (stop(m8, o8), d8),
     "ftN + results87": (stop(n7, o7), d7), "always none": ({i: NULL for i in ida}, d8)}
scA = {n: {i: inv_eval.score(cs[i], a[i]) for i in ida} for n, (a, cs) in A.items()}
B = {"ftM": mb, "ftN": nb}
scB = {n: {i: inv_eval.score(setb[i], a[i]) for i in idb} for n, a in B.items()}
kA = lambda i: typed[i]["gold"]["kind"]; kB = lambda i: setb[i]["gold"]["kind"]
rate = lambda sc, n, sub: sum(sc[n][i]["step_ok"] for i in sub) / max(1, len(sub))
multi = [i for i in ida if kA(i) == "multi"]; clears = [i for i in ida if kA(i) == "clears"]
first = [i for i in idb if kB(i) in ("next", "alert")]; quiet = [i for i in idb if kB(i) in ("decoy", "invisible")]
x = sum(1 for i in multi if scA[NEW][i]["step_ok"] and not scA[BASE][i]["step_ok"])
y = sum(1 for i in multi if scA[BASE][i]["step_ok"] and not scA[NEW][i]["step_ok"])
m = x + y; p = min(1.0, 2 * sum(math.comb(m, j) for j in range(min(x, y) + 1)) / 2 ** m) if m else 1.0
fs7 = sum(1 for i in multi if "clears" in o7[i]); fs8 = sum(1 for i in multi if "clears" in o8[i])
cve = sum(1 for i in ida if not scA[NEW][i].get("cve_ok", True)) + sum(1 for i in idb if not scB["ftN"][i].get("cve_ok", True))
G = {1: rate(scA, NEW, multi) >= rate(scA, BASE, multi) + 0.15 and p < 0.05,
     2: rate(scA, NEW, clears) >= rate(scA, BASE, clears) - 0.05,
     3: rate(scA, NEW, ida) >= rate(scA, BASE, ida),
     4: rate(scB, "ftN", first) >= rate(scB, "ftM", first) - 0.05,
     5: rate(scB, "ftN", quiet) >= rate(scB, "ftM", quiet) - 0.05,
     6: cve == 0,
     7: fs8 <= fs7 + 1}
o = ["# Doc 90 gate: ftN + results88 against ftM + results87", "",
     "## Set A: inv-blind v16, stop rule (%d cases)" % len(ida), "", "| system | all | multi | clears |", "|---|---|---|---|"]
for n in A:
    o.append("| %s | %.3f | %.3f | %.3f |" % (n, rate(scA, n, ida), rate(scA, n, multi), rate(scA, n, clears)))
o += ["", "multi: NEW-only right %d, BASE-only right %d, McNemar p = %.4f" % (x, y, p),
      "false stops (multi cases with a typed clears): results87 %d, results88 %d" % (fs7, fs8),
      "clears cases stopped by the tables: results87 %d, results88 %d" % (sum(1 for i in clears if "clears" in o7[i]), sum(1 for i in clears if "clears" in o8[i])), "",
      "## Set B: inv-blind v17, no stop rule (%d cases)" % len(idb), ""]
ks = sorted({kB(i) for i in idb})
o += ["| model | " + " | ".join(ks) + " | next+alert | decoy+invisible |", "|---" * (len(ks) + 3) + "|"]
for n in B:
    o.append("| %s | " % n + " | ".join("%.3f" % rate(scB, n, [i for i in idb if kB(i) == k]) for k in ks) + " | %.3f | %.3f |" % (rate(scB, n, first), rate(scB, n, quiet)))
o += ["", "unreturned CVE ids in ftN answers: %d; annotator agreement A %.3f, B %.3f" % (cve, ag[0], ag[1]),
      "conditions: " + ", ".join("G%d %s" % (k, "pass" if v else "FAIL") for k, v in G.items()), ""]
if min(ag) < 0.75:
    o.append("DECISION: VOID (annotator agreement below 0.75)")
elif all(G.values()):
    o.append("DECISION: PASS (results88 and ftN may replace results87 and ftM, after the Conductor's mirror and device checks)")
else:
    o.append("DECISION: FAIL on %s (ftM and results87 stay)" % ", ".join("G%d" % k for k, v in G.items() if not v))
open(OUT, "w").write("\n".join(o) + "\n"); print("\n".join(o))
