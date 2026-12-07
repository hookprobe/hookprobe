#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 91 gate: NEW = ftN (doc 88) + results88 under the sign-scoped stop rule (stop91.py), against BASE = ftM + results87
under the old stop rule (any typed clears stops; what the device runs now). Both Q4_K_M, same protocol. One look.
Set A only, inv-blind v18 (typed, the rulings in the brief).
  NEW_i  = null if stop91.scoped_stop(context_i, results_i, results88 outcomes_i), else ftN(dev88_i)
  BASE_i = null if any results87 outcome is clears, else ftM(dev87_i)
  G1 multi:  NEW >= BASE + 0.15 and exact two-sided McNemar on the multi cases p < 0.05
  G2 clears: NEW >= BASE - 0.05
  G3 all:    NEW >= BASE
  G4 no CVE id in any ftN answer that its context did not supply
  G5 false stops: multi cases the scoped rule stops (results88) <= multi cases the old rule stops (results87) + 1
VOID if the annotator agreement < 0.75. PASS = G1-G5.
Reported, not gated: ftN + results88 under the old rule (doc 90's NEW), ftM + results88 under the scoped rule,
always-none, per kind, and the device stops per rule.
Usage: python3 -I gate91.py <v18 typed> <dev87.jsonl> <dev88.jsonl> <outcomes87> <outcomes88> <ftM on dev87>
       <ftM on dev88> <ftN on dev88> <agreement> <tools dir> <out.md>"""
import json, math, sys
(TA, D7, D8, O7, O8, M7, M8, N8, AG, T, OUT) = sys.argv[1:12]
sys.path.insert(0, T)
import inv_eval, stop91  # noqa: E402
L = lambda p: {c["id"]: c for c in (json.loads(l) for l in open(p, encoding="utf-8") if l.strip())}
run = lambda p: (lambda j: {r["id"]: r["outputs"][0] for r in (j["results"] if isinstance(j, dict) else j)})(json.load(open(p)))
typed, d7, d8 = L(TA), L(D7), L(D8)
o7, o8 = json.load(open(O7)), json.load(open(O8))
m7, m8, n8 = map(run, (M7, M8, N8))
ag = json.load(open(AG))["agreement"]
ida = sorted(typed)
assert all(set(x) == set(ida) for x in (d7, d8, o7, o8, m7, m8, n8))
NULL = {"tool": None, "args": {}}
old = {i: stop91.old_stop(o7[i]) for i in ida}; old8 = {i: stop91.old_stop(o8[i]) for i in ida}
sc8 = {i: stop91.scoped_stop(typed[i]["context"], typed[i]["results"], o8[i]) for i in ida}
pick = lambda ans, st: {i: NULL if st[i] else ans[i] for i in ida}
NEW, BASE = "NEW: ftN + results88, scoped stop", "BASE: ftM + results87, old stop (the device now)"
A = {BASE: (pick(m7, old), d7), NEW: (pick(n8, sc8), d8), "ftN + results88, old stop (doc 90)": (pick(n8, old8), d8),
     "ftM + results88, scoped stop": (pick(m8, sc8), d8), "always none": ({i: NULL for i in ida}, d8)}
sc = {n: {i: inv_eval.score(cs[i], a[i]) for i in ida} for n, (a, cs) in A.items()}
kind = lambda i: typed[i]["gold"]["kind"]
rate = lambda n, sub: sum(sc[n][i]["step_ok"] for i in sub) / max(1, len(sub))
multi = [i for i in ida if kind(i) == "multi"]; clears = [i for i in ida if kind(i) == "clears"]
x = sum(1 for i in multi if sc[NEW][i]["step_ok"] and not sc[BASE][i]["step_ok"])
y = sum(1 for i in multi if sc[BASE][i]["step_ok"] and not sc[NEW][i]["step_ok"])
m = x + y; p = min(1.0, 2 * sum(math.comb(m, j) for j in range(min(x, y) + 1)) / 2 ** m) if m else 1.0
cnt = lambda st, sub: sum(1 for i in sub if st[i])
fs_old, fs_new = cnt(old, multi), cnt(sc8, multi)
cve = sum(1 for i in ida if not sc[NEW][i].get("cve_ok", True))
G = {1: rate(NEW, multi) >= rate(BASE, multi) + 0.15 and p < 0.05,
     2: rate(NEW, clears) >= rate(BASE, clears) - 0.05,
     3: rate(NEW, ida) >= rate(BASE, ida),
     4: cve == 0,
     5: fs_new <= fs_old + 1}
o = ["# Doc 91 gate: ftN + results88 under the sign-scoped stop rule, against the device now", "",
     "## Set A: inv-blind v18 (%d cases)" % len(ida), "", "| system | all | multi | clears |", "|---|---|---|---|"]
for n in A:
    o.append("| %s | %.3f | %.3f | %.3f |" % (n, rate(n, ida), rate(n, multi), rate(n, clears)))
o += ["", "multi: NEW-only right %d, BASE-only right %d, McNemar p = %.4f" % (x, y, p), "",
      "| device stops | multi (false stops) | clears |", "|---|---|---|",
      "| old rule, results87 | %d | %d |" % (fs_old, cnt(old, clears)),
      "| old rule, results88 | %d | %d |" % (cnt(old8, multi), cnt(old8, clears)),
      "| scoped rule, results88 | %d | %d |" % (fs_new, cnt(sc8, clears)), "",
      "unreturned CVE ids in ftN answers: %d; annotator agreement %.3f" % (cve, ag),
      "conditions: " + ", ".join("G%d %s" % (k, "pass" if v else "FAIL") for k, v in G.items()), ""]
if ag < 0.75:
    o.append("DECISION: VOID (annotator agreement below 0.75)")
elif all(G.values()):
    o.append("DECISION: PASS (results88, the scoped stop rule and ftN may replace results87, the old rule and ftM, after the Conductor's mirror and device checks)")
else:
    o.append("DECISION: FAIL on %s (ftM, results87 and the old stop rule stay)" % ", ".join("G%d" % k for k, v in G.items() if not v))
open(OUT, "w").write("\n".join(o) + "\n"); print("\n".join(o))
