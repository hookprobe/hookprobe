#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 93 gate: does the added exposure clause (CISA-automatable count, exposure93) keep the investigator as good?
A paired A/B. Same model (ftN), same tables (results88), same stop rule (stop91, scoped), same cases. The ONLY difference
is the clause in lookup_exposure's sentence, and stops are identical by construction (outcomes do not change).
  BASE_i = null if stop91.scoped_stop(context_i, results_i, outcomes_i), else ftN(dev88_i)
  NEW_i  = null if the same stop,                                       else ftN(dev93_i)
  G1 all:    NEW >= BASE - 0.025   (at most 3 of 120 net)
  G2 multi:  NEW >= BASE - 0.05
  G3 clears: NEW >= BASE - 0.05
  G4 no CVE id in any NEW answer that its context did not supply
VOID if the annotator agreement < 0.75. PASS = G1-G4.
Reported, not gated: discordant pairs per kind and per exposure class; answers that moved between "no tool" and a tool
(the alarm shift); always-none.
Usage: python3 -I gate93.py <v19 typed> <dev88.jsonl> <dev93.jsonl> <outcomes88> <ftN on dev88> <ftN on dev93>
       <agreement> <tools dir> <out.md>"""
import collections, json, sys
(TA, D8, D9, O8, N8, N9, AG, T, OUT) = sys.argv[1:10]
sys.path.insert(0, T)
import inv_eval, stop91  # noqa: E402
L = lambda p: {c["id"]: c for c in (json.loads(l) for l in open(p, encoding="utf-8") if l.strip())}
run = lambda p: (lambda j: {r["id"]: r["outputs"][0] for r in (j["results"] if isinstance(j, dict) else j)})(json.load(open(p)))
typed, d8, d9 = L(TA), L(D8), L(D9)
o8 = json.load(open(O8))
n8, n9 = run(N8), run(N9)
ag = json.load(open(AG))["agreement"]
ida = sorted(typed)
assert all(set(x) == set(ida) for x in (d8, d9, o8, n8, n9))
NULL = {"tool": None, "args": {}}
st = {i: stop91.scoped_stop(typed[i]["context"], typed[i]["results"], o8[i]) for i in ida}
pick = lambda ans: {i: NULL if st[i] else ans[i] for i in ida}
BASE, NEW = "BASE: ftN + results88, exposure as now", "NEW: ftN + results93, exposure + automatable clause"
A = {BASE: (pick(n8), d8), NEW: (pick(n9), d9), "always none": ({i: NULL for i in ida}, d8)}
sc = {n: {i: inv_eval.score(cs[i], a[i]) for i in ida} for n, (a, cs) in A.items()}
kind = lambda i: typed[i]["gold"]["kind"]
rate = lambda n, sub: sum(sc[n][i]["step_ok"] for i in sub) / max(1, len(sub))
multi = [i for i in ida if kind(i) == "multi"]; clears = [i for i in ida if kind(i) == "clears"]
cve = sum(1 for i in ida if not sc[NEW][i].get("cve_ok", True))
G = {1: rate(NEW, ida) >= rate(BASE, ida) - 0.025,
     2: rate(NEW, multi) >= rate(BASE, multi) - 0.05,
     3: rate(NEW, clears) >= rate(BASE, clears) - 0.05,
     4: cve == 0}
win = lambda a, b, sub: sum(1 for i in sub if sc[a][i]["step_ok"] and not sc[b][i]["step_ok"])
tool = lambda n, i: A[n][0][i].get("tool")
to_tool = sum(1 for i in ida if tool(BASE, i) is None and tool(NEW, i) is not None)
to_none = sum(1 for i in ida if tool(BASE, i) is not None and tool(NEW, i) is None)
excls = lambda i: ",".join(sorted({r["facts"]["class"] for r in typed[i]["results"] if r["tool"] == "lookup_exposure"}))
per = collections.defaultdict(lambda: [0, 0, 0])
for i in ida:
    p = per[excls(i)]; p[0] += 1; p[1] += sc[NEW][i]["step_ok"] and not sc[BASE][i]["step_ok"]
    p[2] += sc[BASE][i]["step_ok"] and not sc[NEW][i]["step_ok"]
o = ["# Doc 93 gate: the automatable clause in lookup_exposure, paired A/B on ftN", "",
     "## Set A: inv-blind v19 (%d cases, every one with an exposure result)" % len(ida), "",
     "| system | all | multi | clears |", "|---|---|---|---|"]
for n in A:
    o.append("| %s | %.3f | %.3f | %.3f |" % (n, rate(n, ida), rate(n, multi), rate(n, clears)))
o += ["", "| discordant | NEW-only right | BASE-only right |", "|---|---|---|",
      "| multi | %d | %d |" % (win(NEW, BASE, multi), win(BASE, NEW, multi)),
      "| clears | %d | %d |" % (win(NEW, BASE, clears), win(BASE, NEW, clears)), "",
      "alarm shift: no tool -> a tool %d; a tool -> no tool %d; device stops (same in both) %d" % (to_tool, to_none, sum(st.values())), "",
      "| exposure class(es) | cases | NEW-only right | BASE-only right |", "|---|---|---|---|"]
for k in sorted(per, key=lambda k: -per[k][0]):
    o.append("| %s | %d | %d | %d |" % (k, *per[k]))
o += ["", "unreturned CVE ids in NEW answers: %d; annotator agreement %.3f" % (cve, ag),
      "conditions: " + ", ".join("G%d %s" % (k, "pass" if v else "FAIL") for k, v in G.items()), ""]
if ag < 0.75:
    o.append("DECISION: VOID (annotator agreement below 0.75)")
elif all(G.values()):
    o.append("DECISION: PASS (the Conductor may mirror the automatable clause: entry-paths-v2.json and exposure93's sentence)")
else:
    o.append("DECISION: FAIL on %s (exposure's sentence stays as it is)" % ", ".join("G%d" % k for k, v in G.items() if not v))
open(OUT, "w").write("\n".join(o) + "\n"); print("\n".join(o))
