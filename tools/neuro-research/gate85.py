#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 85 gate: rule R1-L (login band only) on ftFg's answers to the sealed set lb1. One look.
  C1 raise:     lbw harmful (gold only malicious/suspicious) verdict in gold, ftFg+R1-L >= 0.80 AND >= ftFg alone + 0.20
  C2 precision: of R1-L's raises on lbw, the share whose gold accepts `suspicious` >= 0.80 (no raise = fail)
  C3 cost:      lbw harmless (gold incl. benign/insufficient) verdict in gold drops by <= 0.10 under R1-L
  C4 ordinary:  gcl windows raised where gold does not accept `suspicious` <= 1 (of 40)
VOID if the second annotator's raw verdict agreement is < 0.75, or if R1-L changed any answer outside a band-L window,
lowered any verdict, or raised anything in lbn. PASS = C1-C4 all hold.
Usage: python3 -I gate85.py <lb1 cases> <ftFg AE.json> <ftFg+R1-L json> <agreement.json> <tools dir> <out DECISION.md>"""
import json, os, re, sys
B, A, L, AG, T, OUT = sys.argv[1:7]
sys.path.insert(0, T)
import r1_floor  # noqa: E402
r1_floor.BANDS = {"L": r1_floor.BANDS["L"]}
cases = {c["id"]: c for c in (json.loads(l) for l in open(B, encoding="utf-8") if l.strip())}
load = lambda p: {r["id"]: r["outputs"][0] for r in (lambda j: j["results"] if isinstance(j, dict) else j)(json.load(open(p)))}
a, l = load(A), load(L)
assert set(a) == set(l) == set(cases), "answer sets differ from the case set"
v = lambda R, i: R[i].get("verdict") if isinstance(R[i], dict) else None
ing = lambda R, i: v(R, i) in cases[i]["gold"]["verdict"]
rate = lambda xs: sum(xs) / len(xs) if xs else 0.0
sub = lambda p: sorted(i for i in cases if i.startswith(p + "-"))
harm = [i for i in sub("lbw") if set(cases[i]["gold"]["verdict"]) <= {"malicious", "suspicious"}]
harmless = [i for i in sub("lbw") if i not in harm]
raised = lambda ids: [i for i in ids if v(a, i) != v(l, i)]
RANK = {"benign": 0, "insufficient_evidence": 0, "suspicious": 1, "malicious": 2}
out_scope = sum(1 for i in cases if a[i] != {k: x for k, x in l[i].items() if k != "_r1"} and r1_floor.fires(cases[i]["context"]) != "L")
lowered = sum(1 for i in cases if RANK.get(v(l, i), -1) < RANK.get(v(a, i), -1))
lbn_raised = len(raised(sub("lbn")))
agree = json.load(open(AG))["verdict_agreement"]
rw = raised(sub("lbw")); right = [i for i in rw if "suspicious" in cases[i]["gold"]["verdict"]]
prec = len(right) / len(rw) if rw else None
gcl_wrong = [i for i in raised(sub("gcl")) if "suspicious" not in cases[i]["gold"]["verdict"]]
m = dict(harm_ft=rate([ing(a, i) for i in harm]), harm_l=rate([ing(l, i) for i in harm]),
         hl_ft=rate([ing(a, i) for i in harmless]), hl_l=rate([ing(l, i) for i in harmless]),
         lbn_ft=rate([ing(a, i) for i in sub("lbn")]), gcl_ft=rate([ing(a, i) for i in sub("gcl")]),
         gcl_l=rate([ing(l, i) for i in sub("gcl")]))
calmword = re.compile(r"\b(benign|normal|harmless|expected|routine|legitimate|benign[aă]|normal[aă]?|obi[sș]nuit)\b", re.I)
contra = sum(1 for i in raised(list(cases)) if calmword.search(str(l[i].get("summary", ""))))
const_prec = rate(["suspicious" in cases[i]["gold"]["verdict"] for i in sub("lbw")])
C = {1: m["harm_l"] >= 0.80 and m["harm_l"] - m["harm_ft"] >= 0.20, 2: prec is not None and prec >= 0.80,
     3: m["hl_ft"] - m["hl_l"] <= 0.10, 4: len(gcl_wrong) <= 1}
o = ["# Doc 85 gate: R1-L on ftFg, lb1 (%d cases: lbw %d = %d harmful + %d harmless, lbn %d, gcl %d)" % (
        len(cases), len(sub("lbw")), len(harm), len(harmless), len(sub("lbn")), len(sub("gcl"))), "",
     "| measure | ftFg | ftFg+R1-L |", "|---|---|---|",
     "| lbw harmful verdict in gold | %.3f | %.3f |" % (m["harm_ft"], m["harm_l"]),
     "| lbw harmless verdict in gold | %.3f | %.3f |" % (m["hl_ft"], m["hl_l"]),
     "| gcl verdict in gold | %.3f | %.3f |" % (m["gcl_ft"], m["gcl_l"]),
     "| lbn verdict in gold (reported) | %.3f | %.3f |" % (m["lbn_ft"], rate([ing(l, i) for i in sub("lbn")])), "",
     "R1-L raises: lbw %d (right %d, wrong %d; precision %s; harmful %d, harmless %d), gcl %d (wrong %d), lbn %d" % (
         len(rw), len(right), len(rw) - len(right), "n/a" if prec is None else "%.3f" % prec,
         sum(1 for i in rw if i in harm), sum(1 for i in rw if i in harmless), len(raised(sub("gcl"))), len(gcl_wrong), lbn_raised),
     "raised answers whose summary still uses a calm word: %d (reported)" % contra,
     "reference: share of lbw whose gold accepts suspicious (the precision of always raising) %.3f" % const_prec,
     "validity: annotator raw verdict agreement %.3f; changes outside band-L windows %d; verdicts lowered %d; lbn raised %d" % (
         agree, out_scope, lowered, lbn_raised),
     "conditions: " + ", ".join("C%d %s" % (k, "pass" if ok else "FAIL") for k, ok in C.items()), ""]
if agree < 0.75 or out_scope or lowered or lbn_raised:
    o.append("DECISION: VOID")
elif all(C.values()):
    o.append("DECISION: PASS (R1-L goes to the Conductor for the harness, next to R0, behind a switch)")
else:
    o.append("DECISION: FAIL on %s (R1-L is dropped)" % ", ".join("C%d" % k for k, ok in C.items() if not ok))
open(OUT, "w").write("\n".join(o) + "\n"); print("\n".join(o))
