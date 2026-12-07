#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 87 gate: device-written RESULT sentences (results87: doc 86's tables, flows precedence fixed) against the author's own, under the operator's stop rule
(doc 53 R13 / doc 56 rule 1: any RESULT typed `clears` -> no tool call; otherwise the model's answer). One look.
  REF_i = null if any labeller outcome (inv-outcome-brief-v1 on the AUTH sentences) is clears, else ftM(AUTH_i)
  SYS_i = null if any device outcome (results87, isp -> none) is clears, else ftM(DEV_i)
Scored by inv_eval.score (step_ok, cve_ok).
  C1 overall: SYS step_ok >= REF step_ok - 0.05
  C2 multi:   SYS step_ok >= REF step_ok - 0.08
  C3 false stops: multi cases with a device `clears` outcome <= 1
  C4 clears:  SYS step_ok on clears cases >= 0.85
  C5 no unreturned CVE id in any SYS answer
VOID if the annotator's agreement < 0.75. PASS = C1-C5 for SYS (isp -> none, the gated rule).
Reported, not gated: the same C1-C5 for SYS-isp (device outcomes in which isp clears), which applies only if the
operator later rules that the owner's internet provider's network is a clearing explanation.
Usage: python3 -I gate87.py <typed cases> <auth.jsonl> <dev.jsonl> <AUTH run> <DEV run> <labeller outcomes.json>
       <dev-outcomes.json> <dev-outcomes-isp.json> <agreement.json> <tools dir> <out.md>"""
import json, math, os, sys
TY, AU, DV, RA, RD, LO, DO, DI, AG, T, OUT = sys.argv[1:12]
sys.path.insert(0, T)
import inv_eval  # noqa: E402
L = lambda p: {c["id"]: c for c in (json.loads(l) for l in open(p, encoding="utf-8") if l.strip())}
typed, auth, dev = L(TY), L(AU), L(DV)
run = lambda p: (lambda j: {r["id"]: r["outputs"][0] for r in (j["results"] if isinstance(j, dict) else j)})(json.load(open(p)))
ra, rd = run(RA), run(RD)
lo, do, di = json.load(open(LO)), json.load(open(DO)), json.load(open(DI))
agree = json.load(open(AG))["agreement"]
assert set(ra) == set(rd) == set(typed) == set(lo) == set(do) == set(di)
NULL = {"tool": None, "args": {}}
kind = lambda i: typed[i]["gold"]["kind"]
ids = sorted(typed)
ref = {i: NULL if "clears" in lo[i] else ra[i] for i in ids}
sysd = {i: NULL if "clears" in do[i] else rd[i] for i in ids}
sysi = {i: NULL if "clears" in di[i] else rd[i] for i in ids}
S = lambda ans, cs, i: inv_eval.score(cs[i], ans[i])
arms = {"REF (author sentences, labeller outcomes)": (ref, auth), "SYS (device sentences, device outcomes)": (sysd, dev),
        "SYS-isp (reported only: isp clears)": (sysi, dev),
        "ftM on AUTH, no stop rule": (ra, auth), "ftM on DEV, no stop rule": (rd, dev),
        "always none": ({i: NULL for i in ids}, dev)}
sc = {n: {i: S(a, cs, i) for i in ids} for n, (a, cs) in arms.items()}
rate = lambda n, sub: sum(sc[n][i]["step_ok"] for i in sub) / max(1, len(sub))
multi = [i for i in ids if kind(i) == "multi"]; clears = [i for i in ids if kind(i) == "clears"]
R, Y = "REF (author sentences, labeller outcomes)", "SYS (device sentences, device outcomes)"
x = sum(1 for i in ids if sc[Y][i]["step_ok"] and not sc[R][i]["step_ok"]); y = sum(1 for i in ids if sc[R][i]["step_ok"] and not sc[Y][i]["step_ok"])
m = x + y; p = min(1.0, 2 * sum(math.comb(m, j) for j in range(min(x, y) + 1)) / 2 ** m) if m else 1.0
false_stops = sum(1 for i in multi if "clears" in do[i])
cve_bad = sum(1 for i in ids if not sc[Y][i].get("cve_ok", True))
agreeo = [(a, b) for i in ids for a, b in zip(lo[i], do[i])]
def conds(Yn, dd):
    fs = sum(1 for i in multi if "clears" in dd[i])
    return {1: rate(Yn, ids) >= rate(R, ids) - 0.05, 2: rate(Yn, multi) >= rate(R, multi) - 0.08, 3: fs <= 1,
            4: rate(Yn, clears) >= 0.85, 5: sum(1 for i in ids if not sc[Yn][i].get("cve_ok", True)) == 0}
C = conds(Y, do)
CI = conds("SYS-isp (reported only: isp clears)", di)
o = ["# Doc 87 gate: device RESULT sentences (flows fixed) on inv-blind v11 (%d cases: multi %d, clears %d)" % (len(ids), len(multi), len(clears)), "",
     "| arm | step_ok all | multi | clears |", "|---|---|---|---|"]
for n in arms:
    o.append("| %s | %.3f | %.3f | %.3f |" % (n, rate(n, ids), rate(n, multi), rate(n, clears)))
o += ["", "SYS vs REF: SYS-only right %d, REF-only right %d, McNemar p = %.4f" % (x, y, p),
      "device clears on multi cases (false stops) %d; labeller clears on multi cases %d" % (false_stops, sum(1 for i in multi if "clears" in lo[i])),
      "outcome agreement device vs labeller, per RESULT line: %d/%d" % (sum(a == b for a, b in agreeo), len(agreeo)),
      "  device clears / labeller clears / both: %d / %d / %d" % (sum(b == "clears" for a, b in agreeo), sum(a == "clears" for a, b in agreeo),
                                                                   sum(a == b == "clears" for a, b in agreeo)),
      "unreturned CVE ids in SYS answers: %d; annotator agreement %.3f" % (cve_bad, agree),
      "SYS-isp: false stops %d; conditions (reported only): %s" % (sum(1 for i in multi if "clears" in di[i]),
          ", ".join("C%d %s" % (k, "pass" if v else "FAIL") for k, v in CI.items())),
      "conditions: " + ", ".join("C%d %s" % (k, "pass" if v else "FAIL") for k, v in C.items()), ""]
if agree < 0.75:
    o.append("DECISION: VOID (annotator agreement below 0.75)")
elif all(C.values()):
    o.append("DECISION: PASS (the Conductor may enable results87's sentences and outcomes on the device, isp -> none)")
else:
    o.append("DECISION: FAIL on %s (no device sentence is enabled; the tables are revised only with a fresh set)" % ", ".join("C%d" % k for k, v in C.items() if not v))
open(OUT, "w").write("\n".join(o) + "\n"); print("\n".join(o))
