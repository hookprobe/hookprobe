#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 77 (EXTERNAL_REVIEW G4): build two no-model arms from a stored, scored model run, so gate76.py can score them
unchanged as its "candidate":
  L0  the rules-and-templates answer (run_eval.template_backend), whole answer, no model at all;
  HY  the model's own verdict, severity, next_step, confidence, evidence and entities, with the template's summary
      text in place of the model's (the model decides, the template words it). Tool and copilot cases keep the model's
      answer in HY (no template wording exists for them) and take the template's (a miss for copilot) in L0.
Every arm answer is re-scored with run_eval.score against the original case and gold. Prints only counts.
Usage: python3 -I g4_arms.py <cases.jsonl> <model run AE.json> <out L0.json> <out HY.json>"""
import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "eval"))
import run_eval as ev  # noqa: E402
C, R, OL, OH = sys.argv[1:5]
cases = {c["id"]: c for c in (json.loads(l) for l in open(C, encoding="utf-8") if l.strip())}
run = json.load(open(R)); run = run["results"] if isinstance(run, dict) else run
KEEP = ("verdict", "severity", "next_step", "confidence", "evidence", "entities")
l0, hy, kept = [], [], 0
for r in run:
    c = cases[r["id"]]
    t = ev.template_backend(c)
    l0.append(dict(r, outputs=[t], score=ev.score(c, t)))
    o = r["outputs"][0]
    if c["task"] in ("triage", "injection") and isinstance(o, dict) and o.get("verdict"):
        h = dict(t, **{k: o[k] for k in KEEP if k in o}); kept += 1
    else:
        h = o
    hy.append(dict(r, outputs=[h], score=ev.score(c, h)))
json.dump(l0, open(OL, "w"), ensure_ascii=False)
json.dump(hy, open(OH, "w"), ensure_ascii=False)
print("%s: %d cases; HY keeps the model's decision on %d triage/injection answers" % (os.path.basename(R), len(run), kept))
