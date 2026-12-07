#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 85: rule R1-L, doc 82's escalation floor with band L ONLY (the Conductor's narrowing, operator go 2026-12-07).
Identical to r1_floor.py except that the bands F, O, V and D are removed. Fires only when (a) the window has at least
one `det=`, (b) the model's verdict is benign or insufficient_evidence, and (c) a card with no named detection (none,
or only the generic L1 alert) has a num75 line `login port <p>; flows 1000+` (pair or host fan-out; login ports
21/22/23/2323/3389/5900). Then verdict := suspicious, and next_step := investigate if it was observe. Never lowers.
Usage: python3 -I r1l_floor.py <cases> <run AE.json> <out.json>     (prints counts only)"""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "eval"))
import r1_floor  # noqa: E402
import run_eval as ev  # noqa: E402
r1_floor.BANDS = {"L": r1_floor.BANDS["L"]}

if __name__ == "__main__":
    C, R, OUT = sys.argv[1:4]
    cases = {c["id"]: c for c in (json.loads(l) for l in open(C, encoding="utf-8") if l.strip())}
    run = json.load(open(R)); run = run["results"] if isinstance(run, dict) else run
    out, n = [], 0
    for r in run:
        c = cases[r["id"]]
        o, b = r1_floor.apply(c, r["outputs"][0])
        n += bool(b)
        out.append(dict(r, outputs=[o] + r["outputs"][1:], score=ev.score(c, o)))
    json.dump(out, open(OUT, "w"), ensure_ascii=False)
    print("%s: R1-L raised %d of %d answers" % (os.path.basename(R), n, len(run)))
