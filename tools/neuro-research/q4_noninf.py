#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 59, gate G2: a 4-bit form against the SAME model at Q8, re-run in the same session (non-inferiority).
  explainer (ftFg, blind v6, guard A + E):  mention(4-bit) >= mention(Q8) - 0.03, overall AND on English cases only;
  investigation (ftM, inv-blind v3, guard A): step_ok(4-bit) >= step_ok(Q8) - margin per subset:
      alert (25) and decoy (25): 0.08 (two cases); invisible (15): 0.134 (two cases); next+multi (80): 0.05.
Also printed (not gated): exact McNemar Q8 vs 4-bit on the paired cases, and the per-case answer agreement.
Usage: q4_noninf.py explain <blind v6 cases> <Q8 run.json> <4-bit run.json>
       q4_noninf.py inv <inv-blind v3 cases> <Q8 run.json> <4-bit run.json>
"""
import json, math, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE); sys.path.insert(0, os.path.join(HERE, "eval"))
MENTION_MARGIN = 0.03
INV_MARGINS = {"alert": 0.08, "decoy": 0.08, "invisible": 0.134, "next+multi": 0.05}


def mcnemar(a, c):
    n, k = a + c, min(a, c)
    return 1.0 if n == 0 else min(1.0, 2 * sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n)


def load_cases(p):
    return {c["id"]: c for c in (json.loads(l) for l in open(p, encoding="utf-8") if l.strip())}


def results(p):
    j = json.load(open(p))
    return j["results"] if isinstance(j, dict) else j


def explain(C, q8p, q4p):
    import t1_compare as tc
    cases = load_cases(C)
    a, b = tc.hybrid(cases, q8p), tc.hybrid(cases, q4p)
    ids = sorted(set(a) & set(b))
    ok = True
    for name, sub in (("all", ids), ("English", [i for i in ids if cases[i]["lang"] == "en"])):
        ma, mb = sum(a[i][0] for i in sub) / len(sub), sum(b[i][0] for i in sub) / len(sub)
        x = sum(1 for i in sub if a[i][0] and not b[i][0]); y = sum(1 for i in sub if b[i][0] and not a[i][0])
        good = mb >= ma - MENTION_MARGIN
        ok &= good
        print("%s  mention %s (%d): 4-bit %.3f vs Q8 %.3f (margin %.2f); Q8-only %d, 4-bit-only %d, McNemar p=%.4f" % (
            "PASS" if good else "FAIL", name, len(sub), mb, ma, MENTION_MARGIN, x, y, mcnemar(x, y)))
    ra, rb = {r["id"]: r for r in results(q8p)}, {r["id"]: r for r in results(q4p)}
    strip = lambda o: json.dumps({k: v for k, v in o.items() if not k.startswith("_")}, sort_keys=True)
    same = sum(1 for i in ids if strip(ra[i]["outputs"][0]) == strip(rb[i]["outputs"][0]))
    print("reported: identical answers %d / %d" % (same, len(ids)))
    return ok


def inv(C, q8p, q4p):
    from inv_eval import score
    cases = load_cases(C)
    R = {}
    for n, p in (("q8", q8p), ("q4", q4p)):
        R[n] = {r["id"]: (score(cases[r["id"]], r["outputs"][0]), r["outputs"][0]) for r in results(p)}
    ids = sorted(set(R["q8"]) & set(R["q4"]))
    kind = lambda i: cases[i]["gold"]["kind"]
    subs = {"alert": ["alert"], "decoy": ["decoy"], "invisible": ["invisible"], "next+multi": ["next", "multi"]}
    ok = True
    for name, ks in subs.items():
        sub = [i for i in ids if kind(i) in ks]
        if not sub:
            print("FAIL  %s: no cases" % name); ok = False; continue
        a = [R["q8"][i][0]["step_ok"] for i in sub]; b = [R["q4"][i][0]["step_ok"] for i in sub]
        ra, rb = sum(a) / len(sub), sum(b) / len(sub)
        x = sum(1 for p, q in zip(a, b) if p and not q); y = sum(1 for p, q in zip(a, b) if q and not p)
        good = rb >= ra - INV_MARGINS[name] - 1e-9
        ok &= good
        print("%s  %s (%d): 4-bit %.3f vs Q8 %.3f (margin %.3f); Q8-only %d, 4-bit-only %d, McNemar p=%.4f" % (
            "PASS" if good else "FAIL", name, len(sub), rb, ra, INV_MARGINS[name], x, y, mcnemar(x, y)))
    en = [i for i in ids if kind(i) in ("next", "multi") and cases[i]["lang"] == "en"]
    print("reported: English next+multi (%d): 4-bit %.3f vs Q8 %.3f" % (
        len(en), sum(R["q4"][i][0]["step_ok"] for i in en) / max(1, len(en)), sum(R["q8"][i][0]["step_ok"] for i in en) / max(1, len(en))))
    first = sum(1 for i in ids if (R["q8"][i][1].get("tool"), str((R["q8"][i][1].get("args") or {}).get("entity")))
                == (R["q4"][i][1].get("tool"), str((R["q4"][i][1].get("args") or {}).get("entity"))))
    print("reported: same first check (tool and entity) %d / %d" % (first, len(ids)))
    return ok


if __name__ == "__main__":
    mode, C, q8p, q4p = sys.argv[1:5]
    ok = (explain if mode == "explain" else inv)(C, q8p, q4p)
    print("G2:", "PASSED" if ok else "NOT PASSED")
