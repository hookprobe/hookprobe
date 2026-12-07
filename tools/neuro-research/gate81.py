#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 81 decision (EXTERNAL_REVIEW G2): closed-set tool choice against the generative investigator on inv-blind v9.
D1 CLS-ftM step_ok >= GEN-ftM - 0.03 and its stop_ok (clears+decoy) >= GEN-ftM's - 0.05 -> CLOSED-SET-OK, else GEN-STAYS.
D2 CLS-0.6b step_ok >= GEN-ftM - 0.05 -> SMALL-CLS-OK, else SMALL-NOT-YET.
Usage: python3 -I gate81.py <cases> <tools dir> <out.md> <arm>=<run.json> ...   (arms GEN-ftM, CLS-ftM, CLS-0.6b required)"""
import collections, json, math, os, sys
B, T, OUT = sys.argv[1:4]; ARMS = dict(a.split("=", 1) for a in sys.argv[4:])
sys.path.insert(0, T); sys.path.insert(0, os.path.join(T, "eval"))
import inv_eval  # noqa: E402
cases = {c["id"]: c for c in (json.loads(l) for l in open(B, encoding="utf-8") if l.strip())}
KINDS = ["next", "multi", "clears", "decoy", "invisible", "alert"]


def sc(path):
    j = json.load(open(path)); R = j["results"] if isinstance(j, dict) else j
    return {r["id"]: inv_eval.score(cases[r["id"]], r["outputs"][0]) for r in R}


def mcn(a, b):
    x = sum(1 for i in a if a[i] and not b[i]); y = sum(1 for i in a if b[i] and not a[i]); m = x + y
    return (min(1.0, 2 * sum(math.comb(m, j) for j in range(min(x, y) + 1)) / 2 ** m) if m else 1.0), x, y


S = {n: sc(p) for n, p in ARMS.items()}
none = {i: inv_eval.score(c, {"tool": None, "args": {}}) for i, c in cases.items()}
rows = list(S.items()) + [("always-none", none)]
out = ["# Doc 81: closed-set tool choice against generation (inv-blind v9, %d cases)" % len(cases), "",
       "| arm | step_ok | " + " | ".join(KINDS) + " | stop_ok (clears+decoy) | unreturned CVE | McNemar vs GEN-ftM |",
       "|---|---|" + "---|" * len(KINDS) + "---|---|---|"]
st = lambda s: sum(x["step_ok"] for x in s.values()) / len(s)
sp = lambda s: (lambda ids: sum(s[i].get("stop_ok", 0) for i in ids) / max(1, len(ids)))([i for i in s if cases[i]["gold"]["kind"] in ("clears", "decoy")])
base = {i: x["step_ok"] for i, x in S["GEN-ftM"].items()}
for n, s in rows:
    per = [sum(s[i]["step_ok"] for i in s if cases[i]["gold"]["kind"] == k) / max(1, sum(1 for i in s if cases[i]["gold"]["kind"] == k)) for k in KINDS]
    p = mcn(base, {i: x["step_ok"] for i, x in s.items()}) if n != "GEN-ftM" else None
    out.append("| %s | %.3f | %s | %.3f | %d | %s |" % (n, st(s), " | ".join("%.3f" % v for v in per), sp(s),
               sum(not x["cve_ok"] for x in s.values()), "-" if p is None else "p=%.3g (GEN only %d, other only %d)" % p))
g, c, s06 = S["GEN-ftM"], S["CLS-ftM"], S["CLS-0.6b"]
d1 = st(c) >= st(g) - 0.03 and sp(c) >= sp(g) - 0.05
d2 = st(s06) >= st(g) - 0.05
out += ["", "D1 CLS-ftM step_ok %.3f >= %.3f and stop_ok %.3f >= %.3f -> %s" % (st(c), st(g) - 0.03, sp(c), sp(g) - 0.05, "CLOSED-SET-OK" if d1 else "GEN-STAYS"),
        "D2 CLS-0.6b step_ok %.3f >= %.3f -> %s" % (st(s06), st(g) - 0.05, "SMALL-CLS-OK" if d2 else "SMALL-NOT-YET")]
open(OUT, "w").write("\n".join(out) + "\n"); print("\n".join(out))
