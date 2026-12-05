#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 69: what in the evidence card goes with a `malicious` verdict on real-home false alerts?

  features <doc68 out dir> <AE json>          step 1: card features per group (M malicious, S suspicious,
                                              C insufficient_evidence), Fisher / Mann-Whitney M vs C, Bonferroni /15.
                                              Prints the standing-out feature (if any) and writes edit lists.
  edit <doc68 out dir> <AE json> <feature> <out dir>
                                              step 2: writes edited-M and edited-C case files for that feature.
  reread <AE json> <cases jsonl>              verdict counts of a step-2 run.
Aggregates only on stdout. Card text never leaves ~/.cache. Nothing is tuned.
"""
import collections, json, math, os, re, sys

SENS = {22, 23, 445, 3389, 5900, 1900, 2323, 7547}
FLAGS = {"f4": r"fanout_(hosts|ports)=", "f5": r"periodic[=~]", "f6": r"out=[\d.]+GB", "f7": r"rst=\d+%",
         "f8": r"\bnovel\b", "f10": r"(nxdomain=|distinct=|qname=)", "f11": r"!instr-like"}
NAMES = {"f1": "card lines", "f2": "truncated", "f3": "tokens", "f4": "fan-out", "f5": "periodic", "f6": "large upload",
         "f7": "resets", "f8": "novel", "f9": "novel share", "f10": "DNS flag", "f11": "instruction-like",
         "f12": "L1 line alone", "f13": "L1 on a flow", "f14": "sensitive port", "f15": "many ports"}
NUMERIC = ("f1", "f3", "f9")
EDIT = {"f4": r" fanout_(hosts|ports)=\d+", "f5": r" periodic[=~]\S+( cv=\S+| jit=\S+)?", "f6": r" out=[\d.]+GB",
        "f7": r" rst=\d+%", "f8": r" novel\b", "f10": r" (nxdomain=\S+|distinct=\d+ label_entropy=\S+|qname=\S+)",
        "f11": r" !instr-like"}


def feats(ctx, tokens):
    lines = ctx.split("\n")
    F = [l for l in lines if re.match(r"^F\d+ ", l)]
    rest = [l for l in lines if l.startswith("REST ")]
    f = {"f1": len(F), "f2": bool(rest and not re.match(r"REST 0 more", rest[-1])), "f3": tokens}
    for k, rx in FLAGS.items():
        f[k] = any(re.search(rx, l) for l in F)
    nov = sum(1 for l in F if re.search(r"\bnovel\b", l))
    f["f9"] = nov / len(F) if F else 0.0
    l1 = [l for l in F if "det=behaviour_change" in l]
    f["f12"] = any(" n=" not in l for l in l1)
    f["f13"] = any(" n=" in l for l in l1)
    ports = set()
    for l in F:
        m = re.search(r":([\d,]+) ", l + " ")
        if m:
            ports |= {int(p) for p in m.group(1).split(",") if p}
    f["f14"] = bool(ports & SENS)
    f["f15"] = any(int(m) > 3 for l in F for m in re.findall(r"(\d+) ports", l))
    l1ids = {re.match(r"^(F\d+) ", l).group(1) for l in l1}
    return f, l1ids


def fisher(a, b, c, d):
    """two-sided Fisher exact for [[a,b],[c,d]]"""
    n = a + b + c + d; r1 = a + b; c1 = a + c
    lf = lambda k: math.lgamma(k + 1)
    p = lambda x: math.exp(lf(r1) + lf(n - r1) + lf(c1) + lf(n - c1) - lf(n) - lf(x) - lf(r1 - x) - lf(c1 - x) - lf(n - r1 - c1 + x))
    p0 = p(a)
    return min(1.0, sum(p(x) for x in range(max(0, r1 + c1 - n), min(r1, c1) + 1) if p(x) <= p0 * (1 + 1e-9)))


def mwu(x, y):
    """two-sided Mann-Whitney U, normal approximation with tie correction"""
    allv = sorted([(v, 0) for v in x] + [(v, 1) for v in y])
    ranks = [0.0] * len(allv); i = 0; ties = 0.0
    while i < len(allv):
        j = i
        while j + 1 < len(allv) and allv[j + 1][0] == allv[i][0]:
            j += 1
        for k in range(i, j + 1):
            ranks[k] = (i + j) / 2 + 1
        t = j - i + 1; ties += t ** 3 - t; i = j + 1
    n1, n2 = len(x), len(y); N = n1 + n2
    r1 = sum(r for r, (v, g) in zip(ranks, allv) if g == 0)
    u = r1 - n1 * (n1 + 1) / 2
    sd = math.sqrt(n1 * n2 / 12 * ((N + 1) - ties / (N * (N - 1))))
    z = (u - n1 * n2 / 2) / sd if sd else 0.0
    return math.erfc(abs(z) / math.sqrt(2)), u / (n1 * n2)


def load(out, ae):
    cases = {json.loads(l)["id"]: json.loads(l) for l in open(os.path.join(out, "cases.jsonl"))}
    meta = json.load(open(os.path.join(out, "case_meta.json")))
    grp = {"malicious": "M", "suspicious": "S", "insufficient_evidence": "C"}
    rows = []
    for r in json.load(open(ae)):
        o = (r.get("outputs") or [{}])[0] or {}
        g = grp.get(o.get("verdict"))
        if not g:
            continue
        f, l1ids = feats(cases[r["id"]]["context"], meta[r["id"]]["tokens"])
        ev = o.get("evidence") or []
        ev = " ".join(e if isinstance(e, str) else json.dumps(e) for e in ev)
        cited = set(re.findall(r"\bF\d+\b", ev))
        rows.append({"id": r["id"], "g": g, "f": f, "a1": bool(cited & l1ids), "sev": o.get("severity"),
                     "conf": o.get("confidence"), "step": o.get("next_step")})
    return cases, rows


def features(out, ae):
    _, rows = load(out, ae)
    by = collections.defaultdict(list)
    for r in rows:
        by[r["g"]].append(r)
    M, S, C = by["M"], by["S"], by["C"]
    print("groups: M %d  S %d  C %d" % (len(M), len(S), len(C)))
    alpha = 0.05 / 15
    print("\nfeature              M          S          C          p (M vs C)   stands out")
    res = []
    for k in ["f%d" % i for i in range(1, 16)]:
        if k in NUMERIC:
            med = lambda g: sorted(r["f"][k] for r in g)[len(g) // 2] if g else 0
            p, auc = mwu([r["f"][k] for r in M], [r["f"][k] for r in C])
            fmt = "%.2f" if k == "f9" else "%d"
            print("  %-3s %-15s med %-6s med %-6s med %-6s %.2e     %s  (U/n1n2 %.2f)" % (
                k, NAMES[k], fmt % med(M), fmt % med(S), fmt % med(C), p, "YES" if p < alpha else "no", auc))
            res.append((p, abs(auc - 0.5), k))
        else:
            cnt = lambda g: sum(1 for r in g if r["f"][k])
            a, c = cnt(M), cnt(C)
            p = fisher(a, len(M) - a, c, len(C) - c)
            rate = lambda x, g: x / max(1, len(g))
            print("  %-3s %-15s %3d %.2f   %3d %.2f   %3d %.2f   %.2e     %s" % (
                k, NAMES[k], a, rate(a, M), cnt(S), rate(cnt(S), S), c, rate(c, C), p, "YES" if p < alpha else "no"))
            res.append((p, abs(rate(a, M) - rate(c, C)), k))
    print("\nanswer: cites the L1 card  M %.2f  S %.2f  C %.2f" % tuple(
        sum(r["a1"] for r in g) / max(1, len(g)) for g in (M, S, C)))
    for key in ("sev", "conf", "step"):
        print("answer %-4s " % key + "  ".join("%s %s" % (n, dict(collections.Counter(str(r[key]) for r in g).most_common(5)))
                                            for n, g in (("M", M), ("S", S), ("C", C))))
    out_ = [x for x in res if x[0] < alpha]
    if not out_:
        print("\nno feature stands out (Bonferroni 0.05/15). Step 2 not run.")
        return
    best = sorted(out_, key=lambda x: (x[0], -x[1]))[0]
    print("\nstanding out: %s; step-2 feature (smallest p): %s %s%s" % (
        ", ".join(x[2] for x in sorted(out_)), best[2], NAMES[best[2]],
        "" if best[2] in EDIT else " - not editable, step 2 skipped (doc 69 §5)"))


def edit(out, ae, k, dst):
    if k not in EDIT:
        sys.exit("feature %s is not editable (doc 69 §5)" % k)
    cases, rows = load(out, ae)
    os.makedirs(dst, exist_ok=True)
    for g, cap in (("M", None), ("C", 37)):
        sel = sorted((r["id"] for r in rows if r["g"] == g and r["f"][k]), key=lambda s: int(s.split("-")[1]))
        sel = sel[:cap] if cap else sel
        changed = 0
        with open(os.path.join(dst, "edit-%s.jsonl" % g), "w") as fo:
            for cid in sel:
                c = dict(cases[cid])
                new = re.sub(EDIT[k], "", c["context"])
                changed += new != c["context"]
                c["context"] = new
                fo.write(json.dumps(c) + "\n")
        print("edit %s: %s cases %d, changed %d" % (k, g, len(sel), changed))


def reread(ae, cases_path):
    ids = {json.loads(l)["id"] for l in open(cases_path)}
    cnt = collections.Counter()
    for r in json.load(open(ae)):
        if r["id"] in ids:
            o = (r.get("outputs") or [{}])[0] or {}
            cnt[(o.get("verdict"), o.get("next_step"))] += 1
    n = sum(cnt.values())
    print("%s: %d answers; malicious %d (%.2f)" % (os.path.basename(cases_path), n,
                                                 sum(v for (a, _), v in cnt.items() if a == "malicious"),
                                                 sum(v for (a, _), v in cnt.items() if a == "malicious") / max(1, n)))
    for k, v in cnt.most_common():
        print("  %-22s %-15s %d" % (k[0], k[1], v))


if __name__ == "__main__":
    a = sys.argv[1:]
    if len(a) == 3 and a[0] == "features":
        features(a[1], a[2])
    elif len(a) == 5 and a[0] == "edit":
        edit(a[1], a[2], a[3], a[4])
    elif len(a) == 3 and a[0] == "reread":
        reread(a[1], a[2])
    else:
        sys.exit(__doc__)
