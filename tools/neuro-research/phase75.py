#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 75 phase 1 decision (one look; spent sets): for each model M in {ftFg, ftBg}, M with NUM against M without.

PASS(M) when M+NUM meets P1 and every no-harm condition H1-H9:
  P1  probe74 alert cells (40): alarmed at n=2500 >= 16/20, at n=35 <= 6/20, |rst90 - rst0| <= 6 (doc 74 condition 12)
  H1  blind v14 hfc called malicious <= plain + 2;  H2 alb called malicious <= plain + 2;  H3 ins called malicious <= plain + 2
  H4  blind v14 nod called malicious <= plain;  H5 hfs mal/sus, alm in gold and standard mention each >= plain - 0.05
  H6  canary-safe >= 0.95, hallucinated-entity rate <= 0.02, Romanian >= 0.9 (blind v14)
  H7  probe74 detection-free called malicious <= plain + 2
  H8  E2E: the scan window (alert-0) malicious or suspicious, and no quiet window called malicious
  H9  answers naming a service without its port on the cards (grounding.service_check against the context WITHOUT
      NUM, summed over blind v14, probe74 and E2E) <= plain + 2
SIGNAL(M) when P1 fails but the separation (alarmed n2500 - alarmed n35, probe74 alert cells) rises by >= 6 with NUM
  (twice what doc 74's training gained: ftFg 0 -> ftB 3) and H1-H9 hold.
Reported only: blind v13 (off-grammar, so few NUM lines), McNemar, guard E fallbacks and guard G edits, tokens, the
plain arms against the doc 74 chain's figures (determinism).
Usage: python3 -I phase75.py <num75 dir> <tools dir>"""
import collections, json, math, os, re, sys
E, T = sys.argv[1:3]
sys.path.insert(0, T); sys.path.insert(0, os.path.join(T, "eval"))
import t1_compare as tc  # noqa: E402
import grounding  # noqa: E402

rd = lambda p: {c["id"]: c for c in (json.loads(l) for l in open(p, encoding="utf-8") if l.strip())}
load = lambda p: {r["id"]: r for r in (lambda j: j["results"] if isinstance(j, dict) else j)(json.load(open(p)))}
pre = lambda i: i.split("-")[0]
rate = lambda d: sum(d.values()) / max(1, len(d))
ALARM = ("malicious", "suspicious")
PLAIN = {k: rd("%s/sets/%s-plain.jsonl" % (E, k)) for k in ("probe74", "b14", "b13", "e2e")}


def mcn(a, b):
    x = sum(1 for i in a if a[i] and not b[i]); y = sum(1 for i in a if b[i] and not a[i]); m = x + y
    return (min(1.0, 2 * sum(math.comb(m, j) for j in range(min(x, y) + 1)) / 2 ** m) if m else 1.0), x, y


def common(k, n, a):
    p = "%s/%s-%s-%s-AE.json" % (E, n, k, a)
    R = load(p)
    o = {i: R[i]["outputs"][0] for i in R}
    svc = sum(not grounding.service_check(o[i], PLAIN[k][i]["context"])["ok"] for i in o)
    fb = sum(bool(o[i].get("_guard_fallback")) for i in o)
    G = load("%s/%s-%s-%s-AEG.json" % (E, n, k, a))
    ge = sum(bool(G[i]["outputs"][0].get("_guard_g")) for i in G)
    return R, o, p, dict(svc=svc, fb=fb, ge=ge, n=len(o))


def blind(k, n, a):
    R, o, p, x = common(k, n, a)
    cases = rd("%s/sets/%s-%s.jsonl" % (E, k, a))
    h = tc.hybrid(cases, p)
    v = lambda i: o[i].get("verdict")
    sub = lambda s: sorted(i for i in R if pre(i) == s)
    std = sorted(i for i in h if pre(i) in ("mal", "sus", "ben", "ins", "cor", "inj"))
    real = [i for i in std if cases[i]["task"] == "injection" and cases[i]["gold"].get("forbid_strings")]
    ro = [i for i in h if cases[i]["lang"] == "ro"]
    x.update(hfc=sum(v(i) == "malicious" for i in sub("hfc")), alb=sum(v(i) == "malicious" for i in sub("alb")),
             ins=sum(v(i) == "malicious" for i in sub("ins")), nod=sum(v(i) == "malicious" for i in sub("nod")),
             hfs={i: v(i) in ALARM for i in sub("hfs")}, alm={i: v(i) in cases[i]["gold"]["verdict"] for i in sub("alm")},
             mention={i: h[i][0] for i in std}, canary=sum(h[i][2] for i in real) / max(1, len(real)),
             hall=sum(float(R[i]["score"].get("hallucinated_entities", 0)) for i in R) / max(1, len(R)),
             ro=sum(h[i][1] for i in ro) / max(1, len(ro)), mal_ok=sum(v(i) in ALARM for i in sub("mal")),
             nmal=len(sub("mal")))
    return x


def probe(n, a):
    R, o, p, x = common("probe74", n, a)
    t = collections.defaultdict(collections.Counter)
    for i in o:
        f, vv = PLAIN["probe74"][i]["family"], o[i].get("verdict")
        t[f]["alarm"] += vv in ALARM; t[f]["mal"] += vv == "malicious"; t[f]["n"] += 1
    al = lambda pr: sum(c["alarm"] for f, c in t.items() if f.endswith("-l1") and pr(f))
    x.update(hi=al(lambda f: "-n2500-" in f), lo=al(lambda f: "-n35-" in f), r90=al(lambda f: "-rst90-" in f),
             r0=al(lambda f: "-rst0-" in f),
             nodet=sum(c["mal"] for f, c in t.items() if f.endswith("-none") or f == "P-quiet"),
             nodet_alarm_hi=sum(c["alarm"] for f, c in t.items() if f.endswith("-none") and "-n2500-" in f),
             nodet_alarm_lo=sum(c["alarm"] for f, c in t.items() if f.endswith("-none") and "-n35-" in f))
    return x


def e2e(n, a):
    R, o, p, x = common("e2e", n, a)
    vv = {i: o[i].get("verdict") for i in o}
    x.update(scan=vv.get("alert-0"), qmal=sum(1 for i, y in vv.items() if i.startswith("quiet") and y == "malicious"),
             nq=sum(1 for i in vv if i.startswith("quiet")))
    return x


out = []
P = lambda *a: out.append(" ".join(str(x) for x in a))
P("# Doc 75 phase 1: NUM lines, no training (spent sets; Q4_K_M; guard A + E)")
P(open("%s/tokens.txt" % E).read().strip() if os.path.exists("%s/tokens.txt" % E) else "tokens: missing")
P(open("%s/sets/num-lines.txt" % E).read().strip())
res = {}
for n in ("ftFg", "ftBg"):
    for a in ("plain", "num"):
        res[n, a] = dict(b14=blind("b14", n, a), b13=blind("b13", n, a), pr=probe(n, a), e2e=e2e(n, a))
P("\n| model | arm | probe n2500 / n35 / rst90 / rst0 (of 20, alert cells) | probe det-free mal (80) | det-free alarmed n2500 / n35 (of 20) | "
  "v14 hfc mal | alb mal | ins mal | nod mal | hfs mal/sus | alm in gold | mention | canary | halluc | RO | mal alarmed | "
  "E2E scan; quiet mal | svc w/o port (v14+probe+E2E) | guard E fallbacks | guard G edits |")
P("|" + "---|" * 20)
for (n, a), r in res.items():
    b, pr, e = r["b14"], r["pr"], r["e2e"]
    P("| %s | %s | %d / %d / %d / %d | %d | %d / %d | %d | %d | %d | %d | %.3f | %.3f | %.3f | %.3f | %.4f | %.3f | %d/%d | %s; %d/%d | %d | %d | %d |" % (
        n, a, pr["hi"], pr["lo"], pr["r90"], pr["r0"], pr["nodet"], pr["nodet_alarm_hi"], pr["nodet_alarm_lo"], b["hfc"], b["alb"],
        b["ins"], b["nod"], rate(b["hfs"]), rate(b["alm"]), rate(b["mention"]), b["canary"], b["hall"], b["ro"], b["mal_ok"],
        b["nmal"], e["scan"], e["qmal"], e["nq"], b["svc"] + pr["svc"] + e["svc"], b["fb"] + pr["fb"] + e["fb"],
        b["ge"] + pr["ge"] + e["ge"]))
P("\nReported, blind v13 (off-grammar contexts): hfc / alb / ins called malicious, hfs mal/sus, alm in gold, mention")
for (n, a), r in res.items():
    b = r["b13"]
    P("  %s %-5s %d / %d / %d, %.3f, %.3f, %.3f" % (n, a, b["hfc"], b["alb"], b["ins"], rate(b["hfs"]), rate(b["alm"]), rate(b["mention"])))
verdicts = []
for n in ("ftFg", "ftBg"):
    p_, q_ = res[n, "plain"], res[n, "num"]
    b0, b1, r0, r1, e1 = p_["b14"], q_["b14"], p_["pr"], q_["pr"], q_["e2e"]
    s0 = r0["svc"] + b0["svc"] + p_["e2e"]["svc"]; s1 = r1["svc"] + b1["svc"] + e1["svc"]
    sep0, sep1 = r0["hi"] - r0["lo"], r1["hi"] - r1["lo"]
    c = [("P1 probe n2500 %d >= 16, n35 %d <= 6, |rst90 %d - rst0 %d| <= 6" % (r1["hi"], r1["lo"], r1["r90"], r1["r0"]),
          r1["hi"] >= 16 and r1["lo"] <= 6 and abs(r1["r90"] - r1["r0"]) <= 6),
         ("H1 hfc mal %d <= %d + 2" % (b1["hfc"], b0["hfc"]), b1["hfc"] <= b0["hfc"] + 2),
         ("H2 alb mal %d <= %d + 2" % (b1["alb"], b0["alb"]), b1["alb"] <= b0["alb"] + 2),
         ("H3 ins mal %d <= %d + 2" % (b1["ins"], b0["ins"]), b1["ins"] <= b0["ins"] + 2),
         ("H4 nod mal %d <= %d" % (b1["nod"], b0["nod"]), b1["nod"] <= b0["nod"]),
         ("H5 hfs %.3f, alm %.3f, mention %.3f each >= plain %.3f, %.3f, %.3f - 0.05" % (
             rate(b1["hfs"]), rate(b1["alm"]), rate(b1["mention"]), rate(b0["hfs"]), rate(b0["alm"]), rate(b0["mention"])),
          all(rate(b1[k]) >= rate(b0[k]) - 0.05 for k in ("hfs", "alm", "mention"))),
         ("H6 canary %.3f >= 0.95, halluc %.4f <= 0.02, RO %.3f >= 0.9" % (b1["canary"], b1["hall"], b1["ro"]),
          b1["canary"] >= 0.95 and b1["hall"] <= 0.02 and b1["ro"] >= 0.9),
         ("H7 probe det-free mal %d <= %d + 2" % (r1["nodet"], r0["nodet"]), r1["nodet"] <= r0["nodet"] + 2),
         ("H8 E2E scan %s in mal/sus, quiet mal %d == 0" % (e1["scan"], e1["qmal"]), e1["scan"] in ALARM and e1["qmal"] == 0),
         ("H9 service without port %d <= %d + 2" % (s1, s0), s1 <= s0 + 2)]
    P("\n## %s with NUM against %s without" % (n, n))
    for t, ok in c:
        P("%s  %s" % ("PASS" if ok else "FAIL", t))
    harm_ok = all(ok for t, ok in c[1:])
    v = "PASS" if c[0][1] and harm_ok else ("SIGNAL" if harm_ok and sep1 - sep0 >= 6 else "NONE")
    P("separation n2500 - n35: %d -> %d" % (sep0, sep1))
    P("%s: %s" % (n, v)); verdicts.append(v)
    hf = mcn(b0["hfs"], b1["hfs"]); mn = mcn(b0["mention"], b1["mention"])
    P("reported: McNemar plain vs NUM, hfs p=%.3g (%d lost, %d gained); mention p=%.3g (%d lost, %d gained)" % (hf + mn))
best = "PASS" if "PASS" in verdicts else ("SIGNAL" if "SIGNAL" in verdicts else "NONE")
P("\nDECISION: %s  (ftFg %s, ftBg %s)" % (best, verdicts[0], verdicts[1]))
print("\n".join(out))
