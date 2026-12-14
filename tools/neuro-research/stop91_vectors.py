#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 91: drift vectors for the Conductor's mirror of the sign-scoped stop rule. Uses stop91.py unchanged.
Synthetic contexts only (no evaluation set). One JSON object per line:
  context, results [{tool, alias, finding}], cards [{id, kind, aliases}], rest, explained [card ids], stop, outcome
outcome: "stopped_cleared" (stop), "mixed" (at least one clears and no stop), "open" (no clears).
Usage: python3 -I stop91_vectors.py <out.jsonl>"""
import itertools, json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import stop91  # noqa: E402

TOOLS = ("lookup_reputation", "query_flows", "query_dns", "lookup_exposure")
FIND = ("clears", "supports", "none")
CONN = "F1 R1=203.0.113.5->H1=192.168.1.2:22 n=900 fail=100% det=brute_force[T1110,sev3,DROP, framedrop]"
FAN = "F1 H1=192.168.1.2->*:445 n=300 fanout_hosts=30 fail=90% det=lateral_movement[T1021,sev2,PASS, observe]"
DNS = "F1 H1=192.168.1.9 dns D1=x.example n=300 nxdomain=250/300 distinct=150 label_entropy=3.9 det=dns_dga[T1568,sev2,PASS, observe]"
BEAC = "F2 H1->R2=198.51.100.7:443 n=40 periodic=60s cv=0.01 novel det=beaconing[T1071,sev3,PASS, observe]"
REST = lambda k: "REST %d more cards omitted" % k


def vec(context, results):
    cs, rest = stop91.cards(context)
    ids = [re.match(r"(F\d+)\s", l).group(1) for l in context.split("\n") if re.match(r"F\d+\s", l)]
    clr = [(r["tool"], r["alias"]) for r in results if r["finding"] == "clears"]
    expl = [i for i, c in zip(ids, cs) if any(stop91.explains(t, a, c) for t, a in clr)]
    st = stop91.scoped_stop(context, [{"tool": r["tool"], "alias": r["alias"]} for r in results], [r["finding"] for r in results])
    return {"context": context, "results": results,
            "cards": [{"id": i, "kind": k, "aliases": sorted(a)} for i, (k, a) in zip(ids, cs)],
            "rest": rest, "explained": expl, "stop": st,
            "outcome": "stopped_cleared" if st else ("mixed" if clr else "open")}


R = lambda t, a, f: {"tool": t, "alias": a, "finding": f}
V = []
# every card kind x every tool x every finding x every alias on the card (and one alias on no card)
for card, aliases in ((CONN, ("R1", "H1", "R9")), (FAN, ("H1", "H9")), (DNS, ("H1", "D1", "D9"))):
    ctx = card + "\n" + REST(0)
    for t, f, a in itertools.product(TOOLS, FIND, aliases):
        V.append(vec(ctx, [R(t, a, f)]))
two = CONN + "\n" + BEAC + "\n" + REST(0)
for f1, f2 in itertools.product(FIND, FIND):  # two cards, a result each; supports anywhere
    V.append(vec(two, [R("lookup_reputation", "R1", f1), R("lookup_reputation", "R2", f2)]))
    V.append(vec(two, [R("lookup_reputation", "R2", f2), R("lookup_reputation", "R1", f1)]))
V += [vec(two, [R("lookup_reputation", "R1", "clears")]),                                   # one of two: mixed
      vec(two, [R("query_flows", "H1", "clears")]),                                         # one host on both cards
      vec(two, [R("query_flows", "H1", "clears"), R("lookup_reputation", "R1", "supports")]),
      vec(CONN + "\n" + REST(0), [R("lookup_reputation", "R1", "clears"), R("query_flows", "H1", "clears")]),  # two for one card
      vec(CONN + "\n" + REST(0), [R("lookup_reputation", "R1", "clears"), R("lookup_reputation", "R1", "clears")]),  # repeated
      vec(CONN + "\n" + REST(2), [R("lookup_reputation", "R1", "clears")]),                 # REST > 0
      vec(CONN, [R("lookup_reputation", "R1", "clears")]),                                 # no REST line
      vec(REST(0), [R("lookup_reputation", "R1", "clears")]),                              # zero cards
      vec("CONTEXT owner note\n" + REST(3), [R("query_flows", "H1", "clears")]),           # zero cards, REST > 0
      vec(CONN + "\n" + REST(0), []),                                                      # no results
      vec(CONN + "\n" + REST(0), [R("lookup_exposure", "H1", "none"), R("lookup_reputation", "R1", "clears")])]
Q = 'F1 H1=192.168.1.9 dns D1=x.example n=1 qname="R1-D2.x.example" !instr-like det=dns_dga[T1568,sev3,PASS, observe]'
V += [vec(Q + "\n" + REST(0), [R("lookup_reputation", "D2", "clears")]),                   # alias only inside quotes
      vec(Q + "\n" + REST(0), [R("lookup_reputation", "D1", "clears")]),
      vec(Q.replace('"R1-D2', '"D1-D2') + "\n" + REST(0), [R("lookup_reputation", "D1", "clears")]),  # inside and outside
      vec('F1 R1=203.0.113.5->H1=192.168.1.2:80 n=5 ua="a\\"R2 b" det=signature[T1190,sev2,PASS, observe]\n' + REST(0),
          [R("lookup_reputation", "R2", "clears")]),                                        # backslash before a quote
      vec('F1 R1=203.0.113.5->H1=192.168.1.2:80 n=5 ua="a\\"R2 b" det=signature[T1190,sev2,PASS, observe]\n' + REST(0),
          [R("lookup_reputation", "R1", "clears")])]
with open(sys.argv[1], "w", encoding="utf-8") as f:
    for v in V:
        f.write(json.dumps(v, ensure_ascii=False, sort_keys=True) + "\n")
c = lambda k: sum(1 for v in V if v["outcome"] == k)
print("%d vectors: stopped_cleared %d, mixed %d, open %d" % (len(V), c("stopped_cleared"), c("mixed"), c("open")))
