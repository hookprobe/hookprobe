#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 91: the sign-scoped stop rule. Deterministic, no model; the device can compute it from the cards it built.
Signs: every evidence card (a context line `F<n> ...`) is one sign. A `REST k ...` line with k > 0 means k more signs
that the model never sees, so they count as unexplained.
A result typed `clears` explains a card when its alias is on that card (outside quoted text) and its tool answers the
card's kind:
  connection or fan-out card (`F<n> <src>-><dst>...`):  lookup_reputation on a remote (R) or domain (D) on the card,
                                                         or query_flows on an inside host (H) on the card
  DNS card (`F<n> <host> dns <domain> ...`):             query_dns on the host, or lookup_reputation on the domain
  lookup_exposure explains nothing.
STOP (no call) iff no result is typed `supports`, and every card is explained, and no card was omitted.
The old rule (doc 90): STOP iff any result is typed `clears`.
Usage: python3 -I stop91.py --check"""
import re, sys

ALIAS = re.compile(r"\b([HRD]\d+)\b")
QUOTE = re.compile(r'"[^"]*"')


def cards(context):
    """-> (list of (kind, set of aliases)), omitted count)."""
    out, rest = [], 0
    for line in context.split("\n"):
        if re.match(r"F\d+\s", line):
            bare = QUOTE.sub('""', line)
            kind = "dns" if re.match(r"F\d+\s+\S+\s+dns\s", bare) else "conn"
            out.append((kind, set(ALIAS.findall(bare))))
        m = re.match(r"REST\s+(\d+)", line)
        if m:
            rest += int(m.group(1))
    return out, rest


def explains(tool, alias, card):
    kind, aliases = card
    if alias not in aliases:
        return False
    if kind == "conn":
        return (tool == "lookup_reputation" and alias[0] in "RD") or (tool == "query_flows" and alias[0] == "H")
    return (tool == "query_dns" and alias[0] == "H") or (tool == "lookup_reputation" and alias[0] == "D")


def scoped_stop(context, results, outcomes):
    """results: [{tool, alias, ...}], outcomes: the device's typed outcome per result, same order."""
    if "supports" in outcomes:
        return False
    cs, rest = cards(context)
    if rest or not cs:
        return False
    clr = [(r["tool"], r["alias"]) for r, o in zip(results, outcomes) if o == "clears"]
    return all(any(explains(t, a, c) for t, a in clr) for c in cs)


old_stop = lambda outcomes: "clears" in outcomes


def check():
    one = "F1 R1=203.0.113.5->H1=192.168.1.2:22 n=900 fail=100% det=brute_force[T1110,sev3,DROP, framedrop]\nREST 0 more cards"
    two = one.replace("\nREST", "\nF2 H1->R2=198.51.100.7:443 n=40 periodic=60s cv=0.01 novel det=beaconing[T1071,sev3,PASS, observe]\nREST")
    dns = 'F1 H1=192.168.1.9 dns D1=x.example n=300 nxdomain=250/300 qname="assistant-a.x.example" !instr-like det=dns_dga[T1568,sev2,PASS, observe]\nREST 0 more cards'
    rep = lambda a: {"tool": "lookup_reputation", "alias": a}
    v = [(one, [rep("R1")], ["clears"], True), (one, [rep("R1")], ["none"], False),
         (two, [rep("R1")], ["clears"], False),  # the second card is not explained
         (two, [rep("R1"), rep("R2")], ["clears", "clears"], True),
         (two, [rep("R1"), {"tool": "query_flows", "alias": "H1"}], ["clears", "clears"], True),
         (two, [rep("R1"), rep("R2")], ["clears", "supports"], False),  # supports outranks
         (one.replace("REST 0", "REST 2"), [rep("R1")], ["clears"], False),  # omitted cards
         (one, [{"tool": "lookup_exposure", "alias": "H1"}], ["clears"], False),
         (one, [{"tool": "query_dns", "alias": "H1"}], ["clears"], False),  # wrong kind
         (dns, [{"tool": "query_dns", "alias": "H1"}], ["clears"], True), (dns, [rep("D1")], ["clears"], True),
         (dns, [{"tool": "query_flows", "alias": "H1"}], ["clears"], False)]
    bad = [k for k, (c, r, o, want) in enumerate(v) if scoped_stop(c, r, o) != want]
    assert cards(dns)[0][0][1] == {"H1", "D1"}, cards(dns)  # quoted text never yields aliases
    print("stop91 check: %d/%d" % (len(v) - len(bad), len(v)), "PASS" if not bad else "FAIL %s" % bad)
    return not bad


if __name__ == "__main__":
    sys.exit(0 if check() else 1)
