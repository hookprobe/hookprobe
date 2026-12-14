#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 90: the device's RESULT tables = results87 plus the operator's rulings of 2026-12-07 as typed outcomes.

Changes from results87 (everything else, and every sentence not named here, is results87's, byte for byte):
  R1 background scanning -> `clears`. lookup_reputation gains three typed facts, taken by the harness from the job's
     own alert card (the Conductor already holds them):
       inbound    (bool): the sign is inbound traffic from this remote toward an inside host
       blocked    (bool): the wire dropped or rate-limited that inbound traffic          (only with inbound)
       all_failed (bool): every inbound attempt failed and nothing shows the remote reaching the inside host
                                                                                          (only with inbound)
     feeds > 0, category scanner or bruteforce, inbound, blocked and all_failed -> `clears`, with the sentence
     "<results87 sentence>; the inbound attempts were blocked and all failed". Any other combination: results87.
  R2 vendor random names -> `clears`. query_dns: vendor_only and not long_subdomains -> `clears` whatever
     `generated` / `failed_pct`; with generated >= 5 the sentence states it: "<n> random-looking names, all of them the
     vendor's own, an update service's or a content network's". Long subdomains stay malicious evidence. This flips
     results87's precedence (generated >= 5 beat vendor_only).
  R3 ISP network -> `clears`: feeds == 0 and isp in infra (results87's sentence; only the outcome changes).
  R4 no known weakness: NOT typed. The operator's ruling (2026-12-07) is a stop without `clears`: exposure keeps
     results87's outcome (`supports` with a product match, else `none`) and never clears.
Usage: python3 -I results88.py --check            (self-test, includes results87's and results86's)
       python3 -I results88.py --vectors <out.jsonl> (the mirror's vector file, seed 88)"""
import json, os, random, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import results86, results87, exposure  # noqa: E402

CARD = ("inbound", "blocked", "all_failed")


def validate(tool, f):
    if tool == "lookup_reputation":
        if set(f) != set(results86.SPEC[tool]) | set(CARD) or any(type(f[k]) is not bool for k in CARD):
            raise ValueError("keys")
        if (f["blocked"] or f["all_failed"]) and not f["inbound"]:
            raise ValueError("blocked/all_failed only with inbound")
        results86.validate(tool, {k: f[k] for k in results86.SPEC[tool]})
    else:
        results86.validate(tool, f)


def result(tool, alias, f):
    """-> (RESULT line, outcome). Raises ValueError on invalid facts (the harness then writes nothing and types none)."""
    validate(tool, f)
    if tool == "lookup_reputation":
        base = {k: f[k] for k in results86.SPEC[tool]}
        line, o = results87.result(tool, alias, base)
        if f["feeds"] and f["category"] in ("scanner", "bruteforce") and f["inbound"] and f["blocked"] and f["all_failed"]:
            return line + "; the inbound attempts were blocked and all failed", "clears"
        if f["feeds"] == 0 and "isp" in f["infra"]:
            return line, "clears"
        return line, o
    if tool == "query_dns" and f["vendor_only"] and not f["long_subdomains"]:
        if f["generated"] >= 5:
            return ("RESULT query_dns %s: %d random-looking names, all of them the vendor's own, an update service's or a content "
                    "network's" % (alias, f["generated"])), "clears"
        return "RESULT query_dns %s: only the vendor's own update and telemetry names" % alias, "clears"
    return results87.result(tool, alias, f)


REP = lambda **k: dict(dict(feeds=0, category="none", infra=["none"], inbound=False, blocked=False, all_failed=False), **k)
DNS = lambda **k: dict(dict(lookups=40, failed_pct=0, new_names=0, generated=0, generated_contacted=False, long_subdomains=False, vendor_only=False), **k)


def check():
    bad = 0
    v = [("lookup_reputation", REP(feeds=6, category="scanner", inbound=True, blocked=True, all_failed=True),
          "listed on six threat feeds as a scanner seen attacking other networks; the inbound attempts were blocked and all failed", "clears"),
         ("lookup_reputation", REP(feeds=6, category="bruteforce", infra=["hosting"], inbound=True, blocked=True, all_failed=True),
          "listed on six threat feeds as a source of password-guessing attacks; the address is a shared hosting provider; the inbound attempts were blocked and all failed", "clears"),
         ("lookup_reputation", REP(feeds=6, category="scanner", inbound=True, blocked=True, all_failed=False),
          "listed on six threat feeds as a scanner seen attacking other networks", "supports"),
         ("lookup_reputation", REP(feeds=6, category="scanner", inbound=True, blocked=False, all_failed=True),
          "listed on six threat feeds as a scanner seen attacking other networks", "supports"),
         ("lookup_reputation", REP(feeds=6, category="botnet", inbound=True, blocked=True, all_failed=True),
          "listed on six threat feeds as a botnet controller", "supports"),
         ("lookup_reputation", REP(infra=["isp"]), "part of the owner's internet provider's network, not on any feed", "clears"),
         ("lookup_reputation", REP(feeds=2, category="spam", infra=["isp"]), "listed on two threat feeds as a spam source; the address is part of the owner's internet provider's network", "supports"),
         ("lookup_reputation", REP(infra=["hosting"]), "a shared hosting provider, not on any feed", "none"),
         ("query_dns", DNS(lookups=200, generated=120, failed_pct=60, vendor_only=True),
          "120 random-looking names, all of them the vendor's own, an update service's or a content network's", "clears"),
         ("query_dns", DNS(lookups=200, generated=120, vendor_only=True, long_subdomains=True),
          "120 random-looking names, none was contacted; a burst of long subdomains of one domain, like data in names", "supports"),
         ("query_dns", DNS(vendor_only=True), "only the vendor's own update and telemetry names", "clears"),
         ("query_dns", DNS(lookups=200, generated=120), "120 random-looking names, none was contacted", "supports")]
    for t, f, s, o in v:
        got = result(t, "R1", f)
        if got != ("RESULT %s R1: %s" % (t, s), o):
            bad += 1; print("MISMATCH", got)
    ex = {"class": "camera", "product": "Nimbus HomeCam 2"}
    if result("lookup_exposure", "H1", ex) != results87.result("lookup_exposure", "H1", ex) or result("lookup_exposure", "H1", ex)[1] != "none":
        bad += 1; print("MISMATCH R4 must stay none")
    fl = dict(baseline=True, new_dests=0, out_pct=640, local_scan=False, periodic_new=False, explained="owner_job")
    if result("query_flows", "H1", fl) != results87.result("query_flows", "H1", fl):
        bad += 1; print("MISMATCH flows")
    for f in (REP(blocked=True), REP(all_failed=True), dict(feeds=0, category="none", infra=["none"]), REP(inbound=1)):
        try:
            result("lookup_reputation", "R1", f); bad += 1; print("ACCEPTED invalid", f)
        except ValueError:
            pass
    ok = results87.check()
    print("results88 check: %d vectors, %d problems" % (len(v) + 6, bad))
    return bad == 0 and ok


def vectors(out):
    r = random.Random(88); rows = []
    INF = list(results86.INFRA)

    def add(t, a, f):
        try:
            l, o = result(t, a, f); rows.append({"tool": t, "alias": a, "facts": f, "line": l, "outcome": o})
        except ValueError:
            rows.append({"tool": t, "alias": a, "facts": f, "error": True})
    for cat in list(results86.CAT) + ["none"]:
        for inf in [["none"]] + [[x] for x in INF] + [["isp", "cdn"], ["hosting", "isp"]]:
            for feeds in (0, 2, 9):
                for card in [(False, False, False), (True, False, False), (True, True, False), (True, False, True), (True, True, True), (False, True, False), (False, False, True)]:
                    add("lookup_reputation", "R%d" % r.randint(1, 9), dict(feeds=feeds, category=cat, infra=inf, inbound=card[0], blocked=card[1], all_failed=card[2]))
    for _ in range(200):
        b = r.random() < .8
        add("query_flows", "H%d" % r.randint(1, 9), dict(baseline=b, new_dests=r.choice([0, 1, 10, 40]), out_pct=r.choice([0, 100, 300, 900]) if b else 0,
            local_scan=r.random() < .3, periodic_new=r.random() < .3, explained=r.choice(["none", "owner_job", "vendor_endpoints"])))
    for _ in range(240):
        lk = r.choice([0, 3, 19, 20, 200]); g = min(r.choice([0, 4, 5, 30]), lk)
        add("query_dns", "H%d" % r.randint(1, 9), dict(lookups=lk, failed_pct=r.choice([0, 50, 51, 90]), new_names=r.choice([0, 1, 7]), generated=g,
            generated_contacted=bool(g) and r.random() < .5, long_subdomains=r.random() < .25, vendor_only=r.random() < .5))
    for cl in sorted(exposure.CLASSES | {"unknown"}):
        for prod in ("", "Nimbus HomeCam 2"):
            add("lookup_exposure", "H1", {"class": cl, "product": prod})
    add("query_dns", "H1", DNS(failed_pct=101))
    open(out, "w").write("".join(json.dumps(x, ensure_ascii=False, sort_keys=True) + "\n" for x in rows))
    print("%d vectors, %d invalid" % (len(rows), sum("error" in x for x in rows)))


if __name__ == "__main__":
    if sys.argv[1:2] == ["--vectors"]:
        vectors(sys.argv[2]); sys.exit(0)
    sys.exit(0 if check() else 1)
