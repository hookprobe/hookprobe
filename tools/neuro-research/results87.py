#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 87: the device's RESULT tables of doc 86 (results86) with ONE change, fixed before inv-blind v11 exists.

query_flows precedence. In results86 the shape facts (local scan, 10+ new hosts, outbound >= 3x usual, new periodic
connections) were `supports` even when the flows were explained by the owner's registered job or by the device's own
vendor endpoints. Doc 86's diagnosis: shape is not malicious evidence when the owner's job explains it (a backup is a
large upload; the owner's own scanner reaches local devices). Now:
  - explained == owner_job or vendor_endpoints -> `clears`; the sentence states the explanation first, then the
    shape facts as plain facts;
  - explained == none -> exactly results86 (shapes -> `supports`; else `none`).
Every other tool, the validation and the facts are results86's, unchanged.

isp: the gated rule keeps results86's `isp` -> `none` (inv-outcome-brief-v1 does not list it; fail closed). Pass
isp_clears=True for doc 87's reported-only reading in which the owner's internet provider's network clears like the
vendor cloud. The sentence is the same either way.
Usage: python3 -I results87.py --check          (self-test)"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import results86  # noqa: E402
from results86 import validate  # noqa: E402,F401

EXPL = {"owner_job": "the traffic matches a job the owner registered for this device",
        "vendor_endpoints": "only the device's known update and cloud endpoints appear"}


def flows(f):
    if f["explained"] == "none":
        return results86.flows(f)
    facts = []
    if f["local_scan"]:
        facts.append("it reached other local devices")
    if f["new_dests"]:
        facts.append("%s since the event" % results86.plural(f["new_dests"], "new destination"))
    if f["baseline"] and f["out_pct"] >= 300:
        facts.append("outbound volume is %d times its usual for this hour" % (f["out_pct"] // 100))
    if f["periodic_new"]:
        facts.append("it started new periodic connections")
    return "; ".join([EXPL[f["explained"]]] + facts), "clears"


def result(tool, alias, f, isp_clears=False):
    """-> (RESULT line, outcome). Raises ValueError on invalid facts (the harness then writes nothing and types none)."""
    validate(tool, f)
    if tool == "query_flows":
        s, o = flows(f)
        return "RESULT %s %s: %s" % (tool, alias, s), o
    line, o = results86.result(tool, alias, f)
    if isp_clears and tool == "lookup_reputation" and o == "none" and "isp" in f["infra"]:
        o = "clears"
    return line, o


def check():
    F = lambda **k: dict(dict(baseline=True, new_dests=0, out_pct=100, local_scan=False, periodic_new=False, explained="none"), **k)
    v = [(F(new_dests=2, out_pct=640, explained="owner_job"),
          "the traffic matches a job the owner registered for this device; two new destinations since the event; outbound volume is 6 times its usual for this hour", "clears"),
         (F(local_scan=True, explained="owner_job"),
          "the traffic matches a job the owner registered for this device; it reached other local devices", "clears"),
         (F(periodic_new=True, new_dests=1, explained="vendor_endpoints"),
          "only the device's known update and cloud endpoints appear; one new destination since the event; it started new periodic connections", "clears"),
         (F(explained="vendor_endpoints"), "only the device's known update and cloud endpoints appear", "clears"),
         (F(local_scan=True), "the device started connecting to other local devices", "supports"),
         (F(new_dests=40, out_pct=310), "the device opened connections to 40 new hosts since the event; outbound traffic from the device is 3 times its usual volume for this hour", "supports"),
         (F(new_dests=1), "one new destination since the event; outbound volume 100% of its usual for this hour", "none")]
    bad = 0
    for f, s, o in v:
        line, oo = result("query_flows", "H1", f)
        if line != "RESULT query_flows H1: " + s or oo != o:
            bad += 1; print("MISMATCH", line, oo)
    isp = dict(feeds=0, category="none", infra=["isp"])
    want = "RESULT lookup_reputation R1: part of the owner's internet provider's network, not on any feed"
    if result("lookup_reputation", "R1", isp) != (want, "none") or result("lookup_reputation", "R1", isp, True) != (want, "clears"):
        bad += 1; print("MISMATCH isp")
    if result("lookup_reputation", "R1", dict(feeds=3, category="botnet", infra=["isp"]), True)[1] != "supports":
        bad += 1; print("MISMATCH isp listed")
    d = dict(lookups=12, failed_pct=0, new_names=0, generated=0, generated_contacted=False, long_subdomains=False, vendor_only=True)
    if result("query_dns", "H1", d) != results86.result("query_dns", "H1", d):
        bad += 1; print("MISMATCH dns")
    try:
        result("query_flows", "H1", F(explained="backup")); bad += 1; print("ACCEPTED invalid")
    except ValueError:
        pass
    ok86 = results86.check()
    print("results87 check: %d vectors, %d problems" % (len(v) + 4, bad))
    return bad == 0 and ok86


if __name__ == "__main__":
    sys.exit(0 if check() else 1)
