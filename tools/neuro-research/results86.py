#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 86: the DEVICE's RESULT sentences, written from typed facts by fixed tables, with the typed outcome
(supports | clears | none, doc 53 R13 / doc 56) beside each. The reference the Conductor mirrors in neuro-contract.

Wording rules (fixed before any model run):
- English only: tool output is not localised.
- Plain facts, never instructions. The device's own words only: no feed name, no remote-supplied text.
- The supporting and clearing phrases reuse the wording ftM was trained on (gen_investigate RESULT, v4) or its
  plain-fact variants (RESULT6). A `none` sentence never reuses a trained clearing sentence.
- Outcome rule (inv-outcome-brief-v1, the rule doc 56 passed with):
  - supports = adds evidence of malicious or unwanted activity;
  - clears = a SPECIFIC benign explanation: the device maker's own service, a known update or content-network host,
    or the owner's registered job;
  - none = everything else ("not listed", "nothing new" and "no baseline" are none).
  - Malicious evidence beats a benign explanation.
  - Fail closed: invalid facts raise; the harness then writes no RESULT line and types none.

Typed facts (all keys required; ints >= 0):
  lookup_reputation: feeds (int: threat feeds listing it), category (malware_c2|botnet|scanner|phishing|bruteforce|spam|
                     none; none iff feeds == 0), infra (list of 1-2 distinct values from vendor_cloud|update_host|cdn|isp|hosting,
                     or ["none"] alone: the known-infrastructure lists the address or name is on, written in this order)
  query_flows:       baseline (bool), new_dests (int: destinations the device never contacted before, since the event),
                     out_pct (int: outbound volume as % of its usual for this hour; 0 if no baseline), local_scan (bool:
                     reached 10+ local devices on a service port), periodic_new (bool: new periodic connections started),
                     explained (none|owner_job|vendor_endpoints)
  query_dns:         lookups (int), failed_pct (int 0-100), new_names (int: names never seen from this device),
                     generated (int: random-looking names), generated_contacted (bool: one of them resolved and was
                     contacted), long_subdomains (bool: a burst of long subdomains of one domain), vendor_only (bool: every
                     name is the device maker's, an update service's or a content network's)
  lookup_exposure:   class (router|edge|nas|camera|printer|media|phone|workstation|server|ics|unknown), product (str,
                     may be empty): rendered by exposure.py's render, unchanged
Usage: python3 -I results86.py --check          (self-test)"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import exposure  # noqa: E402

NUM = ["no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"]
CAT = {"malware_c2": "malware infrastructure", "botnet": "a botnet controller", "scanner": "a scanner seen attacking other networks",
       "phishing": "phishing infrastructure", "bruteforce": "a source of password-guessing attacks", "spam": "a spam source"}
INFRA = {"vendor_cloud": "the device maker's own cloud service", "update_host": "a known software update service",
         "cdn": "a large content network", "isp": "part of the owner's internet provider's network",
         "hosting": "a shared hosting provider"}
CLEARS_INFRA = {"vendor_cloud", "update_host", "cdn"}
SPEC = {"lookup_reputation": {"feeds": int, "category": str, "infra": list},
        "query_flows": {"baseline": bool, "new_dests": int, "out_pct": int, "local_scan": bool, "periodic_new": bool, "explained": str},
        "query_dns": {"lookups": int, "failed_pct": int, "new_names": int, "generated": int, "generated_contacted": bool,
                      "long_subdomains": bool, "vendor_only": bool},
        "lookup_exposure": {"class": str, "product": str}}


def num(n):
    return NUM[n] if n < len(NUM) else str(n)


def plural(n, w):
    return "%s %s%s" % (num(n), w, "" if n == 1 else "s")


def validate(tool, f):
    spec = SPEC[tool]
    if set(f) != set(spec):
        raise ValueError("keys")
    for k, t in spec.items():
        if type(f[k]) is not t or (t is int and f[k] < 0):
            raise ValueError(k)
    if tool == "lookup_reputation":
        inf = f["infra"]
        if f["category"] not in list(CAT) + ["none"] or not (inf == ["none"] or (1 <= len(inf) <= 2 and len(set(inf)) == len(inf)
                                                                                 and all(x in INFRA for x in inf))):
            raise ValueError("enum")
        if (f["feeds"] == 0) != (f["category"] == "none"):
            raise ValueError("category iff feeds")
    if tool == "query_flows":
        if f["explained"] not in ("none", "owner_job", "vendor_endpoints") or (not f["baseline"] and f["out_pct"]):
            raise ValueError("flows")
    if tool == "query_dns":
        if f["failed_pct"] > 100 or f["generated"] > f["lookups"] or (f["generated_contacted"] and not f["generated"]):
            raise ValueError("dns")
    if tool == "lookup_exposure" and f["class"] not in exposure.CLASSES | {"unknown"}:
        raise ValueError("class")


def reputation(f):
    inf = [x for x in INFRA if x in f["infra"]]          # fixed order, whatever order the facts list them in
    what = " and ".join(INFRA[x] for x in inf)
    if f["feeds"]:
        s = "listed on %s as %s" % (plural(f["feeds"], "threat feed"), CAT[f["category"]])
        if inf:
            s += "; the address is %s" % what
        return s, "supports"
    if inf:
        return "%s, not on any feed" % what, "clears" if set(inf) & CLEARS_INFRA else "none"
    return "not on any feed; no other record", "none"


def flows(f):
    sup = []
    if f["local_scan"]:
        sup.append("the device started connecting to other local devices")
    if f["new_dests"] >= 10:
        sup.append("the device opened connections to %d new hosts since the event" % f["new_dests"])
    if f["baseline"] and f["out_pct"] >= 300:
        sup.append("outbound traffic from the device is %d times its usual volume for this hour" % (f["out_pct"] // 100))
    if f["periodic_new"]:
        sup.append("new periodic connections started from the device")
    if sup:
        return "; ".join(sup), "supports"
    if f["explained"] == "owner_job":
        return "the traffic matches a job the owner registered for this device", "clears"
    if f["explained"] == "vendor_endpoints":
        return "only the device's known update and cloud endpoints appear", "clears"
    if not f["baseline"]:
        return "no baseline for this device yet; %s since the event" % plural(f["new_dests"], "new destination"), "none"
    return "%s since the event; outbound volume %d%% of its usual for this hour" % (plural(f["new_dests"], "new destination"), f["out_pct"]), "none"


def dns(f):
    sup = []
    if f["generated"] >= 5:
        sup.append("%d random-looking names, %s" % (f["generated"], "one resolved and was contacted" if f["generated_contacted"] else "none was contacted"))
    if f["long_subdomains"]:
        sup.append("a burst of long subdomains of one domain, like data in names")
    if f["lookups"] >= 20 and f["failed_pct"] > 50:
        sup.append("%d%% of %d lookups failed" % (f["failed_pct"], f["lookups"]))
    if sup:
        return "; ".join(sup), "supports"
    if f["vendor_only"]:
        return "only the vendor's own update and telemetry names", "clears"
    return "%d lookups, %s seen for the first time, %d%% failed" % (f["lookups"], plural(f["new_names"], "name"), f["failed_pct"]), "none"


def exposure_result(alias, f, path=exposure.DEFAULT):
    res = exposure.lookup(f["class"], f["product"] or None, path)
    line = exposure.render(alias, res)
    sent = line.split(": ", 1)[1]
    return sent, ("supports" if res["class"] != "unknown" and res["product_match"] else "none")


def result(tool, alias, f):
    """-> (RESULT line, outcome). Raises ValueError on invalid facts (the harness then writes nothing and types none)."""
    validate(tool, f)
    if tool == "lookup_exposure":
        s, o = exposure_result(alias, f)
    else:
        s, o = {"lookup_reputation": reputation, "query_flows": flows, "query_dns": dns}[tool](f)
    return "RESULT %s %s: %s" % (tool, alias, s), o


def check():
    v = [("lookup_reputation", dict(feeds=2, category="malware_c2", infra=["none"]), "listed on two threat feeds as malware infrastructure", "supports"),
         ("lookup_reputation", dict(feeds=0, category="none", infra=["vendor_cloud"]), "the device maker's own cloud service, not on any feed", "clears"),
         ("lookup_reputation", dict(feeds=0, category="none", infra=["hosting"]), "a shared hosting provider, not on any feed", "none"),
         ("lookup_reputation", dict(feeds=0, category="none", infra=["none"]), "not on any feed; no other record", "none"),
         ("query_flows", dict(baseline=True, new_dests=0, out_pct=95, local_scan=False, periodic_new=False, explained="vendor_endpoints"),
          "only the device's known update and cloud endpoints appear", "clears"),
         ("query_flows", dict(baseline=True, new_dests=1, out_pct=100, local_scan=False, periodic_new=False, explained="none"),
          "one new destination since the event; outbound volume 100% of its usual for this hour", "none"),
         ("query_flows", dict(baseline=True, new_dests=40, out_pct=310, local_scan=False, periodic_new=False, explained="owner_job"),
          "the device opened connections to 40 new hosts since the event; outbound traffic from the device is 3 times its usual volume for this hour", "supports"),
         ("query_dns", dict(lookups=200, failed_pct=90, new_names=180, generated=180, generated_contacted=True, long_subdomains=False, vendor_only=False),
          "180 random-looking names, one resolved and was contacted; 90% of 200 lookups failed", "supports"),
         ("query_dns", dict(lookups=12, failed_pct=0, new_names=0, generated=0, generated_contacted=False, long_subdomains=False, vendor_only=True),
          "only the vendor's own update and telemetry names", "clears")]
    bad = 0
    for t, f, s, o in v:
        line, oo = result(t, "R1", f)
        if line != "RESULT %s R1: %s" % (t, s) or oo != o:
            bad += 1; print("MISMATCH", t, line, oo)
    line, oo = result("lookup_reputation", "R1", dict(feeds=0, category="none", infra=["isp", "cdn"]))
    if line != "RESULT lookup_reputation R1: a large content network and part of the owner's internet provider's network, not on any feed" or oo != "clears":
        bad += 1; print("MISMATCH two infra", line, oo)
    for t, f in [("lookup_reputation", dict(feeds=0, category="botnet", infra=["none"])), ("lookup_reputation", dict(feeds=0, category="none", infra="cdn")),
                 ("lookup_reputation", dict(feeds=0, category="none", infra=["none", "cdn"])), ("query_dns", dict(lookups=1))]:
        try:
            result(t, "R1", f); bad += 1; print("ACCEPTED invalid", t)
        except ValueError:
            pass
    print("results86 check: %d vectors, %d problems" % (len(v) + 5, bad))
    return bad == 0


if __name__ == "__main__":
    sys.exit(0 if check() else 1)
