#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 93: the device's RESULT tables = results88 with exposure's sentence from exposure93 (one added clause).
Every other tool, every fact rule and every typed outcome is results88's, byte for byte. Exposure's outcome is
unchanged: `supports` with a known class and a product match, else `none`; never `clears` (R4).
Usage: python3 -I results93.py --check"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import exposure, exposure93, results88  # noqa: E402

CARD = results88.CARD


def result(tool, alias, f):
    """-> (RESULT line, outcome). Raises ValueError on invalid facts, as results88 does."""
    line, outcome = results88.result(tool, alias, f)
    if tool != "lookup_exposure":
        return line, outcome
    res = exposure93.lookup(f["class"], f["product"] or None)
    new = exposure93.render(alias, res)
    return new, outcome


def check():
    results88.check() if hasattr(results88, "check") else None
    exposure93.check()
    n = 0
    for cl in sorted(exposure.CLASSES | {"unknown"}):
        for prod in ("", "Synology DiskStation", "Hikvision DS-2CD", "TP-Link Archer C7", "unknown thing"):
            f = {"class": cl, "product": prod}
            a, b = results88.result("lookup_exposure", "H2", f), result("lookup_exposure", "H2", f)
            assert a[1] == b[1], (cl, prod)
            assert (a[0] == b[0]) == (cl == "unknown"), (cl, prod)
            n += 1
    for tool, f in (("lookup_reputation", dict(feeds=0, category="none", infra=["isp"], inbound=False, blocked=False, all_failed=False)),
                    ("query_dns", dict(lookups=40, failed_pct=0, new_names=0, generated=0, generated_contacted=False,
                                       long_subdomains=False, vendor_only=True)),
                    ("query_flows", dict(baseline=True, new_dests=0, out_pct=100, local_scan=False, periodic_new=False, explained="none"))):
        assert result(tool, "R1" if tool == "lookup_reputation" else "H1", f) == \
            results88.result(tool, "R1" if tool == "lookup_reputation" else "H1", f)
        n += 1
    print("results93 check: %d cases; outcomes = results88; only known-class exposure sentences differ: PASS" % n)


if __name__ == "__main__":
    if sys.argv[1:] == ["--check"]:
        check()
