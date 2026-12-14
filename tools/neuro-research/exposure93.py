#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 93: `lookup_exposure` with one added clause, the count of CISA-automatable weaknesses (doc 92, SSVC).

exposure.py stays the device's sentence; this module wraps it, unchanged, and reads entry-paths-v2.json (doc 92). The
facts it shares with exposure.py (entries, recent, ransomware, top entry, product matches, caveat) are identical on v1
and v2 (doc 92 §8, A1/A3). The only difference is one clause inside the parenthesis:

  v1: (1 added in the last 2 years, 11 used by ransomware)
  v2: (1 added in the last 2 years, 11 used by ransomware, 20 exploitable automatically according to CISA)

`automatable` counts the class's network-reachable KEV rows whose CISA SSVC says Automatable = yes: the weaknesses an
attacker can exploit at scale without a human, as scanners and botnets do. It is a class-level count, like the
ransomware count: it says "devices like this", never "this device".
Usage: python3 -I exposure93.py --check
       python3 -I exposure93.py <class> [product words...]"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import exposure  # noqa: E402

V2 = os.path.join(os.path.dirname(exposure.DEFAULT), "entry-paths-v2.json")
CLAUSE = ", %d exploitable automatically according to CISA)"


def lookup(device_class, product=None, path=V2):
    res = dict(exposure.lookup(device_class, product, path))
    if res["class"] == "unknown":
        res["automatable"] = 0
        return res
    rows, _ = exposure.load(path)
    res["automatable"] = sum(1 for r in rows if r["class"] == res["class"] and (r.get("ssvc") or {}).get("automatable") == "yes")
    return res


def render(alias, res):
    line = exposure.render(alias, res)
    if res["class"] == "unknown":
        return line
    head = "used by ransomware)"
    assert line.count(head) == 1, line
    return line.replace(head, "used by ransomware" + CLAUSE % res["automatable"], 1)


def check():
    n = 0
    for c in sorted(exposure.CLASSES) + ["unknown", "no-such-class"]:
        for prod in (None, "Synology DiskStation", "Hikvision", "TP-Link Archer", "QNAP NAS", "Fortinet FortiOS", "x"):
            old = exposure.render("H1", exposure.lookup(c, prod))
            res = lookup(c, prod)
            new = render("H1", res)
            if res["class"] == "unknown":
                assert new == old, (c, prod)
            else:
                assert new.replace(CLAUSE % res["automatable"], ")", 1) == old, (c, prod, old, new)
                assert new.count("exploitable automatically") == 1
            n += 1
    assert lookup("nas")["automatable"] > 0 and lookup("unknown")["automatable"] == 0
    print("exposure93 check: %d renders; v2 = v1 plus exactly one clause; unknown unchanged: PASS" % n)


if __name__ == "__main__":
    if sys.argv[1:] == ["--check"]:
        check()
    else:
        print(render("H1", lookup(sys.argv[1], " ".join(sys.argv[2:]) or None)))
