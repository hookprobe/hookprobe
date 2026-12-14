#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 93: the mirror's vector file for the automatable clause (results93 / exposure93). Only lookup_exposure changes,
so these are exposure vectors: every class (and unknown) x product strings that give no match, a fictional match-free
name, and real products that do match KEV rows. Each row carries the line, the outcome and the class's automatable
count, so the mirror's per-class table and its render are both checked. Deterministic, no randomness.
Usage: python3 -I results93_vectors.py <out.jsonl>"""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import exposure, exposure93, results93  # noqa: E402

PRODUCTS = ("", "Nimbus HomeCam 2", "Synology DiskStation", "Hikvision", "TP-Link Archer", "QNAP NAS", "Fortinet FortiOS",
            "Cisco NX-OS", "Microsoft Windows", "Apple iOS")
rows = []
for cl in sorted(exposure.CLASSES | {"unknown"}):
    for prod in PRODUCTS:
        f = {"class": cl, "product": prod}
        line, outcome = results93.result("lookup_exposure", "H1", f)
        rows.append({"tool": "lookup_exposure", "alias": "H1", "facts": f, "line": line, "outcome": outcome,
                     "automatable": exposure93.lookup(cl, prod or None)["automatable"]})
open(sys.argv[1], "w").write("".join(json.dumps(x, ensure_ascii=False, sort_keys=True) + "\n" for x in rows))
print("%d vectors; supports %d; with the clause %d" % (len(rows), sum(r["outcome"] == "supports" for r in rows),
                                                      sum("exploitable automatically" in r["line"] for r in rows)))
