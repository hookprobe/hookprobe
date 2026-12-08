#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 92 §4 acceptance for the entry-path table (Neuro's part: A1, A2, A3, A4, A7). A5 and A6 are intel-data's (cve.jsonl).

  A1  the existing kev_rows: class, entry, entry_source, impact, ransomware, date_added byte-identical to the old table
      (also cve, vendor, product, and the row order)
  A2  reach changes only unknown -> a CVSS attack vector, each with reach_source "cisa-adp"
  A3  exposure.render() for all 10 classes (no product) and an unknown class: identical, except where a row left
      reach "unknown" (then listed)
  A4  SSVC coverage on kev_rows and ssvc_rows per class: reported, no pass mark
  A7  no string longer than 256 characters and no description/summary/details key anywhere in the new table
Exit 0 iff A1, A2, A3, A7 pass. Usage: python3 -I check92.py <old entry-paths.json> <new entry-paths json>
"""
import collections, json, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import exposure  # noqa: E402

A1_KEYS = ("cve", "vendor", "product", "class", "entry", "entry_source", "impact", "ransomware", "date_added")
TEXT_KEYS = {"description", "summary", "details"}


def walk(x, path="$"):
    if isinstance(x, dict):
        for k, v in x.items():
            yield path + "." + k, k, v
            yield from walk(v, path + "." + k)
    elif isinstance(x, list):
        for i, v in enumerate(x):
            yield from walk(v, "%s[%d]" % (path, i))


def main(old_p, new_p):
    old, new = json.load(open(old_p)), json.load(open(new_p))
    ok = True
    o, n = old["kev_rows"], new["kev_rows"]
    bad = [i for i in range(max(len(o), len(n)))
           if i >= len(o) or i >= len(n) or any(o[i][k] != n[i][k] for k in A1_KEYS)]
    print("A1 kev_rows %d -> %d; rows differing on %s: %d" % (len(o), len(n), ",".join(A1_KEYS), len(bad)))
    ok &= not bad
    moved = [(a["cve"], a["reach"], b["reach"], b.get("reach_source")) for a, b in zip(o, n) if a["reach"] != b["reach"]]
    a2_bad = [m for m in moved if m[1] != "unknown" or m[3] != "cisa-adp"]
    print("A2 reach changes %d (unknown -> known via cisa-adp); violations %d" % (len(moved), len(a2_bad)))
    ok &= not a2_bad
    left = {m[0] for m in moved}
    diffs = []
    for c in sorted(exposure.CLASSES) + ["no-such-class"]:
        r0 = exposure.render("H1", exposure.lookup(c, None, old_p))
        r1 = exposure.render("H1", exposure.lookup(c, None, new_p))
        if r0 != r1:
            diffs.append(c)
    explained = all(any(r["class"] == c and r["cve"] in left for r in n) for c in diffs)
    print("A3 render differs for %d of %d classes %s; all explained by rows that left reach unknown: %s" % (
        len(diffs), len(exposure.CLASSES) + 1, diffs, explained))
    ok &= (not diffs) or explained
    with_ssvc = [r for r in n if r.get("ssvc")]
    print("A4 kev_rows with ssvc %d / %d; exploitation %s; automatable %s" % (
        len(with_ssvc), len(n), dict(collections.Counter(r["ssvc"]["exploitation"] for r in with_ssvc)),
        dict(collections.Counter(r["ssvc"]["automatable"] for r in with_ssvc))))
    sr = new.get("ssvc_rows", [])
    print("A4 ssvc_rows (outside KEV, exploitation active) %d; by class %s; automatable %s" % (
        len(sr), dict(collections.Counter(r["class"] for r in sr).most_common()),
        dict(collections.Counter(r["ssvc"]["automatable"] for r in sr))))
    long_s = [p for p, k, v in walk(new) if isinstance(v, str) and len(v) > 256]
    text_k = [p for p, k, v in walk(new) if k in TEXT_KEYS]
    print("A7 strings > 256 chars %d; description/summary/details keys %d" % (len(long_s), len(text_k)))
    ok &= not long_s and not text_k
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:3]))
