#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 92 acceptance, intel-data's part: A5, A6, A7 on a built lookup against the previous one.

  A5  every row of the old cve.jsonl: cwe / cvss / vendor / product / kev that were set are unchanged, and no
      old row is missing. Reported, not judged: rows whose `src` gained fill-in sources, and rows where the
      old `src` is not a prefix of the new one (cisa-kev is always listed last, so a fill-in source that
      fills a KEV row lands before it; first build: 1 row, CVE-2022-29464).
  A6  per fill-in source: rows where it filled at least one field no earlier source filled (it is in `src`
      only then), split into new rows and gaps filled in old rows. Keep bar: >= 50 rows.
  A7  no string value longer than 256 characters and no description / summary / details key, in any
      .jsonl table of the new build (warninglists.jsonl entries are domain/IP list items, checked too).

Usage: doc92_acceptance.py OLD_BUILD_DIR NEW_BUILD_DIR [--out report.json]
Exit 1 when A5 or A7 fails (doc 92: those stop the change); A6 is reported, the keep decision is applied
by removing a source from lookup.FILL_ONLY and rebuilding.
"""
import argparse
import collections
import json
import os
import sys

TEXT_KEYS = {"description", "summary", "details"}
KEEP_BAR = 50
FIELDS = ("cwe", "cvss", "vendor", "product", "kev")


def _rows(path):
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            yield json.loads(line)


def a5(old, new_by_cve):
    bad, src_bad, src_grew, missing = collections.Counter(), [], 0, 0
    examples = []
    for o in old:
        n = new_by_cve.get(o["cve"])
        if n is None:
            missing += 1
            continue
        for k in FIELDS:
            set_before = o[k] not in (None, []) if k != "kev" else True
            if set_before and o[k] != n[k]:
                bad[k] += 1
                if len(examples) < 5:
                    examples.append({"cve": o["cve"], "field": k, "old": o[k], "new": n[k]})
        if n["src"] != o["src"]:
            src_grew += 1
            if n["src"][:len(o["src"])] != o["src"]:
                src_bad.append(o["cve"])
    return {"pass": not bad and not missing, "changed_fields": dict(bad), "rows_missing": missing, "examples": examples,
            "info_src_gained_sources": src_grew, "info_src_not_prefix": src_bad[:20], "info_src_not_prefix_count": len(src_bad)}


def a6(old_by_cve, new, sources):
    out = {}
    for s in sources:
        new_rows = filled_old = 0
        fields = collections.Counter()
        for n in new:
            if s not in n["src"]:
                continue
            o = old_by_cve.get(n["cve"])
            if o is None:
                new_rows += 1
            else:
                filled_old += 1
                for k in ("cwe", "cvss", "vendor"):
                    if o[k] in (None, []) and n[k] not in (None, []):
                        fields[k] += 1
        total = new_rows + filled_old
        out[s] = {"rows": total, "new_rows": new_rows, "gaps_filled_in_old_rows": filled_old,
                  "old_row_fields_filled": dict(fields), "keep": total >= KEEP_BAR}
    return out


def a7(build):
    long_values, text_keys, scanned = 0, collections.Counter(), {}
    examples = []

    def walk(v, path, f):
        nonlocal long_values
        if isinstance(v, dict):
            for k, x in v.items():
                if k in TEXT_KEYS:
                    text_keys[f"{f}:{k}"] += 1
                walk(x, path + [k], f)
        elif isinstance(v, list):
            for x in v:
                walk(x, path, f)
        elif isinstance(v, str) and len(v) > 256:
            long_values += 1
            if len(examples) < 5:
                examples.append({"file": f, "path": ".".join(path), "len": len(v)})

    for f in sorted(os.listdir(build)):
        if not f.endswith(".jsonl"):
            continue
        n = 0
        for r in _rows(os.path.join(build, f)):
            walk(r, [], f)
            n += 1
        scanned[f] = n
    return {"pass": long_values == 0 and not text_keys, "long_values": long_values, "text_keys": dict(text_keys),
            "rows_scanned": scanned, "examples": examples}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("old")
    ap.add_argument("new")
    ap.add_argument("--out")
    a = ap.parse_args()
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from heqkdata import lookup
    old = list(_rows(os.path.join(a.old, "cve.jsonl")))
    new = list(_rows(os.path.join(a.new, "cve.jsonl")))
    old_by = {r["cve"]: r for r in old}
    new_by = {r["cve"]: r for r in new}
    with open(os.path.join(a.new, "manifest.json")) as f:
        man = json.load(f)
    fill = [s for s in lookup.FILL_ONLY if s in man["sources"]]
    rep = {"old": os.path.basename(a.old.rstrip("/")), "new": man["version"],
           "rows": {"old": len(old), "new": len(new), "kev_old": sum(r["kev"] for r in old), "kev_new": sum(r["kev"] for r in new)},
           "A5": a5(old, new_by), "A6": a6(old_by, new, fill), "A7": a7(a.new),
           "licence_source": man.get("licence_source"), "refused": man.get("refused")}
    text = json.dumps(rep, indent=1, sort_keys=True)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            f.write(text + "\n")
    print(text)
    return 0 if rep["A5"]["pass"] and rep["A7"]["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
