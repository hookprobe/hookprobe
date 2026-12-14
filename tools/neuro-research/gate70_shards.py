#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 70: split a case file into K contiguous shards, merge the shard answer files back in case order, and compare
two runs' answers (ignoring latency/timing fields).
  split <cases.jsonl> <K> <out prefix>          writes <prefix>.0.jsonl ... <prefix>.K-1.jsonl
  merge <cases.jsonl> <out.json> <shard json>...  run_eval shards are lists; inv_eval shards are {"results": [...]};
                                                the merged file keeps the shards' shape. STOP if any case is missing.
  same <run a> <run b>                          how many cases have byte-identical answers (fields not starting "_")
"""
import json, sys


def rows(p):
    j = json.load(open(p))
    return (j["results"], True) if isinstance(j, dict) else (j, False)


def split(cases, k, prefix):
    ls = [l for l in open(cases, encoding="utf-8") if l.strip()]
    n = len(ls); k = int(k)
    for i in range(k):
        open("%s.%d.jsonl" % (prefix, i), "w", encoding="utf-8").write("".join(ls[i * n // k:(i + 1) * n // k]))
    print("split %d cases into %d shards" % (n, k))


def merge(cases, out, shards):
    ids = [json.loads(l)["id"] for l in open(cases, encoding="utf-8") if l.strip()]
    got, wrapped = {}, False
    for s in shards:
        rs, wrapped = rows(s)
        for r in rs:
            got[r["id"]] = r
    miss = [i for i in ids if i not in got]
    if miss:
        sys.exit("STOP: %d cases missing from the shards" % len(miss))
    res = [got[i] for i in ids]
    json.dump({"results": res} if wrapped else res, open(out, "w"), ensure_ascii=False)
    errs = sum(1 for r in res if any("_error" in (o or {}) for o in r.get("outputs", [])))
    print("merged %d cases into %s; request errors %d" % (len(res), out, errs))


def same(a, b):
    ra, _ = rows(a); rb, _ = rows(b)
    key = lambda r: json.dumps([{k: v for k, v in (o or {}).items() if not k.startswith("_")} for o in r.get("outputs", [])],
                               sort_keys=True, ensure_ascii=False)
    A = {r["id"]: key(r) for r in ra}; B = {r["id"]: key(r) for r in rb}
    ids = sorted(set(A) & set(B))
    print("identical answers: %d of %d" % (sum(A[i] == B[i] for i in ids), len(ids)))


if __name__ == "__main__":
    a = sys.argv[1:]
    if len(a) == 4 and a[0] == "split":
        split(a[1], a[2], a[3])
    elif len(a) >= 4 and a[0] == "merge":
        merge(a[1], a[2], a[3:])
    elif len(a) == 3 and a[0] == "same":
        same(a[1], a[2])
    else:
        sys.exit(__doc__)
