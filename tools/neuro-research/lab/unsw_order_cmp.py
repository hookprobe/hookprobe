#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# UNSW time-order re-check (docs/research/neuro/data/unsw-time-order-recheck.md), 2026-12-10.
"""Flatten each orig/sorted JSON pair and list differing leaves per tool (numbers only; no addresses in inputs)."""
import json, os, sys, glob, collections
T = os.path.expanduser("~/.cache/hookprobe-neuro/tocheck")
def flat(x, p=""):
    if isinstance(x, dict):
        for k, v in x.items(): yield from flat(v, p + "." + str(k) if p else str(k))
    elif isinstance(x, list) and all(not isinstance(i, (dict, list)) for i in x):
        yield p, tuple(x)
    elif isinstance(x, list):
        for i, v in enumerate(x): yield from flat(v, "%s[%d]" % (p, i))
    else: yield p, x
def load(f):
    out = {}
    for i, l in enumerate(open(f)):
        l = l.strip()
        if l.startswith("{"): out.update({"%d:%s" % (i, k): v for k, v in flat(json.loads(l))})
    return out
for tool in sys.argv[1:]:
    nd = 0; diffs = collections.Counter(); ex = {}
    for fo in sorted(glob.glob("%s/orig/%s/*.json" % (T, tool))):
        d = os.path.basename(fo)[:-5]; fs = "%s/sorted/%s/%s.json" % (T, tool, d)
        a, b = load(fo), load(fs); nd += 1
        for k in sorted(set(a) | set(b)):
            if a.get(k) != b.get(k):
                diffs[d] += 1; ex.setdefault(d, []).append((k, a.get(k), b.get(k)))
    print("== %s: %d devices, %d differ" % (tool, nd, len(diffs)))
    for d, n in diffs.most_common():
        print("  %s %d:" % (d.split("_")[0], n), "; ".join("%s %s->%s" % e for e in ex[d][:int(os.environ.get("N", "8"))]))
