#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 74 vocabulary check, run by the chain before training (doc 73 proposal 3).
STOP (exit 1) when:
- any case of the NEW data (the builder-made files) is off the device's card grammar (cardgrammar74.py); or
- any builder field below appears fewer than MIN times in the training mix's user prompts.
Reported, not gating: the field counts of the replayed (older, hand-written) components.
Usage: python3 -I vocab74.py <mix train.jsonl> <new case file>..."""
import collections, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cardgrammar74 as cg  # noqa: E402

NEED = ["rst", "fail", "fanout_hosts", "fanout_ports", "periodic", "cv", "out", "nxdomain", "distinct", "label_entropy"]
MIN = 20
train, new = sys.argv[1], sys.argv[2:]
bad = 0
for p in new:
    for l in open(p, encoding="utf-8"):
        if l.strip():
            bad += bool(cg.violations(json.loads(l)["context"]))
f = collections.Counter()
for l in open(train, encoding="utf-8"):
    f += cg.fields(json.loads(l)["messages"][1]["content"])
low = {k: f[k] for k in NEED if f[k] < MIN}
off = {k: v for k, v in f.items() if not k.startswith(":") and k not in cg.BUILDER_FIELDS}
print("new data off-grammar: %d; builder fields in training: %s" % (bad, {k: f[k] for k in NEED}))
print("reported: non-builder fields in training (from replayed components): %s" % dict(sorted(off.items(), key=lambda x: -x[1])[:15]))
if bad or low:
    print("VOCAB: STOP (off-grammar %d; below %d: %s)" % (bad, MIN, low)); sys.exit(1)
print("VOCAB: OK")
