#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 86: render the typed set inv-blind v10 two ways. Prints counts only.
  AUTH: each RESULT line carries the author's own sentence (`text`), as in every earlier investigation set.
  DEV:  each RESULT line is written by results86.result from the typed facts, as the device would write it.
RESULT lines go right before the REST line, in the author's order. Writes <out>/auth.jsonl, <out>/dev.jsonl and
<out>/dev-outcomes.json ({case id: [outcome per RESULT line]}).
Usage: python3 -I render86.py <typed cases> <out dir>"""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import results86  # noqa: E402
SRC, OUT = sys.argv[1:3]
os.makedirs(OUT, exist_ok=True)


def place(ctx, lines):
    rows = ctx.split("\n")
    k = max([i for i, l in enumerate(rows) if l.startswith("REST")] or [len(rows)])
    return "\n".join(rows[:k] + lines + rows[k:])


auth, dev, outc, n = [], [], {}, 0
for l in open(SRC, encoding="utf-8"):
    if not l.strip():
        continue
    c = json.loads(l)
    base = {k: c[k] for k in ("id", "lang", "task", "question", "gold")}
    a = ["RESULT %s %s: %s" % (r["tool"], r["alias"], r["text"]) for r in c["results"]]
    d = [results86.result(r["tool"], r["alias"], r["facts"]) for r in c["results"]]
    auth.append(dict(base, context=place(c["context"], a)))
    dev.append(dict(base, context=place(c["context"], [x[0] for x in d])))
    outc[c["id"]] = [x[1] for x in d]; n += len(d)
for name, rows in (("auth", auth), ("dev", dev)):
    open(os.path.join(OUT, name + ".jsonl"), "w", encoding="utf-8").write("".join(json.dumps(x, ensure_ascii=False) + "\n" for x in rows))
json.dump(outc, open(os.path.join(OUT, "dev-outcomes.json"), "w"), indent=0)
cnt = {}
for v in outc.values():
    for o in v:
        cnt[o] = cnt.get(o, 0) + 1
print("rendered %d cases, %d RESULT lines; device outcomes %s" % (len(dev), n, dict(sorted(cnt.items()))))
