#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 93: render the typed set inv-blind v19 with both exposure sentences. Prints counts only.
  dev88: results88 (exposure as the device writes it now)
  dev93: results93 (results88 with exposure93's one added clause)
Enforces, before any model sees the set:
  - every case has at least one lookup_exposure result (the set's design);
  - every typed outcome is the same in both forms;
  - the two contexts differ only on lookup_exposure RESULT lines, and only by the one clause.
Writes <out>/{auth,dev88,dev93}.jsonl and <out>/outcomes88.json ({case id: [outcome per RESULT line]}).
Usage: python3 -I render93.py <typed cases> <out dir>"""
import collections, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import exposure93, results88, results93  # noqa: E402
SRC, OUT = sys.argv[1:3]
os.makedirs(OUT, exist_ok=True)


def place(ctx, lines):
    rows = ctx.split("\n")
    k = max([i for i, l in enumerate(rows) if l.startswith("REST")] or [len(rows)])
    return "\n".join(rows[:k] + lines + rows[k:])


out = {"auth": [], "dev88": [], "dev93": []}; oc = {}
fail = []; cls = collections.Counter(); prod = 0; differ = 0
for l in open(SRC, encoding="utf-8"):
    if not l.strip():
        continue
    c = json.loads(l)
    base = {k: c[k] for k in ("id", "lang", "task", "question", "gold")}
    d8 = [results88.result(r["tool"], r["alias"], r["facts"]) for r in c["results"]]
    d9 = [results93.result(r["tool"], r["alias"], r["facts"]) for r in c["results"]]
    ex = [r for r in c["results"] if r["tool"] == "lookup_exposure"]
    if not ex:
        fail.append("case without an exposure result")
    for r in ex:
        cls[r["facts"]["class"]] += 1; prod += bool(r["facts"]["product"])
    if [x[1] for x in d8] != [x[1] for x in d9]:
        fail.append("typed outcome differs")
    for r, a, b in zip(c["results"], d8, d9):
        if r["tool"] != "lookup_exposure" and a[0] != b[0]:
            fail.append("non-exposure sentence differs")
        if r["tool"] == "lookup_exposure" and a[0] != b[0] and b[0].count("exploitable automatically") != 1:
            fail.append("exposure differs by more than the clause")
    differ += any(a[0] != b[0] for a, b in zip(d8, d9))
    out["auth"].append(dict(base, context=place(c["context"], ["RESULT %s %s: %s" % (r["tool"], r["alias"], r["text"]) for r in c["results"]])))
    out["dev88"].append(dict(base, context=place(c["context"], [x[0] for x in d8])))
    out["dev93"].append(dict(base, context=place(c["context"], [x[0] for x in d9])))
    oc[c["id"]] = [x[1] for x in d8]
for k, rows in out.items():
    open(os.path.join(OUT, k + ".jsonl"), "w", encoding="utf-8").write("".join(json.dumps(x, ensure_ascii=False) + "\n" for x in rows))
json.dump(oc, open(os.path.join(OUT, "outcomes88.json"), "w"), indent=0)
cnt = {o: sum(v.count(o) for v in oc.values()) for o in ("clears", "none", "supports")}
print("rendered %d cases; outcomes %s; exposure results %d (with a product %d), by class %s; cases whose two forms differ %d"
      % (len(out["dev88"]), cnt, sum(cls.values()), prod, dict(cls.most_common()), differ))
if fail:
    print("FAIL: %s" % dict(collections.Counter(fail)))
    sys.exit(2)
print("render93: PASS")
