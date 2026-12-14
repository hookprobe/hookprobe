#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 94 section 5: score the kernel's detectors per CICIoT2023 attack class, from the detbench summary lines only
(per-hit flow lines are ignored, so no lab address reaches the output).

B = the rules with at least one alert event on a benign corpus (benign-1..N).
Per attack corpus, the events on its ATTACK-labelled frames (not "background"):
  HIT    at least one event from a rule outside B;
  NOISY  events, but only from rules in B;
  MISS   no event.
Also: attack-frame drop share per corpus; on the benign corpora, frames dropped (separation bar: at most 0.01%) and
alert events per hour of replayed capture time.
Usage: m94_score.py <out dir>
"""
import collections, json, os, re, sys

OUT = sys.argv[1]
NOT_ATT = ("benign", "background")


def counts(rest):
    return {k: int(v) for k, v in re.findall(r"(\S+)=(\d+)", rest)}


rows = {}
for f in sorted(os.listdir(os.path.join(OUT, "raw"))):
    if not f.endswith(".console"):
        continue
    c = f[:-8]
    txt = open(os.path.join(OUT, "raw", f), errors="replace").read()
    conv = json.load(open(os.path.join(OUT, "work", c, "convert.json")))
    fr = {m.group(1): (int(m.group(2)), int(m.group(3)))
          for m in re.finditer(r"\[DETBENCH\] label=(\S+) frames=(\d+) drops=(\d+)", txt)}
    ev = {}
    for m in re.finditer(r'\[DETBENCH\] rule=(\d+) msg="([^"]*)"([^\n]*)', txt):
        ev[int(m.group(1))] = (m.group(2), counts(m.group(3)))
    rows[c] = dict(done="[DETBENCH] DONE" in txt, fr=fr, ev=ev, conv=conv)

benign = [c for c in rows if c.startswith("benign-")]
B = sorted({r for c in benign for r, (_, n) in rows[c]["ev"].items() if n.get("benign", 0)})
print("# Doc 94 score\n")
print("Benign rule set B (any event on a benign corpus): %s\n" % (", ".join(map(str, B)) or "none"))
print("## Benign corpora\n")
print("| corpus | replayed | frames | dropped | alert events | capture hours | events per hour |")
print("|---|---|---|---|---|---|---|")
tf = td = te = 0; th = 0.0
for c in benign:
    r = rows[c]; f, d = r["fr"].get("benign", (0, 0))
    e = sum(n.get("benign", 0) for _, n in r["ev"].values())
    h = ((r["conv"].get("last_ts_us") or 0) - (r["conv"].get("first_ts_us") or 0)) / 3.6e9
    tf += f; td += d; te += e; th += h
    print("| %s | %s | %d | %d (%.4f%%) | %d | %.2f | %.1f |" % (c, "yes" if r["done"] else "**NO**", f, d,
          100 * d / max(1, f), e, h, e / h if h else float("nan")))
sep = 100 * td / max(1, tf)
print("| **all** | | %d | %d (%.4f%%) | %d | %.2f | %.1f |" % (tf, td, sep, te, th, te / th if th else float("nan")))
print("\nSeparation bar (benign frames dropped <= 0.01%%): **%s**\n" % ("PASS" if sep <= 0.01 else "FAIL"))

print("## Attack classes\n")
print("| class | corpus | replayed | attacker rule | attack frames | background frames | outcome | rules on attack frames (events) | attack frames dropped |")
print("|---|---|---|---|---|---|---|---|---|")
tally = collections.Counter(); bycat = collections.defaultdict(collections.Counter)
CAT = lambda c: {"ddos": "DDoS", "dos": "DoS", "mirai": "Mirai", "rc": "Recon", "sp": "Spoofing", "web": "Web",
                 "bf": "BruteForce"}[c.split("-")[0]]
for c in sorted(rows):
    if c in benign:
        continue
    r = rows[c]; lab = [k for k in r["fr"] if k not in NOT_ATT]
    af = sum(r["fr"][k][0] for k in lab); ad = sum(r["fr"][k][1] for k in lab)
    bg = r["fr"].get("background", (0, 0))[0]
    hits = {rid: sum(n.get(k, 0) for k in lab) for rid, (_, n) in r["ev"].items()}
    hits = {k: v for k, v in hits.items() if v}
    out = "MISS" if not hits else ("HIT" if any(k not in B for k in hits) else "NOISY")
    if not r["done"]:
        out = "NOT RUN"
    tally[out] += 1; bycat[CAT(c)][out] += 1
    print("| %s | %s | %s | %s | %d | %d | **%s** | %s | %d (%.2f%%) |" % (
        r["conv"].get("cls"), c, "yes" if r["done"] else "**NO**", r["conv"].get("attacker_rule"), af, bg, out,
        ", ".join("%d (%d)" % kv for kv in sorted(hits.items())) or "-", ad, 100 * ad / max(1, af)))
print("\n## By category\n")
print("| category | HIT | NOISY | MISS | not run |")
print("|---|---|---|---|---|")
for cat in ("DDoS", "DoS", "Mirai", "Recon", "Spoofing", "Web", "BruteForce"):
    t = bycat[cat]
    print("| %s | %d | %d | %d | %d |" % (cat, t["HIT"], t["NOISY"], t["MISS"], t["NOT RUN"]))
print("| **all** | %d | %d | %d | %d |" % (tally["HIT"], tally["NOISY"], tally["MISS"], tally["NOT RUN"]))
