#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 99 section 5: score doc 94's rerun from the detbench summary lines only (per-hit flow lines are ignored, so no
lab address reaches the output).

N = doc 94 section 10.3's known-noise rules {1, 2, 3, 111, 121}; B = the rules with an event on the benign corpus.
Per attack corpus, events on its ATTACK-labelled frames (not "background"):
  HIT    at least one event from a rule outside B and N;  NOISY  events, all from B or N;  MISS  no event.
Gates:
  G1 R-M8  rule 135 is not in B, and has an event on attack frames in at least 6 of the 8 R-M8 corpora;
  G2 R-M9  rule 134 has an event on attack frames in both TCP-flood corpora;
  G3 REG   every REG corpus is a HIT with its doc 94 rule family (SYN floods: 301 or 130; UDP floods: 132);
  G4 R-M7  benign frames dropped on the benign corpus <= 0.01%.
Usage: m99_score.py <out dir>
"""
import collections, json, os, re, sys

OUT = sys.argv[1]
N = {1, 2, 3, 111, 121}
NOT_ATT = ("benign", "background")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ciciot_hqdb import SHORT  # noqa: E402

sel = json.load(open(os.path.join(OUT, "select", "selection.json")))["selection"]
ROLE = {SHORT[s["class"]]: s["role"] for s in sel if s["class"] != "BenignTraffic"}
FAMILY = {"ddos-syn": {301, 130}, "ddos-synonymip": {301, 130}, "dos-syn": {301, 130},
          "ddos-udp": {132}, "dos-udp": {132}, "mirai-udpplain": {132}}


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
    ev = {int(m.group(1)): counts(m.group(3))
          for m in re.finditer(r'\[DETBENCH\] rule=(\d+) msg="([^"]*)"([^\n]*)', txt)}
    rows[c] = dict(done="[DETBENCH] DONE" in txt, fr=fr, ev=ev, conv=conv)

benign = [c for c in rows if c.startswith("benign-")]
B = sorted({r for c in benign for r, n in rows[c]["ev"].items() if n.get("benign", 0)})
print("# Doc 99 score\n")
print("Noise rules N (doc 94 section 10.3): %s" % ", ".join(map(str, sorted(N))))
print("Benign rule set B (any event on the benign corpus): %s\n" % (", ".join(map(str, B)) or "none"))
print("## Benign corpus\n")
print("| corpus | replayed | frames | dropped | alert events | events per rule | capture hours | events per hour |")
print("|---|---|---|---|---|---|---|---|")
tf = td = 0
for c in benign:
    r = rows[c]; f, d = r["fr"].get("benign", (0, 0))
    per = {k: n.get("benign", 0) for k, n in r["ev"].items() if n.get("benign", 0)}
    e = sum(per.values())
    h = ((r["conv"].get("last_ts_us") or 0) - (r["conv"].get("first_ts_us") or 0)) / 3.6e9
    tf += f; td += d
    print("| %s | %s | %d | %d (%.4f%%) | %d | %s | %.2f | %.1f |" % (c, "yes" if r["done"] else "**NO**", f, d,
          100 * d / max(1, f), e, ", ".join("%d (%d)" % kv for kv in sorted(per.items())) or "-", h,
          e / h if h else float("nan")))
sep = 100 * td / max(1, tf)
g4 = bool(benign) and all(rows[c]["done"] for c in benign) and sep <= 0.01

print("\n## Attack corpora\n")
print("| role | class | corpus | replayed | attacker rule | attack frames | background frames | outcome | rules on attack frames (events) | attack frames dropped |")
print("|---|---|---|---|---|---|---|---|---|---|")
res = {}
for c in sorted(rows, key=lambda c: (ROLE.get(c, "~"), c)):
    if c in benign:
        continue
    r = rows[c]; lab = [k for k in r["fr"] if k not in NOT_ATT]
    af = sum(r["fr"][k][0] for k in lab); ad = sum(r["fr"][k][1] for k in lab)
    bg = r["fr"].get("background", (0, 0))[0]
    hits = {rid: sum(n.get(k, 0) for k in lab) for rid, n in r["ev"].items()}
    hits = {k: v for k, v in hits.items() if v}
    out = "MISS" if not hits else ("HIT" if any(k not in B and k not in N for k in hits) else "NOISY")
    if not r["done"]:
        out = "NOT RUN"
    res[c] = (out, hits)
    print("| %s | %s | %s | %s | %s | %d | %d | **%s** | %s | %d (%.2f%%) |" % (
        ROLE.get(c, "?"), r["conv"].get("cls"), c, "yes" if r["done"] else "**NO**", r["conv"].get("attacker_rule"),
        af, bg, out, ", ".join("%d (%d)" % kv for kv in sorted(hits.items())) or "-", ad, 100 * ad / max(1, af)))

m8 = [c for c in ROLE if ROLE[c] == "R-M8"]
m9 = [c for c in ROLE if ROLE[c] == "R-M9"]
reg = [c for c in ROLE if ROLE[c] == "REG"]
n135 = sum(1 for c in m8 if c in res and res[c][0] != "NOT RUN" and 135 in res[c][1])
g1 = 135 not in B and n135 >= 6
g2 = all(c in res and 134 in res[c][1] for c in m9)
g3 = all(c in res and res[c][0] == "HIT" and FAMILY[c] & set(res[c][1]) for c in reg)
print("\n## Gates\n")
print("| gate | rule | result |")
print("|---|---|---|")
print("| G1 | R-M8: 135 not in B, and 135 on attack frames in >= 6 of %d R-M8 corpora | **%s** (%d of %d; 135 %s B) |"
      % (len(m8), "PASS" if g1 else "FAIL", n135, len(m8), "in" if 135 in B else "not in"))
print("| G2 | R-M9: 134 on attack frames in both TCP floods | **%s** (%s) |" % ("PASS" if g2 else "FAIL",
      ", ".join("%s %s" % (c, "yes" if c in res and 134 in res[c][1] else "no") for c in sorted(m9))))
print("| G3 | REG: every regression flood a HIT with its doc 94 rule family | **%s** (%d of %d) |" % (
      "PASS" if g3 else "FAIL", sum(1 for c in reg if c in res and res[c][0] == "HIT" and FAMILY[c] & set(res[c][1])),
      len(reg)))
print("| G4 | R-M7: benign frames dropped <= 0.01%% | **%s** (%.4f%%) |" % ("PASS" if g4 else "FAIL", sep))
print("\nOverall: **%s**" % ("PASS" if g1 and g2 and g3 and g4 else "FAIL"))
