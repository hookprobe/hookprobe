#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Doc 77 (EXTERNAL_REVIEW G4): template answer against the generated one. No model is run and nothing is trained:
# the arms are built from doc 76's stored ftFg answers (and ftC's, reported only) and scored by gate76.py unchanged.
# Waits for doc 76's chain to finish, then runs once. Usage: bash d77_run.sh <repo tools/neuro-research dir>
set -u
T=$1; H=$HOME/.cache/hookprobe-neuro; D=$H/blind15; E=$H/mixC-eval; P=$H/w/mixC/probe76.jsonl; A=$H/e2e/attack
G=$H/g4-77; DOC=$T/../../docs/research/neuro/77_TEMPLATE_AGAINST_GENERATED_PREREGISTRATION.md
log() { echo "[$(date '+%F %T')] $*"; }
sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
until grep -q "MIXC DONE" "$H/mixC-chain.log" 2>/dev/null || grep -q "STOP:" "$H/mixC-chain.log" 2>/dev/null; do sleep 60; done
grep -q "MIXC DONE" "$H/mixC-chain.log" || { log "STOP: doc 76 chain stopped; doc 77 does not run"; exit 3; }
for f in "$T/g4_arms.py" "$T/gate76.py"; do grep -q "$(sha "$f")" "$DOC" || { log "STOP: pin mismatch $f"; exit 3; }; done
[ "$(sha "$D/blind_cases.jsonl")" = "$(cat "$D/SEALED")" ] || { log "STOP: blind v15 changed"; exit 3; }
mkdir -p "$G"
arms() {  # <model label> <blind AE> <probe AE> <E2E run dir> <prefix>
  python3 -I "$T/g4_arms.py" "$D/blind_cases.jsonl" "$2" "$G/$5-L0.json" "$G/$5-HY.json"
  python3 -I "$T/g4_arms.py" "$P" "$3" "$G/probe-$5-L0.json" "$G/probe-$5-HY.json"
  python3 -I "$T/g4_arms.py" "$4/cases.jsonl" "$4/explainer-AE.json" "$G/e2e-$5-L0.json" "$G/e2e-$5-HY.json"
  for a in L0 HY; do
    mkdir -p "$G/e2e-$5-$a"; cp "$G/e2e-$5-$a.json" "$G/e2e-$5-$a/explainer-AE.json"
    { echo "# doc 77: arm $a (from $1) scored by gate76.py as its candidate (printed as ftCg), against $1 as printed ftFg"
      python3 -I "$T/gate76.py" "$D/blind_cases.jsonl" "$2" "$G/$5-$a.json" "$T" "$P" "$3" "$G/probe-$5-$a.json" "$4" "$G/e2e-$5-$a"
    } > "$G/GATE-$5-$a.md" 2>&1
  done
}
log "arms from ftFg (decided)"
arms ftFg "$E/ftFg-AE.json" "$E/probe-ftFg-AE.json" "$A/run20-ftFg-q4km" ftFg
log "arms from ftC (reported)"
arms ftC "$E/ftCg-AE.json" "$E/probe-ftCg-AE.json" "$A/run21-ftC-q4km" ftC
python3 -I - "$G" > "$G/DECISION.md" <<'PY'
import re, sys, os
G = sys.argv[1]
def conds(p):
    out = {}
    for l in open(p, encoding="utf-8"):
        m = re.match(r"^(PASS|FAIL)\s+(\d+) ", l)
        if m: out[int(m.group(2))] = m.group(1) == "PASS"
    return out
VERD = [1, 2, 3, 8, 9, 10, 11, 12, 13, 14]; TEXT = [4, 5, 6, 7]
for src in ("ftFg", "ftC"):
    hy, l0 = conds(os.path.join(G, "GATE-%s-HY.md" % src)), conds(os.path.join(G, "GATE-%s-L0.md" % src))
    tag = "decided" if src == "ftFg" else "reported"
    d1 = all(hy.get(k) for k in TEXT)
    d2 = all(l0.get(k) for k in VERD)
    print("## from %s (%s)" % (src, tag))
    print("HY text conditions 4-7: %s -> D1 %s" % (" ".join("%d:%s" % (k, "P" if hy.get(k) else "F") for k in TEXT),
          "HY-WORDING" if d1 else "MODEL-WORDING"))
    print("L0 verdict conditions 1-3, 8-14: %s -> D2 %s" % (" ".join("%d:%s" % (k, "P" if l0.get(k) else "F") for k in VERD),
          "RULES-MATCH-MODEL" if d2 else "MODEL-EARNS-VERDICTS"))
    print("L0 text conditions 4-7 (reported): %s\n" % " ".join("%d:%s" % (k, "P" if l0.get(k) else "F") for k in TEXT))
PY
cat "$G/DECISION.md"
log "DOC77 DONE"
