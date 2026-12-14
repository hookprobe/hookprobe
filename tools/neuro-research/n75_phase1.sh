#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Doc 75 phase 1 (one run): do the NUM lines move ftFg's and ftB's verdicts, without training? Spent sets only
# (probe74, blind v14, blind v13, the E2E capture's 22 windows), each model with and without NUM, in one session.
# Q4_K_M, temperature 0, guard A then E (gated figures), then G (edits reported). Ends with phase75.py -> DECISION.md.
# Usage: bash n75_phase1.sh <tools dir>
set -uo pipefail
T=$1; C=$HOME/.cache/hookprobe-neuro; W=$C/w; E=$C/num75; LS=$W/llamacpp/llama-b12477/llama-server
FG4=$C/share-conductor/ftFg-q4_k_m.gguf; FB4=$W/mixB/ftB-q4_k_m.gguf
DOC="$T/../../docs/research/neuro/75_NUM_PRESUMMARY_PREREGISTRATION.md"
log() { echo "[$(date '+%F %T')] $*"; }
need() { [ -s "$1" ] || { log "STOP: missing $1"; exit 3; }; }
sha() { shasum -a 256 "$1" | cut -c1-64; }
pin() { need "$1"; grep -q "$(sha "$1")" "$DOC" || { log "STOP: pin mismatch $1 ($(sha "$1"))"; exit 3; }; }
for f in "$FG4" "$FB4" "$LS" "$T/num75.py" "$T/num75-vectors.jsonl" "$T/cardgrammar74.py" "$T/phase75.py" "$T/eval/run_eval.py" \
         "$T/guard.py" "$T/guard_offline.py" "$T/guard_ground.py" "$T/eval/grounding.py" "$T/t1_compare.py" \
         "$W/mixB/probe74.jsonl" "$C/blind14/blind_cases.jsonl" "$C/blind13/blind_cases.jsonl" \
         "$C/e2e/attack/run18-ftFg-q4km/cases.jsonl"; do pin "$f"; done
python3 -I "$T/num75.py" --check || { log "STOP: num75 self-check"; exit 3; }
mkdir -p "$E/sets"
for s in probe74:$W/mixB/probe74.jsonl b14:$C/blind14/blind_cases.jsonl b13:$C/blind13/blind_cases.jsonl \
         e2e:$C/e2e/attack/run18-ftFg-q4km/cases.jsonl; do
  k=${s%%:*}; f=${s#*:}
  cp "$f" "$E/sets/$k-plain.jsonl"
  python3 -I "$T/num75.py" "$f" "$E/sets/$k-num.jsonl" | tee -a "$E/sets/num-lines.txt" || exit 3
done
port=18997
for m in ftFg:$FG4 ftBg:$FB4; do
  n=${m%%:*}; g=${m#*:}
  "$LS" -m "$g" --port $port -c 8192 -np 1 -ngl 99 --reasoning off --no-webui > "$E/srv-$n.log" 2>&1 & sp=$!
  for _ in $(seq 1 180); do curl -sf http://127.0.0.1:$port/health >/dev/null && break; sleep 1; done
  if [ "$n" = ftFg ]; then
    log "prompt tokens with and without NUM (the server's tokenizer)"
    python3 -I - "$E" $port <<'PY' > "$E/tokens.txt"
import json, sys, urllib.request
E, port = sys.argv[1], sys.argv[2]
def ntok(t):
    rq = urllib.request.Request("http://127.0.0.1:%s/tokenize" % port, json.dumps({"content": t}).encode(), {"Content-Type": "application/json"})
    return len(json.load(urllib.request.urlopen(rq))["tokens"])
for k in ("probe74", "b14", "b13", "e2e"):
    a = [json.loads(l)["context"] for l in open("%s/sets/%s-plain.jsonl" % (E, k))]
    b = [json.loads(l)["context"] for l in open("%s/sets/%s-num.jsonl" % (E, k))]
    d = [ntok(y) - ntok(x) for x, y in zip(a, b)]
    base = [ntok(x) for x in a]
    print("%s: %d contexts, context tokens mean %.1f; NUM adds mean %.1f, max %d tokens" % (k, len(d), sum(base) / len(base), sum(d) / len(d), max(d)))
PY
  fi
  for k in probe74 b14 b13 e2e; do
    for a in plain num; do
      o=$E/$n-$k-$a; cs=$E/sets/$k-$a.jsonl
      log "$n $k $a"
      python3 -I "$T/eval/run_eval.py" --backend openai --url http://127.0.0.1:$port/v1 --model x --mode closed --guard A \
        --cases "$cs" --max-tokens 700 --workers 1 --json "$o-A.json" > "$o-A.txt" 2>&1
      python3 -I "$T/guard_offline.py" "$cs" "$o-A.json" "$o-AE.json" > /dev/null
      python3 -I "$T/guard_ground.py" "$cs" "$o-AE.json" "$o-AEG.json" > "$o-G.txt"
      need "$o-AE.json"
    done
  done
  kill $sp; wait $sp 2>/dev/null
done
python3 -I "$T/phase75.py" "$E" "$T" | tee "$E/DECISION.md"
log "NUM75 PHASE 1 DONE"
