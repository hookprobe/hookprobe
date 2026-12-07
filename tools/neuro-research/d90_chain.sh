#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Doc 90: ftN + results88 (the operator's rulings as typed outcomes) against ftM + results87, under the stop rule.
# No training. Waits for the sealed inv-blind v16 (typed) and v17, both agreements and a go flag; re-checks the seals;
# renders v16 with both tables; runs ftM and ftN once each on dev87, dev88 and v17; gate90.py decides. One look.
# Usage: bash d90_chain.sh <repo tools/neuro-research dir>
set -uo pipefail
T=$1; C=$HOME/.cache/hookprobe-neuro; W=$C/w; M=$C/models; E=$C/inv90
DA=$C/invblind16; NA=$C/invblind16-annot; DB=$C/invblind17; NB=$C/invblind17-annot
LS=$W/llamacpp/llama-b12477/llama-server; DOC="$T/../../docs/research/neuro/90_RESULTS88_RULINGS_PREREGISTRATION.md"
mkdir -p "$E"
log() { echo "[$(date '+%F %T')] $*"; }
sha() { shasum -a 256 "$1" | cut -c1-64; }
pin() { [ -s "$1" ] || { log "STOP: missing $1"; exit 3; }; grep -q "$(sha "$1")" "$DOC" || { log "STOP: pin mismatch $1"; exit 3; }; }
need() { [ -s "$1" ] || { log "STOP: missing $1"; exit 3; }; }
for f in "$LS" "$M/ftM-q4_k_m.gguf" "$M/ftN-q4_k_m.gguf" "$T/results86.py" "$T/results87.py" "$T/results88.py" "$T/render88.py" \
         "$T/inv16_seal.py" "$T/inv_seal.py" "$T/inv_eval.py" "$T/eval/run_eval.py" "$T/guard.py" "$T/exposure.py" "$T/gate90.py" \
         "$T/../../docs/research/neuro/data/entry-paths.json"; do pin "$f"; done
log "waiting for both seals, both agreements and the go flag"
until [ -s "$DA/SEALED" ] && [ -s "$DB/SEALED" ] && [ -s "$NA/agreement.json" ] && [ -s "$NB/agreement.json" ] && [ -s "$C/inv90-go" ]; do sleep 60; done
for d in "$DA" "$DB"; do
  got=$(sha "$d/blind_cases.jsonl"); [ "$(cat "$d/SEALED")" = "$got" ] || { log "STOP: $d changed after the seal"; exit 4; }
  grep -q "$got" "$DOC" || { log "STOP: $d hash not in doc 90"; exit 4; }
done
O1=""; for k in "" 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do O1="$O1 $C/invblind$k/blind_cases.jsonl"; done
python3 -I "$T/inv16_seal.py" check "$DA/blind_cases.jsonl" "$E/sealA" $O1 "$DB/blind_cases.jsonl" > "$E/sealA-recheck.txt" 2>&1
[ "$(grep -c 'PASS' "$E/sealA-recheck.txt")" = 2 ] || { log "STOP: set A seal re-check failed"; exit 4; }
INV_SET=v3 python3 -I "$T/inv_seal.py" check "$DB/blind_cases.jsonl" $O1 "$DA/blind_cases.jsonl" > "$E/sealB-recheck.txt" 2>&1
grep -q 'SEAL CHECKS: PASS' "$E/sealB-recheck.txt" || { log "STOP: set B seal re-check failed"; exit 4; }
python3 -I "$T/render88.py" "$DA/blind_cases.jsonl" "$E" || exit 5
port=18990
for m in ftM ftN; do
  "$LS" -m "$M/$m-q4_k_m.gguf" --port $port -c 8192 -np 1 -ngl 99 --reasoning off --jinja --no-webui > "$E/srv-$m.log" 2>&1 & sp=$!
  for _ in $(seq 1 300); do curl -sf http://127.0.0.1:$port/health >/dev/null && break; sleep 1; done
  for k in dev87 dev88; do
    python3 -I "$T/inv_eval.py" --cases "$E/$k.jsonl" --url http://127.0.0.1:$port/v1 --guard A --json "$E/$m-$k.json" > "$E/$m-$k.txt" 2>&1
  done
  python3 -I "$T/inv_eval.py" --cases "$DB/blind_cases.jsonl" --url http://127.0.0.1:$port/v1 --guard A --json "$E/$m-B.json" > "$E/$m-B.txt" 2>&1
  kill $sp; wait $sp 2>/dev/null
  for k in dev87 dev88 B; do need "$E/$m-$k.json"; done; log "$m done"
done
python3 -I "$T/gate90.py" "$DA/blind_cases.jsonl" "$E/dev87.jsonl" "$E/dev88.jsonl" "$E/outcomes87.json" "$E/outcomes88.json" \
  "$E/ftM-dev87.json" "$E/ftM-dev88.json" "$E/ftN-dev87.json" "$E/ftN-dev88.json" "$DB/blind_cases.jsonl" "$E/ftM-B.json" "$E/ftN-B.json" \
  "$NA/agreement.json" "$NB/agreement.json" "$T" "$E/GATE.md"
log "DOC 90 DONE"
