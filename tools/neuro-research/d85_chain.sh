#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Doc 85: rule R1-L (login band only) on a fresh sealed set lb1. Waits for the seal and the second annotator's
# agreement, re-checks both, runs ftFg Q4_K_M once (llama-server, closed mode, guard A then E, doc 76's protocol),
# applies R1-L offline and lets gate85.py decide. One look.
# Usage: bash d85_chain.sh <repo tools/neuro-research dir>
set -uo pipefail
T=$1; C=$HOME/.cache/hookprobe-neuro; W=$C/w; D=$C/lb1; N=$C/lb1-annot; E=$C/lb85
LS=$W/llamacpp/llama-b12477/llama-server; FG4=$C/share-conductor/ftFg-q4_k_m.gguf
DOC="$T/../../docs/research/neuro/85_LOGIN_BAND_PREREGISTRATION.md"
mkdir -p "$E"
log() { echo "[$(date '+%F %T')] $*"; }
sha() { shasum -a 256 "$1" | cut -c1-64; }
pin() { [ -s "$1" ] || { log "STOP: missing $1"; exit 3; }; grep -q "$(sha "$1")" "$DOC" || { log "STOP: pin mismatch $1"; exit 3; }; }
for f in "$LS" "$FG4" "$T/eval/run_eval.py" "$T/guard_offline.py" "$T/r1_floor.py" "$T/r1l_floor.py" "$T/num75.py" \
         "$T/cardgrammar74.py" "$T/gate85.py" "$T/lb1_seal.py" "$T/lb1_sample.py"; do pin "$f"; done
log "waiting for the sealed lb1 ($D/SEALED) and the agreement ($N/agreement.json)"
until [ -s "$D/SEALED" ] && [ -s "$N/agreement.json" ] && [ -s "$C/lb85-go" ]; do sleep 60; done
want=$(cat "$D/SEALED"); got=$(sha "$D/blind_cases.jsonl")
[ "$want" = "$got" ] || { log "STOP: lb1 hash $got != sealed $want"; exit 4; }
grep -q "$got" "$DOC" || { log "STOP: lb1 hash not in doc 85"; exit 4; }
python3 -I "$T/lb1_seal.py" "$D/blind_cases.jsonl" "$T" "$C" "$C/g1-78/probe78.jsonl" "$W/mixC/probe76.jsonl" "$W/mixC/all_cases.jsonl" \
  > "$E/seal-recheck.txt" 2>&1 || { log "STOP: seal re-check failed"; exit 4; }
port=18985
"$LS" -m "$FG4" --port $port -c 8192 -np 1 -ngl 99 --reasoning off --no-webui > "$E/srv.log" 2>&1 & sp=$!
for _ in $(seq 1 300); do curl -sf http://127.0.0.1:$port/health >/dev/null && break; sleep 1; done
python3 -I "$T/eval/run_eval.py" --backend openai --url http://127.0.0.1:$port/v1 --model x --mode closed --guard A \
  --cases "$D/blind_cases.jsonl" --max-tokens 700 --workers 1 --json "$E/ftFg-A.json" > "$E/ftFg-A.txt" 2>&1
kill $sp; wait $sp 2>/dev/null
python3 -I "$T/guard_offline.py" "$D/blind_cases.jsonl" "$E/ftFg-A.json" "$E/ftFg-AE.json" || exit 5
python3 -I "$T/r1l_floor.py" "$D/blind_cases.jsonl" "$E/ftFg-AE.json" "$E/ftFg-R1L.json" || exit 5
python3 -I "$T/gate85.py" "$D/blind_cases.jsonl" "$E/ftFg-AE.json" "$E/ftFg-R1L.json" "$N/agreement.json" "$T" "$E/GATE.md"
log "DOC 85 DONE"
