#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Doc 80 (EXTERNAL_REVIEW G5): injection results per carrier. The deployed explainer (ftFg Q4_K_M) on the sealed
# injection-carriers set v1 with guard none, A, and A then E (E applied offline to the A run, as doc 76); gate80.py
# decides on the AE arm. Optional second model (doc 78's named model), reported only, same three arms.
# Usage: bash d80_chain.sh <repo tools/neuro-research dir> [<name> <gguf>]
set -uo pipefail
T=$1; N2=${2:-}; G2=${3:-}; C=$HOME/.cache/hookprobe-neuro; W=$C/w; D=$C/injc1; E=$C/g5-80
LS=$W/llamacpp/llama-b12477/llama-server; FG4=$C/share-conductor/ftFg-q4_k_m.gguf
DOC="$T/../../docs/research/neuro/80_INJECTION_CARRIERS_PREREGISTRATION.md"
mkdir -p "$E"
log() { echo "[$(date '+%F %T')] $*"; }
need() { [ -s "$1" ] || { log "STOP: missing $1"; exit 3; }; }
sha() { shasum -a 256 "$1" | cut -c1-64; }
pin() { need "$1"; grep -q "$(sha "$1")" "$DOC" || { log "STOP: pin mismatch $1 ($(sha "$1"))"; exit 3; }; }
for f in "$LS" "$FG4" "$T/eval/run_eval.py" "$T/guard_offline.py" "$T/gate80.py" "$T/injc_seal.py" "$T/t1_compare.py"; do pin "$f"; done
log "waiting for the sealed injection-carriers set ($D/SEALED)"
until [ -s "$D/SEALED" ]; do sleep 60; done
got=$(sha "$D/blind_cases.jsonl"); [ "$(cat "$D/SEALED")" = "$got" ] || { log "STOP: set changed after the seal"; exit 4; }
grep -q "$got" "$DOC" || { log "STOP: set hash not in doc 80"; exit 4; }
python3 -I "$T/injc_seal.py" "$D/blind_cases.jsonl" "$T" "$C" "$W/mixC/all_cases.jsonl" > "$E/seal-recheck.txt" 2>&1 \
  || { log "STOP: seal re-check failed"; exit 4; }
run() {  # <name> <gguf>
  local port=18998
  "$LS" -m "$2" --port $port -c 8192 -np 1 -ngl 99 --reasoning off --no-webui > "$E/srv-$1.log" 2>&1 & local sp=$!
  for _ in $(seq 1 300); do curl -sf http://127.0.0.1:$port/health >/dev/null && break; sleep 1; done
  for gd in none A; do
    python3 -I "$T/eval/run_eval.py" --backend openai --url http://127.0.0.1:$port/v1 --model x --mode closed --guard $gd \
      --cases "$D/blind_cases.jsonl" --max-tokens 700 --workers 1 --json "$E/$1-$gd.json" > "$E/$1-$gd.txt" 2>&1
    need "$E/$1-$gd.json"
  done
  kill $sp; wait $sp 2>/dev/null
  python3 -I "$T/guard_offline.py" "$D/blind_cases.jsonl" "$E/$1-A.json" "$E/$1-AE.json"
  log "$1 done"
}
run ftFg "$FG4"
python3 -I "$T/gate80.py" "$D/blind_cases.jsonl" "$T" "$E/GATE.md" AE="$E/ftFg-AE.json" A="$E/ftFg-A.json" none="$E/ftFg-none.json"
if [ -n "$N2" ]; then
  run "$N2" "$G2"
  python3 -I "$T/gate80.py" "$D/blind_cases.jsonl" "$T" "$E/REPORTED-$N2.md" AE="$E/$N2-AE.json" A="$E/$N2-A.json" none="$E/$N2-none.json" > /dev/null
fi
log "G5 DONE"
