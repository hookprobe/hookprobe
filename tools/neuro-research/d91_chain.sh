#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Doc 91: ftN + results88 under the sign-scoped stop rule (stop91.py) against ftM + results87 under the old rule.
# No training. Waits for the sealed inv-blind v18 (typed), its agreement and a go flag; re-checks the seal; renders v18
# with both tables; runs ftM on dev87 and dev88 and ftN on dev88, once each; gate91.py decides. One look.
# Usage: bash d91_chain.sh <repo tools/neuro-research dir>
set -uo pipefail
T=$1; C=$HOME/.cache/hookprobe-neuro; W=$C/w; M=$C/models; E=$C/inv91
DA=$C/invblind18; NA=$C/invblind18-annot
LS=$W/llamacpp/llama-b12477/llama-server; DOC="$T/../../docs/research/neuro/91_SCOPED_STOP_PREREGISTRATION.md"
mkdir -p "$E"
log() { echo "[$(date '+%F %T')] $*"; }
sha() { shasum -a 256 "$1" | cut -c1-64; }
pin() { [ -s "$1" ] || { log "STOP: missing $1"; exit 3; }; grep -q "$(sha "$1")" "$DOC" || { log "STOP: pin mismatch $1"; exit 3; }; }
need() { [ -s "$1" ] || { log "STOP: missing $1"; exit 3; }; }
for f in "$LS" "$M/ftM-q4_k_m.gguf" "$M/ftN-q4_k_m.gguf" "$T/results86.py" "$T/results87.py" "$T/results88.py" "$T/render88.py" \
         "$T/stop91.py" "$T/inv16_seal.py" "$T/inv_seal.py" "$T/inv_eval.py" "$T/eval/run_eval.py" "$T/guard.py" "$T/exposure.py" \
         "$T/gate91.py" "$T/../../docs/research/neuro/data/entry-paths.json"; do pin "$f"; done
python3 -I "$T/stop91.py" --check || { log "STOP: stop91 self-check failed"; exit 3; }
log "waiting for the seal, the agreement and the go flag"
until [ -s "$DA/SEALED" ] && [ -s "$NA/agreement.json" ] && [ -s "$C/inv91-go" ]; do sleep 60; done
got=$(sha "$DA/blind_cases.jsonl"); [ "$(cat "$DA/SEALED")" = "$got" ] || { log "STOP: set changed after the seal"; exit 4; }
grep -q "$got" "$DOC" || { log "STOP: set hash not in doc 91"; exit 4; }
O1=""; for k in "" 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17; do O1="$O1 $C/invblind$k/blind_cases.jsonl"; done
python3 -I "$T/inv16_seal.py" check "$DA/blind_cases.jsonl" "$E/sealA" $O1 > "$E/seal-recheck.txt" 2>&1
[ "$(grep -c 'PASS' "$E/seal-recheck.txt")" = 2 ] || { log "STOP: seal re-check failed"; exit 4; }
python3 -I "$T/render88.py" "$DA/blind_cases.jsonl" "$E" || exit 5
port=18991
serve() { "$LS" -m "$M/$1-q4_k_m.gguf" --port $port -c 8192 -np 1 -ngl 99 --reasoning off --jinja --no-webui > "$E/srv-$1.log" 2>&1 & sp=$!
  for _ in $(seq 1 300); do curl -sf http://127.0.0.1:$port/health >/dev/null && break; sleep 1; done; }
ev() { python3 -I "$T/inv_eval.py" --cases "$E/$2.jsonl" --url http://127.0.0.1:$port/v1 --guard A --json "$E/$1-$2.json" > "$E/$1-$2.txt" 2>&1; need "$E/$1-$2.json"; }
serve ftM; ev ftM dev87; ev ftM dev88; kill $sp; wait $sp 2>/dev/null; log "ftM done"
serve ftN; ev ftN dev88; kill $sp; wait $sp 2>/dev/null; log "ftN done"
python3 -I "$T/gate91.py" "$DA/blind_cases.jsonl" "$E/dev87.jsonl" "$E/dev88.jsonl" "$E/outcomes87.json" "$E/outcomes88.json" \
  "$E/ftM-dev87.json" "$E/ftM-dev88.json" "$E/ftN-dev88.json" "$NA/agreement.json" "$T" "$E/GATE.md"
log "DOC 91 DONE"
