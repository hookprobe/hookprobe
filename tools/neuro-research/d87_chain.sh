#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Doc 87: device-written RESULT sentences (results87, flows fixed) against the author's own, on the sealed typed set inv-blind v11.
# Waits for the seal, the annotator's agreement, the labeller's outcomes on the AUTH sentences and a go flag; re-checks
# the seal; renders AUTH and DEV; runs ftM Q4_K_M once on each (llama-server --jinja, inv_eval, guard A, doc 81's
# protocol); gate87.py decides. One look.
# Usage: bash d87_chain.sh <repo tools/neuro-research dir>
set -uo pipefail
T=$1; C=$HOME/.cache/hookprobe-neuro; W=$C/w; M=$C/models; D=$C/invblind11; N=$C/invblind11-annot; LB=$C/invblind11-outc; E=$C/inv87
LS=$W/llamacpp/llama-b12477/llama-server; DOC="$T/../../docs/research/neuro/87_FLOWS_PRECEDENCE_PREREGISTRATION.md"
mkdir -p "$E"
log() { echo "[$(date '+%F %T')] $*"; }
sha() { shasum -a 256 "$1" | cut -c1-64; }
pin() { [ -s "$1" ] || { log "STOP: missing $1"; exit 3; }; grep -q "$(sha "$1")" "$DOC" || { log "STOP: pin mismatch $1"; exit 3; }; }
for f in "$LS" "$M/ftM-q4_k_m.gguf" "$T/inv_eval.py" "$T/eval/run_eval.py" "$T/guard.py" "$T/exposure.py" "$T/results86.py" "$T/results87.py" \
         "$T/render87.py" "$T/gate87.py" "$T/inv11_seal.py" "$T/inv_seal.py" "$T/inv_outcomes.py" "$T/../../docs/research/neuro/data/entry-paths.json"; do pin "$f"; done
log "waiting for the seal, the agreement, the labeller's outcomes and the go flag"
until [ -s "$D/SEALED" ] && [ -s "$N/agreement.json" ] && [ -s "$LB/outcomes.json" ] && [ -s "$C/inv87-go" ]; do sleep 60; done
got=$(sha "$D/blind_cases.jsonl"); [ "$(cat "$D/SEALED")" = "$got" ] || { log "STOP: set changed after the seal"; exit 4; }
grep -q "$got" "$DOC" || { log "STOP: set hash not in doc 87"; exit 4; }
O=""; for k in "" 2 3 4 5 6 7 8 9 10; do O="$O $C/invblind$k/blind_cases.jsonl"; done
python3 -I "$T/inv11_seal.py" check "$D/blind_cases.jsonl" "$E/seal" $O > "$E/seal-recheck.txt" 2>&1
[ "$(grep -c 'PASS' "$E/seal-recheck.txt")" = 2 ] || { log "STOP: seal re-check failed"; exit 4; }
python3 -I "$T/render87.py" "$D/blind_cases.jsonl" "$E" || exit 5
port=18987
"$LS" -m "$M/ftM-q4_k_m.gguf" --port $port -c 8192 -np 1 -ngl 99 --reasoning off --jinja --no-webui > "$E/srv.log" 2>&1 & sp=$!
for _ in $(seq 1 300); do curl -sf http://127.0.0.1:$port/health >/dev/null && break; sleep 1; done
for k in auth dev; do
  python3 -I "$T/inv_eval.py" --cases "$E/$k.jsonl" --url http://127.0.0.1:$port/v1 --guard A --json "$E/ftM-$k.json" > "$E/ftM-$k.txt" 2>&1
  [ -s "$E/ftM-$k.json" ] || { log "STOP: no $k run"; kill $sp; exit 5; }
done
kill $sp; wait $sp 2>/dev/null
python3 -I "$T/gate87.py" "$D/blind_cases.jsonl" "$E/auth.jsonl" "$E/dev.jsonl" "$E/ftM-auth.json" "$E/ftM-dev.json" "$LB/outcomes.json" \
  "$E/dev-outcomes.json" "$E/dev-outcomes-isp.json" "$N/agreement.json" "$T" "$E/GATE.md"
log "DOC 87 DONE"
