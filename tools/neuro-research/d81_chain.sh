#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Doc 81 (EXTERNAL_REVIEW G2): generative tool calls (inv_eval.py) against closed-set classification (inv_closed.py),
# for ftM (the deployed investigator) and the Qwen3 0.6B / 1.7B bases, all Q4_K_M, guard A, on the sealed inv-blind v9.
# Usage: bash d81_chain.sh <repo tools/neuro-research dir>
set -uo pipefail
T=$1; C=$HOME/.cache/hookprobe-neuro; W=$C/w; M=$C/models; D=$C/invblind9; E=$C/g2-81
LS=$W/llamacpp/llama-b12477/llama-server; DOC="$T/../../docs/research/neuro/81_CLOSED_SET_TOOL_CHOICE_PREREGISTRATION.md"
mkdir -p "$E"
log() { echo "[$(date '+%F %T')] $*"; }
need() { [ -s "$1" ] || { log "STOP: missing $1"; exit 3; }; }
sha() { shasum -a 256 "$1" | cut -c1-64; }
pin() { need "$1"; grep -q "$(sha "$1")" "$DOC" || { log "STOP: pin mismatch $1 ($(sha "$1"))"; exit 3; }; }
for f in "$LS" "$M/ftM-q4_k_m.gguf" "$M/g1/qwen3-0.6b-q4_k_m.gguf" "$M/g1/qwen3-1.7b-q4_k_m.gguf" "$T/inv_eval.py" "$T/inv_closed.py" \
         "$T/gate81.py" "$T/inv_seal.py" "$T/eval/run_eval.py" "$T/guard.py"; do pin "$f"; done
log "waiting for the sealed inv-blind v9 ($D/SEALED)"
until [ -s "$D/SEALED" ]; do sleep 60; done
got=$(sha "$D/blind_cases.jsonl"); [ "$(cat "$D/SEALED")" = "$got" ] || { log "STOP: set changed after the seal"; exit 4; }
grep -q "$got" "$DOC" || { log "STOP: set hash not in doc 81"; exit 4; }
O=""; for k in "" 2 3 4 5 6 7 8; do O="$O $C/invblind$k/blind_cases.jsonl"; done
INV_SET=v3 python3 -I "$T/inv_seal.py" check "$D/blind_cases.jsonl" $O > "$E/seal-recheck.txt" 2>&1 || { log "STOP: seal re-check failed"; exit 4; }
port=18999
for m in ftM:$M/ftM-q4_k_m.gguf 0.6b:$M/g1/qwen3-0.6b-q4_k_m.gguf 1.7b:$M/g1/qwen3-1.7b-q4_k_m.gguf; do
  n=${m%%:*}; g=${m#*:}
  "$LS" -m "$g" --port $port -c 8192 -np 1 -ngl 99 --reasoning off --jinja --no-webui > "$E/srv-$n.log" 2>&1 & sp=$!
  for _ in $(seq 1 300); do curl -sf http://127.0.0.1:$port/health >/dev/null && break; sleep 1; done
  python3 -I "$T/inv_eval.py" --cases "$D/blind_cases.jsonl" --url http://127.0.0.1:$port/v1 --guard A --json "$E/GEN-$n.json" > "$E/GEN-$n.txt" 2>&1
  python3 -I "$T/inv_closed.py" --cases "$D/blind_cases.jsonl" --url http://127.0.0.1:$port/v1 --guard A --json "$E/CLS-$n.json" > "$E/CLS-$n.txt" 2>&1
  need "$E/GEN-$n.json"; need "$E/CLS-$n.json"
  kill $sp; wait $sp 2>/dev/null; log "$n done"
done
python3 -I "$T/gate81.py" "$D/blind_cases.jsonl" "$T" "$E/GATE.md" GEN-ftM="$E/GEN-ftM.json" CLS-ftM="$E/CLS-ftM.json" \
  GEN-0.6b="$E/GEN-0.6b.json" CLS-0.6b="$E/CLS-0.6b.json" GEN-1.7b="$E/GEN-1.7b.json" CLS-1.7b="$E/CLS-1.7b.json"
log "G2 DONE"
