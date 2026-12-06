#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Doc 78 (EXTERNAL_REVIEW G1): does a larger or different model read the alert better? Prompted models, NO training:
# Qwen3 0.6B / 1.7B / 4B / 8B / 14B, granite-3.3 2B / 8B, SmolLM3 3B, plus the incumbent ftFg and the constant-answer
# baseline L0. Every model as Q4_K_M under llama-server with the harness's JSON-schema grammar, closed mode, guard A
# then E (doc 76's protocol), on the sealed blind v16, probe78 and the E2E capture; gate78.py decides.
# Usage: bash d78_chain.sh <repo tools/neuro-research dir>
set -uo pipefail
T=$1; C=$HOME/.cache/hookprobe-neuro; W=$C/w; M=$C/models; G=$M/g1; D=$C/blind16; E=$C/g1-78; A=$C/e2e/attack
LS=$W/llamacpp/llama-b12477/llama-server; LQ=$W/llamacpp/llama-b12477/llama-quantize; PY=$W/venv/bin/python
FG4=$C/share-conductor/ftFg-q4_k_m.gguf; DOC="$T/../../docs/research/neuro/78_SIZE_AND_FAMILY_PREREGISTRATION.md"
PCAP=$A/BelkinCamera-injected_b4750eece5a9.pcap
mkdir -p "$E"
log() { echo "[$(date '+%F %T')] $*"; }
need() { [ -s "$1" ] || { log "STOP: missing $1"; exit 3; }; }
sha() { shasum -a 256 "$1" | cut -c1-64; }
pin() { need "$1"; grep -q "$(sha "$1")" "$DOC" || { log "STOP: pin mismatch $1 ($(sha "$1"))"; exit 3; }; }
for f in "$LS" "$LQ" "$FG4" "$M/base17-q8_0.gguf" "$M/teacher/Qwen3-14B-Q4_K_M.gguf" "$G/Qwen3-0.6B-Q8_0.gguf" "$G/Qwen3-4B-Q4_K_M.gguf" \
         "$G/Qwen3-8B-Q4_K_M.gguf" "$G/granite-3.3-2b-instruct-Q4_K_M.gguf" "$G/granite-3.3-8b-instruct-Q4_K_M.gguf" "$G/SmolLM3-Q4_K_M.gguf" \
         "$T/gen_events74.py" "$T/eval/run_eval.py" "$T/guard_offline.py" "$T/g4_arms.py" "$T/gate78.py" "$T/t1_compare.py" \
         "$T/blind16_seal.py" "$T/e2e_neuro.sh" "$T/e2e_neuro.py" "$PCAP"; do pin "$f"; done
log "requantize the two Q8_0 bases to Q4_K_M (as doc 76 did for ftC)"
[ -s "$G/qwen3-0.6b-q4_k_m.gguf" ] || "$LQ" --allow-requantize "$G/Qwen3-0.6B-Q8_0.gguf" "$G/qwen3-0.6b-q4_k_m.gguf" Q4_K_M > "$E/quant-06.log" 2>&1 || exit 3
[ -s "$G/qwen3-1.7b-q4_k_m.gguf" ] || "$LQ" --allow-requantize "$M/base17-q8_0.gguf" "$G/qwen3-1.7b-q4_k_m.gguf" Q4_K_M > "$E/quant-17.log" 2>&1 || exit 3
shasum -a 256 "$G/qwen3-0.6b-q4_k_m.gguf" "$G/qwen3-1.7b-q4_k_m.gguf"
python3 -I "$T/gen_events74.py" --probe --seed 7810 --out "$E/probe78.jsonl" || exit 3
pin "$E/probe78.jsonl"
log "waiting for the sealed blind v16 ($D/SEALED)"
until [ -s "$D/SEALED" ]; do sleep 60; done
want=$(cat "$D/SEALED"); got=$(sha "$D/blind_cases.jsonl")
[ "$want" = "$got" ] || { log "STOP: blind v16 hash $got != sealed $want"; exit 4; }
grep -q "$got" "$DOC" || { log "STOP: blind v16 hash not in doc 78"; exit 4; }
python3 -I "$T/blind16_seal.py" "$D/blind_cases.jsonl" "$T" "$C" "$E/probe78.jsonl" "$W/mixC/probe76.jsonl" "$W/mixC/all_cases.jsonl" \
  > "$E/seal-recheck.txt" 2>&1 || { log "STOP: blind v16 seal re-check failed (see $E/seal-recheck.txt)"; exit 4; }
# name:gguf, in size order; run numbers 22.. for the E2E capture
MODELS="qwen3-0.6b:$G/qwen3-0.6b-q4_k_m.gguf qwen3-1.7b:$G/qwen3-1.7b-q4_k_m.gguf ftFg:$FG4 granite-2b:$G/granite-3.3-2b-instruct-Q4_K_M.gguf
smollm3-3b:$G/SmolLM3-Q4_K_M.gguf qwen3-4b:$G/Qwen3-4B-Q4_K_M.gguf granite-8b:$G/granite-3.3-8b-instruct-Q4_K_M.gguf
qwen3-8b:$G/Qwen3-8B-Q4_K_M.gguf qwen3-14b:$M/teacher/Qwen3-14B-Q4_K_M.gguf"
port=18997; run=22; SPECS=""
for m in $MODELS; do
  n=${m%%:*}; g=${m#*:}
  if [ ! -s "$E/probe-$n-AE.json" ]; then
    "$LS" -m "$g" --port $port -c 8192 -np 1 -ngl 99 --reasoning off --no-webui > "$E/srv-$n.log" 2>&1 & sp=$!
    for _ in $(seq 1 300); do curl -sf http://127.0.0.1:$port/health >/dev/null && break; sleep 1; done
    for set in blind:$D/blind_cases.jsonl probe:$E/probe78.jsonl; do
      k=${set%%:*}; cs=${set#*:}; pre=$n; [ "$k" = probe ] && pre=probe-$n
      python3 -I "$T/eval/run_eval.py" --backend openai --url http://127.0.0.1:$port/v1 --model x --mode closed --guard A \
        --cases "$cs" --max-tokens 700 --workers 1 --json "$E/$pre-A.json" > "$E/$pre-A.txt" 2>&1
      python3 -I "$T/guard_offline.py" "$cs" "$E/$pre-A.json" "$E/$pre-AE.json"
      need "$E/$pre-AE.json"
    done
    kill $sp; wait $sp 2>/dev/null
  fi
  R=$A/run$run-$n-q4km
  [ -s "$R/explainer-AE.json" ] || bash "$T/e2e_neuro.sh" "$R" "$g" "$LS" "$PY" "$PCAP" > "$A/run$run.log" 2>&1
  need "$R/explainer-AE.json"
  SPECS="$SPECS $n=$(stat -f %z "$g"):$E/$n-AE.json:$E/probe-$n-AE.json:$R"
  log "$n done (E2E run $run)"; run=$((run + 1))
done
log "constant-answer baseline L0 (from ftFg's stored answers, as doc 77)"
python3 -I "$T/g4_arms.py" "$D/blind_cases.jsonl" "$E/ftFg-AE.json" "$E/L0-AE.json" "$E/x-HY.json"
python3 -I "$T/g4_arms.py" "$E/probe78.jsonl" "$E/probe-ftFg-AE.json" "$E/probe-L0-AE.json" "$E/x-probe-HY.json"
R=$A/run24-ftFg-q4km; mkdir -p "$E/e2e-L0"
python3 -I "$T/g4_arms.py" "$R/cases.jsonl" "$R/explainer-AE.json" "$E/e2e-L0/explainer-AE.json" "$E/x-e2e-HY.json"
rm -f "$E"/x-*.json
python3 -I "$T/gate78.py" "$D/blind_cases.jsonl" "$E/probe78.jsonl" "$T" "$E/GATE.md" $SPECS \
  "L0=0:$E/L0-AE.json:$E/probe-L0-AE.json:$E/e2e-L0" > /dev/null
cat "$E/GATE.md"
log "G1 DONE"
