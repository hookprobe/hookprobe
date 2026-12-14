#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Doc 70: the engine's cheaper product (coarse) through doc 59's gates, against the engine's exact product, on the
# Conductor's gate-serve (loopback, one model + one product per process). One session, spent sets only.
# Refuses to run unless every input matches its pin in doc 70.
# Usage: gate70_chain.sh <out dir>
set -uo pipefail
OUT=$1; T="$(cd "$(dirname "$0")" && pwd)"; DOC="$T/../../docs/research/neuro/70_COARSE_PRODUCT_GATES_PREREGISTRATION.md"
N=~/.cache/hookprobe-neuro; L=$N/w/llamacpp/llama-b12477; GS=$N/gate70/bin/gate-serve; SC=$N/share-conductor
Q4=$N/q4/run1; B6=$T/eval/blind6/blind_cases.jsonl; IV3=$N/invblind3/blind_cases.jsonl; K=6
mkdir -p "$OUT/sh"; cd "$OUT" || exit 2
pin() { h=$(shasum -a 256 "$1" | awk '{print $1}'); grep -q "$h" "$DOC" || { echo "PIN MISMATCH: $1 ($h). Stop."; exit 2; }; echo "  pinned: $(basename "$1") $h"; }
echo "[$(date '+%F %T')] inputs"
for f in "$B6" "$IV3" "$SC/ftFg-q4_k_m.gguf" "$SC/ftM-q4_k_m.gguf" "$GS" "$L/llama-server" \
         "$Q4/base17g-AE.json" "$Q4/ftLg-q8-inv.json" "$Q4/ftFg-q4_k_m-A.json" "$Q4/ftFg-q4_k_m-AE.json" "$Q4/ftMg-q4_k_m-inv.json" \
         "$N/mixM-eval/base17g-inv.json" "$T/eval/run_eval.py" "$T/inv_eval.py" "$T/blind3_gate.py" "$T/mixM_gate.py" \
         "$T/guard_offline.py" "$T/t1_compare.py" "$T/q4_noninf.py" "$T/gate70_shards.py"; do pin "$f"; done
python3 -I "$T/gate70_shards.py" split "$B6" $K sh/b6
python3 -I "$T/gate70_shards.py" split "$IV3" $K sh/iv3

engine() {   # engine <name> <gguf> <base port> <coarse flag or ""> <explain|inv>
  local n=$1 g=$2 bp=$3 cf=$4 kind=$5 pids=() hp=() i
  for i in $(seq 0 $((K - 1))); do
    "$GS" --dir "$SC" --model "$g" --port $((bp + i)) $cf > "sh/srv-$n-$i.log" 2>&1 & pids+=($!)
  done
  for i in $(seq 0 $((K - 1))); do
    for _ in $(seq 1 120); do curl -sf http://127.0.0.1:$((bp + i))/health >/dev/null && break; sleep 1; done
    curl -sf http://127.0.0.1:$((bp + i))/health >/dev/null || { echo "gate-serve did not start: $n $i"; kill "${pids[@]}"; exit 4; }
  done
  for i in $(seq 0 $((K - 1))); do
    if [ "$kind" = explain ]; then
      python3 -I "$T/eval/run_eval.py" --backend openai --url http://127.0.0.1:$((bp + i))/v1 --model x --mode closed --guard A \
        --cases sh/b6.$i.jsonl --max-tokens 700 --workers 1 --timeout 1800 --json "sh/$n-A.$i.json" > "sh/$n-A.$i.txt" 2>&1 & hp+=($!)
    else
      python3 -I "$T/inv_eval.py" --cases sh/iv3.$i.jsonl --url http://127.0.0.1:$((bp + i))/v1 --guard A --timeout 1800 \
        --json "sh/$n-inv.$i.json" > "sh/$n-inv.$i.txt" 2>&1 & hp+=($!)
    fi
  done
  wait "${hp[@]}"; kill "${pids[@]}" 2>/dev/null; wait "${pids[@]}" 2>/dev/null
  if [ "$kind" = explain ]; then
    python3 -I "$T/gate70_shards.py" merge "$B6" "$n-A.json" sh/$n-A.*.json || exit 5
    python3 -I "$T/guard_offline.py" "$B6" "$n-A.json" "$n-AE.json" > /dev/null || exit 5
  else
    python3 -I "$T/gate70_shards.py" merge "$IV3" "$n-inv.json" sh/$n-inv.*.json || exit 5
  fi
  grep -h "product:" sh/srv-$n-*.log | awk '{t+=$(NF-2); c++} END {if(c) printf "  %s: %d requests, mean %.1f s per request (one core each)\n", "'$n'", c, t/c}'
  echo "[$(date '+%T')] $n done"
}

echo "[$(date '+%F %T')] harness check: llama-server Q4_K_M re-run (Metal), against doc 59's runs"
port=18996
serve() { "$L/llama-server" -m "$1" --port $port -c 8192 -np 1 -ngl 99 --reasoning off --no-webui $2 > "srv-$3.log" 2>&1 & sp=$!
  for _ in $(seq 1 180); do curl -sf http://127.0.0.1:$port/health >/dev/null && return 0; sleep 1; done; echo "llama-server did not start"; exit 4; }
( serve "$SC/ftFg-q4_k_m.gguf" "" lsFg
  python3 -I "$T/eval/run_eval.py" --backend openai --url http://127.0.0.1:$port/v1 --model x --mode closed --guard A \
    --cases "$B6" --max-tokens 700 --workers 1 --json lsFg-A.json > lsFg-A.txt 2>&1
  kill $sp; wait $sp 2>/dev/null
  serve "$SC/ftM-q4_k_m.gguf" "--jinja" lsM
  python3 -I "$T/inv_eval.py" --cases "$IV3" --url http://127.0.0.1:$port/v1 --guard A --json lsM-inv.json > lsM-inv.txt 2>&1
  kill $sp; wait $sp 2>/dev/null ) &
LS=$!

echo "[$(date '+%F %T')] explainer on the engine: exact and coarse at once, $K shards each"
engine eFg-exact ftFg-q4_k_m.gguf 8100 "" explain & a=$!
engine eFg-coarse ftFg-q4_k_m.gguf 8110 "--coarse" explain & b=$!
wait $a $b
echo "[$(date '+%F %T')] investigation on the engine: exact and coarse at once, $K shards each"
engine eM-exact ftM-q4_k_m.gguf 8120 "" inv & a=$!
engine eM-coarse ftM-q4_k_m.gguf 8130 "--coarse" inv & b=$!
wait $a $b
wait $LS
python3 -I "$T/guard_offline.py" "$B6" lsFg-A.json lsFg-AE.json > /dev/null

echo; echo "===== HARNESS ====="
echo "--- llama-server ftFg Q4_K_M now vs doc 59 (guard A answers)"; python3 -I "$T/gate70_shards.py" same "$Q4/ftFg-q4_k_m-A.json" lsFg-A.json
echo "--- llama-server ftM Q4_K_M now vs doc 59";                    python3 -I "$T/gate70_shards.py" same "$Q4/ftMg-q4_k_m-inv.json" lsM-inv.json
echo; echo "===== GATES (coarse) ====="
echo "--- G1 ftFg coarse (doc 25 §C vs base17g-AE, doc 59 run)"
python3 -I "$T/blind3_gate.py" "$B6" "$Q4/base17g-AE.json" eFg-coarse-AE.json | sed 's/ftDg/eFg-coarse/g'
echo "--- G2 ftFg coarse vs exact (same session)"
python3 -I "$T/q4_noninf.py" explain "$B6" eFg-exact-AE.json eFg-coarse-AE.json
echo "--- G1 ftM coarse (doc 44 conditions vs ftLg-q8, doc 59 run)"
python3 -I "$T/mixM_gate.py" "$IV3" "$N/mixM-eval/base17g-inv.json" "$Q4/ftLg-q8-inv.json" eM-coarse-inv.json "$T"
echo "--- G2 ftM coarse vs exact (same session)"
python3 -I "$T/q4_noninf.py" inv "$IV3" eM-exact-inv.json eM-coarse-inv.json
echo; echo "===== REPORTED (not gated) ====="
echo "--- exact engine, G1 ftFg";  python3 -I "$T/blind3_gate.py" "$B6" "$Q4/base17g-AE.json" eFg-exact-AE.json | sed 's/ftDg/eFg-exact/g'
echo "--- exact engine, G1 ftM";   python3 -I "$T/mixM_gate.py" "$IV3" "$N/mixM-eval/base17g-inv.json" "$Q4/ftLg-q8-inv.json" eM-exact-inv.json "$T"
echo "--- exact engine vs llama-server Q4_K_M (this session)"
python3 -I "$T/q4_noninf.py" explain "$B6" lsFg-AE.json eFg-exact-AE.json
python3 -I "$T/q4_noninf.py" inv "$IV3" lsM-inv.json eM-exact-inv.json
echo "--- identical answers"
for p in "eFg-exact-A.json eFg-coarse-A.json" "lsFg-A.json eFg-exact-A.json" "eM-exact-inv.json eM-coarse-inv.json" "lsM-inv.json eM-exact-inv.json"; do
  printf "%s: " "$p"; python3 -I "$T/gate70_shards.py" same $p; done
echo "[$(date '+%F %T')] GATE70 CHAIN DONE"
