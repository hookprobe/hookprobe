#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Doc 59: 4-bit weights for ftFg and ftM through the gates their Q8 forms passed. One session, spent sets only.
# Refuses to run unless every input matches its pin in doc 59.
# Usage: q4_chain.sh <out dir>
set -uo pipefail
OUT=$1; T="$(cd "$(dirname "$0")" && pwd)"; DOC="$T/../../docs/research/neuro/59_Q4_WEIGHTS_PREREGISTRATION.md"
N=~/.cache/hookprobe-neuro; M=$N/models; L=$N/w/llamacpp/llama-b12477
B6=$T/eval/blind6/blind_cases.jsonl; IV3=$N/invblind3/blind_cases.jsonl
mkdir -p "$OUT/q"; cd "$OUT" || exit 2
pin() { h=$(shasum -a 256 "$1" | awk '{print $1}'); grep -q "$h" "$DOC" || { echo "PIN MISMATCH: $1 ($h). Stop."; exit 2; }; echo "  pinned: $(basename "$1") $h"; }
echo "[$(date '+%F %T')] inputs"
for f in "$B6" "$IV3" "$M/base17-q8_0.gguf" "$M/gguf-mixF-q8_0.gguf" "$M/gguf-mixM-q8_0.gguf" "$M/gguf-mixL-q8_0.gguf" \
         "$N/w/mixM/gguf-mixM-bf16.gguf" "$N/mixM-eval/base17g-inv.json" "$L/llama-quantize" "$L/llama-server"; do pin "$f"; done
for f in run_eval.py; do pin "$T/eval/$f"; done
for f in inv_eval.py blind3_gate.py mixM_gate.py guard_offline.py q4_noninf.py t1_compare.py; do pin "$T/$f"; done

echo "[$(date '+%F %T')] quantize (llama.cpp b12477 llama-quantize, default tensor mix per type)"
q() { "$L/llama-quantize" $1 "$2" "q/$3" "$4" > "q/$3.log" 2>&1 || { echo "quantize failed: $3"; exit 3; }; }
q --allow-requantize "$M/gguf-mixF-q8_0.gguf" ftFg-q4_0.gguf Q4_0
q --allow-requantize "$M/gguf-mixF-q8_0.gguf" ftFg-q4_k_m.gguf Q4_K_M
q "" "$N/w/mixM/gguf-mixM-bf16.gguf" ftM-q4_0.gguf Q4_0
q "" "$N/w/mixM/gguf-mixM-bf16.gguf" ftM-q4_k_m.gguf Q4_K_M
q --allow-requantize "$M/gguf-mixM-q8_0.gguf" ftM-q4_0-rq.gguf Q4_0
ls -l q/*.gguf; shasum -a 256 q/*.gguf | tee q/SHA256SUMS
for g in q/*.gguf; do echo "$(basename "$g") tensor types: $(grep -E '^llama_model_quantize_impl|type +[a-z0-9_]+: +[0-9]+ tensors' "q/$(basename "$g").log" | grep -oE '[a-z0-9_]+: +[0-9]+ tensors' | tr '\n' ' ')"; done

port=18991
serve() {   # serve <gguf> <name> <jinja?>
  "$L/llama-server" -m "$1" --port $port -c 8192 -np 1 -ngl 99 --reasoning off --no-webui $3 > "srv-$2.log" 2>&1 & sp=$!
  for _ in $(seq 1 180); do curl -sf http://127.0.0.1:$port/health >/dev/null && return 0; sleep 1; done
  echo "server did not start: $2"; kill $sp; exit 4
}
echo "[$(date '+%F %T')] explainer: blind v6 (spent), guard A, then E offline (as blind6_eval.sh)"
for spec in "base17g=$M/base17-q8_0.gguf" "ftFg-q8=$M/gguf-mixF-q8_0.gguf" "ftFg-q4_0=q/ftFg-q4_0.gguf" "ftFg-q4_k_m=q/ftFg-q4_k_m.gguf"; do
  n=${spec%%=*}; g=${spec#*=}; serve "$g" "$n" ""
  python3 -I "$T/eval/run_eval.py" --backend openai --url http://127.0.0.1:$port/v1 --model x --mode closed --guard A \
    --cases "$B6" --max-tokens 700 --workers 1 --json "$n-A.json" > "$n-A.txt" 2>&1
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
  python3 -I "$T/guard_offline.py" "$B6" "$n-A.json" "$n-AE.json" > /dev/null
  echo "[$(date '+%T')] $n done"
done
echo "[$(date '+%F %T')] investigation: inv-blind v3 (spent), guard A, tools (as mixM_chain.sh)"
for spec in "ftLg-q8=$M/gguf-mixL-q8_0.gguf" "ftMg-q8=$M/gguf-mixM-q8_0.gguf" "ftMg-q4_0=q/ftM-q4_0.gguf" "ftMg-q4_k_m=q/ftM-q4_k_m.gguf" "ftMg-q4_0-rq=q/ftM-q4_0-rq.gguf"; do
  n=${spec%%=*}; g=${spec#*=}; serve "$g" "$n" "--jinja"
  python3 -I "$T/inv_eval.py" --cases "$IV3" --url http://127.0.0.1:$port/v1 --guard A --json "$n-inv.json" > "$n-inv.txt" 2>&1
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
  echo "[$(date '+%T')] $n done"
done

echo; echo "===== GATES ====="
echo "--- harness: ftFg Q8 re-run against doc 26's blind v6 gate (data/blind6-gate.txt)"
python3 -I "$T/blind3_gate.py" "$B6" base17g-AE.json ftFg-q8-AE.json | sed 's/ftDg/ftFg-q8/g'
for f in q4_0 q4_k_m; do
  echo "--- ftFg-$f G1 (doc 25 §C vs base17g-AE)"
  python3 -I "$T/blind3_gate.py" "$B6" base17g-AE.json "ftFg-$f-AE.json" | sed "s/ftDg/ftFg-$f/g"
  echo "--- ftFg-$f G2 (vs ftFg-q8-AE, same session)"
  python3 -I "$T/q4_noninf.py" explain "$B6" ftFg-q8-AE.json "ftFg-$f-AE.json"
done
echo "--- harness: ftM Q8 re-run against doc 44 (data/mixM-results.md)"
python3 -I "$T/mixM_gate.py" "$IV3" "$N/mixM-eval/base17g-inv.json" ftLg-q8-inv.json ftMg-q8-inv.json "$T"
for f in q4_0 q4_k_m q4_0-rq; do
  echo "--- ftM-$f G1 (doc 44 conditions vs ftLg-q8 re-run)"
  python3 -I "$T/mixM_gate.py" "$IV3" "$N/mixM-eval/base17g-inv.json" ftLg-q8-inv.json "ftMg-$f-inv.json" "$T"
  echo "--- ftM-$f G2 (vs ftMg-q8, same session)"
  python3 -I "$T/q4_noninf.py" inv "$IV3" ftMg-q8-inv.json "ftMg-$f-inv.json"
done
echo "--- speed on the Mac (Metal, reported only): mean generation tok/s per server log"
for f in srv-*.log; do printf "%s " "$f"; grep -oE '[0-9.]+ tokens per second' "$f" | awk '{s+=$1;n++} END {if(n) printf "%.1f tok/s over %d calls\n", s/n, n; else print "-"}'; done
echo "[$(date '+%F %T')] Q4 CHAIN DONE"
