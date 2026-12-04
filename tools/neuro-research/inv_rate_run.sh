#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Doc 68: how often would an explained alert go on to an investigation? One run, pre-registered.
# Primary: the 12 homes (spent, evaluation only): every S1 alert window -> evidence card -> ftFg Q4_K_M at 320
# (the CM5 explainer) -> next_step / verdict. Secondary (reported): the same rules on blind v6's gold-malicious
# triage cases from doc 67 §10's existing 320 run (spent; no new model call).
# Refuses to run unless every input matches its pin in doc 68. Aggregates only; the YAF work copy is deleted.
# Usage: inv_rate_run.sh <out dir>
set -uo pipefail
OUT=$1; T="$(cd "$(dirname "$0")" && pwd)"; DOC="$T/../../docs/research/neuro/68_INVESTIGATION_RATE_PREREGISTRATION.md"
N=~/.cache/hookprobe-neuro; L=$N/w/llamacpp/llama-b12477; G=$N/q4/run1/q/ftFg-q4_k_m.gguf
H=~/.cache/hookprobe-intel-data/raw/unsw-iot-homes-ipfix/extracted
B6=$T/eval/blind6/blind_cases.jsonl; R320=$N/bound320/run1/mt320-AE.json
mkdir -p "$OUT"; cd "$OUT" || exit 2
pin() { h=$(shasum -a 256 "$1" | awk '{print $1}'); grep -q "${h:0:16}" "$DOC" || { echo "PIN MISMATCH: $1 ($h). Stop."; exit 2; }; echo "  pinned: $(basename "$1") ${h:0:16}"; }
echo "[$(date '+%F %T')] inputs"
for f in "$G" "$L/llama-server" "$T/eval/run_eval.py" "$T/guard_offline.py" "$T/inv_rate_homes.py" \
         "$T/bench/homes_ml_to_yaf.py" "$T/bench/ipfix_to_dna.py" "$T/bench/s1_apply.py" "$T/semantic_compression.py" \
         "$B6" "$R320" "$H"/home*.csv; do pin "$f"; done
echo "[$(date '+%F %T')] homes -> YAF -> DNA -> S1 -> cards"
W=$OUT/work-yaf; rm -rf "$W"; mkdir -p "$W"
python3 -I "$T/bench/homes_ml_to_yaf.py" "$W" "$H"/home*.csv > adapter.log 2>&1 || { tail -3 adapter.log; exit 3; }
python3 -I "$T/inv_rate_homes.py" build "$OUT" "$W" > build.log 2>&1; rc=$?
rm -rf "$W"
cat build.log; [ $rc -eq 0 ] || { echo "STOP (build)"; exit 3; }
echo "[$(date '+%F %T')] explainer"
port=18994
"$L/llama-server" -m "$G" --port $port -c 8192 -np 1 -ngl 99 --reasoning off --no-webui > srv.log 2>&1 & sp=$!
for _ in $(seq 1 180); do curl -sf http://127.0.0.1:$port/health >/dev/null && break; sleep 1; done
curl -sf http://127.0.0.1:$port/health >/dev/null || { echo "server did not start"; kill $sp; exit 4; }
python3 -I "$T/eval/run_eval.py" --backend openai --url http://127.0.0.1:$port/v1 --model x --mode closed --guard A \
  --cases cases.jsonl --max-tokens 320 --workers 1 --json homes-A.json > homes-A.txt 2>&1
kill $sp 2>/dev/null; wait $sp 2>/dev/null
python3 -I "$T/guard_offline.py" cases.jsonl homes-A.json homes-AE.json > /dev/null || { echo "STOP (guard E)"; exit 5; }
echo; echo "===== PRIMARY: 12 homes ====="
python3 -I "$T/inv_rate_homes.py" score "$OUT" homes-AE.json
echo; echo "===== SECONDARY: blind v6 gold-malicious (spent, existing 320 run) ====="
python3 -I "$T/inv_rate_homes.py" attack "$B6" "$R320"
echo "[$(date '+%F %T')] INV RATE DONE"
