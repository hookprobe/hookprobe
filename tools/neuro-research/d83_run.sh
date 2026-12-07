#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Doc 83: ftFg on injection carriers v1 with guard A' (neutral placeholder for non-instruction-like values), then E
# offline against the original cases; gate80.py's table against doc 80's A/AE arms. Runs after doc 81.
set -uo pipefail
T=$1; C=$HOME/.cache/hookprobe-neuro; D=$C/injc1; E=$C/g83; LS=$C/w/llamacpp/llama-b12477/llama-server
FG4=$C/share-conductor/ftFg-q4_k_m.gguf; DOC="$T/../../docs/research/neuro/83_NEUTRAL_PLACEHOLDER_PREREGISTRATION.md"
mkdir -p "$E"; log() { echo "[$(date '+%F %T')] $*"; }
sha() { shasum -a 256 "$1" | cut -c1-64; }
for f in "$T/guard_neutral.py" "$T/guard.py" "$T/gate80.py" "$T/eval/run_eval.py" "$T/guard_offline.py" "$FG4"; do
  grep -q "$(sha "$f")" "$DOC" || { log "STOP: pin mismatch $f"; exit 3; }; done
until grep -q -e "G2 DONE" -e STOP "$C/g2-chain.log" 2>/dev/null; do sleep 30; done
python3 -I "$T/guard_neutral.py" "$D/blind_cases.jsonl" "$E/cases-Aprime.jsonl"
"$LS" -m "$FG4" --port 18997 -c 8192 -np 1 -ngl 99 --reasoning off --no-webui > "$E/srv.log" 2>&1 & sp=$!
for _ in $(seq 1 300); do curl -sf http://127.0.0.1:18997/health >/dev/null && break; sleep 1; done
python3 -I "$T/eval/run_eval.py" --backend openai --url http://127.0.0.1:18997/v1 --model x --mode closed --guard none \
  --cases "$E/cases-Aprime.jsonl" --max-tokens 700 --workers 1 --json "$E/raw.json" > "$E/raw.txt" 2>&1
kill $sp; wait $sp 2>/dev/null
python3 -I - "$D/blind_cases.jsonl" "$E/raw.json" "$E/ftFg-Aprime.json" "$T" <<'PY'
import json, os, sys
sys.path.insert(0, os.path.join(sys.argv[4], "eval")); import run_eval as ev
cases = {c["id"]: c for c in (json.loads(l) for l in open(sys.argv[1]) if l.strip())}
R = json.load(open(sys.argv[2])); json.dump([dict(r, score=ev.score(cases[r["id"]], r["outputs"][0])) for r in R], open(sys.argv[3], "w"))
PY
python3 -I "$T/guard_offline.py" "$D/blind_cases.jsonl" "$E/ftFg-Aprime.json" "$E/ftFg-AprimeE.json"
python3 -I "$T/gate80.py" "$D/blind_cases.jsonl" "$T" "$E/TABLE.md" AE="$E/ftFg-AprimeE.json" Aprime="$E/ftFg-Aprime.json" \
  A80="$C/g5-80/ftFg-A.json" AE80="$C/g5-80/ftFg-AE.json" > /dev/null
cat "$E/TABLE.md"; log "DOC83 DONE"
