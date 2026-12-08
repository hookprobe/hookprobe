#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Doc 93: the automatable clause in lookup_exposure, a paired A/B on ftN (results88 vs results93, scoped stop rule).
# No training. Waits for the sealed inv-blind v19 (typed, an exposure result in every case), its agreement and a go
# flag; re-checks the seal; renders v19 in both forms (render93 enforces that they differ only by the clause); runs
# ftN on dev88 and dev93, once each; gate93.py decides. One look.
# Usage: bash d93_chain.sh <repo tools/neuro-research dir>
set -uo pipefail
T=$1; C=$HOME/.cache/hookprobe-neuro; W=$C/w; M=$C/models; E=$C/inv93
DA=$C/invblind19; NA=$C/invblind19-annot
LS=$W/llamacpp/llama-b12477/llama-server; DOC="$T/../../docs/research/neuro/93_AUTOMATABLE_CLAUSE_PREREGISTRATION.md"
mkdir -p "$E"
log() { echo "[$(date '+%F %T')] $*"; }
sha() { shasum -a 256 "$1" | cut -c1-64; }
pin() { [ -s "$1" ] || { log "STOP: missing $1"; exit 3; }; grep -q "$(sha "$1")" "$DOC" || { log "STOP: pin mismatch $1"; exit 3; }; }
need() { [ -s "$1" ] || { log "STOP: missing $1"; exit 3; }; }
for f in "$LS" "$M/ftN-q4_k_m.gguf" "$T/results86.py" "$T/results87.py" "$T/results88.py" "$T/results93.py" "$T/exposure93.py" \
         "$T/render88.py" "$T/render93.py" "$T/stop91.py" "$T/inv16_seal.py" "$T/inv_seal.py" "$T/inv_eval.py" \
         "$T/eval/run_eval.py" "$T/guard.py" "$T/exposure.py" "$T/gate93.py" \
         "$T/../../docs/research/neuro/data/entry-paths.json" "$T/../../docs/research/neuro/data/entry-paths-v2.json"; do pin "$f"; done
python3 -I "$T/stop91.py" --check || { log "STOP: stop91 self-check failed"; exit 3; }
python3 -I "$T/results93.py" --check || { log "STOP: results93 self-check failed"; exit 3; }
log "waiting for the seal, the agreement and the go flag"
until [ -s "$DA/SEALED" ] && [ -s "$NA/agreement.json" ] && [ -s "$C/inv93-go" ]; do sleep 60; done
got=$(sha "$DA/blind_cases.jsonl"); [ "$(cat "$DA/SEALED")" = "$got" ] || { log "STOP: set changed after the seal"; exit 4; }
grep -q "$got" "$DOC" || { log "STOP: set hash not in doc 93"; exit 4; }
O1=""; for k in "" 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18; do O1="$O1 $C/invblind$k/blind_cases.jsonl"; done
python3 -I "$T/inv16_seal.py" check "$DA/blind_cases.jsonl" "$E/sealA" $O1 > "$E/seal-recheck.txt" 2>&1
[ "$(grep -c 'PASS' "$E/seal-recheck.txt")" = 2 ] || { log "STOP: seal re-check failed"; exit 4; }
python3 -I "$T/render93.py" "$DA/blind_cases.jsonl" "$E" || { log "STOP: render93 failed"; exit 5; }
port=18993
serve() { "$LS" -m "$M/$1-q4_k_m.gguf" --port $port -c 8192 -np 1 -ngl 99 --reasoning off --jinja --no-webui > "$E/srv-$1.log" 2>&1 & sp=$!
  for _ in $(seq 1 300); do curl -sf http://127.0.0.1:$port/health >/dev/null && break; sleep 1; done; }
ev() { python3 -I "$T/inv_eval.py" --cases "$E/$2.jsonl" --url http://127.0.0.1:$port/v1 --guard A --json "$E/$1-$2.json" > "$E/$1-$2.txt" 2>&1; need "$E/$1-$2.json"; }
serve ftN; ev ftN dev88; ev ftN dev93; kill $sp; wait $sp 2>/dev/null; log "ftN done"
python3 -I "$T/gate93.py" "$DA/blind_cases.jsonl" "$E/dev88.jsonl" "$E/dev93.jsonl" "$E/outcomes88.json" \
  "$E/ftN-dev88.json" "$E/ftN-dev93.json" "$NA/agreement.json" "$T" "$E/GATE.md"
log "DOC 93 DONE"
