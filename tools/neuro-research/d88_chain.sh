#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Doc 88: ftN, one investigation model from the base student (ftM's recipe), trained on ftM's no-RESULT cases plus
# result-following cases in the device's own results87 wording -> Q4_K_M -> waits for the sealed inv-blind v12 (typed)
# and v13 (v9's brief), both agreements and a go flag -> ftM and ftN once on each -> gate88.py. One look.
# Usage: bash d88_chain.sh <repo tools/neuro-research dir>
set -uo pipefail
T=$1; C=$HOME/.cache/hookprobe-neuro; W=$C/w; M=$C/models; O=$W/mixN; E=$C/inv88
DA=$C/invblind12; NA=$C/invblind12-annot; DB=$C/invblind13; NB=$C/invblind13-annot
LS=$W/llamacpp/llama-b12477/llama-server; DOC="$T/../../docs/research/neuro/88_FTN_READS_RESULTS_PREREGISTRATION.md"
mkdir -p "$O" "$E"
log() { echo "[$(date '+%F %T')] $*"; }
sha() { shasum -a 256 "$1" | cut -c1-64; }
pin() { [ -s "$1" ] || { log "STOP: missing $1"; exit 3; }; grep -q "$(sha "$1")" "$DOC" || { log "STOP: pin mismatch $1"; exit 3; }; }
need() { [ -s "$1" ] || { log "STOP: missing $1"; exit 3; }; }
for f in "$LS" "$M/ftM-q4_k_m.gguf" "$W/mixM/inv4_cases.jsonl" "$T/gen_inv88.py" "$T/gen_investigate.py" "$T/gen_t0.py" "$T/build_inv_sft.py" \
         "$T/export_gguf.sh" "$T/results86.py" "$T/results87.py" "$T/render87.py" "$T/inv11_seal.py" "$T/inv_seal.py" "$T/inv_eval.py" \
         "$T/eval/run_eval.py" "$T/guard.py" "$T/exposure.py" "$T/gate88.py" "$T/../../docs/research/neuro/data/playbooks.json" \
         "$T/../../docs/research/neuro/data/entry-paths.json"; do pin "$f"; done
need "$W/models/student17/config.json"
log "training data (gen_inv88, seed 88)"
python3 -I "$T/gen_inv88.py" --playbooks "$T/../../docs/research/neuro/data/playbooks.json" --ftm-cases "$W/mixM/inv4_cases.jsonl" \
  --n-new 600 --seed 88 --out "$O/cases.jsonl" || exit 3
"$W/venv/bin/python" -I "$T/build_inv_sft.py" "$O/cases.jsonl" "$O/data" --valid 0.05 --seed 88 || exit 3
need "$O/data/train.jsonl"; shasum -a 256 "$O/cases.jsonl" "$O/data/train.jsonl" "$O/data/valid.jsonl"
N=$(wc -l < "$O/data/train.jsonl"); IT=$(( (N * 2 + 3) / 4 ))
log "train ftN (base student, ftM's recipe): $N examples, $IT iterations"
printf 'lora_parameters:\n  rank: 16\n  dropout: 0.0\n  scale: 20.0\n' > "$O/lora.yaml"
"$W/venv/bin/mlx_lm.lora" -c "$O/lora.yaml" --model "$W/models/student17" --train --data "$O/data" --fine-tune-type lora \
  --num-layers -1 --mask-prompt --grad-checkpoint --batch-size 4 --iters "$IT" --learning-rate 1e-4 --max-seq-length 2048 \
  --steps-per-report 25 --steps-per-eval 50 --val-batches 25 --save-every 50 --adapter-path "$O/ft" > "$O/train.log" 2>&1
need "$O/ft/adapters.safetensors"
python3 -I - "$O/train.log" "$O/ft" "$IT" <<'PY' || exit 3
import re, sys, os, shutil
log, d, it = sys.argv[1], sys.argv[2], int(sys.argv[3])
fin = os.path.join(d, "%07d_adapters.safetensors" % it)
if not os.path.exists(fin): shutil.copy(os.path.join(d, "adapters.safetensors"), fin)
vals = {}
for l in open(log):
    m = re.match(r"\s*(\d+)\s+val ([0-9.]+)", re.sub(r"\x1b\[[0-9;]*m", "", l))
    if m: vals[int(m.group(1))] = float(m.group(2))
saved = {k: v for k, v in vals.items() if os.path.exists(os.path.join(d, "%07d_adapters.safetensors" % k))}
best = min(saved, key=lambda k: (saved[k], k))
shutil.copy(os.path.join(d, "%07d_adapters.safetensors" % best), os.path.join(d, "adapters.safetensors"))
print("  ftN: checkpoint %d (valid %.3f) of %s" % (best, saved[best], sorted(saved.items())))
PY
bash "$T/export_gguf.sh" "$W" "$W/models/student17" "$O/ft" "$O/gguf-mixN" Q4_K_M > "$O/export.log" 2>&1
need "$O/gguf-mixN-q4_k_m.gguf"; cp "$O/gguf-mixN-q4_k_m.gguf" "$M/ftN-q4_k_m.gguf"
shasum -a 256 "$O/ft/adapters.safetensors" "$M/ftN-q4_k_m.gguf"
log "ftN READY; waiting for both seals, both agreements and the go flag"
until [ -s "$DA/SEALED" ] && [ -s "$DB/SEALED" ] && [ -s "$NA/agreement.json" ] && [ -s "$NB/agreement.json" ] && [ -s "$C/inv88-go" ]; do sleep 60; done
for d in "$DA" "$DB"; do
  got=$(sha "$d/blind_cases.jsonl"); [ "$(cat "$d/SEALED")" = "$got" ] || { log "STOP: $d changed after the seal"; exit 4; }
  grep -q "$got" "$DOC" || { log "STOP: $d hash not in doc 88"; exit 4; }
done
O1=""; for k in "" 2 3 4 5 6 7 8 9 10 11; do O1="$O1 $C/invblind$k/blind_cases.jsonl"; done
python3 -I "$T/inv11_seal.py" check "$DA/blind_cases.jsonl" "$E/sealA" $O1 "$DB/blind_cases.jsonl" "$O/cases.jsonl" > "$E/sealA-recheck.txt" 2>&1
[ "$(grep -c 'PASS' "$E/sealA-recheck.txt")" = 2 ] || { log "STOP: set A seal re-check failed"; exit 4; }
INV_SET=v3 python3 -I "$T/inv_seal.py" check "$DB/blind_cases.jsonl" $O1 "$DA/blind_cases.jsonl" "$O/cases.jsonl" > "$E/sealB-recheck.txt" 2>&1
grep -q 'SEAL CHECKS: PASS' "$E/sealB-recheck.txt" || { log "STOP: set B seal re-check failed"; exit 4; }
python3 -I "$T/render87.py" "$DA/blind_cases.jsonl" "$E" || exit 5
port=18988
for m in ftM ftN; do
  "$LS" -m "$M/$m-q4_k_m.gguf" --port $port -c 8192 -np 1 -ngl 99 --reasoning off --jinja --no-webui > "$E/srv-$m.log" 2>&1 & sp=$!
  for _ in $(seq 1 300); do curl -sf http://127.0.0.1:$port/health >/dev/null && break; sleep 1; done
  python3 -I "$T/inv_eval.py" --cases "$E/dev.jsonl" --url http://127.0.0.1:$port/v1 --guard A --json "$E/$m-A.json" > "$E/$m-A.txt" 2>&1
  python3 -I "$T/inv_eval.py" --cases "$DB/blind_cases.jsonl" --url http://127.0.0.1:$port/v1 --guard A --json "$E/$m-B.json" > "$E/$m-B.txt" 2>&1
  kill $sp; wait $sp 2>/dev/null
  need "$E/$m-A.json"; need "$E/$m-B.json"; log "$m done"
done
python3 -I "$T/gate88.py" "$DA/blind_cases.jsonl" "$E/dev.jsonl" "$E/dev-outcomes.json" "$E/ftM-A.json" "$E/ftN-A.json" \
  "$DB/blind_cases.jsonl" "$E/ftM-B.json" "$E/ftN-B.json" "$NA/agreement.json" "$NB/agreement.json" "$T" "$E/GATE.md"
log "DOC 88 DONE"
