#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Doc 61 §4 (D0): build the DNA v2a vectors, then run d0_run.py once.
# Dev: the IoT-23 / CTU-13 window builds of doc 28 / doc 58. Homes (spent, evaluation only): the 12 homes IPFIX
# through the M4 path (homes_ml_to_yaf.py, then the frozen ipfix_to_dna.py with the v2a aggregator, same flags
# as doc 37's intake). Only aggregate output reaches the repo.
# Usage: d0_prep.sh <out dir>
set -euo pipefail
O=$1; HERE=$(cd "$(dirname "$0")" && pwd)
PY=~/.cache/hookprobe-neuro/w/venv/bin/python
B=~/.cache/hookprobe-intel-data/builds; H=~/.cache/hookprobe-intel-data/raw/unsw-iot-homes-ipfix/extracted
LOOK=$B/lookup-1c5144faa881; REF=~/.cache/hookprobe-neuro
mkdir -p "$O/work"
check() { got=$(shasum -a 256 "$HERE/$1" | cut -c1-64); [ "$got" = "$2" ] || { echo "PIN MISMATCH $1 $got"; exit 2; }; }
check ipfix_to_dna.py 941a32b26e6d7e5d2efcf67b204579d546663dd0186c9b1ae6ec5ccbabacafde
check homes_ml_to_yaf.py 012c8c1cfbfe062854078571dabb7098ab3cbe9e154bb403547267705e39388f
check dna_features.py "${DNA_FEATURES_SHA:?}"
check dna_v2a.py "${DNA_V2A_SHA:?}"
check d0_run.py "${D0_RUN_SHA:?}"
echo "[$(date '+%F %T')] pins ok"
"$PY" -I "$HERE/dna_v2a.py" "$B/windows-00af0005d9b1" "$O/iot23_v2a.jsonl"
"$PY" -I "$HERE/dna_v2a.py" "$B/windows-8ada671b2e1e" "$O/ctu13_v2a.jsonl"
"$PY" -I "$HERE/homes_ml_to_yaf.py" "$O/work/homes-yaf" "$H"/*.csv > "$O/homes-adapter.log" 2>&1
yaf=(); while IFS= read -r f; do yaf+=("$f"); done < <(find "$O/work/homes-yaf" -maxdepth 1 -type f -name '*.csv' | sort)
caffeinate -ims "$PY" -I "$HERE/dna_v2a.py" --ipfix "$O/homes_v2a.jsonl" "${yaf[@]}" --dataset unsw-iot-homes \
  --lookup "$LOOK" --device-cols deviceMac,deviceAddress > "$O/homes.log" 2>&1
rm -rf "$O/work/homes-yaf"; tail -1 "$O/homes.log"
shasum -a 256 "$O"/*_v2a.jsonl | tee "$O/outputs.sha256"
"$PY" -I "$HERE/d0_run.py" --iot23 "$O/iot23_v2a.jsonl" --ctu13 "$O/ctu13_v2a.jsonl" --homes "$O/homes_v2a.jsonl" \
  --ref-iot23 "$REF/l1-0/iot23_dev.jsonl" --ref-ctu13 "$REF/l1-0/ctu13_dev.jsonl" --ref-homes "$REF/m4/intake/homes.jsonl" \
  | tee "$O/d0_result.txt"
echo "[$(date '+%F %T')] D0 DONE"
