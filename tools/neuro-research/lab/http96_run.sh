#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Doc 96: HTTP rules v4 (and v3 for comparison) on CIC-IDS2017 Tuesday, Wednesday and Friday (held out, one look).
# Runs once, after doc 96 is merged, intel-data writes SHA256SUMS.doc96, and the operator says go.
#   1. stop if a rule file differs from doc 96's hashes, a day file fails SHA256SUMS.doc96, or under 60 GiB is free;
#   2. per day: http96_split.py -> benign / attack slices; v3 and v4 (unchanged) on each; delete the slices;
#   3. http96_score.py writes the gate table.
# Output is aggregates only (the rule tools print no address).
# Usage: http96_run.sh <out dir> [data dir]
set -uo pipefail
OUT=$1; D=${2:-$HOME/.cache/hookprobe-intel-data/raw/cic-ids2017}
HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$OUT"
for f in http_rules.py http_rules_v2.py http_rules_v3.py http_rules_v4.py ../unsw_to_d1.py; do
  echo "$(cd "$HERE" && shasum -a 256 "$f")"
done | tee "$OUT/rules.sha256"
python3 -I - "$OUT/rules.sha256" <<'EOF' || { echo "STOP: rule files differ from doc 96"; exit 4; }
import sys
want = {"http_rules.py": "2ef48cd585bc3ac8", "http_rules_v2.py": "53f83cfd39465970",
        "http_rules_v3.py": "d768c16a93e451a0", "http_rules_v4.py": "410a871b0463e148",
        "../unsw_to_d1.py": "aedf7aeec8406300"}
got = {l.split()[1]: l.split()[0][:16] for l in open(sys.argv[1]) if l.strip()}
sys.exit(0 if got == want else 1)
EOF
( cd "$D" && shasum -a 256 -c SHA256SUMS.doc96 ) | tee "$OUT/data.check" | grep -q "FAILED" && { echo "STOP: data hash"; exit 4; }
[ "$(grep -c ': OK' "$OUT/data.check")" -eq 3 ] || { echo "STOP: SHA256SUMS.doc96 must list exactly the 3 days"; exit 4; }
free=$(df -g "$HOME" | awk 'NR==2{print $4}'); [ "$free" -ge 60 ] || { echo "STOP: $free GiB free"; exit 4; }
echo "[$(date '+%F %T')] rules + data checked, $free GiB free"
: > "$OUT/results.jsonl"; : > "$OUT/split.jsonl"
for day in Tuesday:Tuesday-WorkingHours.pcap Wednesday:Wednesday-workingHours.pcap Friday:Friday-WorkingHours.pcap; do
  name=${day%%:*}; file=${day#*:}
  python3 -I "$HERE/http96_split.py" "$D/$file" "$OUT/slices" | sed "s/^{/{\"day\": \"$name\", /" >> "$OUT/split.jsonl"
  [ "${PIPESTATUS[0]}" = 0 ] || { echo "STOP: $name benign slice has no HTTP request (doc 96 section 7)"; exit 3; }
  for s in benign attack; do
    for v in v3 v4; do
      python3 -I "$HERE/http_rules_$v.py" "$name:$s:$v" "$OUT/slices/$s.pcap" >> "$OUT/results.jsonl"
    done
  done
  rm -rf "$OUT/slices"
  echo "[$(date '+%F %T')] $name done"
done
python3 -I "$HERE/http96_score.py" "$OUT/results.jsonl" "$OUT/split.jsonl" | tee "$OUT/score.md"
echo "[$(date '+%F %T')] HTTP96 DONE"
