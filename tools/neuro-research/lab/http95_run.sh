#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Doc 95: doc 64's frozen HTTP rules v3 on CIC-IDS2017 (held out, one look). Runs once, after doc 95 is merged, the
# two pcaps are acquired and hashed by intel-data, and the operator says go.
#   1. stop if the rule files differ from doc 95's hashes, or the pcaps from intel-data's SHA256SUMS;
#   2. http95_split.py cuts Thursday into bf / xss / sqli / other (stop if any attack slice has no HTTP request:
#      doc 95 section 7, one disclosed amendment allowed);
#   3. http_rules_v3.py (unchanged) on each slice and on Monday; http95_score.py writes the gate table.
# Output is aggregates only (the rule tool prints no address). Slices are deleted after scoring.
# Usage: http95_run.sh <out dir> [data dir]
set -uo pipefail
OUT=$1; D=${2:-$HOME/.cache/hookprobe-intel-data/raw/cic-ids2017}
HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$OUT"
for f in http_rules.py http_rules_v2.py http_rules_v3.py ../unsw_to_d1.py; do
  echo "$(cd "$HERE" && shasum -a 256 "$f")"
done | tee "$OUT/rules.sha256"
python3 -I - "$OUT/rules.sha256" <<'EOF' || { echo "STOP: rule files differ from doc 95"; exit 4; }
import sys
want = {"http_rules.py": "2ef48cd585bc3ac8", "http_rules_v2.py": "53f83cfd39465970",
        "http_rules_v3.py": "d768c16a93e451a0", "../unsw_to_d1.py": "aedf7aeec8406300"}
got = {l.split()[1]: l.split()[0][:16] for l in open(sys.argv[1]) if l.strip()}
sys.exit(0 if got == want else 1)
EOF
( cd "$D" && shasum -a 256 -c SHA256SUMS ) | tee "$OUT/data.check" | grep -q "FAILED" && { echo "STOP: data hash"; exit 4; }
[ "$(grep -c ': OK' "$OUT/data.check")" -ge 2 ] || { echo "STOP: data not acquired"; exit 4; }
free=$(df -g "$HOME" | awk 'NR==2{print $4}'); [ "$free" -ge 60 ] || { echo "STOP: $free GiB free"; exit 4; }
echo "[$(date '+%F %T')] rules + data checked, $free GiB free"
python3 -I "$HERE/http95_split.py" "$D/Thursday-WorkingHours.pcap" "$OUT/slices" | tee "$OUT/split.json"
[ "${PIPESTATUS[0]}" = 0 ] || { echo "STOP: an attack slice is empty (doc 95 section 7)"; exit 3; }
for s in bf xss sqli other; do
  python3 -I "$HERE/http_rules_v3.py" "$s" "$OUT/slices/$s.pcap" >> "$OUT/results.jsonl"
done
python3 -I "$HERE/http_rules_v3.py" monday "$D/Monday-WorkingHours.pcap" >> "$OUT/results.jsonl"
rm -rf "$OUT/slices"
python3 -I "$HERE/http95_score.py" "$OUT/results.jsonl" | tee "$OUT/score.md"
echo "[$(date '+%F %T')] HTTP95 DONE"
