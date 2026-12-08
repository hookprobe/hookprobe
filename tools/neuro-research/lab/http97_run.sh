#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Doc 97: HTTP rules v5 (with v3, v4 for comparison) on CSE-CIC-IDS2018 Thursday 2018-02-22 (held out, one look).
# Runs once, after doc 97 is merged, the operator approves the download, intel-data acquires and seals the day's
# pcap.zip with SHA256SUMS.doc97 beside it, and the operator says go.
#   1. stop if a rule file differs from doc 97's hashes, the zip fails SHA256SUMS.doc97, or under 20 GiB is free;
#   2. http97_zip.py streams the zip (three passes), cuts the attack sessions, scores v3/v4/v5;
#   3. the attack pcaps are deleted; http97_score.py writes the gate table.
# Usage: http97_run.sh <out dir> <data dir> [zip name, default pcap.zip]
set -uo pipefail
OUT=$1; D=$2; Z=${3:-pcap.zip}
HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$OUT"
for f in http_rules.py http_rules_v2.py http_rules_v3.py http_rules_v4.py http_rules_v5.py http96_split.py \
         ../unsw_to_d1.py; do
  echo "$(cd "$HERE" && shasum -a 256 "$f")"
done | tee "$OUT/rules.sha256"
python3 -I - "$OUT/rules.sha256" <<'EOF' || { echo "STOP: rule files differ from doc 97"; exit 4; }
import sys
want = {"http_rules.py": "2ef48cd585bc3ac8", "http_rules_v2.py": "53f83cfd39465970",
        "http_rules_v3.py": "d768c16a93e451a0", "http_rules_v4.py": "410a871b0463e148",
        "http_rules_v5.py": "0559dfb2e390858e", "http96_split.py": "ed29ff69f0bf3b5e",
        "../unsw_to_d1.py": "aedf7aeec8406300"}
got = {l.split()[1]: l.split()[0][:16] for l in open(sys.argv[1]) if l.strip()}
sys.exit(0 if got == want else 1)
EOF
( cd "$D" && shasum -a 256 -c SHA256SUMS.doc97 ) | tee "$OUT/data.check" | grep -q "FAILED" && { echo "STOP: data hash"; exit 4; }
[ "$(grep -c ': OK' "$OUT/data.check")" -eq 1 ] && grep -q "^$Z: OK" "$OUT/data.check" \
  || { echo "STOP: SHA256SUMS.doc97 must list exactly $Z"; exit 4; }
free=$(df -g "$OUT" | awk 'NR==2{print $4}'); [ "$free" -ge 20 ] || { echo "STOP: $free GiB free"; exit 4; }
echo "[$(date '+%F %T')] rules + data checked, $free GiB free"
python3 -I "$HERE/http97_zip.py" "$D/$Z" "$OUT/work" | tee "$OUT/results.jsonl"
rc=${PIPESTATUS[0]}
rm -rf "$OUT/work"
python3 -I "$HERE/http97_score.py" "$OUT/results.jsonl" | tee "$OUT/score.md"
[ "$rc" = 0 ] || { echo "STOP: http97_zip.py exit $rc (doc 97 section 7)"; exit "$rc"; }
echo "[$(date '+%F %T')] HTTP97 DONE"
