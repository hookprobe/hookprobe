#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Doc 97 section 2: v3, v4 and v5 on DEV data only. That is the doc 64 lab captures (16 groups) and the UNSW home dev
# half (27 devices, each before its cut day). Never CIC-IDS2017.
# Usage: http97_dev.sh <out dir> [lab pcap dir] [unsw pcap dir] [unsw cut.tsv]
set -uo pipefail
OUT=$1
P=${2:-$HOME/.cache/hookprobe-neuro/lab/pcap}
U=${3:-$HOME/.cache/hookprobe-neuro/dna-v2/data/unsw-iotraffic/pcaps}
CUT=${4:-$HOME/.cache/hookprobe-neuro/dna-v2/d1/unsw_cut.tsv}
HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$OUT"
for v in v3 v4 v5; do
  : > "$OUT/lab_$v.jsonl"
  for g in benign1 h-benign2 x-benign3 x-browser nuclei1 cves1 cves2 sqlmap1 dirbust1 log4shell1 log4shell2 \
           h-nikto h-ffuf h-agent x-agentS x-agentB; do
    python3 -I "$HERE/http_rules_$v.py" "$g" "$P/$g"-*.pcap >> "$OUT/lab_$v.jsonl"
  done
  # one device per line: name, cut day, its pcap or pcapng file
  tail -n +2 "$CUT" | while read -r d cut _; do echo "$d $cut $(ls "$U/$d".pcap* | head -1)"; done \
    | xargs -P 6 -L 1 bash -c 'python3 -I "'"$HERE"'/http_rules_'"$v"'.py" "unsw-dev:$0" --before-day "$1" "$2"' \
    > "$OUT/unsw_dev_$v.jsonl" 2> "$OUT/unsw_dev_$v.err"
done
python3 -I - "$OUT" <<'EOF'
import json, sys
o = sys.argv[1]
for part in ("lab", "unsw_dev"):
    for v in ("v3", "v4", "v5"):
        r = [json.loads(l) for l in open(f"{o}/{part}_{v}.jsonl")]
        print(part, v, "runs", len(r), "requests", sum(x.get("requests", 0) for x in r),
              "incidents", sum(x["incidents"] for x in r))
        for x in r:
            if part == "lab" or x["incidents"]:
                print("  ", x["label"], x["incidents"], x["alert_windows"], x["sig_hits"])
EOF
