#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# The supervisor's extract_closed converts each capture once, also when the size limit removes its result, and
# removes captures past the age limit. Runs the real function with a stub converter in a temp folder.
set -u
H=$(cd "$(dirname "$0")/.." && pwd); T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin" "$T/d/pcap/mgmt" "$T/d/pcap/data" "$T/d/events" "$T/d/run"
# stub converter: counts its calls and writes a 300 KB result
cat > "$T/bin/python3" <<'PY'
#!/usr/bin/env bash
while [ $# -gt 0 ]; do [ "$1" = --out ] && out=$2; shift; done
echo x >> "$CALLS"; head -c 300000 /dev/zero > "$out"
PY
chmod +x "$T/bin/python3"
for i in 1 2 3 4 5 6; do echo p > "$T/d/pcap/mgmt/mgmt_0000${i}_x.pcapng"; touch -d "-$((7 - i)) hours" "$T/d/pcap/mgmt/mgmt_0000${i}_x.pcapng"; done
echo p > "$T/d/pcap/data/data_00001_old.pcapng"; touch -d "-9 days" "$T/d/pcap/data/data_00001_old.pcapng"
echo p > "$T/d/pcap/data/data_00002_x.pcapng"; touch -d "-2 hours" "$T/d/pcap/data/data_00002_x.pcapng"
echo p > "$T/d/pcap/data/data_00003_x.pcapng"
export CALLS="$T/calls"; : > "$CALLS"
DATA_DIR="$T/d"; HERE="$H"; SENSOR=t; EVENTS_KEEP_DAYS=7; PCAP_KEEP_DAYS=7; EVENTS_MAX_MB=1
eval "$(sed -n '/^extract_closed() {/,/^}/p' "$H/wsensor-supervisor.sh")"
PATH="$T/bin:$PATH"
extract_closed; a=$(wc -l < "$CALLS")
extract_closed; extract_closed; b=$(wc -l < "$CALLS")
fail=0
[ "$a" = 6 ] || { echo "FAIL: first pass converted $a captures, expected 6 (5 mgmt + 1 data; newest of each ring and the 9-day-old one skipped)"; fail=1; }
[ "$b" = "$a" ] || { echo "FAIL: later passes converted again ($a -> $b)"; fail=1; }
[ ! -e "$T/d/pcap/data/data_00001_old.pcapng" ] || { echo "FAIL: the 9-day-old capture was kept"; fail=1; }
[ "$(du -sm "$T/d/events" | cut -f1)" -le 1 ] || { echo "FAIL: events folder over the size limit"; fail=1; }
[ "$(ls "$T/d/events" | wc -l)" -lt 6 ] || { echo "FAIL: the size limit removed nothing, so the test proves nothing"; fail=1; }
rm -f "$T/d/pcap/mgmt/mgmt_00001_x.pcapng"; extract_closed
[ ! -e "$T/d/run/extracted/mgmt_00001_x" ] || { echo "FAIL: the mark of a removed capture was kept"; fail=1; }
[ $fail = 0 ] && echo "PASS: each capture converted once ($a), none again after the size limit removed results; old capture and stale mark removed"
exit $fail
