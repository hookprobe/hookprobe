#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# cm5-heal-dead-check — REL-08a: a hard Wi-Fi freeze whose control path is dead as well is ended by a firmware reload at
# 5 s (#2970), on a BENCH image built with `wifiheal-bench` (never shipped). One owner-signed `wifi heal-test freeze-dead`.
# About 2 minutes, one firmware reload, no power cut. A boot has a budget of two reloads, 60 s apart; a third freeze
# restarts the unit by design. So: at most two runs per boot, more only after a normal restart.
#
#   what is injected: the classifier's INPUT (transmit window shut, a frame waiting, the station probe failing)
#   what is real:     the reload, the BSS start and the station's way back. The radio itself still works during the first
#                     5 s, so the station's outage starts at the reload. A real freeze costs the 5 s on top: that sum is
#                     compared with the mark (at most 8 s). How long a dead radio takes to reload is NOT shown here.
#
#   tools/diagnostics/cm5-heal-dead-check.sh <owner-key-file> <serial-log> [mc] [pi]
#   SIGN_KEY (default ~/heqk-owner-ca/bench-owner.key) = the enrolled bench owner key that signs the request.
# Exit 0 = every check ok, 1 = a check failed, 2 = not runnable.
set -u -o pipefail
KEY="${1:?owner key file}"; LOG="${2:?serial log}"; MC="${3:-https://192.168.200.146}"; PI="${4:-claude@10.200.0.4}"
ROOT=$(cd "$(dirname "$0")/../.." && pwd); SIGN="${SIGN_KEY:-$HOME/heqk-owner-ca/bench-owner.key}"
UP="python3 -I $ROOT/os/kernel/tools/hq-upload.py --mc $MC --owner-key-file $KEY --insecure --sign-key $SIGN"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; ok=0; n=0
chk() { n=$((n + 1)); if [ "$1" = 0 ]; then echo "ok  $2"; ok=$((ok + 1)); else echo "BAD $2"; fi; }
$UP --hsh "wifi heal-test status" > "$T/st" 2>&1; grep -q "injection mode=off" "$T/st" || { echo "not a wifiheal-bench image, or an injection is on: $(head -c 200 "$T/st")"; exit 2; }
grep -qE "bounces=0 reloads=[01]( |$)" "$T/st" || { echo "this boot has no reload left, or bounced: $(tail -1 "$T/st")"; exit 2; }
IF=$(ssh -o BatchMode=yes -o ConnectTimeout=8 "$PI" "ip -4 -o addr | awk '\$4 ~ /^10\\.99\\.0\\./ {print \$2; exit}'"); [ -n "$IF" ] || { echo "the Pi is not on the access point"; exit 2; }
mark=$(stat -c %s "$LOG")
# five pings a second from the station for 80 s; -D gives the time of each answer
ssh -o BatchMode=yes "$PI" "ping -D -n -i 0.2 -W 1 -w 80 -I $IF 10.99.0.1" > "$T/ping" 2>&1 &
sleep 10; $UP --hsh "wifi heal-test freeze-dead" 2>&1 | grep -q accepted; chk $? "0 'wifi heal-test freeze-dead' accepted"
wait
tail -c +$((mark + 1)) "$LOG" | tr -d '\r\000' > "$T/s"
python3 -I - "$T/s" "$T/ping" > "$T/out" <<'PY'
import re, sys
S = open(sys.argv[1], errors="replace").read(); P = open(sys.argv[2], errors="replace").read()
def chk(c, w): print(f"{0 if c else 1}|{w}")
step = [(m[1], int(m[2]), int(m[3])) for m in re.finditer(r"\[WIFI-HEAL\] step=(\w+) class=\S+ t_ms=(\d+) stall_ms=(\d+)", S)]
heavy = [s for s in step if s[0] != "kick"]
r = heavy[0] if heavy else None
chk([s[0] for s in heavy] == ["reload"], f"1 one heavy step, the firmware reload, no bounce first ({[s[0] for s in heavy]})")
chk(r is not None and 4950 <= r[2] <= 5600, f"2 the reload came {r[2] if r else '?'} ms into the freeze (rule: 5000)")
i = S.find("step=reload"); chk(i > 0 and "diagnostics before recovery" in S[:i], "3 diagnostics were written before it")
m = re.search(r"firmware reload: bring-up step (\d+) \(0 = ready\), PMKID correction (.+?), BSS serve-ready=(\w+)", S)
chk(m is not None and m.groups() == ("0", "Some(true)", "true"), f"4 the radio came back serve-ready ({m.groups() if m else None})")
chk("cleared by the firmware reload" in S and "[SELF-HEAL]" not in S and "[CRASH]" not in S, "5 nothing after it: no second step, no reset")
a = [float(x) for x in re.findall(r"^\[(\d+\.\d+)\] \d+ bytes from", P, re.M)]
gap, at = max(((b - c, c) for c, b in zip(a, a[1:])), default=(None, None))
chk(gap is not None and a[-1] - at > 10, f"6 the station is back and stays: longest gap without an answer {gap if gap is None else round(gap, 2)} s, {len(a)} answers")
if gap is not None and r: chk(gap + r[2] / 1000 <= 8.0, f"7 freeze {r[2] / 1000:.1f} s + station outage {gap:.1f} s = {gap + r[2] / 1000:.1f} s (mark: at most 8 s)")
else: chk(False, "7 no outage could be measured")
PY
while IFS= read -r l; do chk "${l%%|*}" "${l#*|}"; done < "$T/out"
[ $n = 8 ] && [ $ok = $n ] && v=PASS || v=FAIL; echo "HEAL-DEAD: $v ($ok/$n)"; [ $v = PASS ]
