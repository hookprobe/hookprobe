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
# Exit 0 = every check ok, 1 = a check failed, 2 = not runnable, 3 = the run says nothing: the station was not online before
# the freeze. Then its way back is not measured, however good the numbers look (seen 2026-12-29: a station that was still
# offline from the run before came back with this reload and read as an outage of 0.2 s).
set -u -o pipefail
KEY="${1:?owner key file}"; LOG="${2:?serial log}"; MC="${3:-https://192.168.200.146}"; PI="${4:-claude@10.200.0.4}"
ROOT=$(cd "$(dirname "$0")/../.." && pwd); SIGN="${SIGN_KEY:-$HOME/heqk-owner-ca/bench-owner.key}"
UP="python3 -I $ROOT/os/kernel/tools/hq-upload.py --mc $MC --owner-key-file $KEY --insecure --sign-key $SIGN"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; ok=0; n=0
chk() { n=$((n + 1)); if [ "$1" = 0 ]; then echo "ok  $2"; ok=$((ok + 1)); else echo "BAD $2"; fi; }
$UP --hsh "wifi heal-test status" > "$T/st" 2>&1; grep -q "injection mode=off" "$T/st" || { echo "not a wifiheal-bench image, or an injection is on: $(head -c 200 "$T/st")"; exit 2; }
grep -qE "bounces=0 reloads=[01]( |$)" "$T/st" || { echo "this boot has no reload left, or bounced: $(tail -1 "$T/st")"; exit 2; }
IF="${IFACE:-}"; [ -n "$IF" ] || IF=$(ssh -o BatchMode=yes -o ConnectTimeout=8 "$PI" "ip -4 -o addr | awk '\$4 ~ /^10\\.99\\.0\\./ {print \$2; exit}'"); [ -n "$IF" ] || { echo "the Pi is not on the access point"; exit 2; }
echo "measured over the Pi's interface $IF (another one: IFACE=...)"
mark=$(stat -c %s "$LOG")
# Five probes a second from the station for 80 s, each its own ping, started without waiting for the one before: a probe
# that waits for its answer first measures an outage in steps of its own patience (until 2026-12-31: 1.2 s, so the same
# outage read as 2.7 or as 3.9 s). One long ping does not send again after its interface lost and regained its address.
# S = the start, A = an answer, E = the end of the probing, all on the station's clock.
ssh -o BatchMode=yes "$PI" "IF=$IF bash -s" > "$T/ping" 2>&1 <<'STA' &
echo "S $EPOCHREALTIME"; e=$((SECONDS + 80))
while [ $SECONDS -lt $e ]; do { ping -n -c 1 -W 1 -I "$IF" 10.99.0.1 > /dev/null 2>&1 && echo "A $EPOCHREALTIME"; } & sleep 0.2; done; wait
echo "E $EPOCHREALTIME"
STA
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
P = P.replace(",", ".")
a = sorted(float(x) for x in re.findall(r"^A (\d+\.\d+)", P, re.M))
e = re.search(r"^E (\d+\.\d+)", P, re.M)
# the freeze comes 10 s after the start: in the first 8 s the station has to answer all the time
b = re.search(r"^S (\d+\.\d+)", P, re.M); b = float(b[1]) if b else None
early = [x for x in a if b is not None and x < b + 8]
online = len(early) >= 15 and all(y - x < 1.5 for x, y in zip([b] + early, early + [b + 8]))
if not online: print(f"3|the station was not online before the freeze ({len(early)} answers in the first 8 s)")
# the silence after the last answer counts as well: a station that never comes back is the longest outage of all
t = a + [float(e[1])] if e else a
gap, at = max(((b - c, c) for c, b in zip(t, t[1:])), default=(None, None))
back = bool(e) and gap is not None and a[-1] - at > 10 and float(e[1]) - a[-1] < 3
chk(back, f"6 the station is back and stays: longest gap without an answer {gap if gap is None else round(gap, 2)} s, {len(a)} answers")
if back and r: chk(gap + r[2] / 1000 <= 8.0, f"7 freeze {r[2] / 1000:.1f} s + station outage {gap:.1f} s = {gap + r[2] / 1000:.1f} s (mark: at most 8 s)")
else: chk(False, "7 no outage could be measured: the station was not back within the window")
PY
grep -q '^3|' "$T/out" && { grep '^3|' "$T/out" | cut -d'|' -f2-; echo "HEAL-DEAD: INVALID (no result; bring the station back first)"; exit 3; }
while IFS= read -r l; do chk "${l%%|*}" "${l#*|}"; done < "$T/out"
[ $n = 8 ] && [ $ok = $n ] && v=PASS || v=FAIL; echo "HEAL-DEAD: $v ($ok/$n)"; [ $v = PASS ]
