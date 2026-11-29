#!/usr/bin/env bash
# cm5-sec04-check — release item SEC-04 on metal: the replay guard, the per-session write rate limit and the
# login throttle of Mission Control, against the running bench CM5 (QEMU gates: [P-seq-floor], [P-write-rate],
# [P-mcauth]).
# Writes go to POST /api/actions with an INVALID kind: the guards run first (origin, CSRF, rate, sequence), then the
# kind check refuses it, so no action is ever created. Login throttling uses wrong tokens from this host only; the
# owner signs in from a second source (the bench Pi on the AP) while this host is throttled, then this host waits out
# the window (60 s).
#   tools/diagnostics/cm5-sec04-check.sh <owner-key-file> [mc] [pi]
set -u -o pipefail
KEY="${1:?owner key file}"; MC="${2:-https://192.168.200.146}"; PI="${3:-claude@10.200.0.4}"; AP_MC="https://10.99.0.1"
HERE=$(cd "$(dirname "$0")" && pwd)
"$HERE/pi-ensure-ap.sh" >/dev/null 2>&1 || true
ok=0; n=0
chk() { n=$((n + 1)); if [ "$1" = 0 ]; then echo "ok  $2"; ok=$((ok + 1)); else echo "BAD $2"; fi; }
J=$(mktemp); J2=$(mktemp); trap 'rm -f "$J" "$J2"' EXIT
# login: prints ok (303 -> /), bad (303 -> /login), or the HTTP status (429 throttled)
login() { local r; r=$(curl -sk -o /dev/null -w '%{http_code} %{redirect_url}' -m 10 --data-urlencode "token=$1" "$MC/api/login" -c "${2:-$J}")
  case "$r" in "303 "*/login) echo bad ;; "303 "*/) echo ok ;; *) echo "${r%% *}" ;; esac; }
sess() { local s; s=$(curl -sk -m 10 -b "${1:-$J}" "$MC/api/session"); CS=$(python3 -c 'import json,sys;print(json.loads(sys.argv[1])["csrf"])' "$s"); SQ=$(python3 -c 'import json,sys;print(json.loads(sys.argv[1])["next_seq"])' "$s"); }
# one guarded write with an invalid kind: prints "<http status> <refused reason>"
write() { curl -sk -m 10 -b "${2:-$J}" -H "Origin: $MC" -H "X-HQ-CSRF: $CS" -o /tmp/sec04.$$ -w '%{http_code}' \
    --data "kind=sec04-no-such-kind&target=ip:10.99.0.250&reason=sec04+check&seq=$1" "$MC/api/actions"
  echo " $(python3 -c 'import json,sys;print(json.load(open(sys.argv[1])).get("refused","?"))' /tmp/sec04.$$ 2>/dev/null)"; rm -f /tmp/sec04.$$; }
actions_n() { curl -sk -m 10 -b "$J" "$MC/api/actions" | python3 -c 'import json,sys;d=json.load(sys.stdin);print(len(d.get("actions",d if isinstance(d,list) else [])))' 2>/dev/null; }

[ "$(login "$(cat "$KEY")")" = ok ] || { echo "owner login failed — stop"; exit 1; }
sess; A0=$(actions_n)

# --- R: replay guard (fresh session: the rate counter starts at 0) ---
r1=$(write "$SQ"); chk $([[ "$r1" == *" kind"* ]] && echo 0 || echo 1) "R1 a fresh sequence passes the guards (refused only for the invalid kind: $r1)"
r2=$(write "$SQ"); chk $([[ "$r2" == "409 replay" ]] && echo 0 || echo 1) "R2 the same sequence again is refused as a replay ($r2)"
r3=$(write $((SQ - 1))); chk $([[ "$r3" == "409 replay" ]] && echo 0 || echo 1) "R3 an older sequence is refused as a replay ($r3)"
r4=$(write $((SQ + 1))); chk $([[ "$r4" == *" kind"* ]] && echo 0 || echo 1) "R4 the next sequence passes again ($r4)"

# --- W: 20 writes a minute per session (4 used above), then refused; another session is unaffected ---
s=$((SQ + 2)); last=""; for k in $(seq 5 20); do last=$(write $s); s=$((s + 1)); done
chk $([[ "$last" == *" kind"* ]] && echo 0 || echo 1) "W1 writes 5..20 in the minute pass the rate guard (20th: $last)"
w21=$(write $s); s=$((s + 1)); chk $([[ "$w21" == *"rate limited"* ]] && echo 0 || echo 1) "W2 the 21st write in the minute is refused ($w21)"
[ "$(login "$(cat "$KEY")" "$J2")" = ok ] && sess "$J2" && o=$(write "$SQ" "$J2"); sess
chk $([[ "${o:-}" == *" kind"* ]] && echo 0 || echo 1) "W3 a second owner session is not rate limited (${o:-none})"
echo "     waiting 62 s for the minute to roll over"; sleep 62; sess
w4=$(write "$SQ"); chk $([[ "$w4" == *" kind"* ]] && echo 0 || echo 1) "W4 the next minute the first session writes again ($w4)"
chk $([ "$(actions_n)" = "$A0" ] && echo 0 || echo 1) "W5 no action was created by any of the probes (count $A0 -> $(actions_n))"

# --- L: login throttle: 5 wrong tokens per source per minute, then 429; the owner on another source signs in ---
for k in 1 2 3 4 5; do c=$(login "sec04-wrong-token-$k" "$J2"); done
chk $([ "$c" = bad ] && echo 0 || echo 1) "L1 wrong tokens 1..5 are refused (last: $c)"
c6=$(login "sec04-wrong-token-6" "$J2"); chk $([ "$c6" = 429 ] && echo 0 || echo 1) "L2 the 6th wrong token in the minute is throttled ($c6)"
c7=$(login "$(cat "$KEY")" "$J2"); chk $([ "$c7" = 429 ] && echo 0 || echo 1) "L3 while throttled, even the right token from this source waits ($c7)"
p=$(ssh -o BatchMode=yes -o ConnectTimeout=8 "$PI" "curl -sk -o /dev/null -w '%{http_code} %{redirect_url}' -m 10 --data-urlencode 'token=$(cat "$KEY")' $AP_MC/api/login" 2>/dev/null)
chk $([[ "$p" == "303 "*/ ]] && echo 0 || echo 1) "L4 the owner from another source (bench Pi on the AP) still signs in (${p:-none})"
echo "     waiting 62 s for the throttle window to end"; sleep 62
c8=$(login "$(cat "$KEY")" "$J2"); chk $([ "$c8" = ok ] && echo 0 || echo 1) "L5 after the window this source signs in again ($c8)"
echo "SEC04: $([ $ok = $n ] && echo PASS || echo FAIL) ($ok/$n)"
