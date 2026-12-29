#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# cm5-restart-ladder-check — security finding F-07 (`rstbackoff`) on a BENCH image built with `wifiheal-bench` (never
# shipped). Each crash is one owner-signed `wifi heal-test panic`; nothing here cuts power.
#
#   crashes 1 to 3 in a row: the next boot goes on at once
#   crash 4 / 5 / 6: the next boot waits 60 / 300 / 900 s. During the wait Mission Control does not answer, the
#     watchdog does not reset the unit, and after it the unit serves again and /api/health gives the count and the wait
#   then 15 minutes of running clear the count: one more crash is number one again, with no wait
#
#   tools/diagnostics/cm5-restart-ladder-check.sh <owner-key-file> <serial-log> [mc]      about 55 minutes
#   SIGN_KEY (default ~/heqk-owner-ca/bench-owner.key) = the enrolled bench owner key that signs the requests.
# Not covered: a power cycle during a wait, a boot on trial, a crash that is a kernel fault or a watchdog reset.
# Exit 0 = every check ok, 1 = a check failed (stops at the first crash that does not come back), 2 = not runnable.
set -u -o pipefail
KEY="${1:?owner key file}"; LOG="${2:?serial log}"; MC="${3:-https://192.168.200.146}"
ROOT=$(cd "$(dirname "$0")/../.." && pwd); SIGN="${SIGN_KEY:-$HOME/heqk-owner-ca/bench-owner.key}"
UP="python3 -I $ROOT/os/kernel/tools/hq-upload.py --mc $MC --owner-key-file $KEY --insecure --sign-key $SIGN"
ok=0; n=0
chk() { n=$((n + 1)); if [ "$1" = 0 ]; then echo "ok  $2"; ok=$((ok + 1)); else echo "BAD $2"; fi; return "$1"; }
since() { tail -c +$((mark + 1)) "$LOG" | tr -d '\r\000'; }
waitlog() { for _ in $(seq 1 "$2"); do since | grep -aqE "$1" && return 0; sleep 1; done; return 1; }
serves() { [ "$(curl -sk -o /dev/null -w '%{http_code}' -m 4 "$MC/api/health")" = 200 ]; }
up() { for _ in $(seq 1 "$1"); do serves && return 0; sleep 2; done; return 1; }
# the full /api/health needs the owner session (without one only the status is given)
health() { python3 -I - "$MC" "$KEY" 2>/dev/null <<'PY'
import http.cookiejar, json, ssl, sys, urllib.parse, urllib.request
mc, key = sys.argv[1], open(sys.argv[2]).read().strip()
c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
o = urllib.request.build_opener(urllib.request.HTTPSHandler(context=c), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
o.open(mc + "/api/login", urllib.parse.urlencode({"token": key}).encode(), timeout=10).read()
d = json.loads(o.open(mc + "/api/health", timeout=10).read()); b = d.get("restart_backoff", {})
print(b.get("crashes_in_a_row"), b.get("waited_s"), "bench" if "wifi_heal_bench" in d else "product")
PY
}
crash() { # ask for the panic; a boot whose clock is not set yet refuses a signed request, so ask again for a minute
  mark=$(stat -c %s "$LOG")
  for _ in $(seq 1 12); do $UP --hsh "wifi heal-test panic" 2>&1 | grep -q accepted && return 0; sleep 5; done; return 1; }

serves || { echo "Mission Control does not answer at $MC"; exit 2; }
h=$(health)
case "$h" in *bench) ;; *) echo "not a wifiheal-bench image, or the login failed ($h)"; exit 2 ;; esac
[ "${h%% *}" = 0 ] || { echo "the count is not 0 at the start ($h): let the unit run 15 minutes first"; exit 2; }

k=0
for want in 0 0 0 60 300 900; do
  k=$((k + 1))
  crash; chk $? "$k.0 panic accepted" || break
  waitlog "RESTART-BACKOFF\] slot [ab][^:]*: $k crash\(es\) in a row;.*goes on: $want s" 90
  chk $? "$k.1 the next boot counts $k and says $want s ($(since | grep -a 'RESTART-BACKOFF' | head -1 | cut -c1-150))" || break
  if [ $want -gt 0 ]; then
    t0=$(date +%s); sleep $((want / 2)); serves; [ $? -ne 0 ]; chk $? "$k.2 halfway through the wait nothing is served"
    waitlog "RESTART-BACKOFF\] the wait of $want s is over" $((want / 2 + 30)); r=$?; el=$(($(date +%s) - t0))
    [ $r = 0 ] && [ $el -ge $((want - 5)) ] && [ $el -le $((want + 15)) ]; chk $? "$k.3 the wait took $el s (wanted $want)" || break
  fi
  up 90; chk $? "$k.4 Mission Control serves again" || break
  h=$(health); [ "$h" = "$k $want bench" ]; chk $? "$k.5 /api/health says: crashes and wait = $h"
  b=$(since | grep -ac '\[OTA\] this boot:'); [ "$b" = 1 ]; chk $? "$k.6 exactly one boot after the crash ($b): no reset during or after the wait"
done
if [ $k = 6 ] && serves; then
  echo "     15 minutes of running, so that the count clears"; sleep 930
  crash; chk $? "7.0 panic accepted" && { waitlog "RESTART-BACKOFF\] slot [ab][^:]*: 1 crash\(es\) in a row;.*goes on: 0 s" 90; chk $? "7.1 after 15 stable minutes the next crash is number one again, no wait"; }
  up 90; chk $? "7.2 Mission Control serves again"
fi
[ $ok = $n ] && [ $k = 6 ] && [ $n -ge 39 ] && v=PASS || v=FAIL
echo "RESTART-LADDER: $v ($ok/$n)"; [ $v = PASS ]
