#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# cm5-ari-audit — ADR 0073 Phase 1: the ARI capability checks A–J (+ I2) on a BENCH image built with the `wifi-diag`
# feature (never shipped; tools/ci/shipping_guard.py forbids it). Each step queues one `wifi diag …` request on the web
# console (POST /api/hsh; every change carries an owner-signed HQMGMT1 envelope, msg 42). The AP loop runs it, and this
# script reads the result back with `wifi diag last`. The bench Pi stays associated as the client throughout: a 5 Hz
# ping to the AP gateway gives the client-side gap, and nmcli gives the channel and rate it sees.
#
#   A  firmware identity: ver, clmver, cap                 F  counters, sta_info <Pi MAC>
#   B  chanim_stats idle x3, then under load x3            G  passive scan off-channel while serving (52/20, 149/20)
#   C  CSA on the running AP: 36/80 -> 40/80 -> 44/20 -> 36/80   H  country DE, GB, US with the radio down, RO restored
#   D  40 MHz: restart on 36-40 (0xd826) and 44-48 (0xd82e)       I  WLC_GET_MONITOR; I2 monitor=1 with the client up
#   E  bw_cap per band, chanspecs per width                J  AP restart x3 on the same chanspec: client recovery
#   plus WLC_GET_RADAR / WLC_GET_SPECT and dfs_status (peer question: radar=1 on this blob)
#
#   tools/diagnostics/cm5-ari-audit.sh <owner-key-file> <out-dir> [mc] [pi] [steps]
#   steps = letters to run (default ABEFIGCDHJ: reads first, then the changes, restarts last)
# Exit 0 = every step ran and answered, 1 = a step got no answer, 2 = not a wifi-diag image.
set -u -o pipefail
KEY="${1:?owner key file}"; OUT="${2:?out dir}"
MC="${3:-https://192.168.200.146}"; PI="${4:-claude@10.200.0.4}"; STEPS="${5:-ABEFIGCDHJ}"
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$HERE/../.." && pwd)
SIGN="${SIGN_KEY:-$HOME/heqk-owner-ca/bench-owner.key}"
UP="python3 -I $ROOT/os/kernel/tools/hq-upload.py --mc $MC --owner-key-file $KEY --insecure --sign-key $SIGN"
GW=10.99.0.1
mkdir -p "$OUT"; bad=0
pi() { ssh -o BatchMode=yes -o ConnectTimeout=8 "$PI" "$@"; }
log() { echo "$(date +%H:%M:%S) $*" | tee -a "$OUT/audit.log"; }

# one request: queue it, wait until the AP loop ran it, save every page of the result
diag() {
  local tag="$1"; shift
  local r id
  r=$($UP --hsh "wifi diag $*" 2>&1); echo "$r" >> "$OUT/$tag.txt"
  id=$(echo "$r" | grep -o "queued id [0-9]*" | grep -o "[0-9]*$")
  if [ -z "$id" ]; then log "BAD $tag: not queued: $(echo "$r" | head -1)"; bad=1; return 1; fi
  for _ in $(seq 1 60); do
    $UP --hsh "wifi diag last" > "$OUT/.last" 2>&1
    if grep -q "done id $id page" "$OUT/.last"; then
      cat "$OUT/.last" >> "$OUT/$tag.txt"
      for p in 1 2; do
        $UP --hsh "wifi diag last $p" > "$OUT/.lastp" 2>&1
        [ "$(sed 1d "$OUT/.lastp" | wc -c)" -gt 0 ] && sed 1d "$OUT/.lastp" >> "$OUT/$tag.txt"
      done
      log "ok  $tag ($*): $(sed -n 2p "$OUT/.last" | cut -c1-160)"
      return 0
    fi
    sleep 1
  done
  log "BAD $tag ($*): no result within 60 s"; bad=1; return 1
}

# client-side probes
nm() { pi "nmcli -t -f ACTIVE,SSID,CHAN,FREQ,RATE,SIGNAL dev wifi | grep '^yes'" 2>/dev/null; }
ping_start() { pi "pkill -x ping 2>/dev/null; rm -f /tmp/ari-ping.txt; setsid nohup timeout ${1:-60} ping -D -i 0.2 -W 1 $GW > /tmp/ari-ping.txt 2>&1 < /dev/null &" ; sleep 1; }
ping_stop() {  # $1 tag: the longest gap between replies, the loss
  pi "pkill -x ping 2>/dev/null; cat /tmp/ari-ping.txt" > "$OUT/$1.ping" 2>/dev/null
  python3 -I - "$OUT/$1.ping" <<'PY' | tee -a "$OUT/audit.log"
import re, sys
ts = [float(m.group(1)) for m in re.finditer(r"^\[(\d+\.\d+)\] \d+ bytes from", open(sys.argv[1]).read(), re.M)]
tx = re.search(r"(\d+) packets transmitted, (\d+) received", open(sys.argv[1]).read())
gap = max((b - a for a, b in zip(ts, ts[1:])), default=float("nan"))
print(f"    client: replies={len(ts)} longest gap between replies={gap:.2f} s" + (f" (sent {tx.group(1)}, got {tx.group(2)})" if tx else ""))
PY
}
rejoined() { for _ in $(seq 1 ${1:-90}); do pi "ping -c1 -W1 $GW >/dev/null" 2>/dev/null && return 0; sleep 1; done; return 1; }

# --- preflight
$UP --hsh "wifi diag status" > "$OUT/preflight.txt" 2>&1
grep -q "wifi diag (BENCH build)" "$OUT/preflight.txt" || { log "not a wifi-diag image: $(head -1 "$OUT/preflight.txt")"; exit 2; }
PIMAC=$(pi "cat /sys/class/net/wlan0/address" | tr -d ':\n')
log "preflight ok; Pi wlan0 $PIMAC; client sees: $(nm)"

case "$STEPS" in *A*)
  diag A-ver get ver; diag A-clmver get clmver; diag A-cap get cap
  diag A-radar ioctl 242; diag A-spect ioctl 245; diag A-band ioctl 141; diag A-dfs get dfs_status; diag A-chanspec get chanspec
;; esac
case "$STEPS" in *B*)
  # wl_chanim_stats_t request {buflen, version = WL_CHANIM_STATS_VERSION 2, count = WL_CHANIM_COUNT_ONE 1} (le32 each)
  diag B-enab get chanim_enab; diag B-mode get chanim_mode
  for i in 1 2 3; do diag "B-idle$i" get chanim_stats 000400000200000001000000; sleep 2; done
  diag B-all get chanim_stats 0004000002000000ff000000
  pi "setsid nohup timeout 25 sh -c 'while :; do curl -sk -o /dev/null https://$GW/ ; done' >/dev/null 2>&1 < /dev/null &"; sleep 3
  for i in 1 2 3; do diag "B-load$i" get chanim_stats 000400000200000001000000; sleep 2; done
;; esac
case "$STEPS" in *E*)
  diag E-bwcap5 get bw_cap 01000000; diag E-bwcap2 get bw_cap 02000000; diag E-mimo get mimo_bw_cap
  diag E-cs-all get chanspecs 00000000; diag E-cs-5g20 get chanspecs 00d00000; diag E-cs-5g40 get chanspecs 00d80000
  diag E-cs-5g80 get chanspecs 00e00000
;; esac
case "$STEPS" in *F*)
  diag F-counters get counters; diag F-sta get sta_info "$PIMAC"
;; esac
case "$STEPS" in *I*)
  diag I-monitor ioctl 107
  ping_start 40; diag I2-mon1 monitor 1; sleep 10; log "    client during monitor=1: $(nm)"; diag I2-mon0 monitor 0; sleep 3; ping_stop I2
;; esac
case "$STEPS" in *G*)
  # non-blocking: the start answers at once; the result is appended to the same id by the AP loop (read it back);
  # d095 (ch149) is not in RO's chanspecs list -> refused before any SET
  for cs in d034 d095; do ping_start 20; diag "G-scan-$cs" scan "$cs" 110; sleep 3
    $UP --hsh "wifi diag last" >> "$OUT/G-scan-$cs.txt" 2>&1; log "    $(grep -h 'scan result\|refused' "$OUT/G-scan-$cs.txt" | tail -1 | cut -c1-200)"
    ping_stop "G-$cs"; log "    client: $(nm)"; done
;; esac
case "$STEPS" in *C*)
  for cs in e12a d02c e02a; do
    ping_start 30; diag "C-csa-$cs" csa "$cs" 5; sleep 4; log "    client after CSA to $cs: $(nm)"; ping_stop "C-$cs"
    diag "C-rb-$cs" get chanspec
    rejoined 90 || log "    client did NOT recover within 90 s after CSA to $cs"
  done
;; esac
case "$STEPS" in *D*)
  for cs in d826 d82e e02a; do
    ping_start 120; diag "D-bounce-$cs" bounce "$cs"; rejoined 90 && sleep 5; log "    client on $cs: $(nm)"; ping_stop "D-$cs"
    diag "D-rb-$cs" get chanspec
  done
;; esac
case "$STEPS" in *H*)
  for c in DE GB US; do ping_start 120; diag "H-$c" country "$c"; rejoined 90; ping_stop "H-$c"; log "    client: $(nm)"; done
  diag H-country-after get country
;; esac
case "$STEPS" in *J*)
  for i in 1 2 3; do ping_start 120; diag "J-bounce$i" bounce 0; rejoined 90 && sleep 3; ping_stop "J$i"; done
;; esac
rm -f "$OUT/.last" "$OUT/.lastp"
log "done; bad=$bad"
exit $bad
