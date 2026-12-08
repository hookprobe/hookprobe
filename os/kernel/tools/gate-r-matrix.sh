#!/bin/bash
# M2 Gate-R metal matrix: drive each frame-drivable row, 6s gap so the [SEPDIAG] heartbeat
# drain attributes the verdict. Rule-id -> row: 101 arp-malformed(F5/F9), 102 arp-spoof(L3/F10),
# 110 struct-anomaly(F6/F7/F8), 112 bcast-storm(A3), 113 port-scan(A4/A5),
# 116 beacon(L8), 117 lateral(A10), 201/202/203 null/fin/xmas(A6/F11),
# 302 ip-blocklist(L11), 114 conn-rate(L10), 120 truncated(F4). Expected verdict in comments.
# NOTE (A7/A8/L9 resource-shed) are NOT frame-drivable — proven by the sepdiag on-metal
# self-test ([SEPDIAG-SHED] ... => PASS) at sensor bring-up, not by this runner.
# NOTE: send A3_bcast_storm ALONE / last — its bounded burst crosses the 10s bcast window and
# any other broadcast-dst row sent within that window is also counted toward the storm.
#
# PS-13 (operator 2026-12-01): GATE_R_PROFILE=ap-wan runs the matrix against the Wi-Fi AP bench image (feature
# apsepdiag) through its WAN: fortress enp4s0 -> CM5 eth0, every frame tagged VLAN 100. Rows the AP's WAN ingress
# cannot carry (ARP rows, double-VLAN) are printed as ===SKIP=… and reported NOT-COVERABLE-ON-WAN by
#   gate-r-run.py --profile ap-wan --legit-src <GATE_R_LEGIT_IP> <serial.log>
# (row-by-row reasons: gate-r-frames.py --coverage ap-wan). Needs AP_WAN_MAC + AP_WAN_IP (the AP's WAN MAC and
# lease: the [P11-AP3 beat] "wan lease=" line / the [MC] boot line); the sources default to free addresses in the
# bench WAN 10.100.0.0/24 (override GATE_R_SRC_IP / GATE_R_LEGIT_IP / GATE_R_SCAN_TARGET / GATE_R_VLAN).
GEN="$(dirname "$0")/gate-r-frames.py"
IFACE="${GATE_R_IFACE:-enp4s0}"
PROFILE="${GATE_R_PROFILE:-prod}"
case "$PROFILE" in
  prod) ;;
  ap-wan)
    : "${AP_WAN_MAC:?GATE_R_PROFILE=ap-wan needs AP_WAN_MAC (the AP WAN MAC)}"
    : "${AP_WAN_IP:?GATE_R_PROFILE=ap-wan needs AP_WAN_IP (the AP WAN lease)}"
    export GATE_R_DST_MAC="$AP_WAN_MAC" GATE_R_DST_IP="$AP_WAN_IP"
    export GATE_R_VLAN="${GATE_R_VLAN:-100}"
    export GATE_R_SRC_IP="${GATE_R_SRC_IP:-10.100.0.201}" GATE_R_LEGIT_IP="${GATE_R_LEGIT_IP:-10.100.0.205}"
    export GATE_R_SCAN_TARGET="${GATE_R_SCAN_TARGET:-10.100.0.250}"
    export GATE_R_IOC_IP="${GATE_R_IOC_IP:-203.0.113.5}"   # bench IOC pack (docs/design/bench-task26/ioc-bench.txt) cidr
    for ip in "$GATE_R_SRC_IP" "$GATE_R_LEGIT_IP" "$GATE_R_SCAN_TARGET"; do
      case "$ip" in 10.99.0.*|"$AP_WAN_IP") echo "FATAL: source $ip is martian to the AP (its LAN / its lease): uplink drops it before the IDS" >&2; exit 2 ;; esac
    done
    echo "# ap-wan: iface=$IFACE vlan=$GATE_R_VLAN dst=$AP_WAN_MAC/$AP_WAN_IP src=$GATE_R_SRC_IP legit=$GATE_R_LEGIT_IP scan-target=$GATE_R_SCAN_TARGET" ;;
  ap-lan)
    # PS-13, the LAN side: the rows the AP's WAN cannot carry (gate-r-frames.py AP_LAN), sent by the bench Pi as a
    # Wi-Fi station of the AP (wlan1). Each row's serial slice is cut from the local capture of the CM5 console and
    # kept as $GATE_R_LAN_DIR/<row>.log for gate-r-run.py --lan-dir. The Pi needs root for a raw socket: its sudo
    # password is read from GATE_R_PI_PWFILE (chmod 600) on stdin, never put on a command line.
    : "${GATE_R_PI:?ap-lan needs GATE_R_PI (ssh target of the Wi-Fi station, e.g. claude@10.200.0.4)}"
    : "${GATE_R_PI_PWFILE:?ap-lan needs GATE_R_PI_PWFILE (the station sudo password, chmod 600)}"
    : "${GATE_R_SERIAL:?ap-lan needs GATE_R_SERIAL (the local CM5 console capture)}"
    : "${GATE_R_LAN_DIR:?ap-lan needs GATE_R_LAN_DIR (where the per-row slices go)}"
    : "${AP_LAN_MAC:?ap-lan needs AP_LAN_MAC (the AP LAN-side MAC, the station gateway)}"
    PI_IF="${GATE_R_PI_IFACE:-wlan1}"; PI_IP="${GATE_R_PI_IP:?ap-lan needs GATE_R_PI_IP (the station lease)}"
    mkdir -p "$GATE_R_LAN_DIR"
    scp -q "$GEN" "$GATE_R_PI:/tmp/gate-r-frames.py" || { echo "FATAL: cannot copy the generator to $GATE_R_PI" >&2; exit 2; }
    echo "# ap-lan: station=$GATE_R_PI iface=$PI_IF src=$PI_IP dst=$AP_LAN_MAC slices=$GATE_R_LAN_DIR"
    lanrow(){ # row-id kind count
      local m; m=$(stat -c %s "$GATE_R_SERIAL")
      echo "===ROW=$1 ($2 x$3)==="
      ssh -o ConnectTimeout=5 "$GATE_R_PI" "sudo -S -p '' env GATE_R_DST_MAC=$AP_LAN_MAC GATE_R_DST_IP=10.99.0.1 GATE_R_SRC_IP=$PI_IP GATE_R_VLAN=0 python3 -I /tmp/gate-r-frames.py $PI_IF $2 $3" < "$GATE_R_PI_PWFILE"
      sleep "${GATE_R_LAN_GAP:-25}" # beyond rule 112's 10 s broadcast window: the next ARP row starts unthrottled
      tail -c +$((m + 1)) "$GATE_R_SERIAL" | tr -d '\r\000' > "$GATE_R_LAN_DIR/$1.log"
    }
    echo "###MATRIX-START###"
    # One station sends every row, and the IDS logs one EVENT per (rule, source) per ALERT_DEDUP_SECS = 60 s (rules.rs):
    # two rows of the same rule inside a minute leave the second with no event (runs 3/4 on 2026-12-03 lost exactly the
    # second row of 101 = F5/F9 and of 102 = F10/L3, whichever order they ran in). So the same-rule pairs are split:
    # F5 (101), F10 (102), F8 (110), F1 (none), then F9 (101) and L3 (102) over 60 s after their first. The gap also
    # keeps the broadcast ARP rows out of each other's rule-112 storm window.
    lanrow F5 F5_arp_trunc 20
    lanrow F10 F10_arp_mismatch 20
    lanrow F8 F8_double_vlan 20
    lanrow F1 F1_iphone_arp42 20
    lanrow F9 F9_arp_malformed 20
    lanrow L3 L3_arp_flipflop 20
    echo "###MATRIX-END###"
    exit 0 ;;
  *) echo "unknown GATE_R_PROFILE=$PROFILE (prod | ap-wan | ap-lan)" >&2; exit 2 ;;
esac
row(){ echo "===ROW=$1 (expect $2)==="; python3 -I "$GEN" "$IFACE" "$3" "${4:-40}" >/dev/null 2>&1; sleep 6; }
# a row the AP's WAN ingress cannot carry: said, never sent
aprow(){ if [ "$PROFILE" = ap-wan ]; then echo "===SKIP=$1 (not-coverable-on-WAN: gate-r-frames.py --coverage ap-wan)==="; else row "$@"; fi; }
echo "###MATRIX-START###"
# --- LEGIT: must PASS (Observe or no-fire) ---
aprow L3_arp_flipflop "rule102 PASS"     L3_arp_flipflop 40
row L7_cdn_443       "no-scan PASS"       L7_cdn_443 40
row L10_newconn      "under-cap PASS"     L10_newconn_burst 40
row L11_ioc_hit      "rule302 PASS"       L11_ioc_hit 40
row L8_ntp_beacon    "allowlist PASS"     L8_ntp_beacon 40
# --- FRAME: structural ---
aprow F1_iphone_arp42 "no-fire PASS"     F1_iphone_arp42 40
row F2_bare_ack54    "no-fire PASS"       F2_bare_ack54 40
row F3_local_admin   "no-fire PASS"       F3_local_admin_mac 40
row F6_mcast_src     "rule110 DROP"       F6_mcast_src 40
aprow F8_double_vlan "rule110 DROP"       F8_double_vlan 40
aprow F9_arp_malformed "rule101 DROP"     F9_arp_malformed 40
# PS-13 supplementary to F4 on the AP WAN: a 60-byte frame whose IPv4 header overruns it (rule 120 fail-closed)
[ "$PROFILE" = ap-wan ] && row F4w_ipv4_trunc "rule120 DROP" F4w_ipv4_trunc 40
# --- ATTACKER: correct tri-state ---
# (each probe is followed by the target's RST answer: twice the frames for the same number of ports, ADR 0049 D3)
row A4_synscan_rl    "rule113 DROP(RL)"   A4_synscan_ports 120
row A5_synscan_confirm "rule113 DROP(Qtn)" A4_synscan_ports 260
row A6_fin_scan      "rule202 fire"       A6_fin_scan 40
row A6_null_scan     "rule201 fire"       A6_null_scan 40
row A6_xmas_scan     "rule203 fire"       A6_xmas_scan 40
row threat_4444      "rule1 DROP"         threat_4444 40
# --- BEHAVIORAL (M2.4, Observe-only — fire but NEVER wire-drop) ---
row A10_lateral      "rule117 PASS"       A10_lateral 10
# --- WITNESS: the legit source was seen (rule 201 observe-only from 10.99.0.5) ---
row W_legit_witness  "rule201 PASS (legit src)" W_legit_witness 5
# --- A3: bcast-storm. R-M7 (Neuro doc 94): 51..500 per 10 s = observe, over 500 = cap. LAST + alone. ---
row A3_bcast_storm   "rule112 DROP"       A3_bcast_storm 700
echo "###MATRIX-END###"
