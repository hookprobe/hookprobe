#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# cm5-osi-rows — MVP gap plan 2026-12-09 phase 2: inspection validated on metal, one OSI layer per row, from the bench
# Pi on the AP's Wi-Fi. Every row sends one attack shape and then asks Mission Control for a NEW detection of the
# expected rule attributed to the Pi's own address (the device, never 0.0.0.0). Targets are documentation addresses
# (RFC 5737) or the AP itself; nothing leaves for a real third party except the DGA row's DNS lookups (random names
# through the AP's resolver) and the F1 rows' traceroute / ping to 1.1.1.1.
#
#   tools/diagnostics/cm5-osi-rows.sh <owner-key-file> [mc] [pi] [rows]
#     rows: comma list, default "f1,l2arp,l2dhcp,l3ioc,l4c2,l4flags,l4udp,l7dga,l7bypass"; add "l7beacon" for the 20-min row.
#   PI_SUDO_FILE=<chmod-600 file with the Pi's sudo password> is needed by the raw-socket rows (l2arp, l2dhcp, l4flags).
#   Run l3ioc before l4c2 (the default order): 203.0.113.9:4444 is IOC-listed on the bench too, and a device-keyed
#   rule 302 is held for an hour (#2219), so a later l3ioc in the same hour sees no new event.
#   IOC_IP=<an address the device's signed IOC pack lists> for l3ioc (default 203.0.113.7; SKIP when /api/intel reports no ipv4_prefixes).
set -u -o pipefail
KEY="${1:?owner key}"; MC="${2:-https://192.168.200.146}"; PI="${3:-claude@10.200.0.4}"
ROWS="${4:-f1,l2arp,l2dhcp,l3ioc,l4c2,l4flags,l4udp,l7dga,l7bypass}"  # l3ioc before l4c2: both reach TEST-NET-3, and rule 302 keyed on the device holds for an hour
IOC_IP="${IOC_IP:-203.0.113.7}"
HERE=$(cd "$(dirname "$0")" && pwd)
ok=0; n=0; skip=0
chk() { n=$((n + 1)); if [ "$1" = 0 ]; then echo "ok   $2"; ok=$((ok + 1)); else echo "BAD  $2"; fi; }
skp() { skip=$((skip + 1)); echo "SKIP $1"; }
want() { case ",$ROWS," in *",$1,"*) return 0 ;; esac; return 1; }
J=$(mktemp); trap 'rm -f "$J"' EXIT
login() { curl -sk -o /dev/null -m 10 --data-urlencode "token=$(cat "$KEY")" "$MC/api/login" -c "$J"; }
# count of detections of rule <id> attributed to <ip>
dets() {
  curl -sk -m 10 -b "$J" "$MC/api/detections?limit=300" | python3 -c 'import json,sys
rid=1200000+int(sys.argv[1]); ip=sys.argv[2]
d=[x for x in json.load(sys.stdin).get("detections",[]) if x.get("rule_id")==rid]
print(sum(1 for x in d if x.get("src_ip")==ip), sum(1 for x in d if x.get("src_ip") in (None,"","0.0.0.0")))' "$1" "$2" 2>/dev/null || echo "0 0"
}
# row <rule> <label> <command...>: baseline, run, wait, compare
row() {
  local rule=$1 label=$2; shift 2
  local b a
  b=$(dets "$rule" "$PIIP"); "$@"; sleep "${ROW_WAIT:-4}"; a=$(dets "$rule" "$PIIP")
  echo "     rule $rule: before ${b% *} (unattributed ${b#* }) after ${a% *} (unattributed ${a#* })"
  [ "${a% *}" -gt "${b% *}" ] && [ "${a#* }" = "${b#* }" ]; chk $? "$label: rule $rule raised, attributed to the Pi ($PIIP)"
}
pyrun() { ssh -o BatchMode=yes "$PI" "python3 -" ; }
# The script goes over first and runs from a file: the password is then the only thing on sudo's stdin. (Piping both
# broke once sudo had cached credentials: it read no password, so the password line reached python as code and the
# probe was never sent - three silent BAD rows on the first metal run.)
sudopy() {
  local f=/tmp/hq-osi-$$.py
  ssh -o BatchMode=yes "$PI" "umask 077; cat > $f" || return 1
  ssh -o BatchMode=yes "$PI" "sudo -S -p '' python3 $f; r=\$?; rm -f $f; exit \$r" < "${PI_SUDO_FILE:?PI_SUDO_FILE needed for raw-socket rows}"
}

"$HERE/pi-ensure-ap.sh" "$PI" >/dev/null 2>&1
PIIP=$(ssh -o BatchMode=yes "$PI" "ip -4 -o addr show | awk '\$4 ~ /^10\\.99\\.0\\./ {sub(/\\/.*/, \"\", \$4); print \$4; exit}'" 2>/dev/null)
PIDEV=$(ssh -o BatchMode=yes "$PI" "ip -4 -o addr show | awk '\$4 ~ /^10\\.99\\.0\\./ {print \$2; exit}'" 2>/dev/null)
[ -n "$PIIP" ] || { echo "OSI-ROWS: FAIL — the Pi has no address on the AP subnet"; exit 1; }
echo "  the Pi on the AP: $PIIP ($PIDEV)"
login

# ---- L3 / F1: the router's ICMP feedback (#2224) ----
if want f1; then
  # no traceroute on the Pi, and no root needed: a UDP socket with IP_RECVERR reports the ICMP error a router sent back
  f1py() {  # <ttl> <payload-bytes> <df 0|1>: prints "type code from info" of the first ICMP error, or "none"
    pyrun <<EOF 2>/dev/null
import socket, struct, select, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("$PIIP", 0))
s.setsockopt(socket.IPPROTO_IP, 11, 1)                      # IP_RECVERR
s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, $1)
s.setsockopt(socket.IPPROTO_IP, 10, 3 if $3 else 0)         # IP_MTU_DISCOVER: PROBE (DF, ignores a cached PMTU, so a rerun probes again) / DONT
try: s.sendto(b"h" * $2, ("1.1.1.1", 33434))
except OSError as e: print("local", e.errno); raise SystemExit
s.setblocking(False)
t0 = time.time()
while time.time() - t0 < 3:
    try:
        _, anc, _, _ = s.recvmsg(512, 512, 0x2000)          # MSG_ERRQUEUE
    except BlockingIOError:
        time.sleep(0.1); continue
    except OSError:
        time.sleep(0.1); continue
    for lvl, typ, d in anc:
        if lvl == socket.IPPROTO_IP and typ == 11 and len(d) >= 24:
            errno_, origin, et, ec, _, info, _ = struct.unpack("=IBBBBII", d[:16])
            print(et, ec, socket.inet_ntoa(d[20:24]), info); raise SystemExit
print("none")
EOF
  }
  te=$(f1py 1 32 0); echo "     TTL 1 -> ${te:-nothing}"
  case "$te" in "11 0 10.99.0.1 "*) r=0 ;; *) r=1 ;; esac
  chk $r "F1: TTL 1 is answered with ICMP Time Exceeded from the AP (traceroute's first hop is 10.99.0.1)"
  SER="${SER:-$HOME/heqk-metal-logs/20261108-relay-serial.log}"
  # the current boot only: an older boot's PPPoE lines must not judge today's WAN
  ppp=$(tail -c 3000000 "$SER" | tr -d '\000' | awk '/\[OTA\] this boot:/{n=0} /[Pp][Pp][Pp][Oo][Ee].*[Ss]ession|PPPoE up|[Ll][Cc][Pp] opened/{n++} END{print n+0}')
  fn=$(f1py 64 1472 1); echo "     DF 1500 B -> ${fn:-nothing} (PPPoE lines in the recent serial: $ppp)"
  case "$fn" in
    "3 4 10.99.0.1 "*) chk 0 "F1: a 1500-byte DF datagram over the AP's PPPoE gets Fragmentation Needed from the AP itself, MTU ${fn##* } (no PMTU black hole)" ;;
    "3 4 "*) chk 0 "PMTU: a 1500-byte DF datagram gets Fragmentation Needed from the upstream router ${fn#3 4 } (MTU ${fn##* }), translated back through the AP's NAT (RFC 5508): no black hole" ;;
    none) if [ "${ppp:-0}" = 0 ]; then skp "F1 PMTU: no Fragmentation Needed and the WAN does not look like PPPoE (MTU 1500: nothing to report)"; else chk 1 "F1: DF 1500 B over PPPoE got no Fragmentation Needed (black hole)"; fi ;;
    "local 90") chk 0 "F1 PMTU: the Pi already holds a path MTU below 1500 for this destination (EMSGSIZE): learned from an earlier Fragmentation Needed" ;;
    *) chk 1 "F1: unexpected answer to a 1500-byte DF datagram: $fn" ;;
  esac
fi

# ---- L2 ----
if want l2arp; then
  if [ -z "${PI_SUDO_FILE:-}" ]; then skp "l2arp (rule 127): PI_SUDO_FILE not set"; else
  # an unleased address is announced by one sender MAC, then claimed by another, unsolicited: rule 127
  arp() {
    sudopy <<EOF >/dev/null 2>&1
import socket, struct, time
dev = "$PIDEV"
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind((dev, 0))
me = s.getsockname()[4]
ip = socket.inet_aton("10.99.0.200")
def ann(smac):
    a = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2) + smac + ip + b"\xff" * 6 + ip
    s.send(b"\xff" * 6 + me + b"\x08\x06" + a + b"\0" * 18)
ann(bytes.fromhex("02aa000000c8")); time.sleep(1); ann(me); time.sleep(1); ann(me)
EOF
  }
  row 127 "L2 ARP poisoning (10.99.0.200 claimed by a second MAC)" arp; fi
fi
if want l2dhcp; then
  if [ -z "${PI_SUDO_FILE:-}" ]; then skp "l2dhcp (A1): PI_SUDO_FILE not set"; else
  # A1: a DHCPDISCOVER whose chaddr is not the frame's source MAC is refused and counted (chaddr_spoof on the beat)
  dhcp() {
    sudopy <<EOF >/dev/null 2>&1
import socket, struct
# the whole frame by hand on a packet socket: the Pi's own DHCP client holds UDP 68, so a datagram socket cannot bind it
def cs(b):
    if len(b) % 2: b += b"\0"
    t = sum(struct.unpack("!%dH" % (len(b) // 2), b)); t = (t >> 16) + (t & 0xffff); t += t >> 16
    return ~t & 0xffff
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); s.bind(("$PIDEV", 0)); me = s.getsockname()[4]
d = struct.pack("!BBBBIHH4s4s4s4s", 1, 1, 6, 0, 0x48510a01, 0, 0x8000, b"\0"*4, b"\0"*4, b"\0"*4, b"\0"*4)
d += bytes.fromhex("02bb000000a1") + b"\0" * 10 + b"\0" * 192 + b"\x63\x82\x53\x63" + b"\x35\x01\x01\xff"
u = struct.pack("!HHHH", 68, 67, 8 + len(d), 0) + d
ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(u), 0x4851, 0, 64, 17, 0, b"\0" * 4, b"\xff" * 4)
ip = ip[:10] + struct.pack("!H", cs(ip)) + ip[12:]
s.send(b"\xff" * 6 + me + b"\x08\x00" + ip + u)
EOF
  }
  SER="${SER:-$HOME/heqk-metal-logs/20261108-relay-serial.log}"
  c0=$(grep -ao "chaddr_spoof=[0-9]*" "$SER" | tail -1); dhcp; sleep 35; c1=$(grep -ao "chaddr_spoof=[0-9]*" "$SER" | tail -1)
  echo "     beat: before ${c0:-none} after ${c1:-none}"
  [ -n "$c1" ] && [ "${c1#*=}" -gt "${c0#*=}" ]; chk $? "A1: a DHCP request with a spoofed chaddr is refused and counted (chaddr_spoof)"; fi
fi

# ---- L3: a LAN device talking to an IOC-listed address (rule 302 keyed on the device, audit D5) ----
if want l3ioc; then
  intel=$(curl -sk -m 10 -b "$J" "$MC/api/intel" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("ioc", {}).get("ipv4_prefixes", 0))' 2>/dev/null)
  if [ "${intel:-0}" = 0 ]; then skp "l3ioc (rule 302): /api/intel lists no IOC addresses on this device"; else
  ioc() { ssh -o BatchMode=yes "$PI" "timeout 4 bash -c 'exec 3<>/dev/tcp/$IOC_IP/443' 2>/dev/null; true"; }
  row 302 "L3 connection to an IOC-listed address ($IOC_IP)" ioc; fi
fi

# ---- L4 ----
if want l4c2; then
  c2() { ssh -o BatchMode=yes "$PI" "timeout 4 bash -c 'exec 3<>/dev/tcp/203.0.113.9/4444' 2>/dev/null; true"; }
  row 1 "L4 connection to a known C2 port (203.0.113.9:4444)" c2
fi
if want l4flags; then
  if [ -z "${PI_SUDO_FILE:-}" ]; then skp "l4flags (rules 201-204): PI_SUDO_FILE not set"; else
  flags() {  # <tcp-flags>: one probe of that shape to 203.0.113.9:80
    sudopy <<EOF >/dev/null 2>&1
import socket, struct
src, dst = socket.inet_aton("$PIIP"), socket.inet_aton("203.0.113.9")
def cs(b):
    if len(b) % 2: b += b"\0"
    t = sum(struct.unpack("!%dH" % (len(b) // 2), b)); t = (t >> 16) + (t & 0xffff); t += t >> 16
    return ~t & 0xffff
for i in range(3):
    h = struct.pack("!HHIIBBHHH", 41000 + ($1 << 4) + i, 80, 1000 + i, 0, 5 << 4, $1, 1024, 0, 0)
    c = cs(src + dst + struct.pack("!BBH", 0, 6, len(h)) + h)
    h = h[:16] + struct.pack("!H", c) + h[18:]
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    s.sendto(h, ("203.0.113.9", 0))
EOF
  }
  row 201 "L4 TCP NULL probe" flags 0x00
  row 202 "L4 TCP FIN probe" flags 0x01
  row 203 "L4 TCP Xmas probe" flags 0x29
  row 204 "L4 TCP SYN-FIN probe" flags 0x03; fi
fi
if want l4udp; then
  # rule 132: one device floods UDP to one internet host, 5,000 datagrams/s for 5 s, nothing comes back
  udp() {
    pyrun <<EOF >/dev/null 2>&1
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("$PIIP", 0))
t0 = time.time(); i = 0
while time.time() - t0 < 5:
    s.sendto(b"x" * 18, ("198.51.100.80", 80)); i += 1
    if i % 50 == 0:
        d = t0 + i / 5000 - time.time()
        if d > 0: time.sleep(d)
EOF
  }
  ROW_WAIT=8 row 132 "L4 UDP flood toward one internet host (5,000/s for 5 s)" udp
fi

# ---- L7 ----
if want l7dga; then
  dga() {
    pyrun <<'EOF' >/dev/null 2>&1
import random, socket
r = random.Random()
for _ in range(60):
    n = "".join(r.choice("bcdfghjklmnpqrstvwxz0123456789") for _ in range(16)) + ".com"
    try: socket.getaddrinfo(n, 80)
    except Exception: pass
EOF
  }
  ROW_WAIT=6 row 119 "L7 DGA-shaped DNS lookups (60 random names)" dga
fi
if want l7bypass; then
  # rule 126: TLS to a Shield-blocked name whose address came from somewhere else (no DNS through Shield): the SNI
  # names the blocked domain. BLOCKED_NAME must be on the device's signed Shield list (bench: example.org).
  bypass() {
    pyrun <<EOF >/dev/null 2>&1
import socket, ssl
c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
s = socket.create_connection(("1.1.1.1", 443), timeout=4)
try: c.wrap_socket(s, server_hostname="${BLOCKED_NAME:-example.org}").close()
except Exception: pass
EOF
  }
  row 126 "L7 TLS to a Shield-blocked name without its DNS (SNI ${BLOCKED_NAME:-example.org})" bypass
fi
if want l7beacon; then
  # rule 116: a connection to one host every 60 s (+-1 s) for 20 min
  beacon() {
    pyrun <<'EOF' >/dev/null 2>&1
import random, socket, time
for i in range(20):
    s = socket.socket(); s.settimeout(3)
    try: s.connect(("1.1.1.1", 443)); s.send(b"\x16\x03\x01" + b"b" * 120)
    except Exception: pass
    s.close(); time.sleep(60 + random.uniform(-1, 1))
EOF
  }
  ROW_WAIT=10 row 116 "L7 beacon (every 60 s for 20 min)" beacon
fi

code=$(curl -sk -o /dev/null -m 8 -w '%{http_code}' "$MC/api/health")
[ "$code" = 200 ] || [ "$code" = 401 ]; chk $? "Mission Control still answers after the rows (HTTP $code)"
echo "OSI-ROWS: $([ $ok = $n ] && echo PASS || echo FAIL) ($ok/$n, $skip skipped)"
[ $ok = $n ]
