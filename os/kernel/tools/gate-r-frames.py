#!/usr/bin/env python3
"""Separation-matrix frame generator for the heqk M2 metal gate.

Emits the exact stimulus for individual matrix rows as raw Ethernet frames on an
isolated DUT link. Every kind is a named matrix row so a result can be attributed to a
row rather than to "some traffic".

Canon: docs/design/heqk-detection-parity.md §1a (legit, must NEVER wire-drop),
§1b (attacker, must reach the correct tri-state action), §1c (raw-frame predicates).

Usage: gate-r-frames.py <iface> <kind> <count>
       gate-r-frames.py --coverage ap-wan      (which rows the AP's WAN ingress can carry, PS-13)
       gate-r-frames.py --coverage ap-lan      (the rest, sent by a Wi-Fi station on the AP's LAN, PS-13)

Addressing (defaults = the prod sensor bench, unchanged). Environment overrides, for the
Wi-Fi AP image's WAN (PS-13: the matrix runs on the AP bench image, injected from fortress
enp4s0 into the CM5's eth0 = AP WAN):
  GATE_R_DST_MAC      dst MAC of the unicast rows       (default 00:11:22:33:44:55; AP: its WAN MAC)
  GATE_R_DST_IP       dst IPv4 of the unicast rows      (default 10.99.0.2; AP: its WAN lease)
  GATE_R_SRC_IP       attacker source IPv4              (default 10.99.0.1)
  GATE_R_LEGIT_IP     legit-row source IPv4             (default 10.99.0.5)
  GATE_R_SCAN_TARGET  the scanned host whose RST answers the A4/A5 probes (default = GATE_R_DST_IP)
  GATE_R_VLAN         802.1Q VID pushed on every frame  (default none; AP bench WAN: 100)
On the AP the sources must not be martian to it (its LAN 10.99.0.0/24, its own lease,
0/8, 127/8, >= 224/4): uplink drops those before the IDS. The A4/A5 answer leg comes FROM the
scan target, so on the AP that target must be a WAN neighbour, not the AP's own lease.
"""
import os, socket, struct, sys

def _mac(s):
    b = bytes(int(x, 16) for x in s.split(":"))
    if len(b) != 6:
        raise SystemExit(f"bad MAC {s!r}")
    return b

SRC_IP = os.environ.get("GATE_R_SRC_IP", "10.99.0.1")
DST_IP = os.environ.get("GATE_R_DST_IP", "10.99.0.2")
# The LEGIT rows send from their own source so a "must never fire" row can be judged per source: the attacker rows
# legitimately fire the same rules from SRC_IP (gate-r-run.py checks LEGIT_IP for no event, with a witness).
LEGIT_IP = os.environ.get("GATE_R_LEGIT_IP", "10.99.0.5")
# L11: a source inside the device's IOC CIDR list (the bench pack ioc-bench.txt lists 203.0.113.0/24)
IOC_IP = os.environ.get("GATE_R_IOC_IP", "192.0.2.5")
SCAN_TARGET_IP = os.environ.get("GATE_R_SCAN_TARGET", DST_IP)
DST_MAC = _mac(os.environ.get("GATE_R_DST_MAC", "00:11:22:33:44:55"))
VLAN = int(os.environ.get("GATE_R_VLAN", "0") or 0)
if not 0 <= VLAN <= 4094:
    raise SystemExit(f"bad GATE_R_VLAN {VLAN}")
TARGET_MAC = b"\x02\x00\x00\x00\x00\x02"

# PS-13: each of the 33 matrix rows on the AP image's WAN ingress (fortress enp4s0 -> CM5 eth0, VLAN 100). The AP
# classifies a WAN frame with the same packet::verdict chain as the prod sensor (apcore::wan4: IDS before un-NAT),
# but only what uplink hands to it reaches that chain:
#   wan-frame         driven by this generator through gate-r-matrix.sh (GATE_R_PROFILE=ap-wan)
#   wan-frame-partial the detector runs and fires, but the stimulus only approximates the row's meaning
#   selftest          proven on the AP image by the [SEPDIAG-*] boot self-test the parser expects
#   not-coverable     the WAN ingress cannot carry the stimulus; needs LAN-side (Wi-Fi / eth1) injection or another
#                     WAN encapsulation — NOT faked, reported as such by gate-r-run.py --profile ap-wan
#   off-device        not a heqk datapath row (same as prod)
_ARP = ("ARP never reaches the IDS on the AP WAN: uplink::wan_poll consumes every ARP frame (answers / gateway "
        "refresh / next-hop cache) before apcore::wan4 — needs LAN-side injection (a Wi-Fi / eth1 station)")
AP_WAN = {
    "L1": ("selftest", "[SEPDIAG-STRUCT] L1 mDNS exemption"),
    "L2": ("selftest", "[SEPDIAG-A1A2] uplink fan-out stays Observe"),
    "L3": ("not-coverable", _ARP),
    "L4": ("selftest", "[SEPDIAG-RAGUARD]; a live WAN RA is consumed by uplink (IPv6 router tracking) / wan6, not packet::verdict"),
    "L5": ("off-device", "NAC state machine (ADR 0044 D3)"),
    "L6": ("off-device", "NAC state machine (ADR 0044 D3)"),
    "L7": ("wan-frame", "L7_cdn_443 from GATE_R_LEGIT_IP; rule 113 must stay absent (witness W_legit_witness)"),
    "L8": ("wan-frame", "L8_ntp_beacon from GATE_R_LEGIT_IP; rule 116 must stay absent"),
    "L9": ("selftest", "[SEPDIAG-SHED]"),
    "L10": ("wan-frame", "L10_newconn_burst from GATE_R_LEGIT_IP; rule 114 must stay absent"),
    "L11": ("wan-frame", "L11_ioc_hit src 192.0.2.5: rule 302 PASS (not martian on the AP)"),
    "A1": ("selftest", "[SEPDIAG-A1A2]; the AP WAN is port 0 = Uplink, an Access-port flood is not drivable there"),
    "A2": ("selftest", "[SEPDIAG-A1A2]"),
    "A3": ("wan-frame", "A3_bcast_storm (LAST + alone): drops broadcasts on the AP WAN VLAN for the storm window"),
    "A4": ("wan-frame", "A4_synscan_ports against a WAN NEIGHBOUR (GATE_R_SCAN_TARGET): the GEM is promiscuous and both "
                        "legs pass packet::verdict; a scan of the AP's own lease never counts (no answer, ADR 0049 D3)"),
    "A5": ("wan-frame", "as A4, 260 frames"),
    "A6": ("wan-frame", "[SEPDIAG-SCAN] + A6_fin/null/xmas rules 202/201/203 on the wire"),
    "A7": ("selftest", "[SEPDIAG-SHED]"),
    "A8": ("selftest", "[SEPDIAG-SHED]"),
    "A9": ("selftest", "[SEPDIAG-RAGUARD]; the WAN is an Uplink port and a WAN RA never reaches packet::verdict"),
    "A10": ("wan-frame-partial", "A10_lateral: rule 117 fires for an RFC 1918 WAN neighbour fanning out to 10.99.0.x:445 "
                                 "(observe-only, PASS); true station-to-station lateral movement needs LAN-side injection"),
    "A11": ("selftest", "[SEPDIAG-CORR]"),
    "F1": ("not-coverable", "42-byte ARP: " + _ARP),
    "F2": ("wan-frame", "F2_bare_ack54 (no-fire); gate-r-run maps the row to [SEPDIAG-STRUCT]"),
    "F3": ("wan-frame", "F3_local_admin_mac (no-fire); gate-r-run maps the row to [SEPDIAG-STRUCT]"),
    "F4": ("selftest", "[SEPDIAG-STRUCT] (a sub-14-byte frame cannot ride the wire); supplementary: F4w_ipv4_trunc, a "
                       "60-byte frame whose IPv4 total length overruns it, reaches wan4 and must DROP as rule 120"),
    "F5": ("not-coverable", "truncated ARP: " + _ARP),
    "F6": ("wan-frame", "F6_mcast_src: rule 110 DROP"),
    "F7": ("selftest", "[SEPDIAG-STRUCT] (the NICs enforce the MTU)"),
    "F8": ("not-coverable", "a stacked tag on the VLAN-100 WAN is read by uplink's demux (hal::policy::rx_tags) as a "
                            "QinQ identity (outer 100) != the configured vlan=100 and dropped as other-VLAN before the IDS "
                            "(fail-closed, but no rule-110 attribution); drivable only on an untagged WAN with no mgmt VLAN"),
    "F9": ("not-coverable", "malformed ARP: " + _ARP),
    "F10": ("not-coverable", "ARP sender/eth-src mismatch: " + _ARP),
    "F11": ("wan-frame", "A6_null_scan / W_legit_witness: rule 201 PASS"),
}


# PS-13, the LAN side of the AP: the rows its WAN ingress cannot carry, sent by a Wi-Fi station associated with the AP
# (the bench Pi on wlan1, `GATE_R_PROFILE=ap-lan gate-r-matrix.sh`). A station's frames reach the AP with the
# station's own source MAC (3-address 802.11), so every row is built from what the station controls: the ARP
# payload, the frame length (no 60-byte padding over Wi-Fi), and the tags. Each row is judged on its OWN serial slice
# (gate-r-run.py --lan-dir): row -> (kind sent, expectation)
AP_LAN = {
    "L3": ("L3_arp_flipflop", "rule 102 observed, never a DROP"),
    "F1": ("F1_iphone_arp42", "no rule 101 / 110 event, AND ARP reaches the IDS in this run (F5 or F9 fired)"),
    "F5": ("F5_arp_trunc", "rule 101 DROP"),
    "F8": ("F8_double_vlan", "rule 110 DROP"),
    "F9": ("F9_arp_malformed", "rule 101 DROP"),
    "F10": ("F10_arp_mismatch", "rule 102 observed, never a DROP"),
}


def coverage(profile):
    if profile == "ap-lan":
        for rid, (kind, want) in AP_LAN.items():
            print(f"  {rid:<4} {kind:<18} {want}")
        return 0
    if profile != "ap-wan":
        raise SystemExit(f"unknown coverage profile {profile!r} (known: ap-wan, ap-lan)")
    for rid in sorted(AP_WAN, key=lambda x: (x[0], int(x[1:]))):
        st, why = AP_WAN[rid]
        print(f"  {rid:<4} {st:<18} {why}")
    return 0


def vlan_push(f):
    """Insert the 802.1Q tag after the source MAC (the AP's WAN rides VLAN 100 on the wire; uplink strips it)."""
    if not VLAN:
        return f
    return f[:12] + struct.pack("!HH", 0x8100, VLAN) + f[12:]


def pad(f, n=60):
    return f + b"\x00" * max(0, n - len(f))


def eth(dst, src, ethertype, payload=b"", minlen=60):
    return pad(dst + src + struct.pack("!H", ethertype) + payload, minlen)


def ipv4(proto, body, src=None, dst=None):
    src, dst = src or SRC_IP, dst or DST_IP
    total = 20 + len(body)
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0x1234, 0, 64, proto, 0,
                    socket.inet_aton(src), socket.inet_aton(dst))
    s = sum(struct.unpack("!10H", h))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return h[:10] + struct.pack("!H", ~s & 0xFFFF) + h[12:] + body


def udp(sport, dport, body=b"heqk", src=None):
    return ipv4(17, struct.pack("!HHHH", sport, dport, 8 + len(body), 0) + body, src=src)


def tcp(sport, dport, flags, dst=None, src=None):
    # seq, ack, data-offset(5)<<4, flags, window, csum, urg
    t = struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 0x50, flags, 8192, 0, 0)
    return ipv4(6, t, dst=dst, src=src)


def arp(eth_src, sender_mac, sender_ip=None, target_ip=None, minlen=60):
    """ARP request. `sender_mac` deliberately separable from `eth_src` — that
    divergence is exactly what bpf::ARP_SPOOF keys on (matrix rows L3 / F10)."""
    sender_ip, target_ip = sender_ip or SRC_IP, target_ip or DST_IP
    body = (struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + sender_mac +
            socket.inet_aton(sender_ip) + b"\x00" * 6 + socket.inet_aton(target_ip))
    return eth(b"\xff" * 6, eth_src, 0x0806, body, minlen)


def build(kind, src, i):
    bcast = b"\xff" * 6
    uni = DST_MAC  # unicast dst (default 00:11:22:33:44:55): L3/L4 rows must NOT feed the bcast-storm counter (post-A3 it DROPs bcast floods, masking L4)
    # ---- §1a LEGIT — these must NEVER be wire-dropped -------------------------
    if kind == "L3_arp_flipflop":
        # Gratuitous / proxy-ARP style rebind: eth-src != ARP sender-mac. A legit NAT
        # rebind or proxy-ARP looks exactly like this. Required: Observe, NEVER FrameDrop.
        return arp(src, bytes([0x02, 0xAA, 0xBB, 0xCC, 0xDD, i & 0xFF]))
    if kind == "L7_cdn_443":
        # CDN fan-out: many connections all to ONE port. Must NOT trip a port-scan
        # detector (which counts DISTINCT ports, not connections).
        return eth(uni, src, 0x0800, tcp(40000 + i, 443, 0x02, src=LEGIT_IP))
    if kind == "L8_ntp_beacon":
        # Beacon-SHAPED but port 123. FP-guard #4 exempts NTP.
        return eth(uni, src, 0x0800, udp(40000 + i, 123, src=LEGIT_IP))
    if kind == "L10_newconn_burst":
        # Legit ~100 new-conns/s burst — under the DEFAULT_NEW_CONN_PPS=400 blanket cap.
        return eth(uni, src, 0x0800, tcp(41000 + i, 443, 0x02, src=LEGIT_IP))
    if kind == "F1_iphone_arp42":
        # 42-byte UNPADDED ARP (the real iPhone frame that a 60-byte runt floor
        # false-dropped on Linux). heqk's floor is the complete-ARP 42 check.
        return arp(src, src, minlen=42)
    if kind == "F2_bare_ack54":
        # Bare 54-byte TCP ACK — a legitimate minimal frame, never anomalous.
        return eth(uni, src, 0x0800, tcp(40000 + i, 443, 0x10), minlen=54)
    if kind == "L11_ioc_hit":
        # SRC IP inside the signed blocklist (192.0.2.0/24, blocklist.rs). Required:
        # OBSERVE (rule 302), NEVER a wire-drop — a legit customer touching one IOC.
        body = struct.pack("!HHIIBBHHH", 40000 + i, 443, 1, 0, 0x50, 0x02, 8192, 0, 0)
        return eth(uni, src, 0x0800, ipv4(6, body, src=IOC_IP))
    if kind == "F3_local_admin_mac":
        # Locally-administered UNICAST src MAC (0x02: bit1 set, bit0/mcast clear) — must
        # NOT trip the multicast/broadcast-source structural check (rule 110).
        return eth(uni, b"\x02\xaa\xbb\xcc\xdd\xee", 0x0800, udp(40000 + i, 443))
    if kind == "F8_double_vlan":
        # Two stacked 802.1Q tags — structural anomaly, must be flagged (rule 110).
        inner = (struct.pack("!H", 100) + struct.pack("!H", 0x8100) +
                 struct.pack("!H", 200) + struct.pack("!H", 0x0800) + udp(40000 + i, 443))
        return eth(uni, src, 0x8100, inner)
    # ---- §1b ATTACKER — must reach the correct action ------------------------
    if kind == "A4_synscan_ports":
        # SYN to MANY DISTINCT dst ports from one source: the distinct-port scan tier. Since ADR 0049 D3 a probed port
        # counts only with the TARGET's answer, so every probe (even i) is followed by the target's RST+ACK for that
        # port (odd i) — a closed port answering; nobody on the bench answers otherwise.
        port = 1000 + i // 2
        if i % 2 == 0:
            return eth(uni, src, 0x0800, tcp(40000, port, 0x02, dst=SCAN_TARGET_IP))
        return eth(uni, TARGET_MAC, 0x0800, tcp(port, 40000, 0x14, dst=SRC_IP, src=SCAN_TARGET_IP))
    if kind == "W_legit_witness":
        # A delivery witness for the legit source: NULL-flag TCP shapes fire the observe-only rule 201 (never a drop),
        # proving the device saw LEGIT_IP's frames in this run, so "no event from LEGIT_IP" for rules 113 / 114 / 116
        # is a real absence, not a lost row.
        return eth(uni, src, 0x0800, tcp(42000 + i, 80, 0x00, src=LEGIT_IP))
    if kind == "A6_fin_scan":
        return eth(uni, src, 0x0800, tcp(40000 + i, 80, 0x01))       # FIN only
    if kind == "A6_null_scan":
        return eth(uni, src, 0x0800, tcp(40000 + i, 80, 0x00))       # no flags
    if kind == "A6_xmas_scan":
        return eth(uni, src, 0x0800, tcp(40000 + i, 80, 0x29))       # FIN|PSH|URG
    if kind == "threat_4444":
        return eth(uni, src, 0x0800, udp(40000 + i, 4444))
    # ---- §1c RAW-FRAME PREDICATES -------------------------------------------
    if kind == "F4_runt":
        return b"\xff" * 6 + src + b"\x08"                  # shorter than an eth header
    if kind == "F4w_ipv4_trunc":
        # PS-13 supplementary to F4 (whose sub-14-byte frame cannot ride the wire): a padded 60-byte frame whose IPv4
        # total length claims 200 bytes. net::parse refuses the truncated datagram -> fail-closed DROP, rule 120.
        f = bytearray(eth(uni, src, 0x0800, udp(40000 + i, 53)))
        f[16:18] = struct.pack("!H", 200)
        f[24:26] = b"\x00\x00"
        c = sum(struct.unpack("!10H", bytes(f[14:34])))
        while c >> 16:
            c = (c & 0xFFFF) + (c >> 16)
        f[24:26] = struct.pack("!H", ~c & 0xFFFF)  # a valid header checksum: truncation is the only fault
        return bytes(f)
    if kind == "F6_mcast_src":
        # Multicast/broadcast SOURCE MAC — structurally illegal, must be flagged.
        return eth(uni, b"\x01\x00\x5e\x00\x00\x01", 0x0800, udp(40000 + i, 443))
    if kind == "F7_oversize":
        return eth(uni, src, 0x0800, udp(40000 + i, 443, b"A" * 1600), minlen=1600)
    if kind == "F5_arp_trunc":
        # ARP cut short: the 8-byte ARP header plus 12 of the 20 address bytes (34 bytes on the wire, NO padding: only a
        # Wi-Fi station can deliver a frame under 60 bytes). Must be flagged as malformed (rule 101).
        body = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + src + socket.inet_aton(SRC_IP) + b"\x00\x00"
        return eth(bcast, src, 0x0806, body, minlen=0)
    if kind == "F10_arp_mismatch":
        # ARP whose sender MAC differs from the frame's source MAC (the spoof shape bpf::ARP_SPOOF keys on): observed
        # (rule 102), never a wire drop. Over Wi-Fi the frame's source is always the station's own MAC, so only the ARP
        # payload can differ, which is exactly this row.
        return arp(src, bytes([0x02, 0x10, 0x10, 0x10, 0x10, i & 0xFF]))
    if kind == "F9_arp_malformed":
        bad = struct.pack("!HHBBH", 1, 0x0800, 99, 99, 1) + b"\x00" * 20   # bad hlen/plen
        return eth(bcast, src, 0x0806, bad)
    if kind == "A3_bcast_storm":
        # A benign-looking BROADCAST flood (dst=ff:ff:ff:ff:ff:ff, non-exempt): a raw
        # resource-exhaustion storm. Post-A3 this must RateLimit(DROP) on ANY port role
        # (rule 112 -> FloodRate), where pre-A3 an Uplink saw it as L2Flood -> Observe(PASS).
        return eth(bcast, src, 0x0800, udp(40000 + i, 443))
    if kind == "A10_lateral":
        # Lateral movement: one src -> many distinct internal peers on SMB(445). >5 distinct
        # peers in-window => rule 117 fires, but Behavioral is OBSERVE-ONLY (verdict=PASS):
        # detected + logged, NEVER a wire drop. Vary the IPv4 dst per frame. Unicast eth dst
        # so the lateral SYNs reach L4 (a bcast dst would feed the bcast-storm counter and mask it).
        return eth(uni, src, 0x0800, tcp(40000 + i, 445, 0x02, dst=f"10.99.0.{20 + i}"))
    if kind == "bench":
        return eth(bcast, src, 0x88B5, b"heqk-bench")
    raise SystemExit(f"unknown kind {kind!r}")


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--coverage":
        return coverage(sys.argv[2])
    if len(sys.argv) < 4:
        print(__doc__)
        return 2
    iface, kind, count = sys.argv[1], sys.argv[2], int(sys.argv[3])
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    s.bind((iface, 0))
    src = s.getsockname()[4][:6]
    sent = 0
    for i in range(count):
        try:
            s.send(vlan_push(build(kind, src, i)))
            sent += 1
        except OSError as e:
            print(f"send failed at {i}: {e}")
            break
    print(f"{kind}: sent={sent}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
