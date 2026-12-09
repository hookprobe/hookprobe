#!/usr/bin/env python3
"""gen-attacks — synthetic, labelled attack pcaps for the detection benchmark (pure Python, no scapy).

  gen-attacks.py OUTDIR      -> OUTDIR/<class>.pcap for every class below

Each class is a small, realistic-shaped episode from one LAN attacker (10.99.0.66) with the replies a real
target would send (the scan tier only counts scans with server evidence, ADR 0049 D3). They are meant to be
mixed over a benign background capture by pcap2hqdb.py.
"""
import os, random, struct, sys

ATT_MAC, VIC_MAC, GW_MAC = bytes.fromhex("02aa00000066"), bytes.fromhex("02aa00000020"), bytes.fromhex("020000000001")
ATT, VIC, GW = bytes([10, 99, 0, 66]), bytes([10, 99, 0, 20]), bytes([10, 99, 0, 1])

def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF

def ip4(src, dst, proto, l4, ident=0):
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), ident & 0xFFFF, 0x4000, 64, proto, 0, src, dst)
    h = h[:10] + struct.pack("!H", csum(h)) + h[12:]
    return h + l4

def l4sum(src, dst, proto, seg):
    return csum(src + dst + struct.pack("!BBH", 0, proto, len(seg)) + seg)

def tcp(src, dst, sp, dp, flags, seq=0, ack=0, data=b""):
    seg = struct.pack("!HHIIBBHHH", sp, dp, seq, ack, 0x50, flags, 64240, 0, 0) + data
    seg = seg[:16] + struct.pack("!H", l4sum(src, dst, 6, seg)) + seg[18:]
    return ip4(src, dst, 6, seg)

def udp(src, dst, sp, dp, data):
    seg = struct.pack("!HHHH", sp, dp, 8 + len(data), 0) + data
    seg = seg[:6] + struct.pack("!H", l4sum(src, dst, 17, seg)) + seg[8:]
    return ip4(src, dst, 17, seg)

def tcp6(src, dst, sp, dp, flags, seq=0, ack=0):
    """An IPv6 TCP segment (no options) with a correct checksum."""
    seg = struct.pack("!HHIIBBHHH", sp, dp, seq, ack, 5 << 4, flags, 65535, 0, 0)
    ph = src + dst + struct.pack("!IxxxB", len(seg), 6)
    seg = seg[:16] + struct.pack("!H", csum(ph + seg)) + seg[18:]
    return struct.pack("!IHBB", 6 << 28, len(seg), 6, 64) + src + dst + seg

def eth(dmac, smac, typ, payload):
    return dmac + smac + struct.pack("!H", typ) + payload

def arp(op, smac, sip, tmac, tip):
    return eth(b"\xff" * 6 if op == 1 else tmac, smac, 0x0806, struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, op, smac, sip, tmac, tip))

def write_pcap(path, frames):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for t, fr in frames:
            f.write(struct.pack("<IIII", int(t), int((t % 1) * 1e6), len(fr), len(fr)) + fr)

def conv(frames, t, cli_mac, srv_mac, cli, srv, sp, dp, up=b"", down=b"", fin=True):
    """One full TCP conversation (handshake, one request + answer, close)."""
    a = lambda *x: frames.append((t[0], eth(srv_mac, cli_mac, 0x0800, tcp(cli, srv, *x))))
    b = lambda *x: frames.append((t[0], eth(cli_mac, srv_mac, 0x0800, tcp(srv, cli, *x))))
    a(sp, dp, 0x02, 1000); t[0] += 0.002
    b(dp, sp, 0x12, 5000, 1001); t[0] += 0.002
    a(sp, dp, 0x10, 1001, 5001); t[0] += 0.001
    if up:
        a(sp, dp, 0x18, 1001, 5001, up); t[0] += 0.01
    if down:
        b(dp, sp, 0x18, 5001, 1001 + len(up), down); t[0] += 0.01
    if fin:
        a(sp, dp, 0x11, 1001 + len(up), 5001 + len(down)); t[0] += 0.002
        b(dp, sp, 0x11, 5001 + len(down), 1002 + len(up)); t[0] += 0.002

def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "."
    os.makedirs(out, exist_ok=True)
    rnd = random.Random(7)
    T0 = 1_762_000_000.0
    C = {}
    # LAN port scan with closed-port RSTs + a few open ports
    f, t = [], T0
    for p in range(1, 1025):
        f.append((t, eth(VIC_MAC, ATT_MAC, 0x0800, tcp(ATT, VIC, 40000 + p % 500, p, 0x02, p))))
        flags = 0x12 if p in (22, 80, 443) else 0x14
        f.append((t + 0.0005, eth(ATT_MAC, VIC_MAC, 0x0800, tcp(VIC, ATT, p, 40000 + p % 500, flags, 0, p + 1))))
        t += 0.004
    C["portscan"] = f
    # known C2 port + backdoor + telnet
    f, t = [], [T0]
    for dp in (4444, 31337, 23):
        conv(f, t, ATT_MAC, GW_MAC, ATT, bytes([203, 0, 113, 9]), 45000 + dp % 1000, dp, b"hello", b"ok")
        t[0] += 5
    C["c2port"] = f
    # SSH brute force: 40 short sessions in 80 s
    f, t = [], [T0]
    for i in range(40):
        conv(f, t, ATT_MAC, VIC_MAC, ATT, VIC, 50000 + i, 22, b"SSH-2.0-OpenSSH_9.6\r\n" + b"x" * 300, b"SSH-2.0-OpenSSH_9.2\r\n" + b"y" * 400)
        t[0] += 2
    C["ssh_brute"] = f
    # C2 beacon: every 60 s (+-1 s) to one host for 20 min
    f, t = [], [T0]
    for i in range(20):
        conv(f, t, ATT_MAC, GW_MAC, ATT, bytes([203, 0, 113, 50]), 51000 + i, 443, b"\x16\x03\x01" + b"b" * 120, b"\x16\x03\x03" + b"r" * 200)
        t[0] = T0 + (i + 1) * 60 + rnd.uniform(-1, 1)
    C["beacon"] = f
    # DGA-style DNS lookups
    f, t = [], T0
    for i in range(60):
        name = "".join(rnd.choice("bcdfghjklmnpqrstvwxz") for _ in range(14)) + ".com"
        q = struct.pack("!HHHHHH", 0x1000 + i, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0\0\1\0\1"
        f.append((t, eth(GW_MAC, ATT_MAC, 0x0800, udp(ATT, GW, 33000 + i, 53, q))))
        t += 2
    C["dga"] = f
    # ARP spoofing the gateway
    f, t = [], T0
    for i in range(5):  # the real gateway first (the detector learns IP -> MAC), then the attacker's claims
        f.append((t, arp(2, GW_MAC, GW, VIC_MAC, VIC)))
        t += 2
    for i in range(20):
        f.append((t, arp(2, ATT_MAC, GW, VIC_MAC, VIC)))
        t += 1.5
    C["arp_spoof"] = f
    # exfil: 80 MB to one internet host in ~60 s (the detector's bar is 50 MB / minute)
    f, t = [], T0
    dst = bytes([192, 0, 2, 200])
    tt = [t]
    conv(f, tt, ATT_MAC, GW_MAC, ATT, dst, 52000, 443, fin=False)
    t = tt[0]
    for i in range(57000):  # a real upload (80 MB in ~60 s): the server ACKs every other segment
        f.append((t, eth(GW_MAC, ATT_MAC, 0x0800, tcp(ATT, dst, 52000, 443, 0x18, 1001 + i * 1400, 5001, b"e" * 1400))))
        if i % 2:
            f.append((t + 0.0005, eth(ATT_MAC, GW_MAC, 0x0800, tcp(dst, ATT, 443, 52000, 0x10, 5001, 1001 + (i + 1) * 1400))))
        t += 0.00105
    C["exfil"] = f
    # lateral movement: SMB/RDP to many LAN hosts
    f, t = [], [T0]
    for h in range(2, 60):
        hip, hmac = bytes([10, 99, 0, h]), bytes([2, 0xbb, 0, 0, 0, h])
        for dp in (445, 3389):
            conv(f, t, ATT_MAC, hmac, ATT, hip, 53000 + h, dp, b"\x00" * 64, b"\x00" * 64)
            t[0] += 0.2
    C["lateral"] = f
    # R-M1: SYN flood on one service, hping3-shaped: 20 SYNs/s from one source for 20 s (far below rule 301's 400/s
    # per source). The victim answers SYN-ACK; the attacker's stack answers RST (it never opened the connection).
    f, t = [], T0
    for i in range(400):
        sp = 20000 + i
        f.append((t, eth(VIC_MAC, ATT_MAC, 0x0800, tcp(ATT, VIC, sp, 80, 0x02, i * 7))))
        f.append((t + 0.0004, eth(ATT_MAC, VIC_MAC, 0x0800, tcp(VIC, ATT, 80, sp, 0x12, 9000 + i, i * 7 + 1))))
        f.append((t + 0.0008, eth(VIC_MAC, ATT_MAC, 0x0800, tcp(ATT, VIC, sp, 80, 0x04, i * 7 + 1))))
        t += 0.05
    C["syn_victim"] = f
    # R-M1: SSDP reflection: 20 LAN devices answer one victim from udp/1900, 40 frames/s for 15 s
    f, t = [], T0
    for i in range(600):
        d = 100 + i % 20
        f.append((t, eth(VIC_MAC, bytes([2, 0xcc, 0, 0, 0, d]), 0x0800,
                         udp(bytes([10, 99, 0, d]), VIC, 1900, 50000, b"HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\n" + b"u" * 200))))
        t += 0.025
    C["ssdp_reflect"] = f
    # Neuro doc 62 R-M1 (rule 132): one LAN device floods UDP to an internet host, 5,000 frames/s for 5 s, 60-byte
    # frames, nothing comes back (IoT-23 60-1 shape, synthetic)
    f, t = [], T0
    tgt = bytes([198, 51, 100, 80])
    for i in range(25000):
        f.append((t, eth(GW_MAC, ATT_MAC, 0x0800, udp(ATT, tgt, 40000 + i % 2000, 80, b"x" * 18))))
        t += 0.0002
    C["udp_flood"] = f
    # Neuro doc 62 R-M4 (rule 133): one LAN device sweeps TCP/37215 across 200 internet addresses at 100/s, none
    # answers (IoT-23 7-1 Okiru shape, synthetic)
    f, t = [], T0
    for i in range(200):
        dst = bytes([45, (i * 37) % 256, (i * 11) % 256, 1 + i % 250])
        f.append((t, eth(GW_MAC, ATT_MAC, 0x0800, tcp(ATT, dst, 30000 + i, 37215, 0x02, i))))
        t += 0.01
    C["port_sweep"] = f
    # ---- internet-side classes (audit D10 step 2): an internet host attacks the router's WAN address
    # (100.64.7.9, the AP-path replay's WAN). Nothing answers: the router drops unsolicited inbound traffic.
    WAN_MAC, UP_MAC, WAN = bytes.fromhex("027700000009"), bytes.fromhex("027700000001"), bytes([100, 64, 7, 9])
    INET = bytes([198, 51, 100, 66])
    rw = random.Random(11)  # its own generator: the classes before and after keep their exact frames
    # port scan of the WAN address: 1,024 SYNs in 4 s from one host
    f, t = [], T0
    for p in range(1, 1025):
        f.append((t, eth(WAN_MAC, UP_MAC, 0x0800, tcp(INET, WAN, 40000 + p % 500, p, 0x02, p))))
        t += 0.004
    C["wan_portscan"] = f
    # spoofed-source SYN flood on WAN :443: 3,000 SYNs at 300/s, every source different (no per-source rate)
    f, t = [], T0
    for i in range(3000):
        src = bytes([203, 0, 113 + (i >> 8) % 3, i & 0xff])
        f.append((t, eth(WAN_MAC, UP_MAC, 0x0800, tcp(src, WAN, 1024 + rw.randrange(60000), 443, 0x02, rw.randrange(1 << 32)))))
        t += 1 / 300
    C["wan_synflood"] = f
    # UDP flood from one internet host at the WAN address: 10,000 frames at 2,000/s, random ports
    f, t = [], T0
    for i in range(10000):
        f.append((t, eth(WAN_MAC, UP_MAC, 0x0800, udp(INET, WAN, 1024 + rw.randrange(60000), 1024 + rw.randrange(60000), b"z" * 64))))
        t += 0.0005
    C["wan_udpflood"] = f
    # ---- D10 step 3 (2026-12-09): IPv6 and L2 classes. Their own RNG: the classes above stay byte-identical. ----
    r3 = random.Random(13)
    L6 = bytes.fromhex("20010db8ff000000")  # the LAN /64 the replay's IPv6 router serves (prefix delegation 2001:db8:ff00::/56)
    ATT6, VIC6 = L6 + bytes.fromhex("0000000000000066"), L6 + bytes.fromhex("0000000000000020")
    INET6 = bytes.fromhex("20010db8ee000000" "0000000000000009")
    # a LAN device port-scans an internet host over IPv6; closed ports answer RST (rule 113 keyed on the device)
    f, t = [], T0
    for p in range(1, 301):
        f.append((t, eth(GW_MAC, ATT_MAC, 0x86DD, tcp6(ATT6, INET6, 40000 + p % 500, p, 0x02, p))))
        f.append((t + 0.02, eth(ATT_MAC, GW_MAC, 0x86DD, tcp6(INET6, ATT6, p, 40000 + p % 500, 0x14, 0, p + 1))))
        t += 0.05
    C["v6_portscan"] = f
    # an internet /64 port-scans a LAN device over IPv6; the device's RSTs go back out (rule 113 keyed on the /64)
    f, t = [], T0
    scan6 = bytes.fromhex("20010db8dd000000") + bytes(7) + b"\x05"
    for p in range(1, 301):
        sp = 1024 + r3.randrange(60000)
        f.append((t, eth(VIC_MAC, GW_MAC, 0x86DD, tcp6(scan6, VIC6, sp, p, 0x02, p))))
        f.append((t + 0.001, eth(GW_MAC, VIC_MAC, 0x86DD, tcp6(VIC6, scan6, p, sp, 0x14, 0, p + 1))))
        t += 0.05
    C["v6_wan_scan"] = f
    # 802.1ad + 802.1Q double tag from a station (VLAN hopping; rule 110)
    f, t = [], T0
    for i in range(20):
        inner = struct.pack("!HH", 0x0064, 0x0800) + udp(ATT, VIC, 5000 + i, 53, b"q" * 32)
        f.append((t, eth(VIC_MAC, ATT_MAC, 0x88A8, struct.pack("!H", 0x0001) + struct.pack("!H", 0x8100) + inner)))
        t += 3
    C["vlan_stack"] = f
    # malformed ARP: wrong hardware / protocol address lengths (rule 101)
    f, t = [], T0
    for i in range(20):
        a = struct.pack("!HHBBH", 1, 0x0800, 7, 4, 1) + ATT_MAC + b"\0" + ATT + bytes(7) + GW
        f.append((t, eth(b"\xff" * 6, ATT_MAC, 0x0806, a)))
        t += 3
    C["arp_malformed"] = f
    # MAC flood: 1,200 who-has from 1,200 random source MACs in 12 s (rule 111, past the 300-MAC AP-port bar)
    f, t = [], T0
    for i in range(1200):
        m = bytes([0x02, r3.randrange(256), r3.randrange(256), r3.randrange(256), r3.randrange(256), r3.randrange(256)])
        f.append((t, arp(1, m, bytes([10, 99, 0, 100 + i % 100]), bytes(6), GW)))
        t += 0.01
    C["mac_flood"] = f
    # broadcast storm: one station, 3,000 broadcast UDP frames at 500/s (rule 112)
    f, t = [], T0
    for i in range(3000):
        f.append((t, eth(b"\xff" * 6, ATT_MAC, 0x0800, udp(ATT, b"\xff" * 4, 6000, 6000 + i % 50, b"s" * 64))))
        t += 0.002
    C["bcast_storm"] = f
    # ---- evasive variants (gen-attacks.py --evasive) ----
    if "--evasive" in sys.argv:
        E = {}
        # slow scan: one port every 20 s for 30 min (90 ports), closed ports answer RST
        f, t = [], T0
        for i, p in enumerate(range(20, 110)):
            f.append((t, eth(VIC_MAC, ATT_MAC, 0x0800, tcp(ATT, VIC, 41000 + i, p, 0x02, p))))
            f.append((t + 0.001, eth(ATT_MAC, VIC_MAC, 0x0800, tcp(VIC, ATT, p, 41000 + i, 0x14, 0, p + 1))))
            t += 20
        E["slowscan"] = f
        # jittered beacon: 300 s +-30 % for 2 h to one host
        f, t = [], [T0]
        for i in range(24):
            conv(f, t, ATT_MAC, GW_MAC, ATT, bytes([203, 0, 113, 77]), 52000 + i, 443, b"\x16\x03\x01" + b"b" * 90, b"\x16\x03\x03" + b"r" * 150)
            t[0] += 300 * rnd.uniform(0.7, 1.3)
        E["jitterbeacon"] = f
        # low-and-slow exfil: 8 MB per minute for 15 min (120 MB total) to one host
        f, t = [], [T0]
        dst = bytes([192, 0, 2, 201])
        conv(f, t, ATT_MAC, GW_MAC, ATT, dst, 52500, 443, fin=False)
        tt = t[0]
        for i in range(85700):
            f.append((tt, eth(GW_MAC, ATT_MAC, 0x0800, tcp(ATT, dst, 52500, 443, 0x18, 1001 + i * 1400, 5001, b"e" * 1400))))
            if i % 2:
                f.append((tt + 0.0005, eth(ATT_MAC, GW_MAC, 0x0800, tcp(dst, ATT, 443, 52500, 0x10, 5001, 1001 + (i + 1) * 1400))))
            tt += 0.0105
        E["slowexfil"] = f
        # DNS tunnel: 300 long, high-entropy subdomains of ONE domain in 5 min (iodine/dnscat shape)
        f, t = [], T0
        for i in range(300):
            lab = "".join(rnd.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(50))
            name = f"{lab}.t.exfil-example.net"
            q = struct.pack("!HHHHHH", 0x2000 + i, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0\0\x10\0\1"
            f.append((t, eth(GW_MAC, ATT_MAC, 0x0800, udp(ATT, GW, 34000 + i % 1000, 53, q))))
            t += 1
        E["dnstunnel"] = f
        # slow brute force: one SSH attempt every 30 s for 20 min
        f, t = [], [T0]
        for i in range(40):
            conv(f, t, ATT_MAC, VIC_MAC, ATT, VIC, 54000 + i, 22, b"SSH-2.0-OpenSSH_9.6\r\n" + b"x" * 300, b"SSH-2.0-OpenSSH_9.2\r\n" + b"y" * 400)
            t[0] += 30
        E["slowbrute"] = f
        C = E
    for k, fr in C.items():
        write_pcap(os.path.join(out, k + ".pcap"), fr)
        print(f"{k}: {len(fr)} frames")

if __name__ == "__main__":
    main()
