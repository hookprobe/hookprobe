#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 57 E2E: raw Ethernet frames into the QEMU hub (netdev socket, UDP), from a second host that never
establishes a connection. Answers ARP for its own address so the device's RSTs can leave; never answers a SYN-ACK.

  m8_frames.py scan <bind port> <qemu port> <ports> [src ip] [src mac]   SYN to <ports> distinct ports in < 10 s
"""
import socket, struct, sys, time

GUEST_MAC = bytes.fromhex("525400123456")            # QEMU's default virtio-net MAC
GUEST_IP = socket.inet_aton("10.0.2.15")             # the device's SLIRP lease


def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def syn(src_mac, src_ip, sport, dport, seq):
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 5 << 4, 0x02, 64240, 0, 0)
    pseudo = src_ip + GUEST_IP + struct.pack("!BBH", 0, 6, len(tcp))
    tcp = tcp[:16] + struct.pack("!H", csum(pseudo + tcp)) + tcp[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), sport & 0xFFFF, 0x4000, 64, 6, 0, src_ip, GUEST_IP)
    ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]
    return GUEST_MAC + src_mac + b"\x08\x00" + ip + tcp


def arp_reply(src_mac, src_ip, req):
    """Answer a who-has for src_ip (the device asking where to send its RST)."""
    if len(req) < 42 or req[12:14] != b"\x08\x06" or req[20:22] != b"\x00\x01" or req[38:42] != src_ip:
        return None
    sha, spa = req[22:28], req[28:32]
    return sha + src_mac + b"\x08\x06" + struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2) + src_mac + src_ip + sha + spa


def main():
    _, mode, bind, qemu, n = sys.argv[:5]
    src_ip = socket.inet_aton(sys.argv[5] if len(sys.argv) > 5 else "10.0.2.77")
    src_mac = bytes.fromhex((sys.argv[6] if len(sys.argv) > 6 else "02:00:00:00:00:77").replace(":", ""))
    assert mode == "scan"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", int(bind)))
    s.setblocking(False)
    dst = ("127.0.0.1", int(qemu))
    ports = list(range(20001, 20001 + int(n)))
    t0 = time.time()
    for i, p in enumerate(ports):
        s.sendto(syn(src_mac, src_ip, 40000 + i, p, 0x1000 + i), dst)
        try:
            while True:
                r = arp_reply(src_mac, src_ip, s.recv(2048))
                if r:
                    s.sendto(r, dst)
        except BlockingIOError:
            pass
        time.sleep(0.01)
    print("sent %d SYN frames to %d ports in %.1f s" % (len(ports), len(ports), time.time() - t0))


if __name__ == "__main__":
    main()
