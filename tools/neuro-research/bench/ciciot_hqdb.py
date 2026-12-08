#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 94: one CICIoT2023 capture, streamed straight out of the sealed PCAP.zip (no extracted pcap on disk) ->
one HQDB1 detbench corpus (os/kernel/kernel/src/detbench.rs format) with PER-FRAME labels.

Only the first --max-frames usable frames of the member are read (doc 94 section 4: replay time bounds the run).
The member is streamed twice (pass 1 counts, pass 2 writes); nothing else of the archive is read.

Labels (doc 94 section 4.2):
- Benign capture: every frame "benign".
- Attack capture: the attackers are the Raspberry Pi MACs of the paper (Sensors 23(13):5941 Table 1, recorded in
  tools/intel-data/registry/sealed.json) that SEND at least 10% of the replayed IP frames (doc 37 amendment B 9.3's
  rule). A frame whose source or destination MAC is an attacker gets the class label; every other frame gets
  "background" (the lab's other devices, neither benign nor attack). If no Pi reaches 10%, every frame gets the class
  label and the corpus is flagged attacker_rule="none" (reported, never dropped from the table).
Frames: capture order kept; a frame longer than 1518 bytes or shorter than 14 is skipped and counted; a frame
captured shorter than its original length is zero-padded (counted); backward timestamps are clamped (counted).
Classic pcap (either byte order, us or ns) and pcapng (Ethernet only) are read from the stream.
Usage: ciciot_hqdb.py OUT.img PCAP.zip MEMBER CLASS [--max-frames N]
"""
import collections, json, os, struct, sys, zipfile

PI_MACS = {bytes.fromhex(m.replace(":", "")) for m in (
    "DC:A6:32:C9:E6:F4", "DC:A6:32:C9:E4:C6", "DC:A6:32:C9:E5:02", "E4:5F:01:55:90:C4", "DC:A6:32:C9:E4:D5",
    "DC:A6:32:DC:27:D5", "DC:A6:32:C9:E5:EF", "DC:A6:32:C9:E4:AB", "DC:A6:32:C9:E4:90", "DC:A6:32:C9:E5:A4")}
SHORT = {  # HQDB1 label names are at most 15 bytes
    "DDoS-RSTFINFlood": "ddos-rstfin", "DDoS-PSHACK_Flood": "ddos-pshack", "DDoS-SYN_Flood": "ddos-syn",
    "DDoS-UDP_Flood": "ddos-udp", "DDoS-TCP_Flood": "ddos-tcp", "DDoS-ICMP_Flood": "ddos-icmp",
    "DDoS-SynonymousIP_Flood": "ddos-synonymip", "DDoS-ACK_Fragmentation": "ddos-ackfrag",
    "DDoS-UDP_Fragmentation": "ddos-udpfrag", "DDoS-ICMP_Fragmentation": "ddos-icmpfrag",
    "DDoS-SlowLoris": "ddos-slowloris", "DDoS-HTTP_Flood": "ddos-http",
    "DoS-UDP_Flood": "dos-udp", "DoS-SYN_Flood": "dos-syn", "DoS-TCP_Flood": "dos-tcp", "DoS-HTTP_Flood": "dos-http",
    "Mirai-greeth_flood": "mirai-greeth", "Mirai-greip_flood": "mirai-greip", "Mirai-udpplain": "mirai-udpplain",
    "Recon-PingSweep": "rc-pingsweep", "Recon-OSScan": "rc-osscan", "Recon-PortScan": "rc-portscan",
    "VulnerabilityScan": "rc-vulnscan", "Recon-HostDiscovery": "rc-hostdisc",
    "DNS_Spoofing": "sp-dns", "MITM-ArpSpoofing": "sp-arp",
    "BrowserHijacking": "web-hijack", "Backdoor_Malware": "web-backdoor", "XSS": "web-xss",
    "Uploading_Attack": "web-upload", "SqlInjection": "web-sqli", "CommandInjection": "web-cmdinj",
    "DictionaryBruteForce": "bf-dictionary", "BenignTraffic": "benign",
}
assert all(len(v) <= 15 for v in SHORT.values())
ATTACKER_SHARE = 0.10


def read_exact(f, n):
    b = bytearray()
    while len(b) < n:
        c = f.read(n - len(b))
        if not c:
            break
        b += c
    return bytes(b)


def frames_ng(f, first8):
    ifs, e, h = [], "<", first8
    while True:
        if h is None:
            h = read_exact(f, 8)
        if len(h) < 8:
            return
        btype = struct.unpack("<I", h[:4])[0]
        if btype == 0x0A0D0D0A:
            bom = read_exact(f, 4)
            e = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            blen = struct.unpack(e + "I", h[4:8])[0]
            read_exact(f, blen - 12); ifs = []; h = None
            continue
        btype, blen = struct.unpack(e + "II", h)
        h = None
        body = read_exact(f, blen - 8)
        if btype == 1:
            link = struct.unpack(e + "H", body[:2])[0]
            res, o = 6, 8
            while o + 4 <= len(body) - 4:
                code, ln = struct.unpack(e + "HH", body[o:o + 4])
                if code == 0:
                    break
                if code == 9 and ln >= 1:
                    res = body[o + 4]
                o += 4 + ln + (-ln % 4)
            if link != 1:
                sys.exit("pcapng interface link type %d, need Ethernet (1)" % link)
            ifs.append(res)
        elif btype == 6:
            iid, hi, lo, incl, orig = struct.unpack(e + "IIIII", body[:20])
            t = (hi << 32) | lo
            r = ifs[iid] if iid < len(ifs) else 6
            if r & 0x80:
                us = t * 1_000_000 >> (r & 0x7F)
            elif (r & 0x7F) >= 6:
                us = t // (10 ** ((r & 0x7F) - 6))
            else:
                us = t * 10 ** (6 - (r & 0x7F))
            yield us, body[20:20 + incl], orig
        elif btype == 3:
            orig = struct.unpack(e + "I", body[:4])[0]
            yield 0, body[4:4 + min(orig, len(body) - 8)], orig


def frames(z, member):
    with z.open(member) as f:
        d = read_exact(f, 24)
        if d[:4] == b"\x0a\x0d\x0d\x0a":
            yield from frames_ng(_Chain(d[8:], f), d[:8])   # re-feed the bytes already read
            return
        magic = struct.unpack("<I", d[:4])[0]
        if magic in (0xa1b2c3d4, 0xa1b23c4d):
            e = "<"
        elif magic in (0xd4c3b2a1, 0x4d3cb2a1):
            e = ">"
        else:
            sys.exit("member is neither classic pcap nor pcapng")
        nano = magic in (0xa1b23c4d, 0x4d3cb2a1)
        if struct.unpack(e + "I", d[20:24])[0] != 1:
            sys.exit("not Ethernet")
        while True:
            h = read_exact(f, 16)
            if len(h) < 16:
                return
            s, frac, incl, orig = struct.unpack(e + "IIII", h)
            yield s * 1_000_000 + (frac // 1000 if nano else frac), read_exact(f, incl), orig


class _Chain:
    """A stream: some bytes already read, then the rest of the member (only read() is used)."""
    def __init__(self, head, f):
        self.head, self.f = head, f

    def read(self, n):
        if self.head:
            b, self.head = self.head[:n], self.head[n:]
            return b
        return self.f.read(n)


def usable(fr, orig):
    return 14 <= orig <= 1518


def is_ip(fr):
    et = fr[12:14]
    if et == b"\x81\x00" and len(fr) >= 18:
        et = fr[16:18]
    return et in (b"\x08\x00", b"\x86\xdd")


def main():
    a = sys.argv[1:]
    cap = 3_000_000
    if "--max-frames" in a:
        i = a.index("--max-frames"); cap = int(a[i + 1]); del a[i:i + 2]
    out, zpath, member, cls = a
    if cls not in SHORT:
        sys.exit("unknown class %r" % cls)
    benign = cls == "BenignTraffic"
    z = zipfile.ZipFile(zpath)
    # pass 1: who sends the replayed IP frames
    src_ip = collections.Counter(); ip_total = 0; k = 0
    for ts, fr, orig in frames(z, member):
        if k >= cap:
            break
        if not usable(fr, orig):
            continue
        k += 1
        if len(fr) >= 14 and is_ip(fr):
            ip_total += 1; src_ip[fr[6:12]] += 1
    pi_share = {m.hex(":"): round(src_ip[m] / max(1, ip_total), 4) for m in PI_MACS if src_ip[m]}
    attackers = set() if benign else {m for m in PI_MACS if src_ip[m] >= ATTACKER_SHARE * max(1, ip_total)}
    rule = "benign" if benign else ("pi>=10%" if attackers else "none")
    names = ["benign"] if benign else ["background", SHORT[cls]]
    n = collections.Counter(); per = collections.Counter(); last = 0; first = None
    body = bytearray()
    with open(out + ".tmp", "wb") as o:
        o.write(bytes(512))
        for ts, fr, orig in frames(z, member):
            n["frames_read"] += 1
            if n["written"] >= cap:
                n["over_cap"] += 1
                break
            if not usable(fr, orig):
                n["skipped_len"] += 1
                continue
            if len(fr) < orig:
                fr = fr + bytes(orig - len(fr)); n["padded"] += 1
            if benign:
                li = 0
            elif rule == "none":
                li = 1
            else:
                li = 1 if (fr[0:6] in attackers or fr[6:12] in attackers) else 0
            if ts < last:
                ts = last; n["ts_clamped"] += 1
            last = ts
            if first is None:
                first = ts
            per[names[li]] += 1
            body += struct.pack("<QBBH", ts, li, 0, len(fr)) + fr
            n["written"] += 1
            if len(body) > 1 << 24:
                o.write(body); body = bytearray()
        o.write(body)
        size = o.tell() - 512
        o.write(bytes(-size % 512)); o.write(bytes(1 << 20))
    hdr = bytearray(512)
    hdr[:8] = b"HQDB1\0\0\0"
    hdr[8:16] = struct.pack("<Q", n["written"])
    hdr[16] = len(names)
    for i, nm in enumerate(names):
        hdr[64 + i * 16:64 + i * 16 + len(nm)] = nm.encode()
    with open(out + ".tmp", "r+b") as o:
        o.write(hdr)
    os.replace(out + ".tmp", out)
    print(json.dumps(dict(n, cls=cls, labels=names, per_label=dict(per), attacker_rule=rule,
                          attackers=len(attackers), ip_frames=ip_total, pi_send_share=pi_share,
                          first_ts_us=first, last_ts_us=last, out=out)))


if __name__ == "__main__":
    main()
