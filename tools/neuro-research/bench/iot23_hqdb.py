#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 62 (M1b): one IoT-23 dev capture (pcap) + its Zeek conn.log.labeled -> one HQDB1 detbench corpus with
PER-FRAME labels taken from the flow each frame belongs to.

Matching: a frame belongs to a labelled connection if its protocol and endpoint pair match (either direction;
TCP/UDP by address and port, ICMP by address only, as Zeek keys ICMP ports by type/code) and its time lies in
[ts - 1 s, ts + duration + 1 s]. When several connections of the same tuple qualify, the latest one starting at or
before the frame wins. Unmatched IP frames and non-IP frames (ARP, ...) get the label "unmatched".
Labels: 0 benign, 1 unmatched, then one per IoT-23 detailed label, by the fixed short names in SHORT (HQDB1 names are
at most 15 bytes); a detailed label not in SHORT stops the tool (no silent merge).
IoT-23 conn.log.labeled quirk: the last three columns (tunnel_parents, label, detailed-label) are separated by
spaces, not tabs.
Frames are written in capture order with real payloads (IoT-23 pcaps are not truncated); a frame longer than 1518
bytes or shorter than 14 is skipped and counted; backward timestamps are clamped (counted). At most --max-frames
frames are written: the first ones of the capture (doc 62 §3: replay time bounds the run).
Usage: iot23_hqdb.py OUT.img capture.pcap conn.log.labeled [--max-frames N]
"""
import bisect, collections, ipaddress, json, os, struct, sys

SHORT = {"Benign|-": "benign", "Malicious|PartOfAHorizontalPortScan": "scan", "Malicious|Attack": "attack",
         "Malicious|C&C": "cc", "Malicious|Okiru": "okiru", "Malicious|DDoS": "ddos", "Malicious|C&C-HeartBeat": "cc-hb",
         "Malicious|FileDownload": "filedl", "Malicious|C&C-FileDownload": "cc-filedl",
         "Malicious|C&C-PartOfAHorizontalPortScan": "cc-scan", "Malicious|C&C-HeartBeat-Attack": "cc-hb-attack",
         "Malicious|C&C-HeartBeat-FileDownload": "cc-hb-filedl", "Malicious|C&C-Torii": "cc-torii",
         "Malicious|Okiru-Attack": "okiru-attack", "Malicious|C&C-Mirai": "cc-mirai"}
PROTO = {"tcp": 6, "udp": 17, "icmp": 1}


def key(p, a, ap, b, bp):
    if p == 1:
        ap = bp = 0
    return (p,) + ((a, ap, b, bp) if (a, ap) <= (b, bp) else (b, bp, a, ap))


def load_conns(path, max_ts=float("inf")):
    """Labelled connections by tuple; only those starting at or before max_ts + 1 s (the last frame inside the cap)."""
    idx, names = collections.defaultdict(list), []
    cols = None
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            if line.startswith("#fields"):
                cols = line.rstrip("\n").split("\t")[1:]
                continue
            if line.startswith("#") or not cols:
                continue
            r = line.rstrip("\n").split("\t")
            tail = r[-1].split()
            lab = "%s|%s" % (tail[1], tail[2]) if len(tail) >= 3 else None
            if lab not in SHORT:
                sys.exit("unknown IoT-23 label %r: add it to SHORT (doc 62) before running" % lab)
            name = SHORT[lab]
            if name not in names:
                names.append(name)
            p = PROTO.get(r[6])
            if p is None:
                continue
            ts = float(r[0]); dur = 0.0 if r[8] == "-" else float(r[8])
            if ts > max_ts + 1.0:
                continue
            idx[key(p, r[2], int(r[3]), r[4], int(r[5]))].append((ts, ts + dur, name))
    for v in idx.values():
        v.sort()
    return idx, names


def frames(path):
    with open(path, "rb") as f:
        d = f.read(24)
        magic = struct.unpack("<I", d[:4])[0]
        e = "<" if magic in (0xa1b2c3d4, 0xa1b23c4d) else ">"
        nano = magic in (0xa1b23c4d, 0x4d3cb2a1)
        if struct.unpack(e + "I", d[20:24])[0] != 1:
            sys.exit("not Ethernet")
        while True:
            h = f.read(16)
            if len(h) < 16:
                return
            s, frac, incl, orig = struct.unpack(e + "IIII", h)
            yield s * 1_000_000 + (frac // 1000 if nano else frac), f.read(incl), orig


def tuple_of(fr):
    """(proto, src, sport, dst, dport) of an IPv4/IPv6 TCP/UDP/ICMP frame, else None."""
    et = fr[12:14]
    if et == b"\x81\x00" and len(fr) >= 18:
        fr = fr[:12] + fr[16:]; et = fr[12:14]
    if et == b"\x08\x00" and len(fr) >= 34:
        ihl = (fr[14] & 15) * 4; p = fr[23]
        src, dst = ".".join(map(str, fr[26:30])), ".".join(map(str, fr[30:34])); o = 14 + ihl
    elif et == b"\x86\xdd" and len(fr) >= 54:

        p = fr[20]; src = str(ipaddress.IPv6Address(fr[22:38])); dst = str(ipaddress.IPv6Address(fr[38:54])); o = 54
        p = 1 if p == 58 else p
    else:
        return None
    if p in (6, 17) and len(fr) >= o + 4:
        sp, dp = struct.unpack(">HH", fr[o:o + 4])
    elif p == 1:
        sp = dp = 0
    else:
        return None
    return p, src, sp, dst, dp


def main():
    a = sys.argv[1:]
    cap = 10_000_000
    if "--max-frames" in a:
        i = a.index("--max-frames"); cap = int(a[i + 1]); del a[i:i + 2]
    out, pcap, conn = a
    last_ts = 0.0
    k = 0
    for ts, fr, orig in frames(pcap):                   # time of the last frame the cap lets through
        if k >= cap:
            break
        if 14 <= orig <= 1518 and len(fr) >= orig:
            k += 1; last_ts = max(last_ts, ts / 1e6)
    idx, seen = load_conns(conn, last_ts)
    names = ["benign", "unmatched"] + sorted(n for n in set(SHORT.values()) if n != "benign" and n in seen)
    lab_of = {n: i for i, n in enumerate(names)}
    assert len(names) <= 15
    n = collections.Counter()
    per = collections.Counter()
    last = 0
    body = bytearray()
    with open(out + ".tmp", "wb") as o:
        o.write(bytes(512))
        for ts, fr, orig in frames(pcap):
            n["frames"] += 1
            if n["written"] >= cap:
                n["over_cap"] += 1
                continue
            if orig > 1518 or orig < 14 or len(fr) < orig:
                n["skipped_len"] += 1
                continue
            t = tuple_of(fr)
            name = "unmatched"
            if t:
                cands = idx.get(key(*t))
                if cands:
                    s = ts / 1e6
                    j = bisect.bisect_right(cands, (s + 1.0, float("inf"), "~")) - 1
                    for c0, c1, nm in reversed(cands[max(0, j - 2):j + 1]):   # the 3 latest starting <= s + 1 s
                        if s <= c1 + 1.0:
                            name = nm
                            break
            if ts < last:
                ts = last; n["ts_clamped"] += 1
            last = ts
            li = lab_of[name]
            per[name] += 1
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
    print(json.dumps(dict(n, labels=names, per_label=dict(per), out=out)))


if __name__ == "__main__":
    main()
