#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 96: split one CIC-IDS2017 day into `benign` and `attack` slices, so the HTTP rules score each one.

Attack frames (doc 96 section 3, fixed before any look): every IPv4 frame whose source or destination is one of CIC's
documented attacker addresses:
  172.16.0.1       the attackers' NAT address inside the network (every 2017 attack: Patator, DoS, Heartbleed, PortScan, DDoS)
  205.174.165.73   the attacker / ARES botnet C2 server, outside the NAT
Everything else (including non-IPv4 frames) -> benign. No schedule is used, so no clock skew can move a frame.
Writes classic pcap slices; prints one JSON line of counts (frames and HTTP request starts per slice). No address
leaves this script. Exit 3 if the benign slice has no HTTP request (a wrong file or link type).
Usage: http96_split.py <day pcap> <out dir>
"""
import json, os, struct, sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import unsw_to_d1 as u  # noqa: E402

ATTACK = {bytes([172, 16, 0, 1]), bytes([205, 174, 165, 73])}
METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ")


def ipv4(fr):
    """(src, dst, tcp payload or b'') for an Ethernet (optionally VLAN) IPv4 frame, else None."""
    et = fr[12:14]; o = 14
    if et == b"\x81\x00" and len(fr) >= 18:
        et = fr[16:18]; o = 18
    if et != b"\x08\x00" or len(fr) < o + 20:
        return None
    ihl = (fr[o] & 15) * 4
    src, dst = fr[o + 12:o + 16], fr[o + 16:o + 20]
    pl = b""
    if fr[o + 9] == 6 and len(fr) >= o + ihl + 20:
        t = o + ihl
        pl = fr[t + (fr[t + 12] >> 4) * 4:]
    return src, dst, pl


def main(src_path, out):
    os.makedirs(out, exist_ok=True)
    fh = {k: open(os.path.join(out, k + ".pcap"), "wb") for k in ("benign", "attack")}
    for f in fh.values():
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
    frames = {k: 0 for k in fh}; reqs = {k: 0 for k in fh}
    with open(src_path, "rb") as f:
        for ts, fr, lt in u.packets(f):
            if lt != 1:
                continue
            q = ipv4(fr)
            k = "attack" if q and (q[0] in ATTACK or q[1] in ATTACK) else "benign"
            if q and q[2].startswith(METHODS):
                reqs[k] += 1
            frames[k] += 1
            sec = int(ts)
            fh[k].write(struct.pack("<IIII", sec, int(round((ts - sec) * 1e6)) % 1000000, len(fr), len(fr)) + fr)
    for f in fh.values():
        f.close()
    print(json.dumps({"frames": frames, "http_requests": reqs}))
    return 0 if reqs["benign"] else 3


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
