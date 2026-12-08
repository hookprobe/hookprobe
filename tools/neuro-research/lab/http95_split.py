#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 95: split CIC-IDS2017 Thursday-WorkingHours into the three web-attack slices and the rest, so the frozen
http_rules_v3.py scores each one unchanged.

Attack frames (doc 95 section 3, fixed before any look): IPv4 TCP frames between the attacker 172.16.0.1 and the DVWA
victim 192.168.10.50 (CIC's NAT view of 205.174.165.73 -> 205.174.165.68, as the dataset page documents), either
direction. They are cut by CIC's published schedule (local time, ADT = UTC-3), at boundaries placed in the gaps
between the attacks:
  bf    before 13:08 UTC  (Brute Force 09:20-10:00 ADT)
  xss   13:08-13:38 UTC   (XSS 10:15-10:35 ADT)
  sqli  from 13:38 UTC    (SQL Injection 10:40-10:42 ADT)
Everything else on Thursday -> other.pcap (reported, never gated: it includes the afternoon infiltration).
Prints one JSON line of counts (frames and HTTP request starts per slice). No address leaves this script.
Usage: http95_split.py <Thursday pcap> <out dir>
"""
import json, os, struct, sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import unsw_to_d1 as u  # noqa: E402

ATT, VIC = bytes([172, 16, 0, 1]), bytes([192, 168, 10, 50])
B1, B2 = 13 * 3600 + 8 * 60, 13 * 3600 + 38 * 60          # seconds of the UTC day
METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ")


def pair_tcp(fr):
    et = fr[12:14]; o = 14
    if et == b"\x81\x00" and len(fr) >= 18:
        et = fr[16:18]; o = 18
    if et != b"\x08\x00" or len(fr) < o + 20 or fr[o + 9] != 6:
        return None
    s, d = fr[o + 12:o + 16], fr[o + 16:o + 20]
    if {s, d} != {ATT, VIC}:
        return None
    ihl = (fr[o] & 15) * 4; t = o + ihl
    if len(fr) < t + 13:
        return b""
    doff = (fr[t + 12] >> 4) * 4
    return fr[t + doff:]


def main():
    src, out = sys.argv[1:3]
    os.makedirs(out, exist_ok=True)
    names = ("bf", "xss", "sqli", "other")
    fh = {n: open(os.path.join(out, n + ".pcap.tmp"), "wb") for n in names}
    for f in fh.values():
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
    n = {k: 0 for k in names}; req = {k: 0 for k in names}; first = last = None
    with open(src, "rb") as f:
        for ts, fr, lt in u.packets(f):
            if lt != 1:
                continue
            first = ts if first is None else first; last = ts
            pl = pair_tcp(fr)
            if pl is None:
                k = "other"
            else:
                sod = ts % 86400
                k = "bf" if sod < B1 else ("xss" if sod < B2 else "sqli")
                if pl.startswith(METHODS):
                    req[k] += 1
            s = int(ts); us = int(round((ts - s) * 1e6))
            if us >= 1_000_000:
                s += 1; us -= 1_000_000
            fh[k].write(struct.pack("<IIII", s, us, len(fr), len(fr)) + fr)
            n[k] += 1
    for k, f in fh.items():
        f.close(); os.replace(os.path.join(out, k + ".pcap.tmp"), os.path.join(out, k + ".pcap"))
    print(json.dumps({"frames": n, "pair_http_requests": {k: req[k] for k in ("bf", "xss", "sqli")},
                      "first_utc_s_of_day": None if first is None else round(first % 86400),
                      "last_utc_s_of_day": None if last is None else round(last % 86400)}))
    sys.exit(3 if any(req[k] == 0 for k in ("bf", "xss", "sqli")) else 0)


if __name__ == "__main__":
    main()
