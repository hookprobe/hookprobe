#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 64 §4: write the frames of a pcap/pcapng whose UTC epoch day is >= FROM_DAY to a classic pcap (Ethernet), so
the frozen http_rules.py can score the UNSW SECOND half (spent, evaluation only) unchanged.
Usage: pcap_day_filter.py <in pcap/pcapng> <from day> <out.pcap>   -> prints frames kept
"""
import os, struct, sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import unsw_to_d1 as u  # noqa: E402

src, day, out = sys.argv[1], int(sys.argv[2]), sys.argv[3]
k = 0
with open(src, "rb") as f, open(out + ".tmp", "wb") as o:
    o.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
    for ts, fr, lt in u.packets(f):
        if lt != 1 or ts // 86400 < day:
            continue
        s = int(ts); us = int(round((ts - s) * 1e6))
        if us >= 1_000_000:
            s += 1; us -= 1_000_000
        o.write(struct.pack("<IIII", s, us, len(fr), len(fr)) + fr)
        k += 1
os.replace(out + ".tmp", out)
print(k)
