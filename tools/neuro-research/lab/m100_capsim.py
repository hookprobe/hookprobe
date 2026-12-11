#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 100 §3.2 check: drop the request frames the kernel's 64/s token bucket would skip (httplens.rs tap_at_mac,
capture clock ms = ts*1000), write the rest to one pcap per group. Usage: cap_sim.py <out.pcap> <pcap>..."""
import sys, os, struct, json
L = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [L, L + "/lab"]
import unsw_to_d1 as u, http_rules as V1
RATE = 64
out, paths = sys.argv[1], sys.argv[2:]
tokens, tok_ms = RATE, 0
n = {"frames": 0, "requests": 0, "capped": 0}; lts = set()
with open(out, "wb") as o:
    o.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
    for p in paths:
        with open(p, "rb") as f:
            for ts, fr, lt in u.packets(f):
                lts.add(lt); n["frames"] += 1
                q = u.parse(fr, lt)
                if q is not None and q[5] == 6 and q[9] and q[9].startswith(V1.METHODS):
                    n["requests"] += 1
                    ms = max(0, int(ts * 1000))
                    el = max(0, ms - tok_ms)
                    if el > 0:
                        tokens = min(tokens + el * RATE // 1000, RATE)
                        if el * RATE // 1000 > 0:
                            tok_ms = ms
                    if tokens == 0:
                        n["capped"] += 1; continue
                    tokens -= 1
                s = int(ts // 1); us = int(round((ts - s) * 1e6))
                if us == 1000000: s += 1; us = 0
                o.write(struct.pack("<IIII", s, us, len(fr), len(fr))); o.write(fr)
assert lts == {1}, lts
print(json.dumps(n))
