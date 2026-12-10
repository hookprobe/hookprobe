#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# UNSW time-order re-check (docs/research/neuro/data/unsw-time-order-recheck.md), 2026-12-10.
"""Write a time-sorted classic pcap (usec) of one UNSW capture: split into in-order stretches, k-way merge.
Checks: frame count and an order-independent digest of (usec ts, frame) are equal before and after."""
import sys, os, json, struct, heapq, hashlib
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import unsw_to_d1 as u
src, dst, tmpd = sys.argv[1:4]
name = os.path.basename(src).split(".")[0]
def key(ts):
    s = int(ts // 1); us = int(round((ts - s) * 1e6))
    if us == 1000000: s += 1; us = 0
    return s, us
def dig(s, us, fr):
    return int.from_bytes(hashlib.blake2b(struct.pack("<qI", s, us) + fr, digest_size=16).digest(), "little")
segs = []; prev = None; lts = set(); n = 0; d_in = 0
out = None
with open(src, "rb") as f:
    for ts, fr, lt in u.packets(f):
        lts.add(lt); s, us = key(ts)
        if prev is None or (s, us) < prev:
            if out: out.close()
            p = os.path.join(tmpd, "%s.%d" % (name, len(segs))); segs.append(p); out = open(p, "wb")
        prev = (s, us)
        out.write(struct.pack("<qII", s, us, len(fr))); out.write(fr)
        n += 1; d_in = (d_in + dig(s, us, fr)) % (1 << 128)
out.close()
assert len(lts) == 1, lts
lt = lts.pop()
def rd(p):
    with open(p, "rb") as g:
        while True:
            h = g.read(16)
            if len(h) < 16: return
            s, us, l = struct.unpack("<qII", h); yield s, us, g.read(l)
m = 0; d_out = 0; last = None
with open(dst + ".tmp", "wb") as o:
    o.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, lt))
    for s, us, fr in heapq.merge(*[rd(p) for p in segs], key=lambda r: (r[0], r[1])):
        assert last is None or (s, us) >= last; last = (s, us)
        o.write(struct.pack("<IIII", s & 0xFFFFFFFF, us, len(fr), len(fr))); o.write(fr)
        m += 1; d_out = (d_out + dig(s, us, fr)) % (1 << 128)
for p in segs: os.remove(p)
assert m == n and d_out == d_in
os.replace(dst + ".tmp", dst)
print(json.dumps(dict(device=name.rsplit("_", 1)[0], frames=n, stretches=len(segs), linktype=lt, digest_ok=True)))
