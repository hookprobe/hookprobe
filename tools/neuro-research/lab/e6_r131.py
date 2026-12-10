#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 101 section 4: why rule 131 (UDP reflection, > 200 frames in 10 s) reads high on benign IPv4 UNSW devices.
Splits the meter by key kind (multicast destination keys on the source, unicast on the destination), source port and
direction relative to the device. A frame earlier than its window's start opens a new window (the UNSW files jump
backwards in time; fixed 2026-12-10, doc 101 section 8: the first run let windows span the jumps and read far too high). Usage: e6_r131.py <device> <cut day> <pcap>  -> one line: device {kind: [peak, windows over 200]}
"""
import sys, os, json, collections
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..")); sys.path.insert(0, HERE)
import unsw_to_d1 as u, e6_benign as e
dev, cut, path = sys.argv[1:4]; mac = bytes.fromhex(dev.rsplit("_",1)[1]); cut_ts = int(cut)*86400
W = {}; peak = collections.Counter(); over = collections.Counter(); win_over = collections.Counter()
for ts, fr, lt in u.packets(open(path, "rb")):
    if ts >= cut_ts or lt != 1: continue
    p = e.parse(fr)
    if not p or p[0] != 4: continue
    fam, smac, dmac, src, dst, pr, sp, dp, fl, it = p
    if pr != 17 or sp not in e.REFLECT: continue
    mc = e.is_mcast(4, dst)
    kind = ("mcast-src" if mc else "ucast-dst") + f":{sp}" + (":from-dev" if smac == mac else ":to-dev" if dmac == mac else ":other")
    k = (kind, src if mc else dst)
    s = W.get(k)
    if s is None or not 0 <= ts - s[0] < 10: s = W[k] = [ts, 0, False]
    s[1] += 1
    peak[kind] = max(peak[kind], s[1])
    if s[1] > 200 and not s[2]: s[2] = True; win_over[kind] += 1
print(dev.rsplit("_",1)[0], json.dumps({k: [peak[k], win_over[k]] for k in peak}))
