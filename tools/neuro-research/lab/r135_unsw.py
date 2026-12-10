#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 98: kernel rule 135's benign meter on a second site (UNSW IoT homes lab, dev half; never held-out data).

Rule 135 (docs/design/heqk-rule135-victim-flood.md) counts, per LAN host and per second, frames TO the host that are
outside every conversation the host spoke in during the last 30 s. A host send marks:
  - the flow (peer, proto, host port, peer port): any send that is not a reaction;
  - the pair (peer, proto): only what the host initiates (TCP SYN without ACK, any UDP send, ICMP echo request).
A reaction (TCP RST, ICMP other than echo request) marks nothing. The rule fires above 500 frames/s for 3 seconds.

Each UNSW file holds one device's frames (the capture filtered by its MAC), so the host is that device, keyed by MAC;
frames are taken before the device's cut day only (the dev half used by docs 61-97).
The UNSW files are not in time order (doc 102: 19 of 27 jump backwards between in-order stretches), so a send with a
LATER timestamp than the frame never makes that frame part of a conversation (fixed 2026-12-10, doc 102 section 6;
the doc 98 run counted negative gaps as live, which can only lower the readings).
Two readings:
  - kernel: a frame is outside if it matches neither the flow nor the pair (the design's text);
  - rm8:    tools/detbench/rm8-measure.py's literal check (flow key if the frame has ports, else the pair key),
            which counts at least as many frames as outside.
Usage: r135_unsw.py <device> <cut day> <pcap or pcapng>   -> one JSON line of aggregates (no addresses)
"""
import collections, json, os, struct, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import unsw_to_d1 as u  # noqa: E402

WIN = 30
TS = (50, 100, 200, 500)
SS = (1, 3)


def l3(fr):
    """-> (src_mac, dst_mac, src_ip, dst_ip, proto, sport, dport, tcp_flags, icmp_type) for IPv4 Ethernet, else None."""
    if len(fr) < 34:
        return None
    off = 12
    et = struct.unpack(">H", fr[off:off + 2])[0]
    while et in (0x8100, 0x88A8) and len(fr) >= off + 6:
        off += 4
        et = struct.unpack(">H", fr[off:off + 2])[0]
    if et != 0x0800:
        return None
    ip = fr[off + 2:]
    if len(ip) < 20 or ip[0] >> 4 != 4:
        return None
    ihl = (ip[0] & 15) * 4
    frag = struct.unpack(">H", ip[6:8])[0] & 0x1FFF
    pr = ip[9]
    sp = dp = 0
    flags = ity = -1
    if frag == 0 and pr in (6, 17) and len(ip) >= ihl + 4:
        sp, dp = struct.unpack(">HH", ip[ihl:ihl + 4])
        if pr == 6 and len(ip) >= ihl + 14:
            flags = ip[ihl + 13]
    if frag == 0 and pr == 1 and len(ip) > ihl:
        ity = ip[ihl]
    return fr[6:12], fr[0:6], bytes(ip[12:16]), bytes(ip[16:20]), pr, sp, dp, flags, ity


def trips(per_sec, T, S):
    n, run, prev = 0, 0, None
    for t in sorted(per_sec):
        if per_sec[t] > T:
            run = run + 1 if prev == t - 1 else 1
            prev = t
            if run == S:
                n += 1
        else:
            run, prev = 0, None
    return n


def main(dev, cut, path):
    mac = bytes.fromhex(dev.rsplit("_", 1)[1].lower())
    cut_ts = int(cut) * 86400
    flow, pair = {}, {}
    out_k, out_r, allin = collections.Counter(), collections.Counter(), collections.Counter()
    n = dict(frames=0, ipv4=0, to_host=0, from_host=0, after_cut=0)
    with open(path, "rb") as f:
        for ts, fr, lt in u.packets(f):
            n["frames"] += 1
            if ts >= cut_ts:
                n["after_cut"] += 1
                continue
            if lt != 1:
                continue
            r = l3(fr)
            if not r:
                continue
            n["ipv4"] += 1
            smac, dmac, s, t, pr, sp, dp, flags, ity = r
            if smac == mac:
                n["from_host"] += 1
                rst = pr == 6 and flags >= 0 and flags & 0x04
                syn_only = pr == 6 and flags >= 0 and flags & 0x12 == 0x02
                reaction = rst or (pr == 1 and ity != 8)
                if not reaction:
                    flow[(t, pr, sp, dp)] = ts
                if syn_only or pr == 17 or (pr == 1 and ity == 8):
                    pair[(t, pr)] = ts
            elif dmac == mac:
                n["to_host"] += 1
                sec = int(ts)
                allin[sec] += 1
                lf = flow.get((s, pr, dp, sp)) if (sp or dp) else None
                lp = pair.get((s, pr))
                live_f = lf is not None and 0 <= ts - lf <= WIN
                live_p = lp is not None and 0 <= ts - lp <= WIN
                if not (live_f or live_p):
                    out_k[sec] += 1
                lr = lf if (sp or dp) else lp                      # rm8-measure.py's literal key
                if lr is None or not 0 <= ts - lr <= WIN:
                    out_r[sec] += 1
    res = {"device": dev, **n, "seconds_with_frames_to_host": len(allin),
           "peak_all_in": max(allin.values(), default=0)}
    for name, c in (("kernel", out_k), ("rm8", out_r)):
        v = sorted(c.values(), reverse=True)
        res[name] = {"peak": v[0] if v else 0, "top5": v[:5], "outside_frames": sum(v),
                     "trips": {f"T{T}_S{S}": trips(c, T, S) for T in TS for S in SS}}
    print(json.dumps(res))


if __name__ == "__main__":
    main(*sys.argv[1:4])
