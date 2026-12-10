#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 101 (audit E6): benign peaks of the kernel's IPv4 flood meters, measured on IPv4 AND IPv6, on dev data only.

The kernel's flood rules 114, 130, 131, 132, 133, 135 and 301 return early on IPv6 (docs/roadmap/
heqk-kernel-audit-2026-12-09.md, E6). Before HomePods ports them, this measures what each meter would read on benign
IPv6 traffic, with the IPv4 reading beside it from the same code, against the kernel's IPv4 thresholds
(os/kernel/kernel/src/ratelimit.rs and rules.rs at the commit named in doc 101).

One UNSW file holds one device's frames (filtered by its MAC); only frames before the device's cut day are read (the
dev half used by docs 61-98). The meters, per family (4 or 6):
  301  pure SYNs per second from one source address                         (kernel: > 400 in 1 s, drops)
  114  new connections per second from one source (pure SYN, or a UDP 5-tuple idle for 60 s)  (> 400/s)
  130  half-open SYNs to one (host, port): SYNs minus ACKs to the key in a 10 s window       (> 100)
  131  UDP from a reflection port (19 123 161 389 1900 3702 11211) to one victim in 10 s;
       a multicast destination keys on the source                                            (> 200)
  132  UDP from one LAN source per second, to non-LAN unicast and LAN-to-LAN unicast         (> 2,000/s for 3 s)
  133  one source, one port: distinct unanswered destinations of pure SYNs in 60 s          (>= 64)
  135  frames to the device outside every conversation it spoke in (doc 98's kernel reading) (> 500/s for 3 s)
Windows open at a key's first event and close W seconds later (the kernel's VictimMeter shape). Reply credits (rule
132's reply ratio, 130's ACKs from other traffic) are counted only where stated, so the readings are at or above the
kernel's. The UNSW files are not in time order (doc 102: 19 of 27 jump backwards, by a day or to 1970, between
stretches that are in order), so a frame earlier than a window's start opens a new window, and a negative time gap is
never "within" a conversation (fixed 2026-12-10 for doc 101 section 8; the first run let windows span the jumps).
IPv6 "LAN": link-local fe80::/10, ULA fc00::/7, and the device's own addresses. Multicast is ff00::/8.
Usage: e6_benign.py <device> <cut day> <pcap or pcapng>  -> one JSON line of aggregates (no addresses)
"""
import collections, json, os, struct, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import unsw_to_d1 as u  # noqa: E402

REFLECT = {19, 123, 161, 389, 1900, 3702, 11211}
THRESH = {"301": 400, "114": 400, "130": 100, "131": 200, "132": 2000, "133": 64, "135": 500}


def parse(fr):
    """-> (fam, smac, dmac, src, dst, proto, sp, dp, flags, icmp_type) or None."""
    if len(fr) < 34:
        return None
    off = 12
    et = struct.unpack(">H", fr[off:off + 2])[0]
    while et in (0x8100, 0x88A8) and len(fr) >= off + 6:
        off += 4
        et = struct.unpack(">H", fr[off:off + 2])[0]
    ip = fr[off + 2:]
    sp = dp = 0
    flags = ity = -1
    if et == 0x0800 and len(ip) >= 20 and ip[0] >> 4 == 4:
        ihl = (ip[0] & 15) * 4
        frag = struct.unpack(">H", ip[6:8])[0] & 0x1FFF
        pr, src, dst, l4, first = ip[9], bytes(ip[12:16]), bytes(ip[16:20]), ip[ihl:], frag == 0
        fam = 4
    elif et == 0x86DD and len(ip) >= 40 and ip[0] >> 4 == 6:
        pr, src, dst, l4, first = ip[6], bytes(ip[8:24]), bytes(ip[24:40]), ip[40:], True
        # walk the common extension headers (hop-by-hop, routing, destination options, fragment)
        hops = 0
        while pr in (0, 43, 60, 44) and hops < 6 and len(l4) >= 8:
            if pr == 44:
                first = (struct.unpack(">H", l4[2:4])[0] >> 3) == 0
                pr, l4 = l4[0], l4[8:]
            else:
                pr, l4 = l4[0], l4[(l4[1] + 1) * 8:]
            hops += 1
        fam = 6
    else:
        return None
    if first and pr in (6, 17) and len(l4) >= 4:
        sp, dp = struct.unpack(">HH", l4[:4])
        if pr == 6 and len(l4) >= 14:
            flags = l4[13]
    if first and pr in (1, 58) and len(l4) >= 1:
        ity = l4[0]
    return fam, fr[6:12], fr[0:6], src, dst, pr, sp, dp, flags, ity


def is_mcast(fam, a):
    return (a[0] >> 4 == 0xE or a == b"\xff\xff\xff\xff") if fam == 4 else a[0] == 0xFF


def is_lan(fam, a, own):
    if a in own:
        return True
    if fam == 4:
        return a[0] == 10 or (a[0] == 172 and 16 <= a[1] <= 31) or (a[0] == 192 and a[1] == 168) or a[:2] == b"\xa9\xfe"
    return (a[0] == 0xFE and a[1] & 0xC0 == 0x80) or (a[0] & 0xFE) == 0xFC


class Win:
    """Per-key counter over a window that opens at the key's first event (VictimMeter shape); keeps the max."""

    def __init__(self, w):
        self.w, self.start, self.n, self.peak = w, {}, collections.Counter(), 0

    def add(self, k, t, d=1):
        s = self.start.get(k)
        if s is None or not 0 <= t - s < self.w:
            self.start[k], self.n[k] = t, 0
        self.n[k] += d
        if self.n[k] > self.peak:
            self.peak = self.n[k]


def run_peak(per_sec, T, S):
    """(max per second, longest run of consecutive seconds over T, number of trips of S seconds)."""
    best = run = trips = 0
    prev = None
    for t in sorted(per_sec):
        if per_sec[t] > T:
            run = run + 1 if prev == t - 1 else 1
            prev = t
            trips += run == S
            best = max(best, run)
        else:
            run, prev = 0, None
    return max(per_sec.values(), default=0), best, trips


def main(dev, cut, path):
    mac = bytes.fromhex(dev.rsplit("_", 1)[1].lower())
    cut_ts = int(cut) * 86400
    F = {}
    for fam in (4, 6):
        F[fam] = dict(
            n=collections.Counter(), own=set(),
            syn_s=collections.Counter(), new_s=collections.Counter(), udp_last={},
            w130=Win(10), w131=Win(10), w133={}, peak133=0,
            u132_out=collections.Counter(), u132_lan=collections.Counter(),
            flow={}, pair={}, out135=collections.Counter())
    with open(path, "rb") as f:
        for ts, fr, lt in u.packets(f):
            if ts >= cut_ts or lt != 1:
                continue
            p = parse(fr)
            if p is None:
                continue
            fam, smac, dmac, src, dst, pr, sp, dp, flags, ity = p
            S = F[fam]
            t = int(ts)
            S["n"]["frames"] += 1
            S["n"][f"proto_{pr}"] += 1
            from_dev, to_dev = smac == mac, dmac == mac
            if from_dev:
                S["own"].add(src)
            mc = is_mcast(fam, dst)
            pure_syn = pr == 6 and flags >= 0 and flags & 0x12 == 0x02
            # 301 and 114: per source address, per second
            if pure_syn:
                S["syn_s"][(src, t)] += 1
                S["new_s"][(src, t)] += 1
            elif pr == 17:
                k5 = (src, dst, sp, dp)
                last = S["udp_last"].get(k5)
                if last is None or not 0 <= ts - last < 60:
                    S["new_s"][(src, t)] += 1
                S["udp_last"][k5] = ts
            # 130: half-open SYNs to (dst, dport), credited by ACKs (no SYN) to the same key
            if pr == 6 and flags >= 0:
                if pure_syn:
                    S["w130"].add((dst, dp), ts, 1)
                elif flags & 0x10 and not flags & 0x02 and (dst, dp) in S["w130"].start:
                    S["w130"].add((dst, dp), ts, -1)
            # 131: UDP from a reflection port; multicast keys on the source
            if pr == 17 and sp in REFLECT and not (fam == 4 and src == b"\0\0\0\0"):
                S["w131"].add(("s", src) if mc else ("d", dst), ts)
            # 132: UDP from the device (a LAN source), unicast, per second
            if pr == 17 and from_dev and not mc:
                (S["u132_lan"] if is_lan(fam, dst, S["own"]) else S["u132_out"])[t] += 1
            # 133: one source, one port, distinct unanswered destinations in 60 s
            if pr == 6 and flags >= 0:
                if pure_syn:
                    k = (src, dp)
                    e = S["w133"].get(k)
                    if e is None or not 0 <= ts - e[0] < 60:
                        e = S["w133"][k] = [ts, set(), set()]
                    e[1].add(dst)
                    c = len(e[1] - e[2])
                    if c > S["peak133"]:
                        S["peak133"] = c
                elif flags & 0x12 == 0x12:
                    e = S["w133"].get((dst, sp))
                    if e is not None:
                        e[2].add(src)
            # 135 (doc 98's kernel reading): the device's sends mark flow / pair; frames to it outside both count
            if from_dev:
                reaction = (pr == 6 and flags >= 0 and flags & 0x04) or (pr in (1, 58) and ity not in (8, 128))
                initiates = pure_syn or pr == 17 or (pr == 1 and ity == 8) or (pr == 58 and ity == 128)
                if not reaction:
                    S["flow"][(dst, pr, sp, dp)] = ts
                    if initiates:
                        S["pair"][(dst, pr)] = ts
            elif to_dev and not mc:
                fl, pa = S["flow"].get((src, pr, dp, sp)), S["pair"].get((src, pr))
                if not ((fl is not None and 0 <= ts - fl <= 30) or (pa is not None and 0 <= ts - pa <= 30)):
                    S["out135"][t] += 1
    out = {"device": dev.rsplit("_", 1)[0]}
    for fam in (4, 6):
        S = F[fam]
        p301 = max(S["syn_s"].values(), default=0)
        p114 = max(S["new_s"].values(), default=0)
        m132o, r132o, t132o = run_peak(S["u132_out"], 2000, 3)
        m132l, r132l, t132l = run_peak(S["u132_lan"], 2000, 3)
        m135, r135, t135 = run_peak(S["out135"], 500, 3)
        out[f"v{fam}"] = dict(
            frames=S["n"]["frames"], protos={k[6:]: v for k, v in S["n"].items() if k.startswith("proto_")},
            p301=p301, p114=p114, p130=S["w130"].peak, p131=S["w131"].peak,
            p132_out=m132o, run132_out=r132o, trips132_out=t132o,
            p132_lan=m132l, run132_lan=r132l, trips132_lan=t132l,
            p133=S["peak133"], p135=m135, run135=r135, trips135=t135,
            secs135=len(S["out135"]))
    print(json.dumps(out))


if __name__ == "__main__":
    main(*sys.argv[1:4])
