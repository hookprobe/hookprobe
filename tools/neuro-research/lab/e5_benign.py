#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 102 (audit E5): benign peaks of candidate UDP-scan, UDP-sweep and ping-sweep meters, on dev data only.

The kernel has no UDP or ICMP scan detector and no ping sweep (docs/roadmap/heqk-kernel-audit-2026-12-09.md, E5).
Rule 113 counts distinct TCP ports a source probes in 10 s, with an answer as evidence (50 rate-limit, 100 confirm);
rule 133 counts distinct unanswered destinations of pure SYNs to one port in 60 s (64). Before HomePods designs the
UDP and ICMP equivalents, this measures what such meters read on benign traffic, IPv4 and IPv6, from the same code.

One UNSW file holds one device's frames (filtered by its MAC); only frames before the device's cut day are read (the
dev half used by docs 61-101). Every meter keys on a source address and is reported twice: the device as source
(a LAN device scanning out) and its peers as source (someone scanning the device, or the device's servers).
A UDP frame that answers one sent the other way (same two hosts and ports) within 60 s is a reply and never a probe.
Multicast and broadcast destinations never count as distinct destinations (they are one-to-many by design).
Windows open at a key's first event and are scored when they close (W seconds later, or at end of data), so an answer
that arrives inside the window is credited; an answer after the window is not, so readings are at or above a meter
that waits longer. The UNSW files are not in time order (19 of 27 jump backwards, by a day or to 1970, between
stretches that are in order), so a frame earlier than its key's window start opens a new window: a window never spans
a jump.

  u10        distinct UDP destination ports one source sent to in 10 s (unicast; rule 113's shape, no evidence)
  u10_unans  the same, minus ports that answered (UDP back from that host and port to the source)
  u10_unr    distinct (host, port) for which an ICMP port-unreachable came back to the source in 10 s
             (v4 type 3 code 3, v6 type 1 code 4): the closed-port answer, UDP's equivalent of an RST
  unr1800    the same over 30 minutes (rule 113's slow tier shape)
  s60        one source, one UDP port: distinct unicast destinations in 60 s (rule 133's shape, no evidence)
  s60_unans  the same, minus destinations that answered from that port
  p60        distinct unicast destinations one source sent echo requests to in 60 s (v4 type 8, v6 128)
  p60_unans  the same, minus destinations that sent an echo reply (v4 0, v6 129)
  q60        distinct unicast destinations of other ICMP queries in 60 s (v4 13/15/17, v6 139)
For u10_unans, s60_unans and p60_unans the output also gives how many closed windows reached 8, 16, 32 and 64.
Usage: e5_benign.py <device> <cut day> <pcap or pcapng>  -> one JSON line of aggregates (ports, no addresses)
"""
import collections, json, os, struct, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import unsw_to_d1 as u  # noqa: E402

LEVELS = (8, 16, 32, 64)
QUERY = {4: {13, 15, 17}, 6: {139}}
ECHO_REQ = {4: 8, 6: 128}
ECHO_REP = {4: 0, 6: 129}


def ip_l4(b, et):
    """(fam, src, dst, proto, l4 bytes, first fragment) of an IPv4/IPv6 packet, or None."""
    if et == 0x0800 and len(b) >= 20 and b[0] >> 4 == 4:
        ihl = (b[0] & 15) * 4
        frag = struct.unpack(">H", b[6:8])[0] & 0x1FFF
        return 4, bytes(b[12:16]), bytes(b[16:20]), b[9], b[ihl:], frag == 0
    if et == 0x86DD and len(b) >= 40 and b[0] >> 4 == 6:
        pr, l4, first, hops = b[6], b[40:], True, 0
        while pr in (0, 43, 60, 44) and hops < 6 and len(l4) >= 8:
            if pr == 44:
                first = (struct.unpack(">H", l4[2:4])[0] >> 3) == 0
                pr, l4 = l4[0], l4[8:]
            else:
                pr, l4 = l4[0], l4[(l4[1] + 1) * 8:]
            hops += 1
        return 6, bytes(b[8:24]), bytes(b[24:40]), pr, l4, first
    return None


def parse(fr):
    """-> (fam, smac, dmac, src, dst, proto, sp, dp, icmp_type, icmp_code, unreach inner (dst, dport) or None)."""
    if len(fr) < 34:
        return None
    off = 12
    et = struct.unpack(">H", fr[off:off + 2])[0]
    while et in (0x8100, 0x88A8) and len(fr) >= off + 6:
        off += 4
        et = struct.unpack(">H", fr[off:off + 2])[0]
    r = ip_l4(fr[off + 2:], et)
    if r is None:
        return None
    fam, src, dst, pr, l4, first = r
    sp = dp = 0
    ity = ico = -1
    inner = None
    if first and pr == 17 and len(l4) >= 4:
        sp, dp = struct.unpack(">HH", l4[:4])
    if first and pr in (1, 58) and len(l4) >= 2:
        ity, ico = l4[0], l4[1]
        unr = (pr == 1 and ity == 3 and ico == 3) or (pr == 58 and ity == 1 and ico == 4)
        if unr:
            q = ip_l4(l4[8:], 0x0800 if pr == 1 else 0x86DD)
            if q is not None and q[3] == 17 and len(q[4]) >= 4:
                inner = (q[2], struct.unpack(">H", q[4][2:4])[0])
    return fam, fr[6:12], fr[0:6], src, dst, pr, sp, dp, ity, ico, inner


def is_mcast(fam, a):
    return (a[0] >> 4 == 0xE or a == b"\xff\xff\xff\xff") if fam == 4 else a[0] == 0xFF


class SetWin:
    """Per key: a set of probed items and a set of answered items over a window opened at the first probe.
    Scored at close: raw = |probed|, unans = |probed - answered|."""

    def __init__(self, w):
        self.w, self.e = w, {}
        self.peak = collections.Counter()   # (side, "raw"/"unans") -> max
        self.arg = {}                       # (side, kind) -> descriptor of the peak window (port, if keyed by one)
        self.hist = collections.Counter()   # (side, level) -> closed windows with unans >= level

    def _close(self, k, e):
        side = k[0]
        raw, un = len(e[1]), len(e[1] - e[2])
        for kind, v in (("raw", raw), ("unans", un)):
            if v > self.peak[(side, kind)]:
                self.peak[(side, kind)] = v
                self.arg[(side, kind)] = k[2] if len(k) > 2 else None
        for lv in LEVELS:
            if un >= lv:
                self.hist[(side, lv)] += 1

    def probe(self, k, item, t):
        e = self.e.get(k)
        if e is not None and not 0 <= t - e[0] < self.w:
            self._close(k, e)
            e = None
        if e is None:
            e = self.e[k] = [t, set(), set()]
        e[1].add(item)

    def answer(self, k, item, t):
        e = self.e.get(k)
        if e is not None and 0 <= t - e[0] < self.w and item in e[1]:
            e[2].add(item)

    def finish(self):
        for k, e in self.e.items():
            self._close(k, e)
        self.e = {}


class CountWin:
    """Per key: distinct items over a window opened at the first item; keeps the max per side."""

    def __init__(self, w):
        self.w, self.e, self.peak = w, {}, collections.Counter()

    def add(self, k, item, t):
        e = self.e.get(k)
        if e is None or not 0 <= t - e[0] < self.w:
            e = self.e[k] = [t, set()]
        e[1].add(item)
        if len(e[1]) > self.peak[k[0]]:
            self.peak[k[0]] = len(e[1])


def main(dev, cut, path):
    mac = bytes.fromhex(dev.rsplit("_", 1)[1].lower())
    cut_ts = int(cut) * 86400
    F = {fam: dict(n=collections.Counter(), u10=SetWin(10), s60=SetWin(60), p60=SetWin(60),
                   unr10=CountWin(10), unr1800=CountWin(1800), q60=CountWin(60), conv={}) for fam in (4, 6)}
    with open(path, "rb") as f:
        for ts, fr, lt in u.packets(f):
            if ts >= cut_ts or lt != 1:
                continue
            p = parse(fr)
            if p is None:
                continue
            fam, smac, dmac, src, dst, pr, sp, dp, ity, ico, inner = p
            S = F[fam]
            S["n"]["frames"] += 1
            S["n"][f"proto_{pr}"] += 1
            side = "dev" if smac == mac else "peer"
            rside = "peer" if side == "dev" else "dev"   # the side of the frame's receiver (the original prober)
            mc = is_mcast(fam, dst)
            if pr == 17 and dp:
                # an answer first: this frame may answer a probe the receiver sent from dst to src:sp
                S["u10"].answer((rside, dst), (src, sp), ts)
                S["s60"].answer((rside, dst, sp), src, ts)
                # a frame answering one sent the other way within 60 s is a reply, never a probe (conntrack's view)
                back = S["conv"].get((dst, dp, src, sp))
                reply = back is not None and 0 <= ts - back <= 60
                S["conv"][(src, sp, dst, dp)] = ts
                if not mc:
                    S["n"]["udp_unicast"] += 1
                    if reply:
                        S["n"]["udp_reply"] += 1
                    else:
                        S["u10"].probe((side, src), (dst, dp), ts)
                        S["s60"].probe((side, src, dp), dst, ts)
            elif pr in (1, 58):
                if ity == ECHO_REQ[fam] and not mc:
                    S["n"]["echo_req"] += 1
                    S["p60"].probe((side, src), dst, ts)
                elif ity == ECHO_REP[fam]:
                    S["p60"].answer((rside, dst), src, ts)
                elif ity in QUERY[fam] and not mc:
                    S["n"]["icmp_query"] += 1
                    S["q60"].add((side, src), dst, ts)
                if inner is not None:
                    # the unreachable goes TO the prober (dst); inner = (probed host, probed port)
                    S["n"]["port_unreach"] += 1
                    S["unr10"].add((rside, dst), inner, ts)
                    S["unr1800"].add((rside, dst), inner, ts)
    out = {"device": dev.rsplit("_", 1)[0]}
    for fam in (4, 6):
        S = F[fam]
        for m in ("u10", "s60", "p60"):
            S[m].finish()
        o = {"frames": S["n"]["frames"], "udp_unicast": S["n"]["udp_unicast"], "udp_reply": S["n"]["udp_reply"], "echo_req": S["n"]["echo_req"],
             "icmp_query": S["n"]["icmp_query"], "port_unreach": S["n"]["port_unreach"]}
        for side in ("dev", "peer"):
            d = {}
            for m, name in (("u10", "u10"), ("s60", "s60"), ("p60", "p60")):
                d[name] = S[m].peak[(side, "raw")]
                d[name + "_unans"] = S[m].peak[(side, "unans")]
                d[name + "_hist"] = [S[m].hist[(side, lv)] for lv in LEVELS]
            d["s60_port"] = S["s60"].arg.get((side, "raw"))
            d["s60_unans_port"] = S["s60"].arg.get((side, "unans"))
            d["u10_unr"] = S["unr10"].peak[side]
            d["unr1800"] = S["unr1800"].peak[side]
            d["q60"] = S["q60"].peak[side]
            o[side] = d
        out[f"v{fam}"] = o
    print(json.dumps(out))


if __name__ == "__main__":
    main(*sys.argv[1:4])
