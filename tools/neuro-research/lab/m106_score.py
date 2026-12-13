#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 106 scorer: the proposed DNS detectors (doc 105 R-119a, E7-vol, E7-rr, E7-tcp) and the CURRENT rule 119 on one capture.

Frozen with doc 106, before any attack capture exists. Per source (the client: Ethernet source MAC, or, with --by-ip, the
IPv4/IPv6 source address), over queries it SENDS (UDP or TCP to port 53):
  old119      the current rule 119: a name flagged by the packet path (`dns_qname_anomaly`, r119_unsw.anomaly) or, for
              IPv4 UDP, by the Shield (`dga::score` >= 600, the kernel's dga.rs compiled unchanged: <dga_host>); one event
              per source per 300 s (shared RULE_DNS cooldown)
  r119a       R-119a: >= 4 DISTINCT flagged names (either path) from one source within 600 s; one event per source per 300 s
  e7vol       >= 64 distinct names under one registered domain from one source within 600 s; one event per (source, domain)
              per 300 s
  e7rr        >= 32 TXT (16) / NULL (10) / ANY (255) queries from one source within 600 s; one event per source per 300 s
  e7tcp       >= 10 TCP connections (SYN) to port 53 from one source within 3600 s; one event per source per 300 s
              (TCP queries are also fed to the name detectors, after the 2-byte length prefix)
Usage: m106_score.py <dga_host> <pcap> [--by-ip] [--src <key>]... [--hours] -> one JSON line:
  per detector: events, first event time (seconds after the source's first query), and with --hours the set of
  (source, hour) keys that have an event.
"""
import argparse, bisect, collections, json, os, struct, subprocess, sys

sys.path[:0] = [os.path.dirname(os.path.dirname(os.path.abspath(__file__))), os.path.dirname(os.path.abspath(__file__))]
import unsw_to_d1 as u  # noqa: E402
import r119_unsw as R  # noqa: E402
import e7_benign as E  # noqa: E402

COOL = 300


class Gate:
    """One event per key per COOL seconds."""

    def __init__(self):
        self.last, self.times = {}, collections.defaultdict(list)

    def fire(self, key, src, ts):
        if key not in self.last or not 0 <= ts - self.last[key] < COOL:
            self.last[key] = ts; self.times[src].append(ts)


class Window:
    """Sliding count (or distinct count) over the last w seconds, per key."""

    def __init__(self, w, distinct=False):
        self.w, self.distinct, self.q = w, distinct, collections.defaultdict(collections.deque)
        self.c = collections.defaultdict(collections.Counter)

    def add(self, key, ts, item=None):
        q, c = self.q[key], self.c[key]
        q.append((ts, item)); c[item] += 1
        while ts - q[0][0] >= self.w:
            _, it = q.popleft(); c[it] -= 1
            if not c[it]:
                del c[it]
        return len(c) if self.distinct else len(q)


def records(path, by_ip):
    """(ts, src, proto, ver, payload-or-None, syn) for frames to port 53, in capture order, then sorted by time."""
    out = []
    with open(path, "rb") as f:
        for ts, fr, lt in u.packets(f):
            p = u.parse(fr, lt)
            if p is None:
                continue
            smac, _, ver, sip, _, proto, sp, dp, flags, pl, _ = p
            if dp != 53 or proto not in (6, 17):
                continue
            src = sip if by_ip else smac
            syn = proto == 6 and bool(flags & 0x02) and not flags & 0x10
            out.append((ts, src, proto, ver, bytes(pl), syn))
    out.sort(key=lambda r: r[0])
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dga_host"); ap.add_argument("pcap")
    ap.add_argument("--by-ip", action="store_true"); ap.add_argument("--src", action="append", default=[])
    ap.add_argument("--hours", action="store_true")
    a = ap.parse_args()
    recs = records(a.pcap, a.by_ip)
    qs = []                                     # (ts, src, name, qtype, packet_flag, ver, proto)
    syns = []
    for ts, src, proto, ver, pl, syn in recs:
        if proto == 6:
            if syn:
                syns.append((ts, src))
            if len(pl) < 14:
                continue
            pl = pl[2:]
        q = E.question(pl)
        if q is None:
            continue
        name, qtype, _ = q
        an = R.anomaly(pl)   # the kernel calls it on UDP only (pk below)
        pk = bool(an and an[0]) and proto == 17
        qs.append((ts, src, name, qtype, pk, ver, proto))
    names = sorted({q[2] for q in qs})
    score = {}
    if names:
        out = subprocess.run([a.dga_host], input="\n".join(names) + "\n", capture_output=True, text=True, check=True).stdout
        for l in out.splitlines():
            s, n = l.split("\t", 1); score[n] = int(s)
    keep = set(a.src)
    sk = lambda s: s.hex() if isinstance(s, (bytes, bytearray)) and len(s) == 6 else (
        ".".join(map(str, s)) if isinstance(s, (bytes, bytearray)) and len(s) == 4 else (s.hex() if isinstance(s, (bytes, bytearray)) else str(s)))
    g = {k: Gate() for k in ("old119", "r119a", "e7vol", "e7rr", "e7tcp")}
    wf, wv, wr, wt = Window(600, True), Window(600, True), Window(600), Window(3600)
    first = {}
    n = collections.Counter()
    for ts, src, name, qtype, pk, ver, proto in qs:
        s = sk(src)
        if keep and s not in keep:
            continue
        first.setdefault(s, ts); n["queries"] += 1
        shield = ver == 4 and proto == 17 and score.get(name, 0) >= 600
        flagged = pk or shield
        if flagged:
            n["flagged"] += 1
            g["old119"].fire(s, s, ts)
            if wf.add(s, ts, name) >= 4:
                g["r119a"].fire(s, s, ts)
        dom = u.registered_domain(name)
        if wv.add((s, dom), ts, name) >= 64:
            g["e7vol"].fire((s, dom), s, ts)
        if qtype in (10, 16, 255):
            n["txt_null_any"] += 1
            if wr.add(s, ts) >= 32:
                g["e7rr"].fire(s, s, ts)
    for ts, src in syns:
        s = sk(src)
        if keep and s not in keep:
            continue
        first.setdefault(s, ts); n["tcp53_syn"] += 1
        if wt.add(s, ts) >= 10:
            g["e7tcp"].fire(s, s, ts)
    res = {"pcap": os.path.basename(a.pcap), "sources": len(first), **n}
    for k, gate in g.items():
        ev = sum(len(v) for v in gate.times.values())
        lat = [min(v) - first[s] for s, v in gate.times.items() if v]
        res[k] = {"events": ev, "sources_fired": len(gate.times), "first_after_s": round(min(lat), 1) if lat else None}
        if a.hours:
            res[k]["hours"] = sorted({"%s@%d" % (s, int(t // 3600)) for s, v in gate.times.items() for t in v})
    print(json.dumps(res))


if __name__ == "__main__":
    main()
