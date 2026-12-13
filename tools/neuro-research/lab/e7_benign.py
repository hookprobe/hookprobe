#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Audit E7: benign peaks of candidate DNS volume meters (tunnelling by volume, DNS over TCP), dev data only (doc 105).

Rule 119 judges each name alone (length, label length, a random-looking label). Tunnels can stay under those limits
and show up only as VOLUME under one registered domain. Per device (the client), on its dev half, queries it SENDS
(UDP or TCP to port 53, IPv4 or IPv6):
  sub600 / sub3600      most distinct query names under one registered domain in 10 min / 1 h
  qbytes600             most query-name bytes under one registered domain in 10 min
  q60 / q60_dom         most queries in 60 s, any domain / one registered domain
  txt_null600           most TXT (16) / NULL (10) / ANY (255) queries in 10 min
  tcp53_conns3600       most TCP connections to port 53 (SYN) in 1 h; tcp53_queries = queries seen over TCP
  v6_share              share of queries sent over IPv6 (Shield's DNS checks are IPv4 only)
  longest_name / longest_label  the per-name figures rule 119 already uses, for context
Windows are exact sliding maxima over each key's own sorted times, so file time order does not matter (doc 101 s8).
Usage: e7_benign.py <device> <cut day> <pcap>  -> one JSON line (registered domains named, no addresses).
"""
import collections, json, os, struct, sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import unsw_to_d1 as u  # noqa: E402


def question(p):
    """(qname, qtype, longest label) of a query, or None. Uncompressed question names only."""
    if len(p) < 12:
        return None
    flags, qd = struct.unpack("!HH", p[2:6])
    if flags & 0x8000 or qd < 1:
        return None
    i, labels = 12, []
    while i < len(p):
        ln = p[i]
        if ln == 0:
            break
        if ln & 0xC0 or i + 1 + ln > len(p):
            return None
        labels.append(p[i + 1:i + 1 + ln].decode("ascii", "replace").lower())
        i += 1 + ln
    if not labels or i + 3 > len(p):
        return None
    qtype = struct.unpack("!H", p[i + 1:i + 3])[0]
    return ".".join(labels), qtype, max(len(x) for x in labels)


def peak(ts, w):
    ts = sorted(ts); j = best = 0
    for i in range(len(ts)):
        while ts[i] - ts[j] >= w:
            j += 1
        best = max(best, i - j + 1)
    return best


def peak_distinct(ev, w):
    """ev: (ts, item). Most distinct items in any window of w seconds."""
    ev = sorted(ev); j = best = 0; c = collections.Counter()
    for i in range(len(ev)):
        c[ev[i][1]] += 1
        while ev[i][0] - ev[j][0] >= w:
            c[ev[j][1]] -= 1
            if not c[ev[j][1]]:
                del c[ev[j][1]]
            j += 1
        best = max(best, len(c))
    return best


def peak_sum(ev, w):
    ev = sorted(ev); j = best = s = 0
    for i in range(len(ev)):
        s += ev[i][1]
        while ev[i][0] - ev[j][0] >= w:
            s -= ev[j][1]; j += 1
        best = max(best, s)
    return best


def main(dev, cut, path):
    mac = bytes.fromhex(dev.rsplit("_", 1)[1]); cut_ts = int(cut) * 86400
    by_dom = collections.defaultdict(list)   # dom -> [(ts, qname)]
    allq, odd, syn53 = [], [], []
    n = collections.Counter(); longest = [0, 0]
    with open(path, "rb") as f:
        for ts, fr, lt in u.packets(f):
            if ts >= cut_ts:
                continue
            p = u.parse(fr, lt)
            if p is None:
                continue
            smac, _, ver, _, _, proto, sp, dp, flags, pl, _ = p
            if smac != mac or dp != 53 or proto not in (6, 17):
                continue
            if proto == 6:
                if flags & 0x02 and not flags & 0x10:
                    syn53.append(ts)
                if len(pl) < 14:
                    continue
                pl = pl[2:]
            q = question(pl)
            if q is None:
                continue
            name, qtype, ll = q
            n["queries"] += 1; n["v6"] += ver == 6; n["tcp"] += proto == 6
            dom = u.registered_domain(name)
            by_dom[dom].append((ts, name)); allq.append(ts)
            if qtype in (10, 16, 255):
                odd.append(ts); n["txt_null_any"] += 1
            longest[0] = max(longest[0], len(name)); longest[1] = max(longest[1], ll)
    sub600 = max(((peak_distinct(v, 600), d) for d, v in by_dom.items()), default=(0, ""))
    sub3600 = max(((peak_distinct(v, 3600), d) for d, v in by_dom.items()), default=(0, ""))
    qb600 = max(((peak_sum([(t, len(nm)) for t, nm in v], 600), d) for d, v in by_dom.items()), default=(0, ""))
    q60d = max(((peak([t for t, _ in v], 60), d) for d, v in by_dom.items()), default=(0, ""))
    print(json.dumps({
        "device": dev.rsplit("_", 1)[0], **n, "domains": len(by_dom),
        "names": len({nm for v in by_dom.values() for _, nm in v}),
        "sub600": sub600[0], "sub600_dom": sub600[1], "sub3600": sub3600[0], "sub3600_dom": sub3600[1],
        "qbytes600": qb600[0], "qbytes600_dom": qb600[1],
        "q60": peak(allq, 60), "q60_dom": q60d[0], "q60_dom_name": q60d[1],
        "txt_null600": peak(odd, 600), "tcp53_syn": len(syn53), "tcp53_conns3600": peak(syn53, 3600),
        "v6_share": round(n["v6"] / n["queries"], 4) if n["queries"] else 0.0,
        "longest_name": longest[0], "longest_label": longest[1]}))


if __name__ == "__main__":
    main(*sys.argv[1:4])
