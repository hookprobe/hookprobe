#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 105: rule 119 (DNS tunnelling / DGA, `behavioral::dns_qname_anomaly`) on benign home IoT queries, dev half.

A line-for-line copy of the kernel's name test at main 59222c85:
  walk at most 64 labels; stop at a compression pointer; total = sum(len + 1);
  TUNNEL if total > 100 or the longest label > 50;
  DGA if the longest label is >= 12 bytes, its distinct bytes * 4 >= len * 3, and its digits * 4 >= len.
(The longest label is the FIRST label of the greatest length.) The packet path calls it for UDP frames to port 53
(`packet.rs`: observe is true for dst port 53), and `behavioral_verdict` raises one event per source per 300 s.
Per device, queries it sends (UDP to port 53, IPv4 and IPv6), before its cut day.
Usage: r119_unsw.py <device> <cut day> <pcap>  -> one JSON line (registered domains named, no addresses).
"""
import collections, json, os, sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import unsw_to_d1 as u  # noqa: E402

COOLDOWN = 300


def anomaly(dns):
    """None = not judged; else (hit, reason)."""
    if len(dns) < 12:
        return None
    off, total, longest, ldist, ldig = 12, 0, 0, 0, 0
    for _ in range(64):
        if off >= len(dns):
            return None
        ln = dns[off]
        if ln == 0 or ln & 0xC0:
            break
        lab = dns[off + 1:off + 1 + ln]
        if len(lab) < ln:
            return None
        total += ln + 1
        if ln > longest:
            longest, ldist, ldig = ln, len(set(lab)), sum(48 <= b <= 57 for b in lab)
        off += 1 + ln
    if total > 100:
        return True, "tunnel_name"
    if longest > 50:
        return True, "tunnel_label"
    if longest >= 12 and ldist * 4 >= longest * 3 and ldig * 4 >= longest:
        return True, "dga"
    return False, ""


def qname(dns):
    q = u.dns_question(bytes(dns))
    return q[3].lower() if q else ""


def main(dev, cut, path):
    mac = bytes.fromhex(dev.rsplit("_", 1)[1]); cut_ts = int(cut) * 86400
    n = collections.Counter(); doms = collections.Counter(); last = None
    days_q, days_ev = set(), collections.Counter()
    with open(path, "rb") as f:
        for ts, fr, lt in u.packets(f):
            if ts >= cut_ts:
                continue
            p = u.parse(fr, lt)
            if p is None or p[0] != mac or p[5] != 17 or p[7] != 53:
                continue
            r = anomaly(p[9])
            if r is None:
                continue
            n["queries"] += 1; days_q.add(int(ts // 86400))
            if not r[0]:
                continue
            n["hits"] += 1; n[r[1]] += 1; doms[u.registered_domain(qname(p[9]))] += 1
            if last is None or not 0 <= ts - last < COOLDOWN:      # refire_ok: one event per source per 300 s
                last = ts; n["events"] += 1; days_ev[int(ts // 86400)] += 1
    print(json.dumps({"device": dev.rsplit("_", 1)[0], **n, "days": len(days_q), "event_days": len(days_ev),
                      "max_events_day": max(days_ev.values(), default=0), "hit_domains": dict(doms.most_common(5))}))


if __name__ == "__main__":
    main(*sys.argv[1:4])
