#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Audit E1: benign peaks of candidate DHCP meters (pool exhaustion, rogue DHCP / DHCPv6 server), dev data only.

The UNSW lab is one LAN, but each capture holds only frames to or from its own device. So this script:
1. reads every device file, keeping only that device's dev half (frames before its cut day);
2. keeps DHCPv4 (UDP 67/68) and DHCPv6 (UDP 546/547) frames;
3. merges them by time and drops exact duplicates (a frame between two devices is in both files);
4. meters the whole LAN.
It reads every frame and sorts in memory, so the files' time order does not matter (doc 101 section 8).

Meters (exact sliding-window maxima, an upper bound on any windowed counter):
  disc_macs60 / disc_macs600   distinct Ethernet sources sending DISCOVER in 60 s / 600 s (starvation, random MACs)
  client_msgs60                most DHCPv4 client messages (DISCOVER/REQUEST/DECLINE/RELEASE/INFORM) from one source in 60 s
  unacked600                   distinct clients with a DISCOVER and no ACK to that client within 60 s, per 600 s
  chaddr_mismatch              client messages whose chaddr is not the frame's source (the kernel already drops these: A1)
  servers_v4 / servers_v6      distinct sources of server messages (BOOTREPLY from port 67 / ADVERTISE+REPLY from 547)
  rogue_v4 / rogue_v6          server messages from anyone but the busiest server source (per family)
  v6_client_msgs60             most DHCPv6 client messages from one source in 60 s
Usage: e1_benign.py <cut tsv> <pcap dir> [<pcap dir sorted copies are fine>]  -> one JSON line, aggregates only.
"""
import collections, json, os, struct, sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import unsw_to_d1 as u  # noqa: E402

V4_CLIENT = {1: "DISCOVER", 3: "REQUEST", 4: "DECLINE", 7: "RELEASE", 8: "INFORM"}
V4_SERVER = {2: "OFFER", 5: "ACK", 6: "NAK"}
V6_CLIENT = {1, 3, 4, 5, 6, 8, 9, 11}       # SOLICIT REQUEST CONFIRM RENEW REBIND RELEASE DECLINE INFORMATION-REQUEST
V6_SERVER = {2, 7}                          # ADVERTISE REPLY


def dhcp4(pl):
    """(op, msgtype, chaddr) or None."""
    if len(pl) < 240 or pl[236:240] != b"\x63\x82\x53\x63":
        return None
    op, hlen = pl[0], pl[2]
    chaddr = bytes(pl[28:28 + min(hlen, 16)])
    i, mt = 240, 0
    while i < len(pl):
        t = pl[i]
        if t == 255:
            break
        if t == 0:
            i += 1; continue
        if i + 1 >= len(pl):
            break
        ln = pl[i + 1]
        if t == 53 and ln >= 1 and i + 2 < len(pl):
            mt = pl[i + 2]
        i += 2 + ln
    return op, mt, chaddr


def one(path, cut_day):
    out = []
    with open(path, "rb") as f:
        for ts, fr, lt in u.packets(f):
            if ts // 86400 >= cut_day:
                continue
            q = u.parse(fr, lt)
            if q is None or q[5] != 17:
                continue
            smac, dmac, ver, src, dst, _, sp, dp, _, pl, _ = q
            if ver == 4 and {sp, dp} <= {67, 68} and (sp in (67, 68)):
                d = dhcp4(pl)
                if d:
                    out.append((ts, bytes(fr), 4, bytes(smac), bytes(dmac), sp, d[0], d[1], d[2]))
            elif ver == 6 and {sp, dp} & {546, 547} and pl:
                out.append((ts, bytes(fr), 6, bytes(smac), bytes(dmac), sp, 0, pl[0], b""))
    return out


def slide_distinct(events, w):
    """events: sorted (ts, key). Max distinct keys in any window [t, t+w)."""
    best, j, c = 0, 0, collections.Counter()
    for i in range(len(events)):
        c[events[i][1]] += 1
        while events[i][0] - events[j][0] >= w:
            c[events[j][1]] -= 1
            if c[events[j][1]] == 0:
                del c[events[j][1]]
            j += 1
        best = max(best, len(c))
    return best


def slide_per_key(events, w):
    """Max events of one key in any window of w seconds."""
    best = 0
    by = collections.defaultdict(list)
    for t, k in events:
        by[k].append(t)
    for ts in by.values():
        j = 0
        for i in range(len(ts)):
            while ts[i] - ts[j] >= w:
                j += 1
            best = max(best, i - j + 1)
    return best


def main(cut_tsv, pdir):
    jobs = []
    with open(cut_tsv) as f:
        f.readline()
        for line in f:
            d, c = line.split("\t")[:2]
            p = os.path.join(pdir, d + ".pcap")
            if not os.path.exists(p):
                p += "ng"
            jobs.append((p, int(c)))
    from multiprocessing import Pool
    with Pool(8) as pool:
        parts = pool.starmap(one, jobs)
    seen, recs = set(), []
    for r in (x for part in parts for x in part):
        k = (round(r[0], 6), r[1])
        if k not in seen:
            seen.add(k); recs.append(r)
    recs.sort(key=lambda r: r[0])
    n = collections.Counter()
    v4c = [(r[0], r[3]) for r in recs if r[2] == 4 and r[6] == 1 and r[7] in V4_CLIENT]
    disc = [(r[0], r[3]) for r in recs if r[2] == 4 and r[6] == 1 and r[7] == 1]
    srv4 = collections.Counter(r[3] for r in recs if r[2] == 4 and r[6] == 2 and r[5] == 67)
    v6c = [(r[0], r[3]) for r in recs if r[2] == 6 and r[7] in V6_CLIENT]
    srv6 = collections.Counter(r[3] for r in recs if r[2] == 6 and r[7] in V6_SERVER and r[5] == 547)
    for r in recs:
        if r[2] == 4:
            names = V4_CLIENT if r[6] == 1 else V4_SERVER if r[6] == 2 else {}
            n["v4_op%d_%s" % (r[6], names.get(r[7], "type%d" % r[7]))] += 1
        else:
            n["v6_type%d" % r[7]] += 1
    mism = sum(1 for r in recs if r[2] == 4 and r[6] == 1 and r[7] in V4_CLIENT and r[8][:6] != r[3])
    # unacked: a DISCOVER from a client with no ACK sent to that chaddr within 60 s
    acks = collections.defaultdict(list)
    for r in recs:
        if r[2] == 4 and r[6] == 2 and r[7] == 5:
            acks[r[8][:6]].append(r[0])
    unacked = []
    for t, mac in disc:
        if not any(0 <= a - t <= 60 for a in acks.get(mac, ())):
            unacked.append((t, mac))
    top4 = srv4.most_common(1)[0][1] if srv4 else 0
    top6 = srv6.most_common(1)[0][1] if srv6 else 0
    res = {
        "files": len(jobs), "dhcp_frames": len(recs), "msgs": dict(sorted(n.items())),
        "clients_v4": len({m for _, m in v4c}), "clients_v6": len({m for _, m in v6c}),
        "disc_macs60": slide_distinct(disc, 60), "disc_macs600": slide_distinct(disc, 600),
        "client_msgs60": slide_per_key(v4c, 60), "client_msgs600": slide_per_key(v4c, 600),
        "unacked_discovers": len(unacked), "unacked600": slide_distinct(unacked, 600),
        "chaddr_mismatch": mism,
        "servers_v4": len(srv4), "rogue_v4": sum(srv4.values()) - top4,
        "servers_v6": len(srv6), "rogue_v6": sum(srv6.values()) - top6,
        "v6_client_msgs60": slide_per_key(v6c, 60),
        "days": len({int(r[0] // 86400) for r in recs}),
    }
    print(json.dumps(res))


if __name__ == "__main__":
    main(*sys.argv[1:3])
