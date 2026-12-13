#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Audit E3: benign peaks of candidate ICMP Redirect and neighbour-spoof meters, dev data only (doc 104).

Same LAN view as doc 103 (e1_benign.py):
1. each device file gives its dev half (frames before its cut day);
2. only ARP, ICMPv4 Redirect (type 5) and ICMPv6 NS/NA/Redirect (135/136/137) frames are kept;
3. the frames are merged by time and exact duplicates dropped;
4. everything is sorted in memory, so the files' time order does not matter (doc 101 section 8).

Meters:
  redirect_v4 / redirect_v6           ICMP Redirects seen, and from how many distinct sources
  na_override / na_unsolicited_o      NAs with the Override flag; unsolicited (S=0) ones with O=1
  nd_rebind / nd_rebind_o             a target address claimed by a different MAC than the last one seen for it
                                      (from NA target link-layer option, else Ethernet source; NS source link-layer
                                      option counts as a claim for the NS source address). _o = the claim was an NA with O=1
  nd_flip_addrs                       addresses claimed by 2+ MACs at any time; nd_rebind600 = most rebinds in 10 min
  arp_rebind / arp_flip_addrs         the same for IPv4 ARP (sender IP -> sender MAC; 0.0.0.0 probes skipped)
  arp_rebind600, unsol_o60            most ARP rebinds in 10 min; most unsolicited O=1 NAs from one source in 60 s
Usage: e3_benign.py <cut tsv> <pcap dir>  -> one JSON line, aggregates only (no addresses).
"""
import collections, json, os, struct, sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import unsw_to_d1 as u  # noqa: E402


def l3(fr):
    """(ethertype, l3 bytes) after Ethernet and up to two VLAN tags."""
    if len(fr) < 14:
        return None, b""
    et, o = struct.unpack("!H", fr[12:14])[0], 14
    for _ in range(2):
        if et in (0x8100, 0x88A8) and len(fr) >= o + 4:
            et, o = struct.unpack("!H", fr[o + 2:o + 4])[0], o + 4
    return et, fr[o:]


def opt_lla(opts, want):
    """The link-layer address option of type `want` (1 = source, 2 = target), or None."""
    i = 0
    while i + 2 <= len(opts):
        t, ln = opts[i], opts[i + 1] * 8
        if ln == 0:
            break
        if t == want and ln >= 8:
            return bytes(opts[i + 2:i + 8])
        i += ln
    return None


def one(path, cut_day):
    out = []
    with open(path, "rb") as f:
        for ts, fr, lt in u.packets(f):
            if ts // 86400 >= cut_day or lt != 1:
                continue
            et, p = l3(fr)
            smac = bytes(fr[6:12])
            if et == 0x0806 and len(p) >= 28 and p[2:4] == b"\x08\x00":
                op = struct.unpack("!H", p[6:8])[0]
                out.append((ts, bytes(fr), "arp", smac, op, bytes(p[8:14]), bytes(p[14:18]), 0))
            elif et == 0x0800 and len(p) >= 20 and p[9] == 1:
                ihl = (p[0] & 15) * 4
                if len(p) > ihl and p[ihl] == 5:
                    out.append((ts, bytes(fr), "redir4", smac, 0, b"", bytes(p[12:16]), 0))
            elif et == 0x86DD and len(p) >= 44 and p[6] == 58:
                icmp = p[40:]
                t = icmp[0]
                if t == 137:
                    out.append((ts, bytes(fr), "redir6", smac, 0, b"", bytes(p[8:24]), 0))
                elif t == 136 and len(icmp) >= 24:
                    flags = icmp[4]
                    lla = opt_lla(icmp[24:], 2) or smac
                    out.append((ts, bytes(fr), "na", smac, flags, lla, bytes(icmp[8:24]), 0))
                elif t == 135 and len(icmp) >= 24:
                    src = bytes(p[8:24])
                    lla = opt_lla(icmp[24:], 1)
                    if lla and src != b"\0" * 16:
                        out.append((ts, bytes(fr), "ns", smac, 0, lla, src, 0))
    return out


def slide_count(ts, w):
    ts = sorted(ts); j = best = 0
    for i in range(len(ts)):
        while ts[i] - ts[j] >= w:
            j += 1
        best = max(best, i - j + 1)
    return best


def slide_per_key(ev, w):
    by = collections.defaultdict(list)
    for t, k in ev:
        by[k].append(t)
    return max((slide_count(v, w) for v in by.values()), default=0)


def run(jobs):
    from multiprocessing import Pool
    with Pool(8) as pool:
        parts = pool.starmap(one, jobs)
    seen, recs = set(), []
    for r in (x for part in parts for x in part):
        k = (round(r[0], 6), r[1])
        if k not in seen:
            seen.add(k); recs.append(r)
    recs.sort(key=lambda r: r[0])
    n = collections.Counter(r[2] for r in recs)
    last6, macs6, rebind6, rebind6o = {}, collections.defaultdict(set), [], 0
    last4, macs4, rebind4 = {}, collections.defaultdict(set), []
    unsol_o, na_o = [], 0
    for r in recs:
        ts, kind = r[0], r[2]
        if kind in ("na", "ns"):
            addr, mac = r[6], r[5]
            o = kind == "na" and bool(r[4] & 0x20)
            if kind == "na":
                na_o += o
                if o and not r[4] & 0x40:
                    unsol_o.append((ts, r[3]))
            if addr in last6 and last6[addr] != mac:
                rebind6.append(ts); rebind6o += o
            last6[addr] = mac; macs6[addr].add(mac)
        elif kind == "arp":
            ip, mac = r[6], r[5]
            if ip == b"\0\0\0\0":
                continue
            if ip in last4 and last4[ip] != mac:
                rebind4.append(ts)
            last4[ip] = mac; macs4[ip].add(mac)
    res = {
        "files": len(jobs), "frames": len(recs), "kinds": dict(sorted(n.items())),
        "redirect_v4": n["redir4"], "redirect_v4_sources": len({r[3] for r in recs if r[2] == "redir4"}),
        "redirect_v6": n["redir6"], "redirect_v6_sources": len({r[3] for r in recs if r[2] == "redir6"}),
        "na_override": na_o, "na_unsolicited_o": len(unsol_o), "unsol_o60": slide_per_key(unsol_o, 60),
        "nd_addrs": len(last6), "nd_rebind": len(rebind6), "nd_rebind_o": rebind6o,
        "nd_flip_addrs": sum(1 for v in macs6.values() if len(v) > 1), "nd_rebind600": slide_count(rebind6, 600),
        "arp_addrs": len(last4), "arp_rebind": len(rebind4),
        "arp_flip_addrs": sum(1 for v in macs4.values() if len(v) > 1), "arp_rebind600": slide_count(rebind4, 600),
        "days": len({int(r[0] // 86400) for r in recs}),
    }
    return res, recs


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
    print(json.dumps(run(jobs)[0]))


if __name__ == "__main__":
    main(*sys.argv[1:3])
