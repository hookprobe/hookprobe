#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 105 addendum: rule 119's Shield entry point (`dga::score` >= 600 -> `shield_dga_verdict`) on benign home IoT.

The score comes from the kernel's own `dga.rs`, compiled unchanged for the host (everything above `selftest`, plus a
stdin main): `<dga_host>` reads one name per line and prints "<score>\t<name>".
Per device, on its dev half: the queries it sends (UDP to port 53). The Shield reads only IPv4 DNS (shield.rs takes the
client from the IPv4 header), so IPv4 and IPv6 are counted apart. Events: one per client per 300 s (`refire_ok`,
shared with the packet-path rule 119 because both use RULE_DNS and the same source key). Assumes every name is
Allowed (no blocklist) and the device uses the AP as its resolver.
Usage: shield_dga_unsw.py <dga_host> <cut tsv> <pcap dir> -> JSON lines (devices + registered domains, no addresses).
"""
import collections, json, os, subprocess, sys
from multiprocessing import Pool

sys.path[:0] = [os.path.dirname(os.path.dirname(os.path.abspath(__file__))), os.path.dirname(os.path.abspath(__file__))]
import unsw_to_d1 as u  # noqa: E402
import r119_unsw as R  # noqa: E402

COOLDOWN, THRESH = 300, 600


def queries(dev, cut, path):
    mac = bytes.fromhex(dev.rsplit("_", 1)[1]); cut_ts = int(cut) * 86400; out = []
    with open(path, "rb") as f:
        for ts, fr, lt in u.packets(f):
            if ts >= cut_ts:
                continue
            p = u.parse(fr, lt)
            if p is None or p[0] != mac or p[5] != 17 or p[7] != 53:
                continue
            q = u.dns_question(bytes(p[9]))
            if q and not q[2]:
                out.append((ts, q[3].lower(), p[2] == 4, R.anomaly(p[9])))
    return dev.rsplit("_", 1)[0], out


def events(ts_list):
    last, n, days = None, 0, collections.Counter()
    for t in sorted(ts_list):
        if last is None or not 0 <= t - last < COOLDOWN:
            last = t; n += 1; days[int(t // 86400)] += 1
    return n, days


def main(host, cut_tsv, pdir):
    jobs = []
    for line in list(open(cut_tsv))[1:]:
        d, c = line.split("\t")[:2]
        p = os.path.join(pdir, d + ".pcap")
        jobs.append((d, c, p if os.path.exists(p) else p + "ng"))
    with Pool(8) as pool:
        res = pool.starmap(queries, jobs)
    names = sorted({n for _, qs in res for _, n, _, _ in qs})
    out = subprocess.run([host], input="\n".join(names) + "\n", capture_output=True, text=True, check=True).stdout
    score = {}
    for l in out.splitlines():
        s, n = l.split("\t", 1); score[n] = int(s)
    for dev, qs in res:
        v4 = [q for q in qs if q[2]]
        hit = [q for q in v4 if score[q[1]] >= THRESH]
        sh_n, sh_days = events([q[0] for q in hit])
        pk = [q[0] for q in v4 if q[3] and q[3][0]]                 # packet-path 119 hits on IPv4 (shared cooldown)
        both_n, _ = events([q[0] for q in hit] + pk)
        doms = collections.Counter(u.registered_domain(q[1]) for q in hit)
        print(json.dumps({"device": dev, "queries": len(qs), "v4": len(v4), "names": len({q[1] for q in qs}),
                          "shield_hits": len(hit), "hit_names": len({q[1] for q in hit}),
                          "shield_events": sh_n, "event_days": len(sh_days), "days": len({int(q[0] // 86400) for q in qs}),
                          "events_with_packet_path": both_n, "hit_domains": dict(doms.most_common(5)),
                          "max_score": max((score[q[1]] for q in qs), default=0)}))
    hist = collections.Counter(min(score[n] // 100 * 100, 1000) for n in names)
    print(json.dumps({"distinct_names": len(names), "score_hist": dict(sorted(hist.items())),
                      "names_ge_600": sum(1 for n in names if score[n] >= THRESH)}))


if __name__ == "__main__":
    main(*sys.argv[1:4])
