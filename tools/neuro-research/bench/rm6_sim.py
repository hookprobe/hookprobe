#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 65: offline pre-check of R-M6 (rule 132 also meters LAN -> LAN unicast UDP), as HomePods accepted it on
2026-12-01 (docs/design/heqk-conductor-kernel-requests-response.md, #1851): "Before it ships: detbench benign replay
plus a check of in-home casting, media and backup patterns".

The meter mirrors `ratelimit::udp_flood_step` + `rules::udp_flood_verdict` line for line (ALERT tier only):
  per LAN source, per second: sent > UDP_FLOOD_PPS (2,000) and recv * 20 < sent is a flood second; 3 consecutive
  flood seconds alert; while it holds, re-alert every 300 s. A UDP frame TO a metered source in the same second
  credits it as a reply. Multicast / reserved / limited broadcast (dst >= 224.0.0.0) is excluded.
Modes:
  current  LAN -> non-LAN is metered; non-LAN -> LAN credits (shipping rule 132)
  rm6      + LAN -> LAN unicast: meters the sender AND credits the receiver (R-M6 as accepted)
  rm6_l2   rm6, but a LAN -> LAN frame whose Ethernet destination is a group address (subnet-directed broadcast
           such as x.x.x.255, which `dst >> 28 >= 0xE` does not catch) is skipped
Not modelled: the 64-slot table's collisions and the router's own address (is_local_ip): an ideal meter alerts at
least as often as the kernel's, so a benign count here is an upper bound.
Usage:
  rm6_sim.py kitsune <name> <pcap(.gz)> <labels.csv(.gz)>   per-frame labels: alerts split benign-only vs attack sources
  rm6_sim.py benign  <name> <pcap> [...]                     every alert is a false alert (each file metered alone)
-> one JSON line per input, aggregates only (no addresses).
"""
import collections, csv, gzip, io, json, os, sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import unsw_to_d1 as u  # noqa: E402  (pcap/pcapng stream reader + Ethernet/IP parser)

PPS, SECS, RATIO, REALERT = 2_000, 3, 20, 300
MODES = ("current", "rm6", "rm6_l2")


def lan(ip):
    return ip[0] == 10 or (ip[0] == 172 and 16 <= ip[1] < 32) or (ip[0] == 192 and ip[1] == 168) or (ip[0] == 100 and 64 <= ip[1] < 128)


class Meter:
    """One rule-132 meter (ideal table)."""

    def __init__(self):
        self.s = {}          # src -> [sec, sent, recv, streak, last_flood, last_alert, ports Counter, bcast]
        self.alerts = []     # (src, now, kind, top_dport, bcast_share, lan2lan_share)
        self.peak = 0        # max frames in one closed no-reply second, any source
        self.peak_any = 0    # max frames in one closed second, any source

    def sent(self, src, now, dport, bcast, l2l):
        e = self.s.get(src)
        if e is None:
            e = self.s[src] = [now, 0, 0, 0, -9, -10**9, collections.Counter(), [0, 0]]
        if now != e[0]:
            consecutive = e[4] + 1 == e[0]
            no_reply = e[2] * RATIO < e[1]
            self.peak_any = max(self.peak_any, e[1])
            if no_reply:
                self.peak = max(self.peak, e[1])
            if e[1] > PPS and no_reply:
                e[3] = e[3] + 1 if e[3] > 0 and consecutive else 1
                e[4] = e[0]
            else:
                e[3] = 0
            if e[3] == SECS:
                top = e[6].most_common(1)[0][0] if e[6] else 0
                self.alerts.append((src, now, "trip", top, e[7][0] / max(1, e[1]), e[7][1] / max(1, e[1])))
                e[5] = now
            e[0] = now; e[1] = 0; e[2] = 0; e[6] = collections.Counter(); e[7] = [0, 0]
        e[1] += 1; e[6][dport] += 1; e[7][0] += bcast; e[7][1] += l2l
        if e[3] >= SECS and now >= e[5] + REALERT and e[5] != now:
            self.alerts.append((src, now, "realert", e[6].most_common(1)[0][0], 0.0, 0.0))
            e[5] = now

    def reply(self, dst, now):
        e = self.s.get(dst)
        if e is not None and e[0] == now:
            e[2] += 1


def feed(meters, fr, lt, ts):
    q = u.parse(fr, lt)
    if q is None or q[2] != 4 or q[5] != 17:
        return None
    dmac, src, dst, dp = q[1], q[3], q[4], q[7]
    if dst[0] >= 224:                               # multicast, reserved, limited broadcast
        return src
    now = int(ts)
    sl, dl = lan(src), lan(dst)
    grp = dmac[0] & 1                                # Ethernet group address (broadcast / multicast)
    for m, me in meters.items():
        if sl and not dl:
            me.sent(src, now, dp, grp, 0)
        elif dl and not sl:
            me.reply(dst, now)
        elif sl and dl and m != "current":
            if m == "rm6_l2" and grp:
                continue
            me.sent(src, now, dp, grp, 1)
            me.reply(dst, now)
    return src


def opener(p):
    return gzip.open(p, "rb") if p.endswith(".gz") else open(p, "rb")


def summarise(me, attack_srcs=None):
    trips = [a for a in me.alerts if a[2] == "trip"]
    out = {"alerts": len(me.alerts), "trips": len(trips), "alerting_sources": len({a[0] for a in me.alerts}),
           "peak_noreply_fps": me.peak, "peak_fps": me.peak_any,
           "trip_top_dports": dict(collections.Counter(a[3] for a in trips).most_common(6)),
           "trips_mostly_l2_group": sum(1 for a in trips if a[4] >= 0.5),
           "trips_mostly_lan2lan": sum(1 for a in trips if a[5] >= 0.5)}
    if attack_srcs is not None:
        ben = [a for a in me.alerts if a[0] not in attack_srcs]
        out["alerts_benign_only_sources"] = len(ben)
        out["trips_benign_only_sources"] = sum(1 for a in ben if a[2] == "trip")
        out["alerts_attack_sources"] = len(me.alerts) - len(ben)
    return out


def run_kitsune(name, pcap, lab):
    meters = {m: Meter() for m in MODES}
    attack_srcs, n = set(), collections.Counter()
    with opener(pcap) as f, (gzip.open(lab, "rt", newline="") if lab.endswith(".gz") else open(lab, newline="")) as lf:
        rd = csv.reader(lf)
        first = True
        for ts, fr, lt in u.packets(f):
            row = next(rd, None)
            if first and row is not None:
                try:
                    float(row[-1])
                except ValueError:
                    row = next(rd, None)        # header row
                first = False
            y = 1 if row and float(row[-1]) != 0 else 0
            n["frames"] += 1; n["attack_frames"] += y
            src = feed(meters, fr, lt, ts)
            if src is not None:
                n["udp_v4"] += 1
                if y:
                    attack_srcs.add(src)
        n["label_rows_left"] = sum(1 for _ in rd)    # 0 = labels and frames line up one to one
    print(json.dumps({"set": "kitsune", "name": name, **n, "attack_sources": len(attack_srcs),
                      **{m: summarise(me, attack_srcs) for m, me in meters.items()}}), flush=True)


def run_benign(name, paths):
    tot = {m: collections.Counter() for m in MODES}
    n = collections.Counter(); peaks = {m: [0, 0] for m in MODES}; ports = {m: collections.Counter() for m in MODES}
    for p in paths:
        meters = {m: Meter() for m in MODES}
        with opener(p) as f:
            for ts, fr, lt in u.packets(f):
                n["frames"] += 1
                if feed(meters, fr, lt, ts) is not None:
                    n["udp_v4"] += 1
        for m, me in meters.items():
            s = summarise(me)
            for k in ("alerts", "trips", "alerting_sources", "trips_mostly_l2_group", "trips_mostly_lan2lan"):
                tot[m][k] += s[k]
            peaks[m][0] = max(peaks[m][0], s["peak_noreply_fps"]); peaks[m][1] = max(peaks[m][1], s["peak_fps"])
            ports[m].update(s["trip_top_dports"])
        n["files"] += 1
    print(json.dumps({"set": "benign", "name": name, **n,
                      **{m: {**tot[m], "peak_noreply_fps": peaks[m][0], "peak_fps": peaks[m][1],
                             "trip_top_dports": dict(ports[m].most_common(6))} for m in MODES}}), flush=True)


if __name__ == "__main__":
    a = sys.argv[1:]
    if a[0] == "kitsune":
        run_kitsune(a[1], a[2], a[3])
    elif a[0] == "benign":
        run_benign(a[1], a[2:])
    else:
        sys.exit(__doc__)
