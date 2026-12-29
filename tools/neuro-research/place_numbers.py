#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""How many addresses and names need a lasting number (ADR 0089 A6.3), and what a limit for each device leaves out. Counts only.

  python3 -I place_numbers.py <events dir of graph_budget3.py> [device that scans, left out of the "others"]
"""
import collections
import glob
import json
import os
import struct
import sys

DAY = 86400


def places(ev, only_connected):
    """(time, device, kind, id) for each use of a place. only_connected: an answered address counts from the first connection to it."""
    met = set()
    for ts, k, a, b in ev:
        q, hi = k & 255, k >> 8
        if q == 0:
            yield ts, a, "name", b
        elif q > 1:
            met.add((a, b))
            yield ts, a, "address", b
        else:
            yield ts, hi, "name", a
            if not only_connected or (hi, b) in met:
                yield ts, hi, "address", b


def limited(uses, limit, span):
    """Numbers given, and uses without one by device, when a device may bring `limit` new places in `span` seconds."""
    known, bucket, out = set(), collections.Counter(), collections.defaultdict(set)
    for ts, d, kind, p in uses:
        if (kind, p) in known:
            continue
        if bucket[d, kind, ts // span] >= limit[kind]:
            out[d].add((kind, p))
        else:
            bucket[d, kind, ts // span] += 1
            known.add((kind, p))
    return len(known), {d: len(v - known) for d, v in sorted(out.items()) if v - known}


def main():
    ev = []
    for p in sorted(glob.glob(os.path.join(sys.argv[1], "ev*.bin"))):
        with open(p, "rb") as f:
            ev += struct.iter_unpack("<qqqq", f.read())
    ev.sort(key=lambda e: e[0])
    t0, res = ev[0][0], {}
    ev = [(e[0] - t0,) + e[1:] for e in ev]
    for title, only in (("every_answer", False), ("only_connected", True)):
        uses = list(places(ev, only))
        r = res[title] = {}
        for kind in ("address", "name"):
            first, mine, week = {}, collections.defaultdict(set), collections.defaultdict(set)
            for ts, d, k, p in uses:
                if k == kind:
                    first.setdefault(p, (ts, d))
                    mine[d].add(p)
                    week[ts // (7 * DAY)].add(p)
            day = collections.Counter((d, ts // DAY) for ts, d in first.values())
            r[kind] = {"in_all": len(first), "most_in_a_week": max(map(len, week.values())), "most_of_a_device": sorted(((len(v), d) for d, v in mine.items()), reverse=True)[:4],
                       "most_new_of_a_device_in_a_day": [(n, d, t) for (d, t), n in day.most_common(5)]}
        r["limits"] = {f"{name}_{a}_{n}": limited(uses, {"address": a, "name": n}, span) for name, a, n, span in
                       (("for_life", 3072, 1024, 1 << 40), ("a_day", 3072, 1024, DAY), ("a_day", 1024, 512, DAY), ("a_day", 512, 256, DAY), ("an_hour", 512, 256, 3600), ("an_hour", 256, 128, 3600))}
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
