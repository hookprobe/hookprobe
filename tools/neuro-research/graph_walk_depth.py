#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""What does a longer walk of the evidence graph find (docs/design/follow-the-packet.md, 3.4)? Counts only.
The edges of the last 7 days, from the events of graph_budget3.py; asked at the end of every day from day 7 on, from every device.

  python3 -I graph_walk_depth.py <events dir>
"""
import collections
import glob
import json
import os
import statistics
import struct
import sys

DAY, FAN, ANSWER, VISITED = 86400, 16, 128, 256


def walk(near, start, depth, bounds):
    """(nodes reached, was it cut)"""
    seen, level, edges, cut = {start}, [start], 0, False
    for _ in range(depth):
        nxt = []
        for n in level:
            around = near[n]
            for m in sorted(around, key=around.get, reverse=True)[:FAN if bounds else None]:
                if bounds and (edges >= ANSWER or len(seen) >= VISITED):
                    cut = True
                    break
                edges += 1
                if m not in seen:
                    seen.add(m)
                    nxt.append(m)
            cut |= bool(bounds) and len(around) > FAN
        level = nxt
    return seen, cut


def main():
    ev = []
    for p in sorted(glob.glob(os.path.join(sys.argv[1], "ev*.bin"))):
        with open(p, "rb") as f:
            ev += struct.iter_unpack("<qqqq", f.read())
    ev.sort(key=lambda e: e[0])
    t0, res, rows = ev[0][0], {}, collections.defaultdict(list)
    addresses, links = [], []
    for day in range(7, 20):
        near, met = collections.defaultdict(dict), set()
        for ts, k, a, b in ev:
            if not (day - 7) * DAY <= ts - t0 < day * DAY:
                continue
            q, hi = k & 255, k >> 8
            if q == 0:
                pairs = [(("d", a), ("n", b))]
            elif q == 1:
                pairs = [(("n", a), ("a", b))] if (hi, b) in met else []
            else:
                met.add((a, b))
                pairs = [(("d", a), ("a", b))]
            for x, y in pairs:
                near[x][y] = near[y][x] = ts
        addresses.append(sum(n[0] == "a" for n in near))
        links.append(sum(map(len, near.values())) // 2)
        devices = [n for n in near if n[0] == "d"]
        rare = {n: {} if n[0] != "d" and sum(m[0] == "d" for m in v) > 3 else v for n, v in near.items()}
        for d in devices:
            for title, graph, depth, bounds in (("depth_2", near, 2, 0), ("depth_4", near, 4, 0), ("depth_4_bounded", near, 4, 1), ("depth_4_not_through_shared_by_over_3", rare, 4, 0)):
                seen, cut = walk(graph, d, depth, bounds)
                rows[title].append((len(seen) / len(near), sum(n[0] == "d" for n in seen) / len(devices), cut))
    for title, r in rows.items():
        res[title] = {"walks": len(r), "part_of_the_graph_reached_median": round(statistics.median(x[0] for x in r), 3),
                      "part_of_the_devices_reached_median": round(statistics.median(x[1] for x in r), 3), "cut": round(sum(x[2] for x in r) / len(r), 3)}
    res["in_a_week"] = {"addresses_most": max(addresses), "pairs_most": max(links), "left_by_edges_most": max(addresses), "left_by_adds": round(max(a / b for a, b in zip(addresses, links)), 3)}
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
