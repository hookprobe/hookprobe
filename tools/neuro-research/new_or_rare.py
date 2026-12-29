#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""How often is a contacted place new, or new and rare, for a device on normal traffic?
The plans and the rules: docs/research/knir-new-or-rare-2026-12-29.md. Counts only, no address and no name is written.

  python3 -I new_or_rare.py <events dir of graph_budget3.py> <device list> --out result.json
  python3 -I new_or_rare.py --tables <tables of lab/new_place.py read ... all> --out result.json      (second count)
  python3 -I new_or_rare.py --selftest
"""
import argparse
import collections
import glob
import json
import os
import re
import struct
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import unsw_to_d1 as u  # noqa: E402

DAY = 86400
LEARN = 7 * DAY
ASKED, ANSWERED = 0, 1                                                  # 2 and 3: TCP and UDP connections
WINDOWS = (("memory_7_days", 7), ("memory_30_days", 30), ("memory_90_days", 90), ("whole_memory", 1 << 30))
COMPUTER = re.compile(r"galaxy tab|phone|laptop|macbook", re.I)


def read_devices(path):
    """Names in the order the extraction numbered them. A second address of one device has no name of its own."""
    out, last = [], ""
    for line in open(path, encoding="utf-8", errors="replace"):
        m = re.search(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", line)
        if m:
            last = line[:m.start()].strip() or last
            out.append(last)
    return out


def read_events(d):
    ev = []
    for p in sorted(glob.glob(os.path.join(d, "ev*.bin"))):
        with open(p, "rb") as f:
            ev += struct.iter_unpack("<qqqq", f.read())
    ev.sort(key=lambda e: e[0])
    return ev


def read_tables(d):
    """The minute tables of lab/new_place.py -> (events, device names). A lookup counts before the traffic of its minute."""
    ev, dev = [], []
    for i, p in enumerate(sorted(glob.glob(os.path.join(d, "*.json")))):
        with open(p) as f:
            t = json.load(f)
        dev.append(os.path.basename(p)[:-5].rsplit("_", 1)[0])          # without the hardware address
        ev += [(m * 60, 0, ANSWERED | i << 8, u.registered_domain(n), a) for m, a, n in t["dns"]]
        ev += [(m * 60, 1, ASKED, i, 0) for m in t["mins"]]             # the device was on
        ev += [(m * 60, 2, 2, i, a) for a, m, _bytes in t["vol"]]
    ev = sorted(e for e in ev if e[0] >= 16801 * DAY)                   # before 2016: a wrong clock (doc 122)
    return [(e[0],) + e[2:] for e in ev], dev


def count(ev, window):
    """[(ts, device, named, rare)] for each new place after learning, and the judged device-days."""
    names, first, mine, anyone, hits, days = {}, {}, {}, collections.defaultdict(dict), [], set()
    for ts, kind, a, b in ev:
        k, hi = kind & 0xFF, kind >> 8
        if k == ANSWERED:                                               # a = name, b = address, hi = device
            names[(hi, b)] = (a, ts)
            continue
        first.setdefault(a, ts)
        judged = ts - first[a] >= LEARN
        if judged:
            days.add((a, (ts - first[a]) // DAY))
        if k == ASKED:
            continue
        n = names.get((a, b))
        named = n is not None and ts - n[1] < DAY
        place = (named, n[0] if named else b)
        was = mine.get((a, place))
        if judged and (was is None or ts - was >= window):
            rare = not any(d != a and ts - t < window for d, t in anyone[place].items())
            hits.append((ts, a, named, rare, (ts - first[a]) // DAY))
        mine[(a, place)] = anyone[place][a] = ts
    return hits, days


def summary(hits, days, group, span):
    hits, days = [h for h in hits if h[1] in group], {d for d in days if d[0] in group}
    out = {"devices_judged": len({d for d, _ in days}), "device_days": len(days)}
    for what, sel in (("new", hits), ("new_and_rare", [h for h in hits if h[3]]), ("new_and_rare_named", [h for h in hits if h[3] and h[2]])):
        loud = {(h[1], h[4]) for h in sel}
        out[what] = {"count": len(sel), "per_day_all": round(len(sel) / span, 2), "silent_device_days": round(1 - len(loud) / len(days), 4),
                     "per_device": dict(collections.Counter(h[1] for h in sel).most_common())}
    return out


def selftest():
    n, r = 77, 88
    ev = [(0, 2, 1, 5), (0, 2, 2, 6), (LEARN - 1, 2, 1, 7),             # learning: not judged
          (LEARN, 2, 1, 5),                                             # known
          (LEARN + 1, 2, 1, 6),                                         # new, not rare: device 2 has it
          (LEARN + 2, 2, 1, 9), (LEARN + 3, 2, 1, 9),                   # new and rare, once
          (LEARN + 4, ANSWERED | 1 << 8, n, 10), (LEARN + 5, 2, 1, 10), # a name: new and rare
          (LEARN + 6, ANSWERED | 1 << 8, n, 11), (LEARN + 7, 2, 1, 11), # same name, other address: known
          (LEARN + 8, ANSWERED | 2 << 8, r, 12), (LEARN + 9, 2, 1, 12)] # the answer was another device's
    h, days = count(ev, 1 << 40)
    ok = [(x[0] - LEARN, x[2], x[3]) for x in h] == [(1, False, False), (2, False, True), (5, True, True), (9, False, True)] and days == {(1, 7)}
    h, _ = count([(0, 2, 1, 5), (LEARN, 2, 1, 5)], LEARN)
    ok &= len(h) == 1                                                   # a 7-day memory has forgotten it
    with tempfile.TemporaryDirectory() as d:
        t0 = 17000 * 1440
        for name, vol, dns in (("cam_0a0b", [["01", t0, 9], ["02", t0 + 8 * 1440, 9], ["03", t0 + 9 * 1440, 9], ["01", 5, 9]], [[t0 + 8 * 1440, "02", "x.example.com"]]),
                               ("plug_0c0d", [["03", t0 + 8 * 1440, 9]], [])):
            with open(os.path.join(d, name + ".json"), "w") as f:
                json.dump({"vol": vol, "dns": dns, "mins": sorted({v[1] for v in vol})}, f)
        ev, dev = read_tables(d)
        h, days = count(ev, 1 << 40)
        ok &= dev == ["cam", "plug"] and [(x[1], x[2], x[3]) for x in h] == [(0, True, True), (0, False, False)] and days == {(0, 8), (0, 9)}
    print("selftest:", "PASS" if ok else "FAIL")
    return ok


def second(a):
    ev, dev = read_tables(a.tables)
    res = {"devices": dev, "recording_days": round((ev[-1][0] - ev[0][0]) / DAY, 1), "events": len(ev)}
    for name, w in WINDOWS:
        hits, days = count(ev, w * DAY)
        n = collections.Counter(d for d, _ in days)
        res[name] = r = {"devices_judged": len(n), "device_days": len(days)}
        for what, sel in (("new", hits), ("new_and_rare", [h for h in hits if h[3]]), ("new_and_rare_named", [h for h in hits if h[3] and h[2]])):
            per = collections.Counter(h[1] for h in sel)
            r[what] = {"count": len(sel), "per_device_day": round(len(sel) / len(days), 5),
                       "silent_device_days": round(1 - len({(h[1], h[4]) for h in sel}) / len(days), 5),
                       "per_device": {dev[d]: [c, n[d]] for d, c in per.most_common()}}
    t = res["whole_memory"]["new_and_rare"]
    res["rule"] = {"alert_of_its_own": t["count"] * 21 <= res["whole_memory"]["device_days"], "note_beside_an_alert": t["silent_device_days"] >= 0.95}
    out = json.dumps(res, indent=1)
    if a.out:
        with open(a.out, "w") as f:
            f.write(out + "\n")
    print(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("events", nargs="?")
    ap.add_argument("devices", nargs="?")
    ap.add_argument("--tables")
    ap.add_argument("--out")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        sys.exit(0 if selftest() else 1)
    if a.tables:
        return second(a)
    ev, dev = read_events(a.events), read_devices(a.devices)
    groups = {"things": {i for i, n in enumerate(dev) if not COMPUTER.search(n)}, "computers": {i for i, n in enumerate(dev) if COMPUTER.search(n)}}
    span = (ev[-1][0] - ev[0][0] - LEARN) / DAY
    res = {"devices": dev, "judged_days": round(span, 2)}
    for name, w in (("whole_memory", 1 << 40), ("memory_7_days", LEARN)):
        hits, days = count(ev, w)
        res[name] = {g: summary(hits, days, ids, span) for g, ids in groups.items()}
        res[name]["new_and_rare_by_day"] = {g: [sum(1 for h in hits if h[1] in ids and h[3] and (h[0] - ev[0][0]) // DAY == d) for d in range(7, 20)] for g, ids in groups.items()}
    t = res["whole_memory"]["things"]["new_and_rare"]
    res["rule"] = {"alert_of_its_own": t["per_day_all"] <= 1, "note_beside_an_alert": t["silent_device_days"] >= 0.95}
    out = json.dumps(res, indent=1)
    if a.out:
        with open(a.out, "w") as f:
            f.write(out + "\n")
    print(out)


if __name__ == "__main__":
    main()
