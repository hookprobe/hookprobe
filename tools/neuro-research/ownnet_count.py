#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 109 §9: how often do harmless networks look like a copy of one another? Reads the Pi 4 sensor's beacon events
and prints counts only. Every name heard is treated in turn as if it were the owner's.

Runs ON the sensor, so that no event leaves it. The output holds no name, no address and no hash; names and addresses
are held in memory while it runs. Opens files read-only and writes nothing.

Usage: nice -n 19 python3 -I ownnet_count.py /var/lib/pi4-wsensor/events     (or --selftest)"""
import collections, glob, json, os, sys, tempfile, time

MIN_BEACONS = 10   # an address with fewer beacons of a name in a day is left out (damaged frames)
MIN_NAMES = 20     # fewer names than this: no verdict
MAX_R2_SHARE = 0.05
# (weakest, strongest) way in; the same order as os/neuro/neuro-ownnet `Security::span`
SPAN = {"OPEN": (0, 0), "WEP": (0, 0), "WPA1": (1, 1), "OWE": (1, 1), "WPA2-PSK": (2, 2),
        "WPA2/WPA3-transition": (2, 3), "WPA3-SAE": (3, 3), "WPA2/3-Enterprise": (3, 3)}


def span(e):
    s = SPAN.get(e.get("security"))
    if s and s[0] > 1 and {"TKIP", "WEP40", "WEP104"} & set(e.get("pairwise") or []):
        s = (1, s[1])
    return s


def weaker(a, b):
    return a is not None and b is not None and (a[0] < b[0] or (a[0] == b[0] and a[1] < b[1]))


def one_box(addrs):
    """All addresses differ from the first only in the first or the last octet: likely radios of one unit."""
    p = [a.split(":") for a in addrs]
    return all(x[1:5] == p[0][1:5] for x in p)


def count(folder):
    seen = collections.defaultdict(collections.Counter)  # (day, name, address) -> Counter(span)
    hours, n = set(), collections.Counter()
    for path in sorted(glob.glob(os.path.join(folder, "mgmt_*.jsonl"))):
        try:
            f = open(path, "rb")
        except FileNotFoundError:   # the sensor's size limit removed it after the list was made
            n["files_gone"] += 1
            continue
        n["files"] += 1
        with f:
            for line in f:
                if b'"beacon"' not in line:
                    continue
                try:
                    e = json.loads(line)
                    ts, name, addr = float(e["ts"]), e["ssid"], e["bssid"]
                except (ValueError, KeyError, TypeError):
                    n["unreadable_lines"] += 1
                    continue
                if e.get("kind") != "beacon" or not addr:
                    continue
                n["beacons"] += 1
                hours.add(int(ts // 3600))
                if not name:
                    n["hidden_beacons"] += 1
                    continue
                seen[(int(ts // 86400), name, addr)][span(e)] += 1
    kept = {k: c for k, c in seen.items() if sum(c.values()) >= MIN_BEACONS}
    by_name, by_addr = collections.defaultdict(dict), collections.defaultdict(set)
    changed = 0
    for (day, name, addr), c in kept.items():
        by_name[(day, name)][addr] = c.most_common(1)[0][0]
        by_addr[(day, addr)].add(name)
        changed += sum(v >= MIN_BEACONS for v in c.values()) > 1
    names, r3, r2, box = set(), set(), set(), set()
    days_r3 = days_r2 = 0
    for (day, name), a in by_name.items():
        names.add(name)
        if len(a) > 1:
            r3.add(name)
            days_r3 += 1
            if one_box(list(a)):
                box.add(name)
            if any(weaker(x, y) for x in a.values() for y in a.values()):
                r2.add(name)
                days_r2 += 1
    share = len(r2) / len(names) if names else None
    verdict = "TOO FEW NAMES" if len(names) < MIN_NAMES else "R2 USABLE" if share <= MAX_R2_SHARE else "R2 NOT USABLE AS IS"
    return {
        **{k: n[k] for k in ("files", "files_gone", "beacons", "hidden_beacons", "unreadable_lines")},
        "hours_with_beacons": len(hours), "days": len({d for d, _ in by_name}),
        "names_by_day": {time.strftime("%Y-%m-%d", time.gmtime(d * 86400)): sum(x == d for x, _ in by_name)
                         for d in sorted({d for d, _ in by_name})},
        "left_out_under_min": len(seen) - len(kept),
        "names": len(names), "name_days": len(by_name),
        "names_with_second_address": len(r3), "of_these_one_unit": len(box), "name_days_with_second_address": days_r3,
        "names_with_weaker_second": len(r2), "name_days_with_weaker_second": days_r2,
        "address_days": len(by_addr), "address_days_with_two_names": sum(len(s) > 1 for s in by_addr.values()),
        "address_name_days_with_changed_security": changed,
        "weaker_share_of_names": None if share is None else round(share, 4), "verdict": verdict}


def selftest():
    def ev(name, addr, sec, k=MIN_BEACONS, t=0, **x):
        return [json.dumps({"kind": "beacon", "ts": t + i, "ssid": name, "bssid": addr, "security": sec, **x}) for i in range(k)]
    a, b, c = "02:11:22:33:44:01", "02:11:22:33:44:02", "02:99:22:33:44:02"
    rows = (ev("mesh", a, "WPA3-SAE") + ev("mesh", b, "WPA3-SAE")                     # second address, one unit
            + ev("old", a, "WPA2-PSK") + ev("old", c, "OPEN")                         # weaker second
            + ev("tkip", a, "WPA2-PSK") + ev("tkip", c, "WPA2-PSK", pairwise=["TKIP", "CCMP-128"])  # weaker second
            + ev("noise", a, "WPA3-SAE") + ev("noise", c, "OPEN", k=MIN_BEACONS - 1)  # too few beacons
            + ev("days", a, "WPA3-SAE") + ev("days", c, "OPEN", t=86400)              # not on the same day
            + ev("odd", a, "UNKNOWN") + ev("odd", c, "OPEN")                          # unknown is never compared
            + ev("", a, "OPEN") + ['{"kind": "beacon", broken']
            + [json.dumps({"kind": "probe_req", "ts": 1, "note": "beacon"})])
    rows += [r for i in range(20) for r in ev("n%d" % i, "02:00:00:00:00:%02x" % i, "WPA2-PSK")]
    with tempfile.TemporaryDirectory() as d:
        open(d + "/mgmt_1.jsonl", "w").write("\n".join(rows))
        open(d + "/data_1.jsonl", "w").write("\n".join(ev("never", a, "OPEN")))
        os.symlink(d + "/removed", d + "/mgmt_0.jsonl")   # listed, but gone when it is opened
        r = count(d)
        for i in range(2, 5):
            open(d + "/mgmt_%d.jsonl" % i, "w").write("\n".join(x for j in range(20) for x in ev("m%d-%d" % (i, j), a, "WPA3-SAE")))
        r2 = count(d)
    want = {"files": 1, "files_gone": 1, "names_by_day": {"1970-01-01": 26, "1970-01-02": 1}, "names": 26, "names_with_second_address": 4, "of_these_one_unit": 1, "names_with_weaker_second": 2,
            "hidden_beacons": 10, "unreadable_lines": 2, "left_out_under_min": 1, "days": 2, "verdict": "R2 NOT USABLE AS IS"}
    bad = {k: (r[k], v) for k, v in want.items() if r[k] != v}
    text = json.dumps([r, r2])
    ok = not bad and r2["verdict"] == "R2 USABLE" and not any(x in text for x in ("mesh", "02:", "tkip"))
    print("selftest", "PASS" if ok else "FAIL %s" % bad)
    return ok


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        sys.exit(not selftest())
    if len(sys.argv) != 2 or not os.path.isdir(sys.argv[1]):
        sys.exit(__doc__)
    print(json.dumps(count(sys.argv[1]), indent=1))
