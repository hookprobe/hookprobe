# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 110 section 6, gate P2: the UNSW second half. Counts only.

dropscan stays unchanged and has no "from day" option, so each device is scanned whole. The second half is then the
events from the cut day on, and its active days are the whole's minus the first half's (the cut is a day boundary).
dropscan reports a connection once per sign; a first-half elf_http event could hide a later one with the same ports,
so the script stops if the first half has any (it had none, section 4).

Usage: heldout_home.py <unsw_cut.tsv> <folder of whole scans> <folder of first-half scans>
"""
import collections, sys

cut, whole, first = sys.argv[1:]
KINDS = ["elf_http", "script_http", "elf_raw", "arch_name", "sh_name", "fetch_tool", "fetch_order"]


def load(f):
    ev, s = [], None
    for l in open(f):
        p = l.rstrip("\n").split("\t")
        if p[0] == "E":
            ev.append((float(p[2]), p[3]))
        else:
            s = {k: int(v) for k, v in (x.split("=") for x in p[2].split()) if k != "span_days"}
    assert s, "no summary line: " + f
    return ev, s


tot, days, flows = collections.Counter(), collections.defaultdict(set), collections.Counter()
for l in list(open(cut))[1:]:
    d, c = l.split("\t")[:2]
    (ew, sw), (ef, sf) = load(f"{whole}/unsw-{d}.tsv"), load(f"{first}/unsw-{d}.tsv")
    assert sw["frames"] == sw["kept"] == sf["frames"], d
    assert not any(k == "elf_http" for _, k in ef), d
    tot["devices"] += 1
    for k in ("kept", "active_days", "http_requests", "http_responses"):
        tot[k] += sw.get(k, 0) - sf.get(k, 0)
    for ts, k in ew:
        if ts >= int(c) * 86400:
            flows[k] += 1
            days[k].add((d, int(ts // 86400)))
print(dict(tot))
for k in KINDS:
    print(k, "connections", flows[k], "device-day alerts", len(days[k]), "per device-day %.4f" % (len(days[k]) / tot["active_days"]),
          dict(collections.Counter(d.rsplit("_", 1)[0] for d, _ in days[k])))
r = len(days["elf_http"]) / tot["active_days"]
print("P2:", "%.4f" % r, "PASS" if r <= 0.14 else "FAIL")
