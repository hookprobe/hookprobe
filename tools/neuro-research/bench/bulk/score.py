# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 115: false alerts of kernel rules 117 and 118 on homes, office computers and phones. Counts only, no address.
Usage: python3 -I score.py <folder with <label>.tsv> <FRAMES: label, packet count> <DAYS: rule, phone, UTC day left out>
Labels: home-<device>, office-<weekday>, android-NN, iphone-NN."""
import collections, datetime, os, sys

BAR, MIN_DAYS = 0.14, 3.0
OFFICE = {"192.168.10." + str(i) for i in (3, 5, 8, 9, 12, 14, 15, 16, 17, 19, 25, 50, 51)}
TAKEN = {("Thursday", "192.168.10." + i) for i in ("8", "25")} | {("Friday", "192.168.10." + i) for i in ("5", "8", "9", "14", "15")}
d = sys.argv[1]
if not os.path.exists(d + "/COMPLETE"): sys.exit("STOP, the run did not complete")
FRAMES = {l.split()[0]: l.split()[1] for l in open(sys.argv[2]) if l.strip()}
LEFT = set()
for l in open(sys.argv[3]):
    if l.strip() and l.split()[0] == "gate":
        LEFT.add((l.split()[1], (datetime.date.fromisoformat(l.split()[2]) - datetime.date(1970, 1, 1)).days))
labels = sorted(f[:-4] for f in os.listdir(d) if f.endswith(".tsv"))
if set(labels) != set(FRAMES): sys.exit("STOP, the files read are not the files listed")
C = collections.Counter
absent, time_all, near, time, alerts, windows, apart, top, ports, info, devs = [], C(), {}, C(), collections.defaultdict(set), C(), C(), C(), C(), C(), collections.defaultdict(set)
for l in labels:
    rows = [x.rstrip("\n").split("\t") for x in open(f"{d}/{l}.tsv")]
    s = [dict(x.split("=") for x in r[2].split()) for r in rows if r[0] == "S"]
    if len(s) != 1 or s[0]["frames"] != FRAMES[l]: sys.exit("STOP, packet count: " + l)
    kind, part = l.split("-", 1)
    kind = {"android": "phone", "iphone": "phone"}.get(kind, kind)
    for k in s[0]: info[kind, k] += int(s[0][k])
    up = C()
    for r in rows:
        if r[0] == "D": up[r[3]] += int(r[6])
    # who counts. Office: the 13 listed machines. Home: every address the device's hardware address (end of the label) sent
    # from. Phone: the address that uploads most, and the others of its hardware address, unless that is a router's (over 3).
    sent = collections.defaultdict(set)
    for r in rows:
        if r[0] == "H": sent[r[2]].add(r[3])
    if kind == "home":
        own = sent.get(l.rsplit("_", 1)[1], set())
        if not own: info["home", "files without the device's hardware address"] += 1; absent.append(l)
    else:
        top1 = up.most_common(1)[0][0] if up else None
        own = {top1}.union(*(v for v in sent.values() if top1 in v and len(v) <= 3))
    dev = l if kind == "home" else l.split("-")[0]
    def place(src, day):
        if kind == "office": return "other" if src not in OFFICE else "taken" if (part, src) in TAKEN else "yes"
        return "other" if src not in own else "taken" if kind == "phone" and (dev, day) in LEFT else "yes"
    days = {}  # one device and UTC day, over all its addresses: slots, 60 s, 900 s, peers, admin attempts, local bytes
    for r in rows:
        if r[0] == "D":
            day = int(r[2])
            if kind == "phone" and r[3] in own: time_all[dev, day, l] = min(144, time_all[dev, day, l] + int(r[4]))
            if place(r[3], day) != "yes": continue
            x, y = days.setdefault((r[3] if kind == "office" else dev, day), [0] * 6), [int(r[4])] + [int(v) for v in r[7:12]]
            days[r[3] if kind == "office" else dev, day] = [min(144, x[0] + y[0])] + [max(a, b) for a, b in zip(x[1:4], y[1:4])] + [a + b for a, b in zip(x[4:], y[4:])]
        elif r[0] == "A":
            day, rule = int(float(r[4]) // 86400), r[2][:3]
            p, who = place(r[3], day), r[3] if kind == "office" else dev
            if r[2] == "117u":  # one neighbour may have counted twice: named apart, and 117 is then not fully tested
                apart[kind, p, r[2]] += 1
                info[kind, "117u"] += p == "yes"
                continue
            if kind == "phone" and r[3] in own: alerts["phone, no day left out", rule].add((dev, day))
            if p != "yes": apart[kind, p, r[2]] += 1; continue
            alerts[kind, rule].add((who, day))
            windows[kind, r[2]] += 1
            if kind == "office" and who.rsplit(".", 1)[1] in ("50", "51"): apart["counted above, on a server under attack some days,", part + " ." + who.rsplit(".", 1)[1], r[2]] += 1
            if rule == "118": ports[kind, r[5]] += 1
        elif r[0] == "E" and place(r[3], int(float(r[4]) // 86400)) == "yes": info[kind, "events " + r[2]] += 1
    for (who, day), x in days.items():
        time[kind] += x[0] / 144
        devs[kind].add(who)
        for k, v in zip(("60 s, MB", "900 s to one address, MB", "peers"), (x[1] / 1e6, x[2] / 1e6, x[3])): top[kind, k] = max(top[kind, k], round(v, 1))
        for k, v in (("device_days", 1), ("device_days_with_admin_syns", int(x[4] > 0)), ("admin_syns", x[4]), ("bytes to multicast, broadcast, 169.254", x[5])): info[kind, k] += v
        near[kind, "118", l, who, day] = max(x[1] / 50e6, x[2] / 100e6)
        near[kind, "117", l, who, day] = x[3] / 6
time["phone, no day left out"] = sum(time_all.values()) / 144
for rule in ("117", "118"):
    ok = []
    for kind in ("home", "office", "phone"):
        n, t = len(alerts[kind, rule]), time[kind]
        v = "FAIL" if t and n / t > BAR else "NOT TESTED" if t < MIN_DAYS else "PASS"
        if rule == "117" and v == "PASS" and not info[kind, "admin_syns"]: v = "NOT TESTED (no inside connection to an admin port)"
        if rule == "117" and v == "PASS" and info[kind, "v6_admin_lost"]: v = "NOT FULLY TESTED (IPv6 attempts that cannot be placed)"
        if rule == "117" and v == "PASS" and info[kind, "117u"]: v = "NOT FULLY TESTED (an alert that may count one neighbour twice)"
        ok.append(v)
        print(f"{rule} {kind:7}{n} alerts (device and day) in {t:.2f} full days, {n / t if t else 0:.3f} per 24 h: {v}; devices with one: {len({a[0] for a in alerts[kind, rule]})} of {len(devs[kind])}; "
              f"windows {({k[1]: w for k, w in windows.items() if k[0] == kind and k[1].startswith(rule)})}")
    n, t = len(alerts["phone, no day left out", rule]), time["phone, no day left out"]
    print(f"{rule} phone, no day left out (reported): {n} alerts in {t:.2f} full days, {n / t if t else 0:.3f} per 24 h, {'above' if t and n / t > BAR else 'within'} the bar")
    print(f"{rule} overall:", "FAIL" if "FAIL" in ok else "PASS" if ok == ["PASS"] * 3 else "NOT SETTLED")
print("device-days by highest reading, as a share of what alerts: under 10%, 10-25, 25-50, 50-100, 100% and more")
for rule, kind in sorted({(k[1], k[0]) for k in near}):
    v = [x for k, x in near.items() if k[:2] == (kind, rule)]
    print(f"  {rule} {kind:7}", [sum(a <= x < b for x in v) for a, b in ((0, .1), (.1, .25), (.25, .5), (.5, 1), (1, 1e9))])
print("events the owner would get:", {k[0] + " " + k[1][7:]: v for k, v in sorted(info.items()) if k[1].startswith("events")})
print("which home devices:", sorted((rule, a[0][5:].split("_")[0]) for (k, rule), s in alerts.items() if k == "home" for a in {(x[0],) for x in s}))
if absent: print("home files without the device, not counted:", [l[5:].split("_")[0] for l in absent])
print("ports of 118:", {k: dict(C({p: n for (q, p), n in ports.items() if q == k}).most_common(5)) for k in ("home", "office", "phone")})
print("highest readings:", {" ".join(k): v for k, v in sorted(top.items())})
print("apart (taken over or left out; other addresses, which may be another file's device; servers):", {" ".join(k): v for k, v in sorted(apart.items())})
print("captures:", {" ".join(k): v for k, v in sorted(info.items())})
