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
near, time, alerts, windows, apart, top, ports, info, devs = collections.defaultdict(list), C(), collections.defaultdict(set), C(), C(), C(), C(), C(), collections.defaultdict(set)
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
    # who counts: every inside address of a home file; the 13 listed office machines; on a phone file the address that uploads most
    main = up.most_common(1)[0][0] if up else None
    def place(src, day):
        if kind == "office": return "other" if src not in OFFICE else "taken" if (part, src) in TAKEN else "yes"
        if kind == "phone": return "other" if src != main else "taken" if (l.split("-")[0], day) in LEFT else "yes"
        return "yes"
    for r in rows:
        if r[0] == "D" and kind == "phone" and r[3] == main: time["phone, no day left out"] += int(r[4]) / 144
        if r[0] == "A" and kind == "phone" and r[3] == main: alerts["phone, no day left out", r[2][:3]].add((l.split("-")[0], r[3], int(float(r[4]) // 86400)))
        if r[0] == "E" and place(r[3], int(float(r[4]) // 86400)) == "yes": info[kind, "events " + r[2]] += 1
        if r[0] == "D":
            p = place(r[3], int(r[2]))
            if p != "yes": continue
            if kind != "home" or r[3] == main: time[kind] += int(r[4]) / 144; devs[kind].add(l if kind == "home" else l.split("-")[0] if kind == "phone" else r[3])
            for k, v in zip(("60 s, MB", "900 s to one address, MB", "peers"), (int(r[7]) / 1e6, int(r[8]) / 1e6, int(r[9]))): top[kind, k] = max(top[kind, k], round(v, 1))
            info[kind, "bytes to multicast, broadcast, 169.254"] += int(r[11])
            info[kind, "admin_syns"] += int(r[10])
            info[kind, "device_days"] += 1
            info[kind, "device_days_with_admin_syns"] += int(r[10]) > 0
            near[kind, "118"].append(max(int(r[7]) / 50e6, int(r[8]) / 100e6))
            near[kind, "117"].append(int(r[9]) / 6)
        elif r[0] == "A":
            day, p, rule = int(float(r[4]) // 86400), place(r[3], int(float(r[4]) // 86400)), r[2][:3]
            if p != "yes": apart[kind, p, r[2]] += 1; continue
            alerts[kind, rule].add((l if kind == "home" else l.split("-")[0] if kind == "phone" else part, r[3], day))
            windows[kind, r[2]] += 1
            if kind == "office" and r[3].rsplit(".", 1)[1] in ("50", "51"): apart["counted above, on a server under attack some days,", part + " ." + r[3].rsplit(".", 1)[1], r[2]] += 1
            if rule == "118": ports[kind, r[5]] += 1
for rule in ("117", "118"):
    ok = []
    for kind in ("home", "office", "phone"):
        n, t = len(alerts[kind, rule]), time[kind]
        v = "FAIL" if t and n / t > BAR else "NOT TESTED" if t < MIN_DAYS else "PASS"
        if rule == "117" and v == "PASS" and not info[kind, "admin_syns"]: v = "NOT TESTED (no inside connection to an admin port)"
        if rule == "117" and v == "PASS" and info[kind, "v6_admin_lost"]: v = "NOT FULLY TESTED (IPv6 attempts that cannot be placed)"
        ok.append(v)
        print(f"{rule} {kind:7}{n} alerts (device and day) in {t:.2f} full days, {n / t if t else 0:.3f} per 24 h: {v}; devices with one: {len({a[:2] for a in alerts[kind, rule]})} of {len(devs[kind])}; "
              f"windows {({k[1]: w for k, w in windows.items() if k[0] == kind and k[1].startswith(rule)})}")
    n, t = len(alerts["phone, no day left out", rule]), time["phone, no day left out"]
    print(f"{rule} phone, no day left out (reported): {n} alerts in {t:.2f} full days, {n / t if t else 0:.3f} per 24 h, {'above' if t and n / t > BAR else 'within'} the bar")
    print(f"{rule} overall:", "FAIL" if "FAIL" in ok else "PASS" if ok == ["PASS"] * 3 else "NOT SETTLED")
print("device-days by highest reading, as a share of what alerts: under 10%, 10-25, 25-50, 50-100, 100% and more")
for (kind, rule), v in sorted(near.items(), key=lambda x: (x[0][1], x[0][0])):
    print(f"  {rule} {kind:7}", [sum(a <= x < b for x in v) for a, b in ((0, .1), (.1, .25), (.25, .5), (.5, 1), (1, 1e9))])
print("events the owner would get:", {k[0] + " " + k[1][7:]: v for k, v in sorted(info.items()) if k[1].startswith("events")})
print("which home devices:", sorted((rule, a[0][5:].split("_")[0]) for (k, rule), s in alerts.items() if k == "home" for a in {(x[0],) for x in s}))
print("ports of 118:", {k: dict(C({p: n for (q, p), n in ports.items() if q == k}).most_common(5)) for k in ("home", "office", "phone")})
print("highest readings:", {" ".join(k): v for k, v in sorted(top.items())})
print("apart (taken over or left out; other addresses; servers):", {" ".join(k): v for k, v in sorted(apart.items())})
print("captures:", {" ".join(k): v for k, v in sorted(info.items())})
