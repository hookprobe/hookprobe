# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 127: would "40 different ports of one inside device without an answer in 30 minutes" stay quiet? Counts only, no address.
Who counts, which machine-days are left out and the order of the checks are doc 115's (bulk/score.py), unchanged.
Usage: python3 -I score.py <folder with <label>.tsv> <FRAMES: label, packet count> <DAYS: rule, phone, UTC day left out>"""
import collections, datetime, math, os, sys

BAR = {"home": 0.01, "office and phones": 0.14}
ENOUGH = {"home": 300.0, "office and phones": 21.4}     # with fewer device-days even 0 alerts cannot show the bar (95%, one-sided)
OFFICE = {"192.168.10." + str(i) for i in (3, 5, 8, 9, 12, 14, 15, 16, 17, 19, 25, 50, 51)}
TAKEN = {("Thursday", "192.168.10." + i) for i in ("8", "25")} | {("Friday", "192.168.10." + i) for i in ("5", "8", "9", "14", "15")}


def main(d, frames, left):
    if not os.path.exists(d + "/COMPLETE"): sys.exit("STOP, the run did not complete")
    F = {l.split()[0]: l.split()[1] for l in open(frames) if l.strip()}
    LEFT = {(l.split()[1], (datetime.date.fromisoformat(l.split()[2]) - datetime.date(1970, 1, 1)).days) for l in open(left) if l.strip() and l.split()[0] == "gate"}
    labels = sorted(f[:-4] for f in os.listdir(d) if f.endswith(".tsv"))
    if set(labels) != set(F): sys.exit("STOP, the files read are not the files listed")
    C = collections.Counter; time, tries, quiet, alerts, apart, info = C(), C(), C(), collections.defaultdict(set), C(), C(); top = collections.defaultdict(list); shared = []; full = [C(), set()]; busy = collections.defaultdict(set)
    for l in labels:
        rows = [x.rstrip("\n").split("\t") for x in open(f"{d}/{l}.tsv")]
        s = [dict(x.split("=") for x in r[2].split()) for r in rows if r[0] == "S"]
        if len(s) != 1 or s[0]["frames"] != F[l]: sys.exit("STOP, packet count: " + l)
        kind, part = l.split("-", 1); kind = {"android": "phone", "iphone": "phone"}.get(kind, kind)
        for k in s[0]: info[kind, k] += int(s[0][k])
        up, sent = C(), collections.defaultdict(set)
        for r in rows:
            if r[0] == "D": up[r[3]] += int(r[6])
            if r[0] == "H": sent[r[2]].add(r[3])
        if kind == "home":
            own = sent.get(l.rsplit("_", 1)[1].lower(), set())
            if not own: sys.exit("STOP, the device's hardware address is not in its file: " + l)
        else:
            t1 = up.most_common(1)[0][0] if up else None; own = {t1}.union(*(v for v in sent.values() if t1 in v and len(v) <= 3))
        dev = l if kind == "home" else l.split("-")[0]
        def place(src, day):
            if kind == "office": return "other" if src not in OFFICE else "taken" if (part, src) in TAKEN else "yes"
            return "other" if src not in own else "left out" if kind == "phone" and (dev, day) in LEFT else "yes"
        for r in rows:
            if r[0] == "D":
                who = r[3] if kind == "office" else dev
                day = int(r[2]); p = place(r[3], day)
                if kind == "phone" and r[3] in own: full[0][dev, day] = min(144, full[0][dev, day] + int(r[4]))
                if p != "yes": apart[kind, p, "highest in 30 min"] = max(apart[kind, p, "highest in 30 min"], int(r[9])); continue
                time[kind, who, day] = min(144, time[kind, who, day] + int(r[4])); tries[kind] += int(r[7]); quiet[kind] += int(r[8]); top[kind].append((int(r[9]), int(r[10])))
                if int(r[8]): busy[kind].add((who, day))
            elif r[0] == "A":
                day = int(float(r[3]) // 86400); p = place(r[2], day); who = r[2] if kind == "office" else dev
                if kind == "phone" and r[2] in own: full[1].add((dev, day))
                if p == "yes": alerts[kind].add((who, day)); shared.append((kind, int(r[4]), int(r[5]), int(r[6])))
                else: apart[kind, p, "alerts"] += 1
    days = C()
    for (k, _, _), x in time.items(): days[k] += x / 144
    def upper(n):
        lo, hi = 0.0, 10.0 * n + 100
        for _ in range(100):
            x = (lo + hi) / 2; q = sum(math.exp(-x + i * math.log(x) - math.lgamma(i + 1)) for i in range(n + 1)); lo, hi = (x, hi) if q > 0.05 else (lo, x)
        return hi
    out = {}; HARDLY = 10     # a set with unanswered tries on fewer device-days than this: no rule is proposed on it
    for k in ("home", "office", "phone"):
        h = sorted((a for a, _ in top[k]), reverse=True)[:5]; h2 = sorted((b for _, b in top[k]), reverse=True)[:3]
        print(f"{k}: {days[k]:.2f} device-days; inside tries {tries[k]}, without any answer {quiet[k]} ({100 * quiet[k] / max(tries[k], 1):.1f}%), on {len(busy[k])} device-days; highest in 30 min {h}, in a day {h2}; alerts {len(alerts[k])}")
        out[k] = "not tested" if not quiet[k] else "hardly tested" if len(busy[k]) < HARDLY else "tested"; print(f"  {k}: {out[k]}")
    for g, ks in (("home", ["home"]), ("office and phones", ["office", "phone"])):
        ks = [k for k in ks if quiet[k]]     # a set without any unanswered try adds neither days nor alerts
        t, n = sum(days[k] for k in ks), sum(len(alerts[k]) for k in ks); u = upper(n) / t if t else 0
        v = "NOT TESTED (no inside try without an answer)" if not ks else "FAIL" if n / t > BAR[g] else "NOT SETTLED (too few days)" if t < ENOUGH[g] else "PASS"
        out["group " + g] = v; print(f"{g} (counted: {', '.join(ks) or 'none'}): {n} alerts (device and day) in {t:.2f} device-days, {n / t if t else 0:.4f} a day, upper end {u:.4f}, bar {BAR[g]}: {v}")
    print(f"phones with no day left out (reported): {len(full[1])} alerts in {sum(full[0].values()) / 144:.2f} device-days")
    print("alerts that count (set, ports, addresses behind the hardware address, ports of the named one):", sorted(shared)[:40])
    print("apart:", {" ".join(k): v for k, v in sorted(apart.items())}); print("captures:", {" ".join(k): v for k, v in sorted(info.items())}); return out


if __name__ == "__main__": main(*sys.argv[1:4])
