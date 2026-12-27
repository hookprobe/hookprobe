# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 116 section 6: scores the field study once, after the last day. Counts only.
Usage: python3 -I score.py <output folder of homestudy run>"""
import collections, math, sys

BAR, MIN_DAYS, LOSS, RULES = 0.14, 100.0, 0.01, ("118", "117", "slow", "elf_http", "mirai")


def upper(n):
    """95% upper limit of a count (Poisson)."""
    lo, hi = 0.0, 10.0 * n + 20
    for _ in range(80):
        m = (lo + hi) / 2
        lo, hi = (m, hi) if sum(math.exp(k * math.log(m) - m - math.lgamma(k + 1)) for k in range(n + 1)) > 0.05 else (lo, m)
    return hi


def main(d):
    health, seen, lost, bad = [l.rstrip("\n").split("\t") for l in open(d + "/health.tsv")], collections.Counter(), collections.Counter(), {}
    unlike = checked = 0
    for h in health:
        x = dict(p.split("=", 1) for p in h[1:])
        n = int(x["day"])
        checked += x.get("filter_agrees", "-") != "-"
        unlike += x.get("filter_agrees", "-") not in ("-", "yes")
        seen[n] += int(x["frames"])
        if x["lost"] == "unknown": lost[n] = math.inf
        else: lost[n] += int(x["lost"])
        if x["test"] != "5/5" or x["dead"]: bad[n] = "live test or a counter failed"
    lossy = {n for n in seen if n not in bad and lost[n] > LOSS * (seen[n] + lost[n] if lost[n] < math.inf else 0)}
    kind, slots, adm, best, alerts, times, shadow, differ, opp = {}, collections.Counter(), collections.Counter(), collections.Counter(), set(), collections.Counter(), {}, collections.Counter(), collections.Counter()
    up6, nov6 = collections.Counter(), set()
    for r in (l.rstrip("\n").split("\t") for l in open(d + "/closed/counts.tsv")):
        n = int(r[1])
        if n in bad: continue
        x = dict(p.split("=", 1) for p in r[3:] if "=" in p)
        if r[0] == "C":
            dev = int(r[3])
            kind[dev] = r[4]
            slots[n, dev] += int(x["slots"])
            adm[n] += int(x["admin"])
            opp["new connections to the outside"] += int(x["syn_out"])
            up6["placed"] += int(x["v6_up"])
            if x["v6"] == "not_measured" and int(x["slots"]): nov6.add(dev)
            for k in ("m60", "m900", "peers", "slow"): best[k] = max(best[k], int(x[k]))
        elif r[0] == "A": alerts.add((r[3], n, int(r[4]))); times[r[3]] += int(r[5])
        elif r[0] == "V": shadow[n, int(r[3])] = shadow.get((n, int(r[3])), 0) | int(x["also_without_ipv6"])
        elif r[0] == "X": differ[r[3]] += int(x["differ"])
        elif r[0] == "T":
            opp["plain HTTP answers"] += int(x["http_responses"])
            up6["not placed"] += int(x["v6_unplaced"])
    days = lambda ns: sum(min(144, s) for (n, _), s in slots.items() if n in ns) / 144
    good = set(seen) - set(bad) - lossy
    present = {dv for (n, dv), s in slots.items() if s}
    many = collections.Counter(kind[dv] for dv in present)
    enough = days(good) >= MIN_DAYS and many["computer"] + many["console"] >= 3 and many["phone"] >= 3
    print(f"days {len(seen)}: counted {len(good)}, frames lost {len(lossy)}, failed {len(bad)}; full device-days {days(good):.2f}, with the days of lost frames {days(good | lossy):.2f}")
    print(f"devices {len(present)}; enough data: {'yes' if enough else 'NO'}")
    for rule in RULES:
        a, b = [{(n, dv) for r, n, dv in alerts if r == rule and n in s} for s in (good, good | lossy)]
        t, u = days(good), days(good | lossy)
        over = t and len(a) / t > BAR or u and len(b) / u > BAR
        v = "NO VERDICT, too little data" if not enough else "NO VERDICT, too many days with lost frames" if rule == "118" and len(lossy) > 2 else \
            "FAIL" if over else "NOT TESTED, no connection on its ports" if rule == "117" and not sum(adm[n] for n in good) else "PASS in this home"
        rate = lambda k, t: f"{len(k)} alerts, {len(k) / t if t else 0:.3f} per device and 24 h, upper limit {upper(len(k)) / t if t else math.inf:.3f}"
        print(f"{rule}: {rate(a, t)}; days of lost frames put back: {rate(b, u)}; devices that alerted {len({dv for _, dv in b})}; times {times[rule]}: {v}")
    # types with fewer than 3 devices are joined, so that no line describes one person
    small = {k for k, c in many.items() if c < 3}
    by = collections.Counter((r, "types with fewer than 3 devices" if kind[dv] in small else kind[dv]) for r, n, dv in alerts)
    print("alerts by type:", {f"{r} {k}": c for (r, k), c in sorted(by.items())})
    print(f"with IPv6 counted, 118 would alert on {len(shadow)} device-days, {sum(not v for v in shadow.values())} of them only then")
    print(f"IPv6 upload bytes: {dict(up6)}; devices whose IPv6 was not measured: {len(nov6)}")
    print("highest readings:", dict(best), "; there was to be wrong about:", dict(opp), "; attempts on the ports of 117:", sum(adm.values()))
    print(f"filter check: {checked} segments compared, {unlike} differ")
    print("second counters, device-days that differ:", dict(differ) if differ else "none" if any(True for _ in differ) else "none or not run")


if __name__ == "__main__": main(sys.argv[1])
