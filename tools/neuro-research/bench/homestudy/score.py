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
    unlike = checked = weak = 0
    odd = collections.Counter()
    health = [h for h in health if len(h) > 2 and h[2].startswith("segment=")]  # not a line that was cut
    for h in health:
        n = int(h[1][4:])
        if not 1 <= n <= 14: sys.exit("REFUSED: a day outside the 14 that were agreed")
    rows = [l.rstrip("\n").split("\t") for l in open(d + "/closed/counts.tsv")]
    # a segment is whole when both its closing rows are: T after its counts, H after T; a power cut can leave it without, or with half a line
    closed = {r[2] for r in rows if r[0] == "T" and r[-1] == "end=1"}
    whole = {h[2][8:] for h in health if h[0] == "H" and h[-1] == "end=1" and h[2][8:] in closed}
    for h in health:
        if h[2][8:] not in whole: bad[int(h[1][4:])] = "a segment was cut off"  # alerts may be lost
        if h[0] == "B" or h[2][8:] not in whole: continue
        x = dict(p.split("=", 1) for p in h[1:])
        n = int(x["day"])
        checked += x.get("filter_agrees", "-") != "-"
        unlike += x.get("filter_agrees", "-") not in ("-", "yes")
        seen[n] += int(x["frames"])
        odd["frames from a strange hardware address on a listed one"] += int(x.get("wrong_address", 0))
        if x["lost"] == "unknown": lost[n] = math.inf
        else: lost[n] += int(x["lost"])
        weak += x.get("test_second", "-") not in ("-", "5/5")
        if x["test"] != "5/5" or x["dead"]: bad[n] = "live test or a counter failed"
    lossy = {n for n in seen if n not in bad and lost[n] > LOSS * (seen[n] + lost[n] if lost[n] < math.inf else 0)}
    kind, slots, adm, best, alerts, times, shadow, differ, opp = {}, collections.Counter(), collections.Counter(), collections.Counter(), set(), collections.Counter(), {}, collections.Counter(), collections.Counter()
    up6, nov6 = collections.Counter(), set()
    for r in rows:
        if len(r) < 3 or r[2] not in whole and not (r[0] == "A" and len(r) == 6 and r[4].isdigit() and r[5].isdigit()): continue
        n = int(r[1])
        if not 1 <= n <= 14: sys.exit("REFUSED: a day outside the 14 that were agreed")
        x = dict(p.split("=", 1) for p in r[3:] if "=" in p)
        if r[0] == "C":
            dev = int(r[3])
            kind[dev] = r[4]
            if n in bad: continue
            slots[n, dev] += int(x["slots"])
            adm[n] += int(x["admin"])
            opp["new connections to the outside"] += int(x["syn_out"])
            up6["placed"] += int(x["v6_up"])
            if x["v6"] == "not_measured" and int(x["slots"]): nov6.add(dev)
            for k in ("m60", "m900", "peers", "slow"): best[k] = max(best[k], int(x[k]))
        elif r[0] == "A": alerts.add((r[3], n, int(r[4]))); times[r[3]] += int(r[5])
        elif n in bad and r[0] != "T": continue
        elif r[0] == "V": shadow[n, int(r[3])] = shadow.get((n, int(r[3])), 0) | int(x["also_without_ipv6"])
        elif r[0] == "X": differ[r[3]] += int(x["differ"])
        elif r[0] == "T":
            opp["plain HTTP answers"] += int(x["http_responses"])
            up6["not placed"] += int(x["v6_unplaced"])
            odd["IPv6 attempts to a neighbour without a known IPv4 address"] += int(x["v6_unnamed"])
            odd["IPv6 frames of a device from outside the listed prefixes"] += int(x.get("v6_foreign", 0))
    days = lambda ns: sum(min(144, s) for (n, _), s in slots.items() if n in ns) / 144
    good = set(seen) - set(bad) - lossy
    present = {dv for (n, dv), s in slots.items() if s}
    many = collections.Counter(kind[dv] for dv in present)
    enough = days(good) >= MIN_DAYS and many["computer"] + many["console"] >= 3 and many["phone"] >= 3
    print(f"days {len(set(seen) | set(bad))}: counted {len(good)}, frames lost {len(lossy)}, failed {len(bad)}; full device-days {days(good):.2f}, with the days of lost frames {days(good | lossy):.2f}")
    print(f"devices {len(present)}; enough data: {'yes' if enough else 'NO'}")
    for rule in RULES:
        a, b, c = [{(n, dv) for r, n, dv in alerts if r == rule and n in s} for s in (good, good | lossy, good | lossy | set(bad))]
        t, u = days(good), days(good | lossy)
        over = t and len(a) / t > BAR or u and len(b) / u > BAR or u and len(c) / u > BAR  # failed days give back their alerts, but no time
        v = "NO VERDICT, too little data" if not enough else "NO VERDICT, too many days with lost frames or failures" if rule == "118" and len(lossy) + len(bad) > 2 else \
            "FAIL" if over else "NOT TESTED, no connection on its ports" if rule == "117" and not sum(adm[n] for n in good) else "PASS in this home"
        if v.startswith("PASS") and (unlike or weak or any(differ.values())): v = "OPEN, the second counters or the filter check differ; to be explained first"
        rate = lambda k, t: f"{len(k)} alerts, {len(k) / t if t else 0:.3f} per device and 24 h, upper limit {upper(len(k)) / t if t else math.inf:.3f}"
        print(f"{rule}: {rate(a, t)}; days of lost frames put back: {rate(b, u)}; on failed days {len(c) - len(b)} more; devices that alerted {len({dv for _, dv in c})}; times {times[rule]}: {v}")
    # types with fewer than 3 devices are joined, so that no line describes one person
    types = collections.Counter(kind.setdefault(dv, "other") for dv in present | {dv for _, _, dv in alerts})
    small = {k for k, c in types.items() if c < 3}
    by = collections.Counter((r, "types with fewer than 3 devices" if kind[dv] in small else kind[dv]) for r, n, dv in alerts)
    group = sum(types[k] for k in small)
    print("alerts by type:", "not shown, it would describe fewer than 3 devices" if 0 < group < 3 else {f"{r} {k}": c for (r, k), c in sorted(by.items())})
    print(f"with IPv6 counted, 118 would alert on {len(shadow)} device-days, {sum(not v for v in shadow.values())} of them only then")
    print(f"IPv6 upload bytes: {dict(up6)}; devices whose IPv6 was not measured: {len(nov6)}")
    print("highest readings:", dict(best), "; there was to be wrong about:", dict(opp), "; attempts on the ports of 117:", sum(adm.values()))
    print(f"filter check: {checked} segments compared, {unlike} differ; live tests the second counter failed: {weak}")
    print("counted apart:", dict(odd))
    print("failed days:", dict(sorted(bad.items())) or "none")
    print("second counters, device-days that differ:", dict(differ) if differ else "none" if any(True for _ in differ) else "none or not run")


if __name__ == "__main__": main(sys.argv[1])
