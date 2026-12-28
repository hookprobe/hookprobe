#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Made-up sequences for a kernel self-test of two report-only rules: "names that do not exist" (doc 123: 20 different registered domains in
10 minutes, 20 in an hour, 26 in a day) and "many places" (doc 124: 48 different places in 24 hours). Every expected answer is written by
hand and also computed with the code that measured the limits (failed_names.py, many_places.py); a difference stops the program.

Usage: rule_cases.py            prints all cases with their steps and answers
       rule_cases.py --selftest compares only
All names and addresses are made up. Times are seconds (names) and minutes (places) from the start."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import failed_names as F, many_places as P  # noqa: E402
LIM = {600: 20, 3600: 20, 86400: 26}
NX, UP, SHIELD = "NXDOMAIN", "upstream", "shield"
seq = lambda n, gap, name="www.nx%d-made-up.com", code=NX, src=UP, start=0, first=0, dev=1: [(start + i * gap, dev, name % (first + i) if "%" in name else name, code, src) for i in range(n)]
# what, steps (second, device, name, answer code, who answered), expected: (second, device, window in seconds), one per window that alerts
NAMES = [
    ("19 different names in 19 s", seq(19, 1), []),
    ("20 different names in 20 s: the 10-minute and the hour window", seq(20, 1), [(19, 1, 600), (19, 1, 3600)]),
    ("300 names in 5 minutes: once per window, not once per name", seq(300, 1), [(19, 1, 600), (19, 1, 3600), (25, 1, 86400)]),
    ("one name 500 times", seq(500, 1, "www.gone-made-up.com"), []),
    ("50 hosts of one registered domain", seq(50, 1, "h%d.gone-made-up.com"), []),
    ("50 hosts of one domain under co.uk", seq(50, 1, "h%d.gone-made-up.co.uk"), []),
    ("20 domains under co.uk", seq(20, 1, "www.nx%d-made-up.co.uk"), [(19, 1, 600), (19, 1, 3600)]),
    ("20 hosts of a domain with 3 letters count as 20: our domain rule takes a short second label for a suffix, as in co.uk", seq(20, 1, "h%d.qqx.com"), [(19, 1, 600), (19, 1, 3600)]),
    ("the same name in two spellings counts once", seq(19, 1) + [(30, 1, "WWW.NX3-Made-Up.COM", NX, UP)], []),
    ("50 names of one label, as browsers send", seq(50, 1, "qwertz%d"), []),
    ("50 names under .lan and 50 reverse lookups", seq(50, 1, "pc%d.lan") + seq(50, 1, "%d.2.0.192.in-addr.arpa", start=60), []),
    ("50 names answered SERVFAIL, 50 refused, 50 that exist", seq(50, 1, code="SERVFAIL") + seq(50, 1, code="REFUSED", start=60) + seq(50, 1, code="NOERROR", start=120), []),
    ("50 names that Shield blocked itself", seq(50, 1, src=SHIELD), []),
    ("19 that do not exist and 50 that Shield blocked", seq(19, 1) + seq(50, 1, src=SHIELD, start=30, first=100), []),
    ("two devices with 19 names each", seq(19, 1) + seq(19, 1, first=100, dev=2), []),
    ("20 names, one every 3 minutes: only the hour window", seq(20, 180), [(3420, 1, 3600)]),
    ("20 names in 19 minutes: the 10-minute window restarts, the hour window alerts", seq(20, 60), [(1140, 1, 3600)]),
    ("25 names in a day, one an hour or less", seq(25, 3400), []),
    ("26 names in a day", seq(26, 3400), [(85000, 1, 86400)]),
    ("25 names in a day and one after 24 hours", seq(25, 3400) + seq(1, 1, start=86400, first=500), []),
    ("two bursts of 20, two hours apart: a report for each, and the day's when it reaches 26", seq(20, 1) + seq(20, 1, start=7200, first=100), [(19, 1, 600), (19, 1, 3600), (7205, 1, 86400), (7219, 1, 600), (7219, 1, 3600)]),
]
go = lambda n, gap, place="www.shop%d-made-up.com", byt=5000, start=0, first=0, dev=1: [(start + i * gap, dev, place % (first + i) if "%" in place else place, byt) for i in range(n)]
# what, steps (minute, device, place, bytes sent; under 500 bytes stands for an attempt without an answer), expected (minute, device). "1.0.7.9"
# is an address for which the device got no name; it counts as its /24
PLACES = [
    ("47 places in an hour", go(47, 1), []),
    ("48 places in an hour", go(48, 1), [(47, 1)]),
    ("48 places over 23 hours", go(48, 29), [(47 * 29, 1)]),
    ("200 places in an hour: one report", go(200, 0.25), [(11, 1)]),
    ("30 places, each visited 40 times", [s for i in range(40) for s in go(30, 1, start=i * 30)], []),
    ("100 hosts of one registered domain", go(100, 1, "h%d.cdn-made-up.net"), []),
    ("48 hosts of a domain with 3 letters count as 48, as above", go(48, 1, "h%d.qqx.com"), [(47, 1)]),
    ("48 networks without a name", go(48, 1, "1.0.%d.9"), [(47, 1)]),
    ("100 addresses of one network without a name", go(100, 1, "1.0.7.%d"), []),
    ("24 names and 24 networks without a name", go(24, 1) + go(24, 1, "1.0.%d.9", start=30), [(53, 1)]),
    ("200 attempts without an answer", go(200, 1, "1.0.%d.9", byt=60), []),
    ("two devices with 30 places each", go(30, 1) + go(30, 1, first=100, dev=2), []),
    ("47 places, and one more after 24 hours", go(47, 1) + go(1, 1, start=1440, first=100), []),
]
OPEN = [
    "A device on the bench that is a smart TV or a streaming box: no report from the places rule, whatever its count. The names rule may report it.",
    "A device whose class is not known, a computer or a phone: counted for the daily highest reading, no report from either rule.",
    "After a restart both counts start at zero: 30 places, a restart, 30 other places in the same day give no report. This is a known blind spot.",
    "24 places at hour 23 and 24 others at hour 25, after a first contact at hour 0: no report with our window, which starts at the first contact. A count over the last 24 hours would report. Both are right; please say which you built.",
]


def names(steps):
    out = []
    for dev in sorted({s[1] for s in steps}):
        f = sorted((t, F.domain(n)) for t, d, n, c, w in steps if d == dev and c == NX and w == UP and F.domain(n))
        out += [(t, dev, w) for t, w in F.alerts(f, LIM)]
    return sorted(out)


def places(steps):
    out = []
    for dev in sorted({s[1] for s in steps}):
        ip = lambda p: all(x.isdigit() for x in p.split(".")); ev = []; key = {}
        for m, d, p, b in sorted(steps):
            if d == dev: ev.append((int(m), p.rsplit(".", 1)[0] + "/24" if ip(p) else P.N.u.registered_domain(p), b))
        out += [(sorted(x)[47], dev) for _, x in P.windows(ev, 1440) if len(x) >= 48]
    return sorted(out)


def main(say):
    bad = 0
    for title, cases, f in (("NAMES THAT DO NOT EXIST: (second, device, window)", NAMES, names), ("MANY PLACES: (minute, device)", PLACES, places)):
        if say: print(title)
        for i, (what, steps, want) in enumerate(cases, 1):
            got = f(steps); bad += got != want
            if say or got != want: print("%s %2d %s: %d steps -> %s%s" % ("ok  " if got == want else "FAIL", i, what, len(steps), got or "quiet", "" if got == want else ", expected %s" % want))
    if say: print("NOT IN THE SEQUENCES, please check by hand:"); print("\n".join("  - " + o for o in OPEN))
    print("%s (%d and %d cases)" % ("FAIL" if bad else "PASS", len(NAMES), len(PLACES))); return bad


if __name__ == "__main__": sys.exit(bool(main(sys.argv[1:] != ["--selftest"])))
