#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 136: names that TVs of two makers look up again and again, as proposals for our own list. The rule only proposes.

  tv_names.py propose DIR OUR_BLOCK OUR_ALLOW OUT.tsv     DIR holds the five saved tables (<tv>.json with "dns": rows of minute, answer address, name)
  tv_names.py --selftest

Reads the names, the minutes and which TV. Loads our own free list and no other list. Answer addresses and byte counts are not used.
A row is not a lookup: a name counts once a minute, and hours come from the minutes. Rule and platform list: doc 136, sections 1 and 8; neither
is changed after the first run."""
import collections, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gate as G  # noqa: E402
MAKER = {"fire": ("Amazon", "Fire TV"), "hisense": ("Hisense", "Google TV"), "sony": ("Sony", "Google TV"), "sony-nonacr": ("Sony", "Google TV"), "tcl-nonacr": ("TCL", "Google TV")}
HOURS, MAKERS, MOST, FIRST_MINUTE = 5, 2, 150, 16801 * 1440   # rows before 2016 come from a wrong clock (doc 122)
PLATFORM = """sony.com sony.net sony.co.jp sonyentertainmentnetwork.com playstation.com playstation.net hisense.com hismarttv.com vidaa.com vidaahub.com
tcl.com tclclouds.com tcljd.com
google.com googleapis.com gstatic.com googleusercontent.com googlevideo.com ggpht.com gvt1.com gvt2.com gvt3.com android.com youtube.com ytimg.com
youtube-nocookie.com withgoogle.com pki.goog goog
amazon.com amazon.co.uk amazon.de amazon.fr amazon.it amazon.es amazon.nl amazon.se amazon.pl amazon.ca amazon.com.mx amazon.com.br amazon.co.jp amazon.in
amazon.com.au amazon.sg amazon.ae amazon.sa amazon.com.tr amazon.eg amazon.com.be
amazonaws.com amazonvideo.com primevideo.com pv-cdn.net aiv-cdn.net aiv-delivery.net media-amazon.com ssl-images-amazon.com a2z.com amazon.dev cloudfront.net
amazontrust.com amazonalexa.com
netflix.com nflxvideo.net nflximg.net nflxext.com nflxso.net disneyplus.com disney-plus.net bamgrid.com dssott.com hulu.com apple.com mzstatic.com spotify.com
scdn.co roku.com max.com hbo.com twitch.tv ttvnw.net plex.tv tubi.tv tubitv.com tubi.io pluto.tv
akamai.net akamaihd.net akamaized.net akamaiedge.net edgekey.net edgesuite.net fastly.net cloudflare.com cloudflare.net ntp.org digicert.com letsencrypt.org
lencr.org sectigo.com globalsign.com usertrust.com""".split()
LOCAL = ("local", "lan", "home", "arpa", "internal", "localdomain", "invalid", "test")


def public(n): return "." in n and n.rsplit(".", 1)[-1] not in LOCAL


def platform(n): return any(n == d or n.endswith("." + d) for d in PLATFORM)


def propose(tables, ours):
    """tables: {tv: rows}. Returns (proposals, counts); a proposal is (name, tvs, makers, hours on the TV with the fewest, systems)."""
    hours, mins = collections.defaultdict(lambda: collections.defaultdict(set)), set()
    for tv, rows in tables.items():
        for m, _, n in rows:
            n = n.lower().rstrip(".")
            if m >= FIRST_MINUTE and public(n): hours[n][tv].add(m // 60); mins.add((tv, n, m))
    c = collections.Counter(names=len(hours), name_minutes=len(mins)); out = []
    for n, per in hours.items():
        often = {tv: len(h) for tv, h in per.items() if len(h) >= HOURS}
        if len({MAKER[tv][0] for tv in per}) < MAKERS: c["one maker only"] += 1; continue
        if len({MAKER[tv][0] for tv in often}) < MAKERS: c["two makers, not often enough"] += 1; continue
        v = G.verdict(n, ours)
        if v == "blocked": c["already blocked by our list"] += 1; continue
        if v != "passed": c["on our never-block or exception list"] += 1; continue
        if platform(n): c["below a platform domain"] += 1; continue
        systems = {MAKER[tv][1] for tv in often}
        out.append((n, len(often), len({MAKER[tv][0] for tv in often}), min(often.values()), "both systems" if len(systems) == 2 else "Google TV only"))
    out.sort(key=lambda r: (-r[1], -r[3], r[0])); c["proposed by the rule"] = len(out)
    if len(out) > MOST: c["cut, above %d" % MOST] = len(out) - MOST; out = out[:MOST]
    c["stopped on the data that found them, name-minutes"] = sum(1 for tv, n, m in mins if n in {r[0] for r in out})
    return out, c


def selftest():
    z = FIRST_MINUTE; rows = lambda n, k, step=60: [(z + i * step, "192.0.2.%d" % (i % 3), n) for i in range(k)]
    T = {"fire": rows("ads.thirdparty.example", 6) + rows("ads.thirdparty.example", 6) + rows("x.amazon.com", 9) + rows("known.example", 9) + rows("kept.example", 9) + rows("rare.example", 2) + rows("burst.example", 40, 1),
         "tcl-nonacr": rows("ads.thirdparty.example", 5) + rows("x.amazon.com", 9) + rows("known.example", 9) + rows("kept.example", 9) + rows("rare.example", 9) + rows("burst.example", 40, 1) + rows("g.example", 7),
         "sony": rows("g.example", 7) + rows("s.example", 9), "sony-nonacr": rows("s.example", 9), "hisense": [(5, "192.0.2.1", "old.example")] + rows("printer.local", 9)}
    p, c = propose(T, ({"known.example"}, {"kept.example"}))
    assert [r[0] for r in p] == ["g.example", "ads.thirdparty.example"], p                       # two makers, five hours each, not ours, not a platform's
    assert p[1][1:] == (2, 2, 5, "both systems") and p[0][4] == "Google TV only"                 # the same row twice counts once; system named
    assert c["below a platform domain"] == 1 and c["already blocked by our list"] == 1 and c["one maker only"] == 1    # s.example: two Sony sets are one maker
    assert c["two makers, not often enough"] == 2                                                # rare (2 hours on one), burst (40 minutes are one hour)
    assert c["on our never-block or exception list"] == 1 and c["names"] == 8 and c["stopped on the data that found them, name-minutes"] == 6 + 5 + 7 + 7 and platform("a.b.goog") and not platform("notgoogle.com")
    print("PASS")


if __name__ == "__main__":
    a = sys.argv[1:]
    if a == ["--selftest"]: selftest()
    elif len(a) == 5 and a[0] == "propose":
        T = {tv: json.load(open(os.path.join(a[1], tv + ".json")))["dns"] for tv in MAKER}
        p, c = propose(T, G.lists(a[2], a[3]))
        with open(a[4], "w") as f: f.write("name\ttvs\tmakers\thours on the TV with the fewest\tsystems\n" + "".join("%s\t%d\t%d\t%d\t%s\n" % r for r in p))
        for k, v in c.items(): print("%s: %d" % (k, v))
        print("platform list: " + " ".join(PLATFORM))
    else: sys.exit(__doc__)
