# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 111 section 7: score the held-out run. Reads slowscan outputs, prints counts only.
Usage: heldout.py <folder with ctu-<capture>.tsv and unsw-<device>.tsv>"""
import collections, glob, os, sys

# infected machines per capture, from the publisher's README files
BOTS = {"43": ["165"], "44": ["165"], "47": ["165"], "54": ["165"],
        "50": ["165", "191", "192", "193", "204", "205", "206", "207", "208", "209"]}


def load(f):
    al, s = collections.defaultdict(list), None
    for l in open(f):
        p = l.rstrip("\n").split("\t")
        if p[0] == "R":
            al[p[2]].append((p[3], int(p[4]), int(p[5]), int(p[7])))
        elif p[0] == "S":
            s = dict(x.split("=") for x in p[2].split())
    assert s, "no summary line: " + f
    return al, s


hit = {"slow": {}, "r133": {}}
for c, ips in BOTS.items():
    al, s = load(f"{sys.argv[1]}/ctu-{c}.tsv")
    for m in hit:
        got = {a for a, *_ in al[m]}
        for i in ips:
            hit[m][c, i] = "147.32.84." + i in got
    print(c, "bots", len(ips), {m: sum(hit[m][c, i] for i in ips) for m in hit}, "ports", dict(collections.Counter(p for _, p, *_ in al["slow"]).most_common(6)))
n, k = len(hit["slow"]), sum(hit["slow"].values())
caps = {c for (c, _), h in hit["slow"].items() if h}
print("P1:", k, "/", n, "bots,", len(caps), "/ 5 captures", "PASS" if k / n >= 0.70 and len(caps) >= 3 else "FAIL")
print("P3 (reported): bots rule 133 sees:", sum(hit["r133"].values()), "; only the slow rule sees:", sum(h and not hit["r133"][u] for u, h in hit["slow"].items()))
print("P4 (reported): new families, Rbot (44):", hit["slow"]["44", "165"], "DonBot (47):", hit["slow"]["47", "165"])
days = alerts = 0
who = collections.Counter()
fs = sorted(glob.glob(sys.argv[1] + "/unsw-*.tsv"))
assert len(fs) == 27, len(fs)
for f in fs:
    al, s = load(f)
    days += int(s["active_days"])
    for _, p, _, d in al["slow"]:  # one source and port can count once a day
        alerts += d
        who[os.path.basename(f)[5:].rsplit("_", 1)[0], p] += d
print("home devices 27, device-days", days, "alerts", alerts, dict(who), "P2: %.4f" % (alerts / days), "PASS" if alerts / days <= 0.14 else "FAIL")
