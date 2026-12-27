#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 120: how often do Wi-Fi / smart-home devices go silent TOGETHER with no attack? Totals only.

A recording has no "device left" event, so silence stands in for it. Fixed before the first run:
  active minute  the device SENT at least one frame in that minute (days before its development cut only)
  drop           a minute with a frame, then >= SILENT minutes without one, and the device was active in at least
                 BUSY of the 60 minutes before (a device that seldom talks cannot be seen to vanish)
  watchable      the number of devices that meet the BUSY condition at that minute
  group          drops of different devices that start within WINDOW minutes; each drop belongs to one group
A group is "all" when every watchable device is in it (router or recording stopped), else "part".
Usage: dropoff_count.py minutes <pcap dir> <cut.tsv> <out dir> [--workers 8]   |   dropoff_count.py count <out dir>
       dropoff_count.py --selftest
"""
import array, bisect, collections, glob, multiprocessing as mp, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
SILENT, BUSY, WINDOW = 5, 30, 2


def _one(a):
    import unsw_to_d1 as u
    path, cut, out = a
    name = os.path.basename(path).split(".")[0]
    mac, seen, n = bytes.fromhex(name.rsplit("_", 1)[1]), set(), 0
    with open(path, "rb") as f:
        for ts, fr, lt in u.packets(f):
            if ts // 86400 < cut and fr[6:12] == mac:
                seen.add(int(ts // 60)); n += 1
    with open(os.path.join(out, name + ".min"), "wb") as o:
        array.array("q", sorted(seen)).tofile(o)
    return name, n, len(seen)


def drops(m):
    """[(minute of the last frame, silent minutes or None at the end)] for the sorted active minutes m."""
    r = []
    for i in range(len(m) - 1):
        gap = m[i + 1] - m[i] - 1
        if gap >= SILENT and i + 1 - bisect.bisect_left(m, m[i] - 59) >= BUSY:
            r.append((m[i], gap))
    return r


def busy(m, t):
    return bisect.bisect_right(m, t) - bisect.bisect_left(m, t - 59) >= BUSY


def groups(dev):
    ev = sorted((t, d, g) for d, m in dev.items() for t, g in drops(m))
    out, i = [], 0
    while i < len(ev):
        j, who = i, {}
        while j < len(ev) and ev[j][0] - ev[i][0] <= WINDOW:
            who.setdefault(ev[j][1], ev[j][2]); j += 1
        w = {d for d, m in dev.items() if busy(m, ev[i][0])} | set(who)
        out.append((ev[i][0], len(who), len(w), sorted(who.values())))
        i = j
    return out


def count(dev):
    mins = collections.Counter()
    for m in dev.values():
        a, lo = 0, 0
        for i, t in enumerate(m):
            while m[lo] < t - 59: lo += 1
            if i + 1 - lo >= BUSY: mins[t] += 1
    # a minute counts as watched when at least 3 devices were busy in it
    days = sum(v >= 3 for v in mins.values()) / 1440
    g = groups(dev)
    print("devices %d; days with at least 3 watchable devices: %.1f; watchable at once, most: %d" % (len(dev), days, max(mins.values(), default=0)))
    print("single drops: %d" % sum(x[1] for x in g))
    for k in (2, 3, 4, 5, 8):
        s = [x for x in g if x[1] >= k]
        al = [x for x in s if x[1] == x[2]]
        half = [x for x in s if x[1] * 2 >= x[2]]
        med = sorted(x[3][len(x[3]) // 2] for x in s)
        print("groups of >= %d: %d (%.3f a day); every watchable device: %d; at least half: %d; part: %d; silent minutes, median %s" % (
            k, len(s), len(s) / days if days else 0, len(al), len(half), len(s) - len(al), med[len(med) // 2] if med else "-"))


def selftest():
    a = list(range(0, 100)) + list(range(110, 200)); b = list(range(0, 101)) + list(range(120, 200)); c = list(range(0, 200))
    q = list(range(0, 200, 10))                      # seldom talks: never watchable, never a drop
    g = groups(dict(a=a, b=b, c=c, q=q))
    assert g == [(99, 2, 3, [10, 19])], g
    assert groups(dict(a=a, b=b))[0][1:3] == (2, 2)  # all of them
    assert drops(list(range(0, 50)) + list(range(54, 90))) == []   # 4 silent minutes are not a drop
    print("PASS")


if __name__ == "__main__":
    A = sys.argv[1:]
    if A[0] == "--selftest": selftest()
    elif A[0] == "minutes":
        w = int(A[A.index("--workers") + 1]) if "--workers" in A else 8
        cut = {l.split("\t")[0]: int(l.split("\t")[1]) for l in open(A[2]).read().splitlines()[1:]}
        os.makedirs(A[3], exist_ok=True)
        ps = sorted(glob.glob(A[1] + "/**/*.pcap*", recursive=True), key=os.path.getsize, reverse=True)
        jobs = [(p, cut[os.path.basename(p).split(".")[0]], A[3]) for p in ps if os.path.basename(p).split(".")[0] in cut]
        print("files %d, with a cut %d" % (len(ps), len(jobs)))
        with mp.Pool(w) as p:
            for r in p.imap_unordered(_one, jobs): print("%s: %d frames sent, %d active minutes" % r, flush=True)
    else:
        dev = {}
        for f in sorted(glob.glob(A[1] + "/*.min")):
            m = array.array("q"); m.frombytes(open(f, "rb").read()); dev[os.path.basename(f)] = list(m)
        count({d: m for d, m in dev.items() if m})
