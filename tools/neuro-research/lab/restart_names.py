#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 139: how high does the many-places count go after the kernel has lost its names, and how long must it wait?

Input is what lab/new_place.py read saved (the tables of docs 122, 124 and 138). Counts only; no name and no place is printed.
A restart is tried at every STEP hours of a device's time (7, so that the restarts walk through every hour of the day). From the restart on the counter starts empty and a name is known
only if the device looked it up after the restart. Ways of counting a place whose name is not known:
  today      its network (/24, /48), as the kernel does
  grace Q    not counted in the first Q hours after the restart, then its network
  named      never counted (a grace without end)
Reading = the most different places in any 24 hours (1,441 minutes) within the same HORIZON (120 hours) after the restart for every
way, from 1 byte. The share of restarts is taken only over restarts with a whole horizon inside the recording and traffic in it.
"plain": an answer in the minute of the traffic counts as known for that whole minute. "strict": the frames before it also
count as unnamed (doc 138). No restart at all is the line "none": doc 138's count by name, and the estimate for names that are SAVED across a restart.

Usage: restart_names.py run <out dir> <cut.tsv> LIMIT      restart_names.py --selftest"""
import bisect, collections, multiprocessing, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import many_places as M  # noqa: E402
N = M.N
STEP, GRACES, FOREVER = 7, (1, 6, 24, 72), 1 << 30                                  # hours
BIG, HORIZON = 1 << 30, 120 * 60                                                    # minutes read after a restart, the same for every way


def prepare(d):
    """(sent [(minute, address)] in order of time, lookups {address: ([minutes], {minute: {registered domains}})})"""
    look = collections.defaultdict(lambda: ([], collections.defaultdict(set)))
    for m, a, n in sorted(map(tuple, d["dns"])):
        if not look[a][0] or look[a][0][-1] != m: look[a][0].append(m)
        look[a][1][m].add(N.u.registered_domain(n))
    return sorted({(m, a) for a, m, n in d["vol"] if n >= 1}), dict(look)


def places(sent, look, t, q, strict, lo=0, hi=1 << 40):
    """[(minute, place, BIG)] for a restart at minute t (None: no restart) with a grace of q hours, minutes lo <= m < hi"""
    out = []; t0 = -1 if t is None else t; i = bisect.bisect_left(sent, (max(lo, t0),)); free = t0 + q * 60
    while i < len(sent) and sent[i][0] < hi:
        m, a = sent[i]; i += 1
        net = a[:6] + "/24" if len(a) == 8 else a[:12] + "/48"; ms, by = look.get(a, ((), {}))
        j = bisect.bisect_right(ms, m); known = j and ms[j - 1] >= t0
        ks = set(by[ms[j - 1]]) if known else set()
        if strict and known and ms[j - 1] == m:                 # answered in this very minute: what held before it counts too
            if j > 1 and ms[j - 2] >= t0: ks |= by[ms[j - 2]]
            else: known = False
        if not known and (t is None or m >= free): ks.add(net)
        out.extend((m, k, BIG) for k in sorted(ks))                # BIG: counts whatever many_places.TALK is in a worker process
    return out


def top(sent, look, t, q, strict):
    return M.slide(places(sent, look, t, q, strict, hi=1 << 40 if t is None else t + HORIZON), 1 << 30)[0]


def starts(sent, step=None):
    """[(restart minute, whether it counts for the share: a whole horizon inside the recording, with traffic in it)]"""
    out = []
    for t in range(sent[0][0] // 60 * 60, sent[-1][0], (step or STEP) * 60):
        i = bisect.bisect_left(sent, (t,)); out.append((t, t + HORIZON <= sent[-1][0] and i < len(sent) and sent[i][0] < t + HORIZON))
    return out


def device(arg):
    """per way of counting and per rule for the minute: (highest reading over all restarts, counted restarts that reach lim, counted restarts)"""
    d, lim = arg; sent, look = prepare(d); res = {}
    if not sent: return res
    st = starts(sent)
    for strict in (False, True):
        res["none", strict] = (top(sent, look, None, 0, strict), 0, 0)
        for way, q in [("today", 0)] + [("grace %d h" % q, q) for q in GRACES] + [("named", FOREVER)]:
            r = [(top(sent, look, t, q, strict), full) for t, full in st]
            res[way, strict] = (max(x for x, _ in r), sum(1 for x, full in r if full and x >= lim), sum(1 for _, full in r if full))
    return res


def call(lim, plain):
    """the outcome of doc 139, section 4, from the plain readings {way: highest over all devices}"""
    if plain["today"] < lim: return "IN THIS ESTIMATE A RESTART STAYS BELOW %d (highest %d, %d below)" % (lim, plain["today"], lim - plain["today"])
    for q in GRACES:
        x = plain["grace %d h" % q]
        if x < lim: return "THE SHORTEST GRACE BELOW %d IN THIS ESTIMATE IS %d HOURS (highest %d, %d below)" % (lim, q, x, lim - x)
    x = plain["named"]
    return "NAMED ONLY (highest %d, %d below)" % (x, lim - x) if x < lim else "NO REMEDY OF THESE"


def run(D, lim):
    with multiprocessing.Pool(min(12, len(D))) as p: R = p.map(device, [(d, lim) for d in D.values()])
    ways = ["none", "today"] + ["grace %d h" % q for q in GRACES] + ["named"]; plain = {}
    for strict in (False, True):
        for x in R:                                             # the same horizon for every way: less counted can never read higher
            v = [x[w, strict][0] for w in ways[1:]] if x else []
            assert v == sorted(v, reverse=True), v
        for w in ways:
            r = [x[w, strict] for x in R if x]; tops = sorted((x[0] for x in r), reverse=True); tried = sum(x[2] for x in r)
            if not strict: plain[w] = tops[0]
            print("%-6s %-22s highest readings %s, devices at %d or more: %d, restarts that reach it: %d of %d counted%s"
                  % ("strict" if strict else "plain", "none (names saved)" if w == "none" else w, tops[:5], lim, sum(1 for t in tops if t >= lim), sum(x[1] for x in r), tried,
                     "" if not tried else " (%.1f%%)" % (100 * sum(x[1] for x in r) / tried)))
    c = call(lim, plain); print("devices %d; names saved would read %d; OUTCOME: %s" % (len(D), plain["none"], c)); return c


def selftest():
    a = lambda i: "%08x" % (0x01000000 + i * 256); T = 17000 * 1440
    # one service on 60 addresses in 60 networks, looked up once at the start; the device talks to all of them every two hours
    d = {"dns": [(T, a(i), "x%d.service.example" % i) for i in range(60)], "vol": [[a(i), T + h * 120 + i, 9] for i in range(60) for h in range(120)]}
    s, l = prepare(d); t = T + 600
    assert top(s, l, None, 0, False) == 1                                                        # no restart: one place
    assert top(s, l, t, 0, False) == 60                                                          # restart, today: 60 networks
    assert top(s, l, t, 6, False) == 60 and top(s, l, t, FOREVER, False) == 0                    # never looked up again: a grace only delays it
    d["dns"] += [(t + 300 + i, a(i), "x%d.service.example" % i) for i in range(60)]              # looked up again five to six hours after the restart
    s, l = prepare(d)
    assert top(s, l, t, 0, False) == 61 and top(s, l, t, 1, False) == 61                         # too short a grace: networks and the name
    assert top(s, l, t, 6, False) == 1 and top(s, l, t, FOREVER, False) == 1                     # a grace longer than the time to look up again
    assert top(s, l, None, 0, False) == 1
    # the minute rule: an answer and traffic in the same minute after a restart
    d2 = {"dns": [(T + 5, a(1), "one.example.com")], "vol": [[a(1), T + 5, 9], [a(1), T + 6, 9]]}; s, l = prepare(d2)
    assert [k for _, k, _ in places(s, l, T, 0, False)] == ["example.com", "example.com"]
    assert [k for _, k, _ in places(s, l, T, 0, True)] == ["010001/24", "example.com", "example.com"]
    assert [k for _, k, _ in places(s, l, T, 1, True)] == ["example.com", "example.com"]         # inside the grace the unnamed part is not counted
    assert [k for _, k, _ in places(s, l, T + 6, 0, False)] == ["010001/24"]                     # traffic before the restart is not counted, its name is lost
    d3 = {"dns": [(T + 1, a(1), "old.example.com"), (T + 5, a(1), "new.example.org")], "vol": [[a(1), T + 5, 9]]}; s, l = prepare(d3)
    assert [k for _, k, _ in places(s, l, T, 0, True)] == ["example.com", "example.org"] and [k for _, k, _ in places(s, l, T + 3, 0, True)] == ["010001/24", "example.org"]
    # a daily habit: 60 addresses looked up at 04:00 and used at 05:00 every day. Restarts every 6 hours never fall between the two
    day = lambda h, i: T + 1440 * (i // 60) + h * 60 + i % 60
    d5 = {"dns": [(day(4, 60 * k), a(i), "x%d.service.example" % i) for k in range(30) for i in range(60)], "vol": [[a(i), day(5, 60 * k), 9] for k in range(30) for i in range(60)] + [[a(99), T, 9]]}      # one frame at midnight sets the first restart there
    s, l = prepare(d5)
    assert max(top(s, l, t, 0, False) for t, _ in starts(s, 6)) <= 2 and max(top(s, l, t, 0, False) for t, _ in starts(s, 7)) >= 60 and top(s, l, T + 270, 0, False) >= 60
    # the share: only restarts with a whole horizon inside the recording and traffic in it
    s2 = [(T, a(1)), (T + 600, a(1)), (T + 20000, a(1))]
    assert starts(s2)[0] == (T, True) and starts(s2)[2] == (T + 840, False) and starts(s2)[-1][1] is False and [f for _, f in starts(s2)].count(True) == 2
    P = lambda *v: dict(zip(["today"] + ["grace %d h" % q for q in GRACES] + ["named"], v))
    assert call(48, P(47, 0, 0, 0, 0, 0)) == "IN THIS ESTIMATE A RESTART STAYS BELOW 48 (highest 47, 1 below)"
    assert call(48, P(60, 60, 47, 47, 47, 40)) == "THE SHORTEST GRACE BELOW 48 IN THIS ESTIMATE IS 6 HOURS (highest 47, 1 below)"
    assert call(48, P(60, 60, 60, 60, 60, 40)) == "NAMED ONLY (highest 40, 8 below)" and call(48, P(60, 60, 60, 60, 60, 48)) == "NO REMEDY OF THESE"
    assert run({"x_1": d, "y_1": d2}, 48) .startswith("NAMED ONLY")                               # restarts after the last lookup never learn the names again
    d4 = dict(vol=[[a(i), T + h * 60 + i, 9] for i in range(60) for h in range(240)], dns=[(T + h * 240 + i, a(i), "x%d.service.example" % i) for i in range(60) for h in range(60)])   # talks every hour, looks up every four hours
    assert run({"x_1": d4, "y_1": d2}, 48).startswith("THE SHORTEST GRACE BELOW 48 IN THIS ESTIMATE IS 6 HOURS")
    print("PASS")


if __name__ == "__main__":
    A = sys.argv[1:]
    if A[0] == "--selftest": selftest()
    else:
        C = N.cuts(A[2]); D = N.load(A[1], C); assert len(D) == len(C)
        run(D, int(A[3]))
