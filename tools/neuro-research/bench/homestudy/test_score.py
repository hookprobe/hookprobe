# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Tests of score.py on made-up counts. Usage: python3 -I test_score.py"""
import contextlib, importlib.util, io, math, os, sys, tempfile

spec = importlib.util.spec_from_file_location("score", os.path.join(os.path.dirname(os.path.abspath(__file__)), "score.py"))
score = importlib.util.module_from_spec(spec); spec.loader.exec_module(score)
KINDS = ["phone"] * 3 + ["computer"] * 3 + ["camera"] * 3 + ["console"]
fails = 0


def run(alerts=(), days=14, slots=144, kinds=KINDS, admin=1, lost={}, test={}, dead={}, filt={}, extra=(), v6="placed"):
    d = tempfile.mkdtemp(); os.mkdir(d + "/closed")
    with open(d + "/health.tsv", "w") as h, open(d + "/closed/counts.tsv", "w") as c:
        for n in range(1, days + 1):
            print("H", f"day={n}", f"segment={n}", "hours=24", f"test={test.get(n, '5/5')}", "frames=9900", f"lost={lost.get(n, 0)}", f"dead={dead.get(n, '')}", f"filter_agrees={filt.get(n, '-')}", sep="\t", file=h)
            for i, k in enumerate(kinds, 1): print("C", n, n, i, k, f"slots={slots}", "m60=5", "m900=6", "peers=1", f"admin={admin}", "slow=2", "syn_out=3", "v6_up=7", f"v6={v6}", sep="\t", file=c)
            print("T", n, n, "http_responses=4", "elf_lan=0", "v6_unplaced=1", "v6_unnamed=0", sep="\t", file=c)
        for r, n, dv in alerts: print("A", n, n, r, dv, 1, sep="\t", file=c)
        for x in extra: print(*x, sep="\t", file=c)
    o = io.StringIO()
    with contextlib.redirect_stdout(o): score.main(d)
    return o.getvalue()


def line(o, r): return next(l for l in o.splitlines() if l.startswith(r + ":"))
def ok(name, good, info=""):
    global fails
    fails += not good
    print("ok  " if good else "FAIL", name, "" if good else info)


many = lambda r, k: [(r, 1 + i // 10, 1 + i % 10) for i in range(k)]
o = run()
ok("quiet home: five passes on 140 device-days", o.count("PASS in this home") == 5 and "full device-days 140.00" in o and "0.021" in line(o, "118"), o)
ok("19 alerts pass, 20 fail", "PASS" in line(run(many("118", 19)), "118") and "FAIL" in line(run(many("118", 20)), "118"))
ok("one rule's failure is not another's", "PASS" in line(run(many("118", 20)), "slow"))
ok("the upper limit is Poisson", all(abs(score.upper(n) - v) < 0.01 for n, v in ((0, 2.996), (1, 4.744), (7, 13.148), (12, 19.443))), [score.upper(n) for n in (0, 1, 7, 12)])
ok("an alert written for two segments counts once", "1 alerts" in line(run([("118", 1, 1), ("118", 1, 1)]), "118"))
ok("under 100 device-days there is no verdict", run(slots=100).count("NO VERDICT, too little") == 5 and "PASS" in run(slots=103))
ok("two phones are not enough", "NO VERDICT" in line(run(kinds=["phone"] * 2 + ["computer"] * 8), "118"))
ok("two computers and a console are enough", "PASS" in line(run(kinds=["phone"] * 7 + ["computer"] * 2 + ["console"]), "118"))
ok("117 without a connection is not tested", "NOT TESTED" in line(run(admin=0), "117") and "PASS" in line(run(admin=0), "118"))
o = run([("118", 3, dv) for dv in range(1, 11)] + [("118", 4, dv) for dv in range(1, 11)], lost={3: 200, 4: 200})
ok("alerts on days of lost frames can fail a rule", "0 alerts" in line(o, "118").split(";")[0] and "20 alerts" in line(o, "118") and "FAIL" in line(o, "118") and "frames lost 2" in o, o)
ok("more than 2 such days: no verdict for 118 only", (lambda o: "NO VERDICT, too many" in line(o, "118") and "PASS" in line(o, "slow"))(run(lost={3: 200, 4: 200, 5: 200})))
ok("1% lost is still a good day; unknown is not", "frames lost 0" in run(lost={3: 100}) and "frames lost 1" in run(lost={3: 101}) and "frames lost 1" in run(lost={3: "unknown"}))
o = run([("mirai", 2, 1)], test={2: "4/5"})
ok("a day whose live test failed counts nowhere", "0 alerts" in line(o, "mirai") and "failed 1" in o and "device-days 130.00" in o and "'new connections to the outside': 390" in o, o)
ok("nor a day with a dead counter", "failed 1" in run(dead={5: "bulk"}))
o = run([("118", 1, 10), ("118", 1, 1)])
ok("a type with fewer than 3 devices is joined", "console" not in o and "'118 types with fewer than 3 devices': 1" in o and "'118 phone': 1" in o, o)
o = run(extra=[("V", 1, 1, 4, "also_without_ipv6=0"), ("V", 2, 2, 4, "also_without_ipv6=1"), ("X", 1, 1, "118", "differ=2")], v6="not_measured")
ok("IPv6 and the second counters are reported", "alert on 2 device-days, 1 of them only then" in o and "'118': 2" in o and "not measured: 10" in o and "'placed': 980" in o, o)
ok("a filter check that differs is reported", "3 segments compared, 1 differ" in run(filt={1: "yes", 2: "NO", 3: "yes"}) and "0 segments compared, 0 differ" in run())
print("PASS" if not fails else f"{fails} FAILED"); sys.exit(fails > 0)
