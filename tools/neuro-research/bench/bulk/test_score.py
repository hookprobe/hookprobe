# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 115: score.py on made-up tables."""
import os, subprocess, sys, tempfile
S = os.path.join(os.path.dirname(os.path.abspath(__file__)), "score.py")
DAY = 19411
def go(files, frames=None, done=True, lost=0):
    with tempfile.TemporaryDirectory() as t:
        os.mkdir(t + "/o")
        if done: open(t + "/o/COMPLETE", "w")
        for l, rows in files.items():
            open(f"{t}/o/{l}.tsv", "w").write("".join("\t".join(map(str, r)) + "\n" for r in rows) + f"S\t{l}\tframes=9 cut=0 len0=0 copies=0 v6_up=0 v6_down=0 v6_unclear=0 v6_admin=0 v6_admin_lost={lost if l.startswith('home') else 0}\n")
        open(t + "/F", "w").write("".join(f"{l} {(frames or {}).get(l, 9)}\n" for l in files))
        open(t + "/D", "w").write("gate iphone 2023-02-24\nseal iphone 2023-02-25\n")
        p = subprocess.run([sys.executable, "-I", S, t + "/o", t + "/F", t + "/D"], capture_output=True, text=True)
        return p.stdout + p.stderr
D = lambda l, day, src, slots=144, up=10**6, admin=1: ("D", l, day, src, slots, 9, up, up, up, 1, admin, 7)
A = lambda l, rule, src, day, port=443: ("A", l, rule, src, day * 86400 + 5.0, port, 6)
H = lambda l, mac, *src: [("H", l, mac, x, 5) for x in src]
P, O = "10.0.0.2", "192.168.10."
base = {"home-Cam_1": H("home-Cam_1", "1", P) + H("home-Cam_1", "99", "10.0.0.1") + [D("home-Cam_1", DAY + i, P) for i in range(10)],
        "office-Thursday": [D("office-Thursday", DAY, O + str(i)) for i in (5, 8, 9, 12, 77)] + [A("office-Thursday", "117", O + "8", DAY), A("office-Thursday", "118m", O + "77", DAY)],
        "iphone-01": [D("iphone-01", DAY + i, P) for i in range(5)] + [D("iphone-01", DAY, "10.0.0.1", up=5)] + [A("iphone-01", "118m", P, DAY + 1), A("iphone-01", "118m", "10.0.0.1", DAY)]}
bad = 0
def check(n, out, *want):
    global bad
    for w in want:
        if w not in out: bad += 1; print("FAIL", n, "|", w, "\n", out)
o = go(base)   # DAY + 1 is 2023-02-24: left out
check("clean", o, "117 overall: PASS", "118 overall: PASS", "home   0 alerts (device and day) in 10.00", "office 0 alerts (device and day) in 3.00", "phone  0 alerts (device and day) in 4.00", "'office taken 117': 1", "'office other 118m': 1", "'phone taken 118m': 1", "'phone other 118m': 1", "118 phone, no day left out (reported): 1 alerts in 5.00 full days, 0.200 per 24 h, above", "117 phone, no day left out (reported): 0 alerts in 5.00", "'office bytes to multicast, broadcast, 169.254': 21")
f = dict(base); f["iphone-01"] = base["iphone-01"] + [A("iphone-01", "118m", P, DAY), A("iphone-01", "118s", P, DAY)]
check("one phone day, two windows", go(f), "118 phone  1 alerts (device and day) in 4.00 full days, 0.250 per 24 h: FAIL", "118 overall: FAIL", "'118m': 1, '118s': 1", "117 overall: PASS")
f = dict(base); f["home-Cam_1"] = H("home-Cam_1", "1", P, "10.0.0.7") + H("home-Cam_1", "99", "10.0.0.1") + [D("home-Cam_1", DAY + i, P, up=49 * 10**6) for i in range(5)] + [D("home-Cam_1", DAY + 4, "10.0.0.7", slots=20)] + [D("home-Cam_1", DAY + i, f"10.0.0.{9 + k}") for i in range(5) for k in range(4)] + [A("home-Cam_1", "118m", "10.0.0.9", DAY)]
check("neighbours in a home file, and a second address", go(f), "118 home    [0, 0, 0, 5, 0]", "'home device_days': 5", "118 home   0 alerts (device and day) in 5.00", "'home other 118m': 1")
f = dict(f); f["home-Cam_1"] = f["home-Cam_1"] + [A("home-Cam_1", "118m", "10.0.0.7", DAY + 4)]
check("alert on the second address", go(f), "118 home   1 alerts (device and day) in 5.00", "'home other 118m': 1")
f = dict(base); f["home-Cam_1"] = base["home-Cam_1"][1:]
check("device not in its file", go(f), "STOP, the device's hardware address is not in its file: home-Cam_1")
f = {k: v for k, v in base.items() if k != "home-Cam_1"}; f["home-Cam_18B7aF"] = H("home-Cam_18B7aF", "18b7af", P) + [D("home-Cam_18B7aF", DAY + i, P) for i in range(5)] + [A("home-Cam_18B7aF", "118m", P, DAY)]
check("capital letters in the file name", go(f), "118 home   1 alerts (device and day) in 5.00")
f = dict(base); f["iphone-01"] = base["iphone-01"] + H("iphone-01", "7", P, "10.0.0.3") + [A("iphone-01", "118m", "10.0.0.3", DAY)]
check("phone with a second address", go(f), "118 phone  1 alerts")
f["iphone-01"] = base["iphone-01"] + H("iphone-01", "7", P, "10.0.0.3", "10.0.0.4", "10.0.0.5") + [A("iphone-01", "118m", "10.0.0.3", DAY)]
check("router", go(f), "118 phone  0 alerts", "'phone other 118m': 2")
f = dict(base); f["home-Cam_1"] = base["home-Cam_1"] + [A("home-Cam_1", "118s", P, DAY + i) for i in range(2)]
check("camera", go(f), "118 home   2 alerts (device and day) in 10.00 full days, 0.200 per 24 h: FAIL", "('118', 'Cam')")
f = dict(base); f["iphone-01"] = [D("iphone-01", DAY + i, P, admin=0) for i in range(5)]
check("nothing to see", go(f), "117 phone  0 alerts (device and day) in 4.00 full days, 0.000 per 24 h: NOT TESTED (no inside", "117 overall: NOT SETTLED")
f = dict(base); f["iphone-01"] = [D("iphone-01", DAY, P)]
check("little time", go(f), "118 phone  0 alerts (device and day) in 1.00 full days, 0.000 per 24 h: NOT TESTED;", "118 overall: NOT SETTLED")
f = dict(base); f["office-Thursday"] = [D("office-Thursday", DAY, O + str(i), up=u, admin=0) for i, u in ((5, 5500000), (9, 20 * 10**6), (12, 49 * 10**6))]
check("margins", go(f), "118 office  [0, 1, 1, 1, 0]", "117 office  [0, 3, 0, 0, 0]", "118 home    [10, 0, 0, 0, 0]", "'office device_days_with_admin_syns': 0", "'home device_days_with_admin_syns': 10", "'office device_days': 3")
check("packet count", go(base, {"iphone-01": 8}), "STOP, packet count: iphone-01")
f = dict(base); f["office-Thursday"] = base["office-Thursday"] + [D("office-Thursday", DAY, O + "50"), A("office-Thursday", "118ml", O + "50", DAY)] + [("E", "office-Thursday", "118", O + str(i), DAY * 86400 + 9.0) for i in (50, 50, 8)]
check("server, events", go(f), "Thursday .50 118ml': 1", "'118ml': 1", "{'office 118': 2}", "118 office 1 alerts (device and day) in 4.00")
f = dict(base); f["home-Cam_1"] = base["home-Cam_1"] + [A("home-Cam_1", "117u", P, DAY + i) for i in range(5)]
check("neighbour counted twice", go(f), "117 home   0 alerts (device and day) in 10.00 full days, 0.000 per 24 h: NOT FULLY TESTED", "117 overall: NOT SETTLED", "'home yes 117u': 5")
f["home-Cam_1"] = f["home-Cam_1"] + [A("home-Cam_1", "117", P, DAY + i) for i in range(5)]
check("a certain alert still fails", go(f), "117 home   5 alerts (device and day) in 10.00", "117 overall: FAIL")
check("ipv6 lost", go(base, lost=2), "117 home   0 alerts (device and day) in 10.00 full days, 0.000 per 24 h: NOT FULLY TESTED", "117 overall: NOT SETTLED", "118 overall: PASS")
check("unfinished", go(base, done=False), "STOP, the run did not complete")
print("score self-test", "FAIL" if bad else "PASS"); sys.exit(bool(bad))
