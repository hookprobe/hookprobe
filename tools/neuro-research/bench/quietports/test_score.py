# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 127: self-test of score.py on made-up counts. Usage: python3 test_score.py"""
import os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import score
DAY = 20000


def run(home=0, office=0, phone=0, quiet=1, days=320, taken=0, left=0, other=0):
    with tempfile.TemporaryDirectory() as t:
        d = t + "/o"; os.mkdir(d); fr = []
        def put(label, rows): open(f"{d}/{label}.tsv", "w").write("".join("\t".join(map(str, r)) + "\n" for r in rows + [("S", label, "frames=9 cut=0 copies=0 v6_tries=0 v6_lost=0")])); fr.append(label + " 9")
        D = lambda l, day, ip, q=quiet, slots=144: ("D", l, day, ip, slots, 5, 1000, 3, q, q, q); A = lambda l, ip, day: ("A", l, ip, day * 86400 + 5, 40)
        put("home-cam_AABB", [D("h", DAY + i, "192.168.1.5") for i in range(days)] + [A("h", "192.168.1.5", DAY + i) for i in range(home)] + [A("h", "192.168.1.7", DAY)] * other + [("H", "h", "aabb", "192.168.1.5", 9)])
        put("office-Friday", [D("o", DAY, "192.168.10." + str(i)) for i in (3, 12, 16, 17, 19, 25, 50, 51)] + [A("o", "192.168.10.12", DAY)] * office + [A("o", "192.168.10.5", DAY)] * taken)
        put("office-Monday", [D("o", DAY - 4, x) for x in sorted(score.OFFICE)] + [A("o", x, DAY - 4) for x in sorted(score.OFFICE)[:max(office - 1, 0)]])
        put("iphone-01", [D("p", DAY + i, "10.0.0.2", 0) for i in range(2)] + [A("p", "10.0.0.2", DAY + i) for i in range(phone)] + [A("p", "10.0.0.2", DAY + 1)] * left + [("H", "p", "cc", "10.0.0.2", 9)])
        open(t + "/F", "w").write("\n".join(fr)); open(t + "/L", "w").write("gate iphone 2024-10-05\n" if left else ""); open(d + "/COMPLETE", "w"); return score.main(d, t + "/F", t + "/L")


P, F, S = "PASS", "FAIL", "NOT SETTLED (too few days)"
assert run() == {"home": P, "office and phones": P} and run(home=3)["home"] == P and run(home=4)["home"] == F
assert run(days=299)["home"] == S and run(quiet=0) == dict.fromkeys(("home", "office and phones"), "NOT TESTED (no inside try without an answer)")
assert run(office=3)["office and phones"] == P and run(office=4)["office and phones"] == F and run(office=3, phone=1)["office and phones"] == F
assert run(taken=9, other=9) == {"home": P, "office and phones": P}
print("PASS")
