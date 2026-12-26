# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 112: false alerts of the slow one-port rule and of elf_http on office computers (CIC-IDS2017). Counts only.
Usage: score.py <output folder of run.sh>"""
import collections, os, sys

DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday"]
# the publisher's list: 12 machines and the DNS/domain server
HOSTS = {"192.168.10." + str(i) for i in (3, 5, 8, 9, 12, 14, 15, 16, 17, 19, 25, 50, 51)}
# machines the publisher says an attacker controlled that day: reported apart, never counted as false alerts
TAKEN = {("Thursday", "192.168.10." + i) for i in ("8", "25")} | {("Friday", "192.168.10." + i) for i in ("5", "8", "9", "14", "15")}
BAR = 0.14
d = sys.argv[1]
assert os.path.exists(d + "/COMPLETE"), "the run did not complete"


def rows(f):
    r = [l.rstrip("\n").split("\t") for l in open(f)]
    s = [dict(x.split("=") for x in p[2].split()) for p in r if p[0] == "S"]
    assert len(s) == 1, f
    return r, s[0]


time = 0.0  # days of capture, summed over the counted machines
false, apart, other = {"slow": set(), "elf_http": set()}, collections.Counter(), collections.Counter()
top, info, seen, r133 = collections.Counter(), collections.Counter(), set(), set()
for day in DAYS:
    a, s = rows(f"{d}/slow-{day}.tsv")
    b, t = rows(f"{d}/drop-{day}.tsv")
    assert s["frames"] == s["kept"] == t["frames"] == t["kept"], day
    span = float(s["span_days"])
    time += span * sum((day, h) not in TAKEN for h in HOSTS)
    info["frames"] += int(s["frames"])
    for k in ("http_responses", "http_requests"):
        info[k] += int(t.get(k, 0))
    info["syn_out"] += int(s.get("syn_out", 0))
    hits = [(p[2], p[3], p[4]) for p in a if p[0] == "R"]
    hits += [("elf_http", p[4], "") for p in b if p[0] == "E" and p[3] == "elf_http" and p[8].startswith("out")]
    for k, h, port in hits:
        if h not in HOSTS:
            other[k, day] += 1
        elif k == "r133":
            r133.add((day, h, port))
        elif (day, h) in TAKEN:
            apart[k, day, h.rsplit(".", 1)[1], port] += 1
        else:
            false[k].add((day, h, port))  # one alert a day per machine (and port, for slow)
    for p in a:
        if p[0] == "M" and p[3] in HOSTS:
            seen.add((day, p[3]))
            if (day, p[3]) not in TAKEN:
                top[p[4]] = max(top[p[4]], int(p[6]))
n = len(DAYS) * len(HOSTS) - len(TAKEN)
print("read:", dict(info))
print("counted machine-days", n, "| machine-days with any reading", len(seen - TAKEN), "| 24-hour days of capture %.1f" % time)
for g, k in (("C1", "slow"), ("C2", "elf_http")):
    v = len(false[k]) / time
    print(f"{g} {k}: false alerts {len(false[k])}, per 24 h {v:.3f}", "PASS" if v <= BAR else "FAIL",
          sorted((x, h.rsplit(".", 1)[1], p) for x, h, p in false[k])[:40])
print("C3 (reported) highest readings on counted machines:", dict(top), "; rule 133 machine-day-ports:", len(r133))
print("C4 (reported) alerts on machines under attack:", dict(apart), "; from addresses not on the list:", dict(other))
