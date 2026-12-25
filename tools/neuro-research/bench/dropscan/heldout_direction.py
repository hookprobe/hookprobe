# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 110 section 6, the two readings fixed before the run: `out` hits only, and units that share addresses and ports.

Counts only. Usage, in the folder with iot-<capture>.tsv: heldout_direction.py attack <capture> ...
                or: heldout_direction.py home <unsw_cut.tsv> <folder of whole scans> <second-half device-days>
"""
import collections, glob, os, sys

if sys.argv[1] == "attack":
    RAW = os.path.expanduser("~/.cache/hookprobe-intel-data/raw/iot-23")
    n = h = 0
    for c in sys.argv[2:]:
        ev = [l.rstrip("\n").split("\t") for l in open(f"iot-{c}.tsv") if l[0] == "E"]
        out = {(e[4], e[5], e[6], e[7]) for e in ev if e[3] == "elf_http" and e[8].split(" ")[0] == "out"}
        f = max(glob.glob(f"{RAW}/*/CTU-IoT-Malware-Capture-{c}__conn.log.labeled"), key=os.path.getsize)
        units = []
        for l in open(f, errors="replace"):
            r = l.rstrip("\n").split("\t")
            t = r[-1].split()
            if l[0] != "#" and len(t) > 2 and "FileDownload" in t[2] and r[7] == "http" and r[11] == "SF" and r[10] != "-" and int(r[10]) >= 1000:
                units.append((r[2], r[3], r[4], r[5]))
        cn = collections.Counter(units)
        hit = sum(u in out for u in units)
        print(c, "units", len(units), "with an out hit", hit, "| units sharing addresses and ports", sum(v for v in cn.values() if v > 1),
              "| elf_http by direction", dict(collections.Counter(e[8].split(" ")[0] for e in ev if e[3] == "elf_http")))
        n += len(units)
        h += hit
    print("P1 out only:", h, "/", n, "PASS" if n >= 10 and h >= 0.9 * n else "no pass")
else:
    cut, whole, dd = sys.argv[2], sys.argv[3], int(sys.argv[4])
    days, dirs = set(), collections.Counter()
    for l in list(open(cut))[1:]:
        d, c = l.split("\t")[:2]
        for x in open(f"{whole}/unsw-{d}.tsv"):
            e = x.rstrip("\n").split("\t")
            if e[0] == "E" and e[3] == "elf_http" and float(e[2]) >= int(c) * 86400:
                dirs[e[8].split(" ")[0]] += 1
                if e[8].split(" ")[0] == "out":
                    days.add((d, int(float(e[2]) // 86400)))
    print("P2 out only:", len(days), "device-day alerts, per device-day %.4f" % (len(days) / dd), "PASS" if len(days) / dd <= 0.14 else "FAIL", "| elf_http by direction", dict(dirs))
