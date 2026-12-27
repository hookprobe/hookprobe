#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 121: per server port of ssh_short_lab.sh, the connections' length, IP bytes and packets (min / median / max)."""
import collections, os, struct, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import unsw_to_d1 as u  # noqa: E402
CASE = dict(enumerate("bad_password bad_password_small_kex port_check bad_hydra bad_no_key ok_password_true ok_key_true ok_key_small_kex_true ok_password_small_kex_true ok_terminal ok_copy_1kB ok_copy_1MB ok_backup_small ok_monitor_check key_scan ok_refused_forward".split(), 2201))
con = {}
with open(sys.argv[1], "rb") as f:
    for ts, fr, lt in u.packets(f):
        ip = fr[14:]; h = (ip[0] & 15) * 4; sp, dp = struct.unpack(">HH", ip[h:h + 4]); n = struct.unpack(">H", ip[2:4])[0]
        i = dp in CASE; k = (dp, sp) if i else (sp, dp); c = con.setdefault(k, [ts, ts, 0, 0, 0, 0]); c[1] = ts
        c[2 + (not i)] += n; c[4 + (not i)] += 1
R = collections.defaultdict(list)
for (p, _), c in con.items(): R[p].append((c[1] - c[0], *c[2:]))
print("%-28s %4s  %-22s %-26s %-26s %-14s %s" % ("case", "n", "seconds", "bytes in", "bytes out", "packets in", "packets out"))
for p in sorted(R):
    col = [sorted(x[j] for x in R[p]) for j in range(5)]
    print("%-28s %4d  %-22s %-26s %-26s %-14s %s" % ((CASE[p], len(R[p])) + tuple(" / ".join("%.4g" % v if j == 0 else str(v) for v in (c[0], c[len(c) // 2], c[-1])) for j, c in enumerate(col))))
