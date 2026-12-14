#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 61 §8 (D1): each UNSW-IoTraffic device's dev / spent day cut, from the FROZEN converter's own split.

unsw_to_dna.py keeps a device's active days before `cut = days[len(days) // 2]` as dev and the rest as the M3 half
(spent since 2026-11-23, evaluation only). D1 must use the same cut for DNS, so this runs that converter's per-device
pass unchanged with --half second and records only the first kept day (= cut) and the last active day. No feature
row is written. The lookup build changes features only, never which hours exist.
Output TSV: device  cut_day  last_active_day  hours_total   (days = UTC epoch day numbers; -1 = no second half)
Usage: python3 -I d1_unsw_cut.py <pcap dir> <lookup build dir> <out.tsv> [--workers 6]
"""
import argparse, os, sys
from multiprocessing import Pool

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import unsw_to_dna as U  # noqa: E402


def cut_of(args):
    path, lookup = args
    name, n, second = U.one((path, lookup, "second"))
    sd = sorted({r["hour_index"] // 24 for r in second})
    return name, (sd[0] if sd else -1), (sd[-1] if sd else -1), n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcaps"); ap.add_argument("lookup"); ap.add_argument("out"); ap.add_argument("--workers", type=int, default=6)
    a = ap.parse_args()
    files = sorted((os.path.join(a.pcaps, f) for f in os.listdir(a.pcaps) if ".pcap" in f), key=os.path.getsize, reverse=True)
    rows = []
    with Pool(a.workers) as p:
        for r in p.imap_unordered(cut_of, [(f, a.lookup) for f in files]):
            rows.append(r); print("  %s cut %d, last %d, %d hours" % r, flush=True)
    with open(a.out, "w") as o:
        o.write("device\tcut_day\tlast_active_day\thours_total\n")
        for r in sorted(rows):
            o.write("\t".join(map(str, r)) + "\n")


if __name__ == "__main__":
    main()
