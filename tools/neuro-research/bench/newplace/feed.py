#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 122 §12: turns the saved counts of lab/new_place.py into events for newplace.rs, all devices together as one home.
Names and addresses leave as 64-bit hashes. Usage: feed.py <out dir of new_place.py read ... dev> > events"""
import glob, hashlib, json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../lab"))
import new_place as N  # noqa: E402


def h(kind, x): return hashlib.blake2b((kind + x).encode(), digest_size=8).hexdigest()


ev = []
for f in sorted(glob.glob(sys.argv[1] + "/*.json")):
    d = N.sane(json.load(open(f))); dev = h("d", os.path.basename(f))
    net = lambda a: a[:6] + "/24" if len(a) == 8 else a[:12] + "/48"
    ev += [(m, 0, "A %d %s %s %s" % (m, dev, h("a", a), h("n", n))) for m, a, n in d["dns"]]
    ev += [(m, 1, "S %d %s %s %s %d" % (m, dev, h("a", a), h("p", net(a)), b)) for a, m, b in d["vol"]]
    ev += [(m, 1, "S %d %s %s %s 0" % (m, dev, h("a", "home"), h("p", "home"))) for m in d["mins"]]   # the device was there
    print(dev, os.path.basename(f).split("_")[0], file=sys.stderr)
ev.sort(key=lambda e: e[:2])
print("\n".join(e[2] for e in ev))
