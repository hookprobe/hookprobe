#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The reference for `neuro_core::graphtab` (ADR 0089 Amendment A2): the measured table of graph_budget3.py
with the one thing a fixed layout adds.

graph_budget3.Table keeps its nodes in a dictionary: any node fits while the cap holds. A fixed table has
to put a node somewhere. Here a node has two candidate buckets of 8 slots, chosen from its hash, and goes in
the emptier one. A node with both buckets full is refused and counted (`bucket_drop`). Everything else is
graph_budget3.Table, unchanged: this file is the specification the Rust is checked against, bit for bit.

  python3 -I graph_table_ref.py --selftest
  python3 -I graph_table_ref.py --golden os/neuro/neuro-core/tests     writes graphtab_small.txt, graphtab_a2.txt
  python3 -I graph_table_ref.py --replay <events dir> --macs <list>    the 20-day recording through this layout

Golden line format (one per checkpoint), all decimal except the two digests:
  ops ts edges addrs names evictions premature folded quota_replacements edge_quota_drop node_quota_drop
  cap_drop bucket_drop edge_digest node_digest
Walk line format (graphtab_<config>_walk.txt, one per device, after the last operation):
  device own_edges named_edges named_and_asked digest
"""
import argparse
import heapq
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import graph_budget as g1  # noqa: E402
import graph_budget2 as g2  # noqa: E402
import graph_budget3 as g3  # noqa: E402

M64 = (1 << 64) - 1
BUCKET = 8
ASKED, ANSWERED, CONN_TCP, CONN_UDP = 0, 1, 2, 3
NO_ATTACKER = 1 << 62                       # every refusal is counted as "other"


def splitmix64(x):
    z = (x + 0x9E3779B97F4A7C15) & M64
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & M64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & M64
    return z ^ (z >> 31)


def fnv(h, v, nbytes):
    for i in range(nbytes):
        h = ((h ^ ((v >> (8 * i)) & 0xFF)) * 0x100000001B3) & M64
    return h


class LayoutTable(g3.Table):
    """graph_budget3.Table + node buckets."""

    def __init__(self, arm, att0=NO_ATTACKER):
        super().__init__(arm, att0)
        self.nb = self.node_cap // BUCKET
        self.bc = [0] * self.nb             # nodes in each bucket
        self.bucket_of = {}                 # (is_name, node) -> bucket
        self.bucket_drop = 0
        self._pend = (None, None)

    def _buckets(self, is_name, node):
        h = g2.mix3(8 + (1 if is_name else 0), node, 0)
        b1 = h % self.nb
        b2 = (h >> 32) % self.nb
        return b1, (b2 if b2 != b1 else (b1 + 1) % self.nb)

    def _admit(self, is_name, by):
        if not super()._admit(is_name, by):
            return False
        b1, b2 = self._buckets(is_name, self._pend[0 if is_name else 1])
        if min(self.bc[b1], self.bc[b2]) >= BUCKET:
            self.bucket_drop += 1
            return False
        return True

    def _unref(self, tab, held, node):
        super()._unref(tab, held, node)
        if node not in tab:
            self.bc[self.bucket_of.pop((tab is self.name, node))] -= 1

    def _insert(self, key, h, ts, by):
        kind = key[0]
        nm = key[2] if kind == ASKED else key[1] if kind == ANSWERED else None
        ad = None if kind == ASKED else key[2]
        self._pend = (nm, ad)
        super()._insert(key, h, ts, by)
        for is_name, node, tab in ((False, ad, self.addr), (True, nm, self.name)):     # the address first
            if node is not None and node in tab and (is_name, node) not in self.bucket_of:
                b1, b2 = self._buckets(is_name, node)
                b = b1 if self.bc[b1] <= self.bc[b2] else b2
                assert self.bc[b] < BUCKET, "a node was created with no slot for it"
                self.bc[b] += 1
                self.bucket_of[(is_name, node)] = b

    # ---- the three calls of the Rust API, on unsigned ids ----
    def asked(self, dev, name, ts):
        self.touch((ASKED, dev, name, 0), g2.mix3(ASKED, dev, name), ts, dev)

    def connected(self, dev, addr, proto, port, ts):
        self.conn(proto, dev, addr, port, g2.mix3(proto, dev, addr), ts)
        return addr in self.addr

    def answered(self, name, addr, by, ts, cls=0):
        """`cls` is the evidence class the edge is written with (the Rust table's write class). It is part
        of an `answered` edge's identity and sits in the key's last place, where a connection has its port:
        the same name and address written with two classes are two edges (ADR 0089 D2 rule 2)."""
        if addr in self.addr:
            self.touch((ANSWERED, name, addr, cls), g2.mix3(ANSWERED, name, addr), ts, by)

    def digests(self):
        e = 0xCBF29CE484222325
        for (kind, a, b, port), last in sorted(self.last.items()):          # for an answered edge `port` is its class
            e = fnv(fnv(fnv(fnv(fnv(e, kind, 1), a, 8), b, 8), port, 2), last, 4)
        n = 0xCBF29CE484222325
        for is_name, tab in ((0, self.addr), (1, self.name)):
            for node, (refs, by) in sorted(tab.items()):
                n = fnv(fnv(fnv(fnv(n, is_name, 1), node, 8), refs, 2), by, 1)
        return e, n

    def walk(self, dev):
        """The two-hop walk from a device: its own edges, then every `answered` edge whose address it
        connected to, with whether it also asked for that name. Both sorted."""
        own = sorted((k, last) for k, last in self.last.items() if k[0] != ANSWERED and k[1] == dev)
        addrs = {k[2] for k, _ in own if k[0] != ASKED}
        names = {k[2] for k, _ in own if k[0] == ASKED}
        named = sorted((k, last, k[1] in names) for k, last in self.last.items() if k[0] == ANSWERED and k[2] in addrs)
        return own, named

    def walk_line(self, dev):
        own, named = self.walk(dev)
        h = 0xCBF29CE484222325
        for (kind, _, b, port), last in own:
            h = fnv(fnv(fnv(fnv(h, kind, 1), b, 8), port, 2), last, 4)
        for (_, name, addr, cls), last, asked in named:
            h = fnv(fnv(fnv(fnv(h, name, 8), addr, 8), last, 4), 1 if asked else 0, 1)
            if cls:
                h = fnv(h, cls, 1)
        return "%d %d %d %d %016x" % (dev, len(own), len(named), sum(1 for x in named if x[2]), h)

    def line(self, ops, ts):
        c = self.c
        e, n = self.digests()
        return "%d %d %d %d %d %d %d %d %d %d %d %d %d %016x %016x" % (
            ops, ts, len(self.last), len(self.addr), len(self.name), c["evictions"], c["premature_of_others"],
            c["folded_ports"], c["quota_replacements"], c["edge_quota_drop_other"], c["node_quota_drop_other"],
            c["cap_drop_other"], self.bucket_drop, e, n)


# ---- the shared workload: the Rust test generates the same operations from the same numbers ----
class Rng:
    def __init__(self, seed):
        self.s = seed

    def next(self):
        self.s = (self.s + 0x9E3779B97F4A7C15) & M64
        return splitmix64(self.s)


CONFIGS = {
    # name: edges, nodes, name cap, edge quota, address quota, name quota, devices, operations, checkpoint, spaces
    "small": dict(edges=2048, nodes=1024, name_cap=256, q_edge=300, q_addr=200, q_name=60, devs=24,
                  ops=200000, every=1000, addrs=500, names=150, seed=0x0089A2),
    "a2": dict(edges=40960, nodes=16384, name_cap=2048, q_edge=4096, q_addr=3072, q_name=1024, devs=64,
               ops=600000, every=20000, addrs=60000, names=6000, seed=0x0089A2A2),
    # the small table again, with every answer written as Observed (2: the connection said the name) or
    # Inferred (4: joined through the answer memory)
    "classes": dict(edges=2048, nodes=1024, name_cap=256, q_edge=300, q_addr=200, q_name=60, devs=24,
                    ops=200000, every=1000, addrs=500, names=150, seed=0x0089D2, classes=True),
}
PORTS = (443, 80, 53, 123)
DAY = 86400


def workload(cfg):
    """Yields (op, ts, a, b, c, d): 0 asked(dev, name) / 1 connected(dev, addr, proto, port) /
    2 answered(name, addr, by) / 3 sweep. Three stretches are attacks by the last three devices."""
    r = Rng(cfg["seed"])
    n, devs = cfg["ops"], cfg["devs"]
    ts = 1_000_000
    day_end = (ts // DAY + 1) * DAY
    for i in range(n):
        ts += r.next() % 40
        while ts >= day_end:
            yield (3, day_end, 0, 0, 0, 0)
            day_end += DAY
        x = r.next()
        y = r.next()
        z = r.next()
        dev = (x % devs) * ((x >> 8) % devs) // devs                 # skewed: low devices are busier
        ai = (y % cfg["addrs"]) * ((y >> 20) % cfg["addrs"]) // cfg["addrs"]
        ni = (z % cfg["names"]) * ((z >> 20) % cfg["names"]) // cfg["names"]
        addr, name = splitmix64(ai), splitmix64((1 << 40) | ni)
        if n * 5 // 20 <= i < n * 6 // 20:                           # one device, a new address every time
            yield (1, ts, devs - 1, splitmix64((2 << 40) | i), CONN_TCP, 23)
        elif n * 9 // 20 <= i < n * 19 // 40:                        # one device, every port of one address
            yield (1, ts, devs - 2, splitmix64(3 << 40), CONN_TCP, i & 0xFFFF)
        elif n * 12 // 20 <= i < n * 13 // 20:                       # one device, a new name every time
            yield (0, ts, devs - 3, splitmix64((4 << 40) | i), 0, 0)
        else:
            k = (x >> 32) % 100
            if k < 25:
                yield (0, ts, dev, name, 0, 0)
            elif k < 85:
                port = PORTS[(z >> 40) % 4] if (z >> 44) % 16 else (z >> 48) & 0xFFFF
                yield (1, ts, dev, addr, CONN_TCP if (y >> 40) % 4 else CONN_UDP, port)
            else:
                yield (2, ts, name, addr, dev, (4 if (z >> 52) % 3 else 2) if cfg.get("classes") else 0)


def table_for(cfg):
    g3.SIZE, g3.QUOTA = cfg["edges"], cfg["q_edge"]
    g3.N_ADDR, g3.N_NAME = cfg["q_addr"], cfg["q_name"]
    return LayoutTable((cfg["nodes"], cfg["name_cap"], False, g3.MEMS[0]))


def golden(name):
    cfg = CONFIGS[name]
    keep = (g3.SIZE, g3.QUOTA, g3.N_ADDR, g3.N_NAME)
    try:
        t = table_for(cfg)
        lines, ops = [], 0
        for op, ts, a, b, c, d in workload(cfg):
            if op == 0:
                t.asked(a, b, ts)
            elif op == 1:
                t.connected(a, b, c, d, ts)
            elif op == 2:
                t.answered(a, b, c, ts, d)
            else:
                t.sweep(ts)
                continue
            ops += 1
            if ops % cfg["every"] == 0:
                lines.append(t.line(ops, ts))
        return lines, t
    finally:
        g3.SIZE, g3.QUOTA, g3.N_ADDR, g3.N_NAME = keep


def replay(events_dir, macs_path):
    """The 20-day recording through this layout beside the dictionary model, the arm Amendment A2 names."""
    with open(os.path.join(events_dir, "meta.json")) as f:
        files = [os.path.join(events_dir, x) for x in json.load(f)["files"]]
    ndev = len(g1.read_macs(macs_path))
    arm = (16384, 2048, False, (4096, 4))
    out = []
    for clones in g3.CLONES:
        for variant in ("recorded", "scans1", "names1"):
            run = g3.Run(clones, ndev, variant)
            run.tabs = {arm: g3.Table(arm, run.att0), arm[:3] + ((0, 0),): LayoutTable(arm, run.att0)}
            run.mems[(0, 0)] = run.mems[arm[3]]
            first = g2.first_ts(files)
            day0 = first // DAY * DAY
            streams = [g1.read_events(p) for p in files] + g3.attack(variant, day0 + g3.ATTACK_DAY * DAY + 12 * 3600)
            day_end = day0 + DAY
            for ts, kind, a, b in heapq.merge(*streams, key=lambda e: e[0]):
                while ts >= day_end:
                    run.day_end(day_end, day_end - first >= g3.WARMUP_DAYS * DAY)
                    day_end += DAY
                run.edge(ts, kind, a, b)
            s = run.summary()["cfg"]
            d, l = s[g3.arm_name(arm)], s[g3.arm_name(arm[:3] + ((0, 0),))]
            lt = run.tabs[arm[:3] + ((0, 0),)]
            row = {"devices": run.att0, "variant": variant, "bucket_drop": lt.bucket_drop,
                   "same_edges": set(lt.last) == set(run.tabs[arm].last)}
            for k in ("min_recall_7d", "min_worst_device_recall_7d", "min_walk_recall7", "max_nodes", "pass"):
                row["dict_" + k], row["layout_" + k] = d[k], l[k]
            out.append(row)
            print("%3d devices %-9s recall %.4f/%.4f worst %.4f/%.4f walk %.4f/%.4f nodes %d/%d bucket refusals %d, same edges at the end: %s" % (
                row["devices"], variant, d["min_recall_7d"], l["min_recall_7d"], d["min_worst_device_recall_7d"],
                l["min_worst_device_recall_7d"], d["min_walk_recall7"], l["min_walk_recall7"], d["max_nodes"], l["max_nodes"],
                lt.bucket_drop, row["same_edges"]), flush=True)
    return out


def selftest():
    ok = True

    def check(name, cond):
        nonlocal ok
        print("  %-66s %s" % (name, "ok" if cond else "FAIL"))
        ok = ok and cond

    check("splitmix64 (the value neuro-core's test pins)", splitmix64(0) == 0xE220A8397B1DCDAF)
    keep = (g3.SIZE, g3.QUOTA, g3.N_ADDR, g3.N_NAME)
    try:
        g3.SIZE, g3.QUOTA, g3.N_ADDR, g3.N_NAME = 4096, 1000, 1000, 1000
        t = LayoutTable((16, 16, False, g3.MEMS[0]))            # 2 buckets: every node has the same 16 slots
        for i in range(12):
            t.connected(i % 3, 1000 + i, CONN_TCP, 443, 5)
        check("layout: nodes fill both buckets evenly", sorted(t.bc) == [6, 6] and t.bucket_drop == 0)
        t.connected(0, 1000, CONN_TCP, 80, 6)
        check("layout: an edge to a node that exists takes no slot", sum(t.bc) == 12 and t.addr[1000][0] == 2)
        t._remove((CONN_TCP, 0, 1000, 443))
        t._remove((CONN_TCP, 0, 1000, 80))
        check("layout: a node's slot is freed with its last edge", sum(t.bc) == 11 and (False, 1000) not in t.bucket_of)
        t2 = LayoutTable((64, 64, False, g3.MEMS[0]))           # 8 buckets, cap 64: buckets fill unevenly
        for i in range(60):
            t2.connected(0, 5000 + i, CONN_TCP, 443, 5)
        check("layout: a node with both buckets full is refused and counted, below the cap",
              t2.bucket_drop > 0 and len(t2.addr) + t2.bucket_drop + t2.c["cap_drop_other"] == 60 and max(t2.bc) == 8)
        g3.SIZE, g3.QUOTA, g3.N_ADDR, g3.N_NAME = keep
        a = LayoutTable((16384, 2048, False, g3.MEMS[0]))
        b = g3.Table((16384, 2048, False, g3.MEMS[0]), NO_ATTACKER)
        r = Rng(7)
        for i in range(20000):
            d, ad, p = r.next() % 30, splitmix64(r.next() % 4000), r.next() % 5
            a.connected(d, ad, CONN_TCP, p, 100 + i)
            b.conn(CONN_TCP, d, ad, p, g2.mix3(CONN_TCP, d, ad), 100 + i)
        check("layout: at half load it equals the dictionary model", a.last == b.last and a.bucket_drop == 0 and len(a.addr) > 3900)
    finally:
        g3.SIZE, g3.QUOTA, g3.N_ADDR, g3.N_NAME = keep
    lines, t = golden("small")
    c = t.c
    check("workload (small): 200 checkpoints; evictions, folding and the edge and node quotas are exercised",
          len(lines) == 200 and all(c[k] > 0 for k in ("evictions", "folded_ports", "quota_replacements", "edge_quota_drop_other",
                                                       "node_quota_drop_other")))
    lines2, t2 = golden("a2")
    check("workload (a2): 30 checkpoints; the caps and full buckets are exercised",
          len(lines2) == 30 and t2.c["cap_drop_other"] > 0 and t2.bucket_drop > 0 and t2.c["folded_ports"] > 0)
    t3 = LayoutTable((64, 64, False, g3.MEMS[0]))
    t3.asked(1, 70, 5)
    t3.connected(1, 900, CONN_TCP, 443, 6)
    t3.connected(1, 901, CONN_UDP, 53, 6)
    t3.connected(2, 902, CONN_TCP, 443, 6)
    t3.answered(70, 900, 1, 7)
    t3.answered(71, 901, 1, 7)
    t3.answered(72, 902, 2, 7)
    own, named = t3.walk(1)
    check("walk: a device's edges, then the names of its addresses, flagged when it asked for the name",
          [k for k, _ in own] == [(ASKED, 1, 70, 0), (CONN_TCP, 1, 900, 443), (CONN_UDP, 1, 901, 53)]
          and [(k[1], k[2], a) for k, _, a in named] == [(70, 900, True), (71, 901, False)] and t3.walk(9) == ([], []))
    w = [t.walk_line(d).split() for d in range(CONFIGS["small"]["devs"])]
    check("walk (small): a device with no edges walks to nothing; names reach addresses, some asked for and some not",
          sum(1 for x in w if int(x[1]) > 0) == 23 and w[23][1:4] == ["0", "0", "0"]
          and 0 < sum(int(x[3]) for x in w) < sum(int(x[2]) for x in w))
    t3.answered(70, 900, 1, 8, 4)
    t3.answered(70, 900, 1, 9, 2)
    t3.answered(70, 900, 1, 10, 4)
    own, named = t3.walk(1)
    check("class: one name and address written with two classes are two more edges, each touched by its own",
          [(k[1], k[2], k[3], last) for k, last, _ in named] == [(70, 900, 0, 7), (70, 900, 2, 9), (70, 900, 4, 10), (71, 901, 0, 7)]
          and t3.name[70][0] == 4 and t3.addr[900][0] == 4)
    lines3, t4 = golden("classes")
    both = {(k[1], k[2]) for k in t4.last if k[0] == ANSWERED and k[3] == 2} & {(k[1], k[2]) for k in t4.last if k[0] == ANSWERED and k[3] == 4}
    check("workload (classes): 200 checkpoints; no answer without a class; some pairs held with both classes",
          len(lines3) == 200 and not any(k[0] == ANSWERED and k[3] == 0 for k in t4.last) and len(both) > 0)
    check("workload: deterministic", golden("small")[0] == lines)
    print("selftest: %s" % ("PASS" if ok else "FAIL"))
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--golden", help="directory to write graphtab_<config>.txt into")
    ap.add_argument("--replay", help="the event cache graph_budget3.py wrote")
    ap.add_argument("--macs")
    ap.add_argument("--out")
    a = ap.parse_args()
    if a.selftest:
        sys.exit(0 if selftest() else 1)
    if a.golden:
        for name in CONFIGS:
            lines, t = golden(name)
            with open(os.path.join(a.golden, "graphtab_%s.txt" % name), "w") as f:
                f.write("\n".join(lines) + "\n")
            with open(os.path.join(a.golden, "graphtab_%s_walk.txt" % name), "w") as f:
                f.write("".join(t.walk_line(d) + "\n" for d in range(CONFIGS[name]["devs"])))
            print("%s: %d checkpoints; last: %s" % (name, len(lines), lines[-1]))
    if a.replay:
        res = replay(a.replay, a.macs)
        if a.out:
            with open(a.out, "w") as f:
                json.dump(res, f, indent=1, sort_keys=True)


if __name__ == "__main__":
    main()
