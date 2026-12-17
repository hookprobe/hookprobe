#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Graph budget measurement (ADR 0089 D5; pre-registration docs/research/knir-graph-budget-preregistration-2026-12-17.md).

Replays packet captures as the evidence graph's edge events and asks: how many 16-byte edge entries does a
bounded, set-associative edge table need to keep a W-day window, compared with an unbounded reference?

Edges (the pre-registration fixes these):
  asked      device -> name      a DNS query the device sent (name = registered domain, doc 17 rule)
  answered   name   -> address   an A/AAAA answer in a DNS response sent to a device
  connected  device -> address   a new connection (doc 17 rule), keyed with (destination port, protocol)
Broadcast and multicast destinations are not edges. A repeated edge updates its last-seen time; it adds no entry.

Nothing identifying is written: names, addresses and MACs are FNV-1a 64 hashes in memory and never leave
the process. The outputs are counts and ratios.

Pure standard library. The packet parser is tools/neuro-research/unsw_to_d1.py (frozen, doc 17).
Usage:
  python3 -I graph_budget.py --selftest
  python3 -I graph_budget.py <pcap dir | pcaps.zip> --macs <device list> --out graph-budget.json
"""
import argparse
import array
import heapq
import json
import os
import re
import struct
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import unsw_to_d1 as u  # noqa: E402

# ---- fixed by the pre-registration ----
SIZES = (10240, 20480, 40960, 81920, 163840)   # edge entries; 40,960 is the ADR 0089 D5 proposal
WAYS = 8
WINDOWS = (1, 3, 7, 14)                        # days
CLONES = (1, 3)                                # 27 devices as recorded; 81 = each device three times
WARMUP_DAYS = 14
NODE_CAP, NAME_CAP = 8192, 2048
DAY = 86400
ASKED, ANSWERED, CONN_TCP, CONN_UDP = 0, 1, 2, 3
EV = struct.Struct("<qqqq")                    # ts (s), kind (low byte; a connection's port above it), a, b
M64 = (1 << 64) - 1


def fnv(b, h=0xCBF29CE484222325):
    for x in b:
        h = ((h ^ x) * 0x100000001B3) & M64
    return h


def mix(*vals):
    h = 0xCBF29CE484222325
    for v in vals:
        h = fnv((v & M64).to_bytes(8, "little"), h)
    return h


def s64(v):
    return v - (1 << 64) if v >= (1 << 63) else v


class Extractor:
    """Packets of one capture -> edge events. Same connection and DNS rules as unsw_to_d1.Converter."""

    def __init__(self, device_macs):
        self.dev_of_mac = {m: i for i, (m, _n) in enumerate(device_macs)}
        self.udp_last = {}
        self.ev = array.array("q")
        self.packets = 0

    def emit(self, ts, kind, a, b):
        self.ev.extend((int(ts), kind, s64(a), s64(b)))

    def packet(self, ts, frame, linktype):
        self.packets += 1
        p = u.parse(frame, linktype)
        if p is None:
            return
        smac, dmac, _ver, src, dst, proto, sp, dp, flags, payload, _len = p
        dev = self.dev_of_mac.get(smac)
        if dev is not None:
            if proto == 17 and dp == 53:
                q = u.dns_question(payload)
                if q and not q[2]:
                    self.emit(ts, ASKED, dev, fnv(u.registered_domain(q[3]).encode()))
                return
            if u.is_bcast_mcast(bytes(dst)):
                return
            if proto == 6 and flags & 0x02 and not flags & 0x10:
                self.emit(ts, CONN_TCP | dp << 8, dev, fnv(bytes(dst)))
            elif proto == 17:
                key = (dev, bytes(src), bytes(dst), sp, dp)
                last = self.udp_last.get(key)
                if last is None or ts - last >= u.UDP_IDLE:
                    self.emit(ts, CONN_UDP | dp << 8, dev, fnv(bytes(dst)))
                self.udp_last[key] = ts
        if dmac in self.dev_of_mac and proto == 17 and sp == 53:
            q = u.dns_question(payload)
            if q and q[2]:
                name = fnv(u.registered_domain(q[3]).encode())
                for addr in u.dns_answers(payload):
                    self.emit(ts, ANSWERED, name, fnv(addr))

    def spill(self, tmpdir, idx):
        """Write this capture's events sorted by time (a capture is not assumed to be in order)."""
        e, n = self.ev, len(self.ev) // 4
        order = sorted(range(n), key=lambda i: e[4 * i])
        path = os.path.join(tmpdir, "ev%04d.bin" % idx)
        with open(path, "wb") as f:
            for i in order:
                f.write(EV.pack(e[4 * i], e[4 * i + 1], e[4 * i + 2], e[4 * i + 3]))
        self.ev = array.array("q")
        self.udp_last = {}
        return path, n


def read_events(path):
    with open(path, "rb") as f:
        while True:
            chunk = f.read(EV.size * 8192)
            if not chunk:
                return
            yield from EV.iter_unpack(chunk)


class Bounded:
    """size/WAYS sets of WAYS entries; a miss in a full set evicts the entry seen longest ago in that set.
    This is the shape of the kernel's NameTable (doc 20), 8-way instead of 4-way."""

    def __init__(self, size):
        self.size = size
        self.nsets = size // WAYS
        self.sets = [None] * self.nsets
        self.last = {}                          # key -> last seen (membership mirror, for queries)
        self.evictions = 0
        self.premature = dict.fromkeys(WINDOWS, 0)   # evicted while still inside the W-day window

    def touch(self, key, ts):
        if key in self.last:
            self.last[key] = ts
            return
        i = key[3] % self.nsets
        s = self.sets[i]
        if s is None:
            s = self.sets[i] = []
        if len(s) >= WAYS:
            victim = min(s, key=self.last.__getitem__)
            age = ts - self.last.pop(victim)
            s.remove(victim)
            self.evictions += 1
            for w in WINDOWS:
                if age < w * DAY:
                    self.premature[w] += 1
        s.append(key)
        self.last[key] = ts


class Run:
    """One replay at one device multiple: an unbounded reference and one bounded table per size."""

    def __init__(self, clones, ndev):
        self.clones, self.ndev = clones, ndev
        self.ref = {}
        self.tabs = {n: Bounded(n) for n in SIZES}
        self.days = []                          # one record per day-end query after the warm-up

    def edge(self, ts, kind, a, b):
        if kind & 0xFF == ANSWERED:
            keys = [(kind, a, b, mix(kind, a, b))]
        else:
            keys = [(kind, a + j * self.ndev, b, mix(kind, a + j * self.ndev, b)) for j in range(self.clones)]
        for k in keys:
            self.ref[k] = ts
            for t in self.tabs.values():
                t.touch(k, ts)

    def query(self, now):
        ndevs = self.ndev * self.clones
        live = {w: 0 for w in WINDOWS}
        per_dev = {w: [0] * ndevs for w in WINDOWS}
        hit = {n: {w: 0 for w in WINDOWS} for n in SIZES}
        hit_dev = {n: {w: [0] * ndevs for w in WINDOWS} for n in SIZES}
        answers = {}                            # name -> [address] inside the 7-day window (reference)
        asked7 = []
        for k, last in self.ref.items():
            age = now - last
            if age >= WINDOWS[-1] * DAY:
                continue
            kind, a, b, _h = k
            kind &= 0xFF
            present = [n for n in SIZES if k in self.tabs[n].last]
            for w in WINDOWS:
                if age < w * DAY:
                    live[w] += 1
                    if kind != ANSWERED:
                        per_dev[w][a] += 1
                    for n in present:
                        hit[n][w] += 1
                        if kind != ANSWERED:
                            hit_dev[n][w][a] += 1
            if age < 7 * DAY:
                if kind == ANSWERED:
                    answers.setdefault(a, []).append(k)
                elif kind == ASKED:
                    asked7.append(k)
        walks = 0
        walk_hit = dict.fromkeys(SIZES, 0)
        for k in asked7:                        # two-hop walk: device -asked-> name -answered-> address
            for k2 in answers.get(k[2], ()):
                walks += 1
                for n in SIZES:
                    lt = self.tabs[n].last
                    if k in lt and k2 in lt:
                        walk_hit[n] += 1
        rec = {"day": now // DAY, "live": live, "walks7": walks, "sizes": {}, "dev7": per_dev[7]}
        for n in SIZES:
            lt = self.tabs[n].last
            nodes, names = set(), set()
            for kind, a, b, _h in lt:
                kind &= 0xFF
                if kind == ASKED:
                    nodes.add(("d", a)); names.add(b)
                elif kind == ANSWERED:
                    names.add(a); nodes.add(("a", b))
                else:                           # the address is the node; the port is part of the edge
                    nodes.add(("d", a)); nodes.add(("a", b))
            worst = {}
            for w in WINDOWS:
                r = [hit_dev[n][w][d] / per_dev[w][d] for d in range(ndevs) if per_dev[w][d]]
                worst[w] = min(r) if r else 1.0
            rec["sizes"][n] = {
                "recall": {w: (hit[n][w] / live[w] if live[w] else 1.0) for w in WINDOWS},
                "worst_device_recall": worst,
                "walk_recall7": walk_hit[n] / walks if walks else 1.0,
                "entries": len(lt), "nodes": len(nodes) + len(names), "names": len(names),
            }
        self.days.append(rec)

    def summary(self):
        out = {"devices": self.ndev * self.clones, "reference_edges_ever": len(self.ref), "query_days": len(self.days)}
        if not self.days:
            return out
        for w in WINDOWS:
            v = sorted(d["live"][w] for d in self.days)
            out["reference_live_edges_%dd" % w] = {"median": v[len(v) // 2], "max": v[-1]}
        # descriptive only (addendum A): each device's own live edges in the 7-day window, reference, maximum over days
        out["per_device_live_edges_7d_max"] = [max(d["dev7"][i] for d in self.days) for i in range(self.ndev * self.clones)]
        out["sizes"] = {}
        for n in SIZES:
            t = self.tabs[n]
            s = {"bytes": n * 16, "evictions": t.evictions, "premature_evictions": t.premature,
                 "max_nodes": max(d["sizes"][n]["nodes"] for d in self.days),
                 "max_names": max(d["sizes"][n]["names"] for d in self.days),
                 "min_walk_recall7": min(d["sizes"][n]["walk_recall7"] for d in self.days)}
            for w in WINDOWS:
                s["min_recall_%dd" % w] = min(d["sizes"][n]["recall"][w] for d in self.days)
                s["min_worst_device_recall_%dd" % w] = min(d["sizes"][n]["worst_device_recall"][w] for d in self.days)
            s["pass_7d"] = (s["min_recall_7d"] >= 0.999 and s["min_worst_device_recall_7d"] >= 0.99
                            and s["min_walk_recall7"] >= 0.999
                            and s["max_nodes"] <= NODE_CAP and s["max_names"] <= NAME_CAP)
            out["sizes"][n] = s
        return out


def replay(event_files, ndev):
    runs = [Run(c, ndev) for c in CLONES]
    first = day_end = None
    n = 0
    for ts, kind, a, b in heapq.merge(*(read_events(p) for p in event_files)):
        if first is None:
            first = ts
            day_end = (ts // DAY + 1) * DAY
        while ts >= day_end:
            if day_end - first >= WARMUP_DAYS * DAY:
                for r in runs:
                    r.query(day_end)
            day_end += DAY
        for r in runs:
            r.edge(ts, kind, a, b)
        n += 1
    return {"events": n, "first_day": first // DAY if first is not None else None,
            "runs": [r.summary() for r in runs]}


def report(res):
    print("events %d" % res["events"])
    for r in res["runs"]:
        print("\n%d devices: %d distinct edges ever, %d query days" % (r["devices"], r["reference_edges_ever"], r["query_days"]))
        if "sizes" not in r:
            continue
        print("  reference, live edges in window: " + ", ".join(
            "%dd median %d max %d" % (w, r["reference_live_edges_%dd" % w]["median"], r["reference_live_edges_%dd" % w]["max"]) for w in WINDOWS))
        print("  %8s %8s %9s %9s %9s %9s %9s %7s %6s  %s" % ("entries", "KiB", "min 1d", "min 3d", "min 7d", "worst-dev", "walk 7d", "nodes", "names", "7d"))
        for n in SIZES:
            s = r["sizes"][n]
            print("  %8d %8d %9.4f %9.4f %9.4f %9.4f %9.4f %7d %6d  %s" % (
                n, s["bytes"] // 1024, s["min_recall_1d"], s["min_recall_3d"], s["min_recall_7d"],
                s["min_worst_device_recall_7d"], s["min_walk_recall7"], s["max_nodes"], s["max_names"],
                "PASS" if s["pass_7d"] else "fail"))


def read_macs(path):
    macs = []
    for line in open(path, encoding="utf-8", errors="replace"):
        m = re.search(r"([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})", line)
        if m:
            macs.append((bytes.fromhex(m.group(1).replace(":", "")), ""))
    return macs


def selftest():
    ok = True

    def check(name, cond):
        nonlocal ok
        print("  %-58s %s" % (name, "ok" if cond else "FAIL"))
        ok = ok and cond

    # 1. extraction, from the frozen parser's own frame builders
    dev, gw = bytes.fromhex("aabbcc000001"), bytes.fromhex("aabbcc0000fe")
    me, out1, dnss = bytes([192, 168, 1, 10]), bytes([203, 0, 113, 7]), bytes([192, 168, 1, 1])
    x = Extractor([(dev, "")])
    frames = [
        (1000.0, u._eth(dev, gw, 0x0800, u._ipv4(me, out1, 6, u._tcp(40000, 443, 0x02)))),
        (1000.1, u._eth(dev, gw, 0x0800, u._ipv4(me, out1, 6, u._tcp(40000, 443, 0x10)))),
        (1001.0, u._eth(dev, gw, 0x0800, u._ipv4(me, out1, 17, u._udp(5000, 123, b"x" * 48)))),
        (1050.0, u._eth(dev, gw, 0x0800, u._ipv4(me, out1, 17, u._udp(5000, 123, b"x" * 48)))),
        (1100.0, u._eth(dev, gw, 0x0800, u._ipv4(me, bytes([192, 168, 1, 255]), 17, u._udp(5000, 9999, b"x")))),
        (1300.0, u._eth(dev, gw, 0x0800, u._ipv4(me, dnss, 17, u._udp(5353, 53, u._dnsmsg(7, "a.b.vendor.com"))))),
        (1300.1, u._eth(gw, dev, 0x0800, u._ipv4(dnss, me, 17, u._udp(53, 5353, u._dnsresp_a(7, "a.b.vendor.com", [out1, bytes([203, 0, 113, 8])]))))),
    ]
    for ts, fr in frames:
        x.packet(ts, fr, 1)
    kinds = [x.ev[4 * i + 1] & 0xFF for i in range(len(x.ev) // 4)]
    check("extract: SYN, UDP, query, two answers; ACK/repeat/broadcast not", kinds == [CONN_TCP, CONN_UDP, ASKED, ANSWERED, ANSWERED])
    name = s64(fnv(b"vendor.com"))
    check("extract: the name is the registered domain", x.ev[4 * 2 + 3] == name and x.ev[4 * 3 + 2] == name)
    check("extract: a connection's node is the address; its port is on the edge",
          x.ev[3] == x.ev[4 * 3 + 3] == s64(fnv(out1)) and x.ev[1] >> 8 == 443 and x.ev[4 + 1] >> 8 == 123)
    with tempfile.TemporaryDirectory() as td:
        x.ev = array.array("q", [30, ASKED, 0, 5, 10, ASKED, 0, 6, 20, ASKED, 0, 7])
        p, n = x.spill(td, 0)
        check("spill: events come back in time order", [e[0] for e in read_events(p)] == [10, 20, 30] and n == 3)

    # 2. the bounded table
    t = Bounded(WAYS)                                           # one set
    for i in range(WAYS):
        t.touch((ASKED, 0, i, 0), i)
    t.touch((ASKED, 0, 0, 0), 100)                              # refresh the oldest
    t.touch((ASKED, 0, 99, 0), 101)                             # full set: evicts entry 1, seen 100 s ago
    check("table: a hit refreshes; a miss evicts the least recent", (ASKED, 0, 0, 0) in t.last and (ASKED, 0, 1, 0) not in t.last and t.evictions == 1)
    check("table: an eviction inside the window is counted", t.premature[1] == 1 and len(t.last) == WAYS)

    # 3. replay: a table large enough equals the reference; a tiny one does not
    global SIZES
    keep = SIZES
    SIZES = (WAYS, 4096)
    try:
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "e.bin")
            with open(path, "wb") as f:
                for day in range(WARMUP_DAYS + 3):
                    for i in range(40):
                        f.write(EV.pack(day * DAY + i, ASKED, i % 2, 1000 + i))
                        f.write(EV.pack(day * DAY + i, ANSWERED, 1000 + i, 5000 + i))
                        f.write(EV.pack(day * DAY + i, CONN_TCP | 443 << 8, i % 2, 5000 + i))
            res = replay([path], 2)
        r1, r3 = res["runs"]
        check("replay: 120 events a day, query days after the warm-up", res["events"] == 120 * (WARMUP_DAYS + 3) and r1["query_days"] == 3)
        check("replay: reference counts distinct edges (120; 280 with 3 clones)", r1["reference_edges_ever"] == 120 and r3["reference_edges_ever"] == 280)
        check("replay: live edges in every window = 120", r1["reference_live_edges_7d"] == {"median": 120, "max": 120})
        big, tiny = r1["sizes"][4096], r1["sizes"][WAYS]
        check("replay: a large table equals the reference and passes", big["min_recall_7d"] == 1.0 and big["min_walk_recall7"] == 1.0 and big["evictions"] == 0 and big["pass_7d"])
        check("replay: an 8-entry table loses edges and fails", tiny["min_recall_7d"] < 0.1 and tiny["evictions"] > 0 and not tiny["pass_7d"])
        check("replay: node and name counts (2 devices, 40 names, 40 addresses)", big["max_names"] == 40 and big["max_nodes"] == 82)
        check("replay: each device's own live edges (20 asked + 20 connected)", r1["per_device_live_edges_7d_max"] == [40, 40])
    finally:
        SIZES = keep
    print("selftest: %s" % ("PASS" if ok else "FAIL"))
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("src", nargs="?")
    ap.add_argument("--macs", help="the dataset's device list: one MAC address per line (CSV/TSV accepted)")
    ap.add_argument("--out", help="write the full result as JSON")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        sys.exit(0 if selftest() else 1)
    if not a.src or not a.macs:
        ap.error("a capture source and --macs are required")
    macs = read_macs(a.macs)
    packets = 0
    with tempfile.TemporaryDirectory() as td:
        files = []
        for i, (name, f) in enumerate(u.iter_sources(a.src)):
            x = Extractor(macs)
            for ts, fr, lt in u.packets(f):
                x.packet(ts, fr, lt)
            packets += x.packets
            p, n = x.spill(td, i)
            files.append(p)
            print("  %s: %d packets, %d edge events" % (os.path.basename(name), x.packets, n), flush=True)
        res = replay(files, len(macs))
    res["packets"], res["captures"] = packets, len(files)
    res["fixed"] = {"sizes": SIZES, "ways": WAYS, "windows_days": WINDOWS, "clones": CLONES, "warmup_days": WARMUP_DAYS,
                    "node_cap": NODE_CAP, "name_cap": NAME_CAP}
    report(res)
    if a.out:
        with open(a.out, "w") as f:
            json.dump(res, f, indent=1, sort_keys=True)


if __name__ == "__main__":
    main()
