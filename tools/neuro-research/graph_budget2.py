#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Graph budget, second design (ADR 0089 D5; pre-registration
docs/research/knir-graph-budget-preregistration-2-2026-12-17.md).

The first design failed at every size (docs/research/knir-graph-budget-results-2026-12-17.md). This tool
measures the revised one. The packet-to-event step is graph_budget.py's, unchanged. What differs:

  port cap     at most K ports are kept per (device, address, protocol) inside the 7-day window; a further
               port touches one "many ports" edge for that triple instead of adding an entry
  lazy answer  a DNS answer is only remembered for 24 hours (address -> name); the name -> address edge is
               written when a device connects to that address
  two sets     an edge has two candidate sets of 8 entries, both derived from its (kind, from, to) triple,
               so every port of one pair sits in the same 16 entries; a miss evicts the least recent of 16
  device quota a device at its quota may only replace one of its own entries in its candidate sets;
               otherwise the new edge is dropped and counted
  expiry       an entry not seen for 7 days is removed

The reference is unbounded and applies the first two rules (they define what the graph is meant to hold).
Each replay is run as recorded and with one injected attacker device; the attacker's own edges are not
part of any recall figure.

Nothing identifying is written: outputs are counts and ratios.
Usage:
  python3 -I graph_budget2.py --selftest
  python3 -I graph_budget2.py <pcap dir | pcaps.zip> --macs <device list> --events <cache dir> --out out.json
"""
import argparse
import heapq
import json
import multiprocessing
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import graph_budget as g1  # noqa: E402
import unsw_to_d1 as u  # noqa: E402

# ---- fixed by the pre-registration ----
SIZES = (20480, 40960, 81920)                  # edge entries; 40,960 is the ADR 0089 D5 proposal
QUOTAS = (2048, 4096)                          # entries one device may hold
WAYS = 8                                       # per set; an edge has two candidate sets
PORT_CAP = 4                                   # K
WINDOWS = (1, 3, 7)                            # days; 7 is the retention
CLONES = (1, 3)
WARMUP_DAYS = 14
ATTACK_DAY = 16                                # day index from the first day of the recording
ANSWER_TTL = 86400
NODE_CAP, NAME_CAP = 8192, 2048
VARIANTS = ("recorded", "scans", "names")      # "names" is reported, not judged
H_ADDRS, V_PORTS, N_NAMES = 200000, 65535, 50000
DAY = 86400
W7 = 7 * DAY
ASKED, ANSWERED, CONN_TCP, CONN_UDP, MANY_TCP, MANY_UDP = 0, 1, 2, 3, 4, 5
ATTACKER = -1                                  # device field of an injected event
M64 = (1 << 64) - 1


def mix3(k, a, b):
    h = ((k + 1) * 0x9E3779B97F4A7C15 ^ (a & M64) * 0xBF58476D1CE4E5B9 ^ (b & M64) * 0x94D049BB133111EB) & M64
    h ^= h >> 29
    h = h * 0xD6E8FEB86659FD93 & M64
    return h ^ h >> 32


class Table:
    """size/WAYS sets of WAYS entries. A key is (kind, from, to, port); its two sets come from the hash of
    (kind class, from, to), so the ports of one pair share them."""

    def __init__(self, size, quota, attacker):
        self.size, self.quota, self.attacker = size, quota, attacker
        self.nsets = size // WAYS
        self.sets = [[] for _ in range(self.nsets)]
        self.last = {}
        self.home = {}
        self.cnt = {}
        self.evictions = self.premature = self.premature_other = 0
        self.quota_replacements = self.folded = 0
        self.overflow_attacker = self.overflow_other = 0
        self.max_entries = self.max_attacker = 0

    def _idx(self, h):
        i1 = h % self.nsets
        i2 = (h >> 32) % self.nsets
        return i1, (i2 if i2 != i1 else (i1 + 1) % self.nsets)

    def _remove(self, key):
        del self.last[key]
        self.sets[self.home.pop(key)].remove(key)
        if key[0] != ANSWERED:
            self.cnt[key[1]] -= 1

    def _evict(self, key, ts):
        age = ts - self.last[key]
        self._remove(key)
        self.evictions += 1
        if age < W7:
            self.premature += 1
            if key[0] == ANSWERED or key[1] != self.attacker:
                self.premature_other += 1

    def _insert(self, key, h, ts):
        i1, i2 = self._idx(h)
        s1, s2 = self.sets[i1], self.sets[i2]
        owner = None if key[0] == ANSWERED else key[1]
        if owner is not None and self.cnt.get(owner, 0) >= self.quota:
            own = [k for k in s1 + s2 if k[0] != ANSWERED and k[1] == owner]
            if not own:
                if owner == self.attacker:
                    self.overflow_attacker += 1
                else:
                    self.overflow_other += 1
                return
            self._remove(min(own, key=self.last.__getitem__))
            self.quota_replacements += 1
        ti = i1 if len(s1) <= len(s2) else i2
        if len(self.sets[ti]) >= WAYS:
            victim = min(s1 + s2, key=self.last.__getitem__)
            ti = self.home[victim]
            self._evict(victim, ts)
        self.sets[ti].append(key)
        self.last[key] = ts
        self.home[key] = ti
        if owner is not None:
            c = self.cnt[owner] = self.cnt.get(owner, 0) + 1
            if owner == self.attacker and c > self.max_attacker:
                self.max_attacker = c
        if len(self.last) > self.max_entries:
            self.max_entries = len(self.last)

    def touch(self, key, h, ts):
        """asked and answered edges."""
        if key in self.last:
            self.last[key] = ts
        else:
            self._insert(key, h, ts)

    def conn(self, proto, d, b, port, h, ts):
        key = (proto, d, b, port)
        t = self.last.get(key)
        if t is not None:
            if ts - t < W7:
                self.last[key] = ts
                return
            self._remove(key)
        i1, i2 = self._idx(h)
        last = self.last
        n = 0
        for s in (self.sets[i1], self.sets[i2]):
            for k in s:
                if k[0] == proto and k[1] == d and k[2] == b and ts - last[k] < W7:
                    n += 1
        if n >= PORT_CAP:
            key = (proto + 2, d, b, 0)
            self.folded += 1
            if key in last:
                last[key] = ts
                return
        self._insert(key, h, ts)

    def sweep(self, now):
        for k in [k for k, t in self.last.items() if now - t >= W7]:
            self._remove(k)


class Run:
    """One replay at one device multiple and one variant: the reference and one table per (size, quota)."""

    def __init__(self, clones, ndev, variant):
        self.clones, self.ndev, self.variant = clones, ndev, variant
        self.attacker = ndev * clones
        self.ref = {}
        self.pairs = {}                         # (proto, device, address) -> {port: last seen}
        self.pending = {}                       # address -> (name, when answered)
        self.pending_max = 0
        self.ref_folded = 0
        self.tabs = {(n, q): Table(n, q, self.attacker) for n in SIZES for q in QUOTAS}
        self.days = []

    def _ref_conn(self, proto, d, b, port, ts):
        pk = (proto, d, b)
        pair = self.pairs.get(pk)
        if pair is None:
            pair = self.pairs[pk] = {}
        t = pair.get(port)
        if t is not None and ts - t < W7:
            pair[port] = ts
            self.ref[(proto, d, b, port)] = ts
            return
        if len(pair) >= PORT_CAP:
            pair = self.pairs[pk] = {p: t for p, t in pair.items() if ts - t < W7}
        if len(pair) < PORT_CAP:
            pair[port] = ts
            self.ref[(proto, d, b, port)] = ts
        else:
            self.ref[(proto + 2, d, b, 0)] = ts
            self.ref_folded += 1

    def edge(self, ts, kind, a, b):
        k8, port = kind & 0xFF, kind >> 8
        if k8 == ANSWERED:
            self.pending[b] = (a, ts)
            return
        devs = (self.attacker,) if a == ATTACKER else [a + j * self.ndev for j in range(self.clones)]
        tabs = self.tabs.values()
        if k8 == ASKED:
            for d in devs:
                key, h = (ASKED, d, b, 0), mix3(ASKED, d, b)
                self.ref[key] = ts
                for t in tabs:
                    t.touch(key, h, ts)
            return
        p = self.pending.get(b)
        if p is not None and ts - p[1] < ANSWER_TTL:
            key, h = (ANSWERED, p[0], b, 0), mix3(ANSWERED, p[0], b)
            self.ref[key] = ts
            for t in tabs:
                t.touch(key, h, ts)
        for d in devs:
            h = mix3(k8, d, b)
            self._ref_conn(k8, d, b, port, ts)
            for t in tabs:
                t.conn(k8, d, b, port, h, ts)

    def day_end(self, now, query):
        self.pending_max = max(self.pending_max, len(self.pending))
        self.pending = {a: v for a, v in self.pending.items() if now - v[1] < ANSWER_TTL}
        for t in self.tabs.values():
            t.sweep(now)
        if query:
            self.query(now)

    def query(self, now):
        ndevs = self.ndev * self.clones
        att = self.attacker
        live = dict.fromkeys(WINDOWS, 0)
        per_dev = {w: [0] * ndevs for w in WINDOWS}
        hit = {c: dict.fromkeys(WINDOWS, 0) for c in self.tabs}
        hit_dev = {c: [0] * ndevs for c in self.tabs}
        answers, asked7 = {}, []
        for k, last in self.ref.items():
            age = now - last
            if age >= W7:
                continue
            kind, a = k[0], k[1]
            dev = kind != ANSWERED
            if dev and a == att:
                continue
            present = [c for c, t in self.tabs.items() if k in t.last]
            for w in WINDOWS:
                if age < w * DAY:
                    live[w] += 1
                    if dev:
                        per_dev[w][a] += 1
                    for c in present:
                        hit[c][w] += 1
            if dev:
                for c in present:
                    hit_dev[c][a] += 1
            if kind == ANSWERED:
                answers.setdefault(a, []).append(k)
            elif kind == ASKED:
                asked7.append(k)
        walks = 0
        walk_hit = dict.fromkeys(self.tabs, 0)
        for k in asked7:                        # device -asked-> name -answered-> address
            for k2 in answers.get(k[2], ()):
                walks += 1
                for c, t in self.tabs.items():
                    if k in t.last and k2 in t.last:
                        walk_hit[c] += 1
        rec = {"live": live, "walks7": walks, "cfg": {}}
        for c, t in self.tabs.items():
            devs, addrs, names = set(), set(), set()
            for kind, a, b, _p in t.last:
                if kind == ASKED:
                    devs.add(a); names.add(b)
                elif kind == ANSWERED:
                    names.add(a); addrs.add(b)
                else:
                    devs.add(a); addrs.add(b)
            r = [hit_dev[c][d] / per_dev[7][d] for d in range(ndevs) if per_dev[7][d]]
            rec["cfg"][c] = {
                "recall": {w: (hit[c][w] / live[w] if live[w] else 1.0) for w in WINDOWS},
                "worst": min(r) if r else 1.0,
                "walk": walk_hit[c] / walks if walks else 1.0,
                "nodes": len(devs) + len(addrs) + len(names), "names": len(names), "entries": len(t.last),
            }
        self.days.append(rec)

    def summary(self):
        out = {"devices": self.ndev * self.clones, "variant": self.variant, "query_days": len(self.days),
               "reference_edges_ever": len(self.ref), "reference_folded": self.ref_folded,
               "pending_answers_max": self.pending_max}
        if not self.days:
            return out
        for w in WINDOWS:
            v = sorted(d["live"][w] for d in self.days)
            out["reference_live_edges_%dd" % w] = {"median": v[len(v) // 2], "max": v[-1]}
        out["walks_7d_max"] = max(d["walks7"] for d in self.days)
        out["cfg"] = {}
        for c, t in self.tabs.items():
            ds = [d["cfg"][c] for d in self.days]
            s = {"entries": c[0], "quota": c[1], "bytes": c[0] * 16,
                 "max_nodes": max(d["nodes"] for d in ds), "max_names": max(d["names"] for d in ds),
                 "max_entries_used": t.max_entries, "min_walk_recall7": min(d["walk"] for d in ds),
                 "min_worst_device_recall_7d": min(d["worst"] for d in ds),
                 "evictions": t.evictions, "premature_evictions": t.premature,
                 "premature_evictions_of_others": t.premature_other, "folded_ports": t.folded,
                 "quota_replacements": t.quota_replacements, "attacker_entries_max": t.max_attacker,
                 "attacker_dropped": t.overflow_attacker, "others_dropped": t.overflow_other}
            for w in WINDOWS:
                s["min_recall_%dd" % w] = min(d["recall"][w] for d in ds)
            s["pass"] = (s["min_recall_7d"] >= 0.999 and s["min_worst_device_recall_7d"] >= 0.99
                         and s["min_walk_recall7"] >= 0.999
                         and s["max_nodes"] <= NODE_CAP and s["max_names"] <= NAME_CAP)
            out["cfg"]["%d/%d" % c] = s
        return out


def attack(variant, t0):
    """The injected device's events, in time order. Deterministic; no random numbers."""
    if variant == "scans":                      # one hour across addresses on TCP 23, then one address, every port
        for i in range(H_ADDRS):
            yield (t0 + i * 3600 // H_ADDRS, CONN_TCP | 23 << 8, ATTACKER, g1.s64(mix3(101, i, 0)))
        tgt = g1.s64(mix3(102, 0, 0))
        for i in range(V_PORTS):
            yield (t0 + 3600 + i * 3600 // V_PORTS, CONN_TCP | (i + 1) << 8, ATTACKER, tgt)
    elif variant == "names":                    # one hour of queries for names never seen before
        for i in range(N_NAMES):
            yield (t0 + i * 3600 // N_NAMES, ASKED, ATTACKER, g1.s64(mix3(103, i, 0)))


def first_ts(event_files):
    firsts = [next(g1.read_events(p), None) for p in event_files]
    firsts = [e[0] for e in firsts if e is not None]
    return min(firsts) if firsts else None


def replay(job):
    event_files, ndev, clones, variant = job
    run = Run(clones, ndev, variant)
    first = first_ts(event_files)
    if first is None:
        return run.summary()
    day0 = first // DAY * DAY
    streams = [g1.read_events(p) for p in event_files]
    streams.append(attack(variant, day0 + ATTACK_DAY * DAY + 12 * 3600))
    day_end = day0 + DAY
    for ts, kind, a, b in heapq.merge(*streams):
        while ts >= day_end:
            run.day_end(day_end, day_end - first >= WARMUP_DAYS * DAY)
            day_end += DAY
        run.edge(ts, kind, a, b)
    return run.summary()


def verdict(runs):
    """A (size, quota) pair passes when it passes as recorded and under the scans, at both device counts."""
    v = {}
    for n in SIZES:
        for q in QUOTAS:
            c = "%d/%d" % (n, q)
            judged = [r for r in runs if r["variant"] in ("recorded", "scans")]
            v[c] = bool(judged) and all("cfg" in r and r["cfg"][c]["pass"] for r in judged)
    return v


def report(res):
    for r in res["runs"]:
        print("\n%d devices, %s: %d query days, %d edges ever in the reference, %d ports folded there, %d answers pending at most" % (
            r["devices"], r["variant"], r["query_days"], r["reference_edges_ever"], r["reference_folded"], r["pending_answers_max"]))
        if "cfg" not in r:
            continue
        print("  reference, live edges in window (attacker excluded): " + ", ".join(
            "%dd median %d max %d" % (w, r["reference_live_edges_%dd" % w]["median"], r["reference_live_edges_%dd" % w]["max"]) for w in WINDOWS))
        print("  %12s %9s %9s %9s %7s %6s %8s %9s %9s %9s  %s" % (
            "size/quota", "min 7d", "worst-dev", "walk 7d", "nodes", "names", "used", "early-ev", "att-kept", "att-drop", ""))
        for c, s in r["cfg"].items():
            print("  %12s %9.4f %9.4f %9.4f %7d %6d %8d %9d %9d %9d  %s" % (
                c, s["min_recall_7d"], s["min_worst_device_recall_7d"], s["min_walk_recall7"], s["max_nodes"], s["max_names"],
                s["max_entries_used"], s["premature_evictions_of_others"], s["attacker_entries_max"], s["attacker_dropped"],
                "PASS" if s["pass"] else "fail"))
    print("\nverdict (recorded and scans, both device counts): " + ", ".join(
        "%s %s" % (c, "PASS" if ok else "fail") for c, ok in res["verdict"].items()))


def selftest():
    import tempfile
    ok = True

    def check(name, cond):
        nonlocal ok
        print("  %-66s %s" % (name, "ok" if cond else "FAIL"))
        ok = ok and cond

    global SIZES, QUOTAS, H_ADDRS, V_PORTS, N_NAMES
    keep = (SIZES, QUOTAS, H_ADDRS, V_PORTS, N_NAMES)

    # 1. the table on its own
    t = Table(16, 100, 99)                      # two sets: every key has the same 16 candidates
    for i in range(16):
        t.touch((ASKED, 0, i, 0), mix3(ASKED, 0, i), i)
    check("two sets: 16 entries go in without an eviction", len(t.last) == 16 and t.evictions == 0)
    t.touch((ASKED, 0, 0, 0), mix3(ASKED, 0, 0), 50)
    t.touch((ASKED, 0, 99, 0), mix3(ASKED, 0, 99), 60)
    check("two sets: the 17th evicts the least recent of the 16", (ASKED, 0, 1, 0) not in t.last and (ASKED, 0, 0, 0) in t.last
          and t.evictions == 1 and t.premature_other == 1)
    t.sweep(40 + W7)                          # entries 2..15 are older than 7 days; 0 (seen at 50) and 99 are not
    check("expiry: an entry not seen for 7 days is removed", set(t.last) == {(ASKED, 0, 0, 0), (ASKED, 0, 99, 0)} and t.cnt[0] == 2)

    t = Table(4096, 100, 99)
    h = mix3(CONN_TCP, 1, 7)
    for port in range(1, 11):
        t.conn(CONN_TCP, 1, 7, port, h, port)
    check("port cap: 10 ports to one address keep 4 and one many-ports edge", len(t.last) == 5 and t.folded == 6
          and (MANY_TCP, 1, 7, 0) in t.last and (CONN_TCP, 1, 7, 4) in t.last and (CONN_TCP, 1, 7, 5) not in t.last)
    t.conn(CONN_UDP, 1, 7, 53, mix3(CONN_UDP, 1, 7), 20)
    check("port cap: the other protocol has its own count", (CONN_UDP, 1, 7, 53) in t.last)
    t.conn(CONN_TCP, 1, 7, 77, h, 10 + W7)
    check("port cap: counts only ports seen in the last 7 days", (CONN_TCP, 1, 7, 77) in t.last)

    t = Table(16, 4, 99)
    for i in range(4):
        t.touch((ASKED, 5, i, 0), 0, i)
    t.touch((ASKED, 6, 0, 0), 0, 10)
    t.touch((ASKED, 5, 50, 0), 0, 11)           # at quota, same sets: replaces its own oldest
    check("quota: a device at its quota replaces its own oldest entry", (ASKED, 5, 0, 0) not in t.last and (ASKED, 5, 50, 0) in t.last
          and t.cnt[5] == 4 and (ASKED, 6, 0, 0) in t.last and t.quota_replacements == 1)
    t = Table(4096, 4, 5)
    for i in range(200):
        t.touch((ASKED, 5, i, 0), mix3(ASKED, 5, i), i)
    check("quota: with none of its own in reach the edge is dropped", t.cnt[5] == 4 and t.overflow_attacker + t.quota_replacements == 196
          and t.overflow_attacker > 150)

    # 2. a run: lazy answers, and the reference's port cap
    r = Run(1, 2, "recorded")
    r.edge(10, ANSWERED, 500, 900)
    r.edge(10, ANSWERED, 501, 901)
    r.edge(20, CONN_TCP | 443 << 8, 0, 900)
    r.edge(20 + ANSWER_TTL, CONN_TCP | 443 << 8, 0, 901)
    check("lazy answer: written on a connection inside 24 hours, not otherwise",
          (ANSWERED, 500, 900, 0) in r.ref and (ANSWERED, 501, 901, 0) not in r.ref and len(r.ref) == 3)
    for port in range(1, 11):
        r.edge(100 + port, CONN_UDP | port << 8, 1, 900)
    big = r.tabs[(SIZES[-1], QUOTAS[-1])]
    check("reference: the same port cap, and a large table holds the same keys", r.ref_folded == 6 and set(big.last) == set(r.ref))

    # 3. replay
    SIZES, QUOTAS, H_ADDRS, V_PORTS, N_NAMES = (32, 8192), (64, 1024), 3000, 500, 400
    try:
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "e.bin")
            with open(path, "wb") as f:
                for day in range(WARMUP_DAYS + 5):
                    for i in range(40):
                        f.write(g1.EV.pack(day * DAY + i, ASKED, i % 2, 1000 + i))
                        f.write(g1.EV.pack(day * DAY + i, ANSWERED, 1000 + i, 5000 + i))
                        f.write(g1.EV.pack(day * DAY + 50 + i, CONN_TCP | 443 << 8, i % 2, 5000 + i))
                        f.write(g1.EV.pack(day * DAY + 60 + i, ANSWERED, 1000 + i, 7000 + i))
            rec = replay(([path], 2, 1, "recorded"))
            rec3 = replay(([path], 2, 3, "recorded"))
            sc = replay(([path], 2, 1, "scans"))
            nm = replay(([path], 2, 1, "names"))
        check("replay: 5 query days; 120 live edges; unconnected answers are not edges",
              rec["query_days"] == 5 and rec["reference_live_edges_7d"] == {"median": 120, "max": 120} and rec["reference_edges_ever"] == 120)
        check("replay: clones share the answered edges (280)", rec3["reference_live_edges_7d"]["max"] == 280 and rec3["devices"] == 6)
        b = rec["cfg"]["8192/1024"]
        check("replay: a large table equals the reference and passes", b["min_recall_7d"] == 1.0 and b["min_walk_recall7"] == 1.0
              and b["evictions"] == 0 and b["pass"] and b["max_nodes"] == 82 and b["max_names"] == 40)
        check("replay: a 32-entry table fails", not rec["cfg"]["32/64"]["pass"] and rec["cfg"]["32/64"]["min_recall_7d"] < 0.5)
        a = sc["cfg"]["8192/1024"]
        check("scans: the attacker is held to its quota and is not in the recall", a["attacker_entries_max"] == 1024 and a["attacker_dropped"] > 0
              and sc["reference_live_edges_7d"]["max"] == 120 and a["min_recall_7d"] == 1.0 and a["pass"])
        check("scans: the reference folds the vertical scan to 4 ports and one edge", sc["reference_folded"] == 500 - PORT_CAP
              and sc["reference_edges_ever"] == 120 + 3000 + PORT_CAP + 1)
        check("names: 400 new names are kept under a quota of 1,024, and 64 under 64",
              nm["cfg"]["8192/1024"]["max_names"] == 440 and nm["cfg"]["8192/64"]["max_names"] == 104)
        check("verdict: needs recorded and scans to pass", verdict([rec, sc]) == {"32/64": False, "32/1024": False, "8192/64": True, "8192/1024": True})
    finally:
        SIZES, QUOTAS, H_ADDRS, V_PORTS, N_NAMES = keep
    print("selftest: %s" % ("PASS" if ok else "FAIL"))
    return ok


def extract(src, macs, cache):
    """Edge events per capture, cached: the 12 GB of captures are parsed once."""
    meta_path = os.path.join(cache, "meta.json")
    if os.path.exists(meta_path):
        with open(meta_path) as f:
            meta = json.load(f)
        return [os.path.join(cache, f) for f in meta["files"]], meta["packets"]
    files, packets = [], 0
    for i, (name, f) in enumerate(u.iter_sources(src)):
        x = g1.Extractor(macs)
        for ts, fr, lt in u.packets(f):
            x.packet(ts, fr, lt)
        packets += x.packets
        p, n = x.spill(cache, i)
        files.append(p)
        print("  %s: %d packets, %d edge events" % (os.path.basename(name), x.packets, n), flush=True)
    with open(meta_path, "w") as f:
        json.dump({"files": [os.path.basename(p) for p in files], "packets": packets}, f)
    return files, packets


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("src", nargs="?")
    ap.add_argument("--macs", help="the dataset's device list: one MAC address per line (CSV/TSV accepted)")
    ap.add_argument("--events", help="directory for the extracted edge events (reused when present)")
    ap.add_argument("--out", help="write the full result as JSON")
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 1)
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        sys.exit(0 if selftest() else 1)
    if not a.src or not a.macs or not a.events:
        ap.error("a capture source, --macs and --events are required")
    macs = g1.read_macs(a.macs)
    os.makedirs(a.events, exist_ok=True)
    files, packets = extract(a.src, macs, a.events)
    jobs = [(files, len(macs), c, v) for c in CLONES for v in VARIANTS]
    with multiprocessing.Pool(min(a.jobs, len(jobs))) as pool:
        runs = pool.map(replay, jobs, chunksize=1)
    res = {"packets": packets, "captures": len(files), "runs": runs, "verdict": verdict(runs),
           "fixed": {"sizes": SIZES, "quotas": QUOTAS, "ways": WAYS, "port_cap": PORT_CAP, "windows_days": WINDOWS,
                     "clones": CLONES, "warmup_days": WARMUP_DAYS, "attack_day": ATTACK_DAY, "answer_ttl_s": ANSWER_TTL,
                     "node_cap": NODE_CAP, "name_cap": NAME_CAP, "scan_addresses": H_ADDRS, "scan_ports": V_PORTS,
                     "attack_names": N_NAMES}}
    report(res)
    if a.out:
        with open(a.out, "w") as f:
            json.dump(res, f, indent=1, sort_keys=True)


if __name__ == "__main__":
    main()
