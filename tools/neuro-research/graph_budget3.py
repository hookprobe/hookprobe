#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Graph budget, third design (ADR 0089 D5; pre-registration
docs/research/knir-graph-budget-preregistration-3-2026-12-20.md).

The second run (docs/research/knir-graph-budget-results-2-2026-12-17.md) showed the edge table holds at
40,960 entries with a 4,096-entry device quota, and that the node table is the bound that breaks. This
tool keeps that edge table fixed and measures the node side:

  node quota   a device may bring at most N_ADDR addresses and N_NAME names into the node tables (a node
               is charged to the device whose edge created it, until its last edge goes)
  hard caps    a new node is refused when the node table or the name table is full
  high water   (arm) above 7/8 of a cap, a device already holding FLOOR nodes of that kind gets no new one
  answer memory the bounded table the kernel side already has (neuro-core peerkey::NameTable): keyed by
               (device, address), 4 ways, oldest in the set evicted, 24 hours. The reference's is unbounded.

A refused node means its edge is not stored; it is counted.

Arms are (node cap, name cap, high water on/off, answer-memory size). Each replay is run as recorded and
with 1, 3 and 8 injected attacker devices; their own edges are not part of any recall figure.

Nothing identifying is written: outputs are counts and ratios.
Usage:
  python3 -I graph_budget3.py --selftest
  python3 -I graph_budget3.py <pcap dir | pcaps.zip> --macs <device list> --events <cache dir> --out out.json
"""
import argparse
import heapq
import json
import multiprocessing
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import graph_budget as g1  # noqa: E402
import graph_budget2 as g2  # noqa: E402
import unsw_to_d1 as u  # noqa: E402

# ---- fixed by the pre-registration ----
SIZE, QUOTA, WAYS, PORT_CAP = 40960, 4096, 8, 4        # the edge table of the second run, unchanged
N_ADDR, N_NAME = 3072, 1024                            # nodes one device may create
FLOOR_ADDR, FLOOR_NAME = 512, 128                      # high water: a device at its floor gets no new node
HW_NUM, HW_DEN = 7, 8
CAPS = ((8192, 2048), (16384, 2048), (16384, 4096))    # (node cap, name cap)
MEMS = ((4096, 4), (8192, 8))                          # answer memory: (entries, ways); the first exists today
ARMS = tuple((nc, mc, hw, mem) for nc, mc in CAPS for hw in (False, True) for mem in MEMS)
WINDOWS = (1, 3, 7)
CLONES = (1, 3)
WARMUP_DAYS, ATTACK_DAY, ANSWER_TTL = 14, 16, 86400
VARIANTS = ("recorded", "scans1", "names1", "both3", "both8")   # both8 is reported, not judged
JUDGED = ("recorded", "scans1", "names1", "both3")
H_ADDRS, V_PORTS, N_NAMES = 200000, 65535, 50000
DAY = 86400
W7 = 7 * DAY
ASKED, ANSWERED, CONN_TCP, CONN_UDP, MANY_TCP, MANY_UDP = 0, 1, 2, 3, 4, 5
mix3 = g2.mix3


def arm_name(arm):
    return "%d/%d/%s/%dx%d" % (arm[0], arm[1], "hw" if arm[2] else "nohw", arm[3][0], arm[3][1])


def arm_bytes(arm):
    """Edge entries 16 B, node entries 16 B, name entries 64 B (ADR 0089 D5); answer memory 32 B, counted apart."""
    return {"graph": SIZE * 16 + arm[0] * 16 + arm[1] * 64, "answer_memory": arm[3][0] * 32}


def later_fragment(frame):
    """An IPv4 fragment after the first. It has no transport header: unsw_to_d1.parse reads its payload as
    ports. Found by HomePods (#2664, 2026-12-21); see addendum C of the first pre-registration."""
    if len(frame) < 14:
        return False
    et, off = struct.unpack("!H", frame[12:14])[0], 14
    while et in (0x8100, 0x88A8) and len(frame) >= off + 4:
        et = struct.unpack("!H", frame[off + 2:off + 4])[0]
        off += 4
    return et == 0x0800 and len(frame) >= off + 20 and struct.unpack("!H", frame[off + 6:off + 8])[0] & 0x1FFF != 0


class Extractor(g1.Extractor):
    """graph_budget's packet step, with two changes: an answer event carries the device it was sent to, and
    an IPv4 fragment after the first is skipped and counted (since 2026-12-22)."""

    def __init__(self, macs):
        super().__init__(macs)
        self.later_fragments = 0

    def packet(self, ts, frame, linktype):
        self.packets += 1
        if later_fragment(frame):
            self.later_fragments += 1
            return
        p = u.parse(frame, linktype)
        if p is None:
            return
        smac, dmac, _ver, src, dst, proto, sp, dp, flags, payload, _len = p
        dev = self.dev_of_mac.get(smac)
        if dev is not None:
            if proto == 17 and dp == 53:
                q = u.dns_question(payload)
                if q and not q[2]:
                    self.emit(ts, ASKED, dev, g1.fnv(u.registered_domain(q[3]).encode()))
                return
            if u.is_bcast_mcast(bytes(dst)):
                return
            if proto == 6 and flags & 0x02 and not flags & 0x10:
                self.emit(ts, CONN_TCP | dp << 8, dev, g1.fnv(bytes(dst)))
            elif proto == 17:
                key = (dev, bytes(src), bytes(dst), sp, dp)
                last = self.udp_last.get(key)
                if last is None or ts - last >= u.UDP_IDLE:
                    self.emit(ts, CONN_UDP | dp << 8, dev, g1.fnv(bytes(dst)))
                self.udp_last[key] = ts
        to = self.dev_of_mac.get(dmac)
        if to is not None and proto == 17 and sp == 53:
            q = u.dns_question(payload)
            if q and q[2]:
                name = g1.fnv(u.registered_domain(q[3]).encode())
                for addr in u.dns_answers(payload):
                    self.emit(ts, ANSWERED | to << 8, name, g1.fnv(addr))


class NameMem:
    """The answer memory: (device, address) -> name, in sets of `ways`; a full set loses its oldest entry."""

    def __init__(self, size, ways):
        self.ways, self.nsets = ways, size // ways
        self.sets = [{} for _ in range(self.nsets)]
        self.lost = 0                           # an entry evicted before its 24 hours were over

    def put(self, dev, addr, name, ts):
        s = self.sets[mix3(7, dev, addr) % self.nsets]
        k = (dev, addr)
        if k not in s and len(s) >= self.ways:
            v = min(s, key=lambda x: s[x][1])
            if ts - s[v][1] < ANSWER_TTL:
                self.lost += 1
            del s[v]
        s[k] = (name, ts)

    def get(self, dev, addr, ts):
        e = self.sets[mix3(7, dev, addr) % self.nsets].get((dev, addr))
        return e[0] if e is not None and ts - e[1] < ANSWER_TTL else None


class Table:
    """The second run's edge table (two candidate sets of 8, port cap, device quota, expiry) with node
    accounting. A key is (kind, from, to, port)."""

    def __init__(self, arm, att0):
        self.arm = arm
        self.node_cap, self.name_cap, self.hw = arm[:3]
        self.att0 = att0                        # device ids from att0 up are injected attackers
        self.nsets = SIZE // WAYS
        self.sets = [[] for _ in range(self.nsets)]
        self.last, self.home, self.cnt = {}, {}, {}
        self.addr, self.name = {}, {}           # node -> [references, creator]
        self.n_addr, self.n_name = {}, {}       # creator -> nodes held
        self.devs = set()
        self.c = dict.fromkeys((
            "evictions", "premature_of_others", "folded_ports", "quota_replacements",
            "edge_quota_drop_att", "edge_quota_drop_other", "node_quota_drop_att", "node_quota_drop_other",
            "high_water_drop_att", "high_water_drop_other", "cap_drop_att", "cap_drop_other"), 0)
        self.max_entries = self.max_nodes = self.max_names = 0

    def _idx(self, h):
        i1 = h % self.nsets
        i2 = (h >> 32) % self.nsets
        return i1, (i2 if i2 != i1 else (i1 + 1) % self.nsets)

    def _drop(self, what, by):
        self.c["%s_drop_%s" % (what, "att" if by >= self.att0 else "other")] += 1

    def _unref(self, tab, held, node):
        e = tab[node]
        e[0] -= 1
        if e[0] == 0:
            held[e[1]] -= 1
            del tab[node]

    def _remove(self, key):
        del self.last[key]
        self.sets[self.home.pop(key)].remove(key)
        kind = key[0]
        if kind == ASKED:
            self.cnt[key[1]] -= 1
            self._unref(self.name, self.n_name, key[2])
        elif kind == ANSWERED:
            self._unref(self.name, self.n_name, key[1])
            self._unref(self.addr, self.n_addr, key[2])
        else:
            self.cnt[key[1]] -= 1
            self._unref(self.addr, self.n_addr, key[2])

    def _admit(self, is_name, by):
        """May device `by` create one more node of this kind? Counts the refusal."""
        held = (self.n_name if is_name else self.n_addr).get(by, 0)
        if held >= (N_NAME if is_name else N_ADDR):
            self._drop("node_quota", by)
            return False
        nodes = len(self.addr) + len(self.name) + len(self.devs | {by})
        if nodes >= self.node_cap or (is_name and len(self.name) >= self.name_cap):
            self._drop("cap", by)
            return False
        if self.hw and held >= (FLOOR_NAME if is_name else FLOOR_ADDR):
            if nodes * HW_DEN > self.node_cap * HW_NUM or (is_name and len(self.name) * HW_DEN > self.name_cap * HW_NUM):
                self._drop("high_water", by)
                return False
        return True

    def _insert(self, key, h, ts, by):
        kind = key[0]
        nm = key[2] if kind == ASKED else key[1] if kind == ANSWERED else None
        ad = None if kind == ASKED else key[2]
        new_nm = nm is not None and nm not in self.name
        new_ad = ad is not None and ad not in self.addr
        if (new_nm and not self._admit(True, by)) or (new_ad and not self._admit(False, by)):
            return
        i1, i2 = self._idx(h)
        s1, s2 = self.sets[i1], self.sets[i2]
        owner = None if kind == ANSWERED else key[1]
        if owner is not None and self.cnt.get(owner, 0) >= QUOTA:
            own = [k for k in s1 + s2 if k[0] != ANSWERED and k[1] == owner]
            if not own:
                self._drop("edge_quota", owner)
                return
            self._remove(min(own, key=self.last.__getitem__))
            self.c["quota_replacements"] += 1
        ti = i1 if len(s1) <= len(s2) else i2
        if len(self.sets[ti]) >= WAYS:
            victim = min(s1 + s2, key=self.last.__getitem__)
            ti = self.home[victim]
            self.c["evictions"] += 1
            if ts - self.last[victim] < W7 and (victim[0] == ANSWERED or victim[1] < self.att0):
                self.c["premature_of_others"] += 1
            self._remove(victim)
        self.sets[ti].append(key)
        self.last[key] = ts
        self.home[key] = ti
        if owner is not None:
            self.cnt[owner] = self.cnt.get(owner, 0) + 1
            self.devs.add(owner)
        for node, tab, held in ((nm, self.name, self.n_name), (ad, self.addr, self.n_addr)):
            if node is None:
                continue
            e = tab.get(node)                   # looked up again: the eviction above may have freed it
            if e is None:
                tab[node] = [1, by]
                held[by] = held.get(by, 0) + 1
            else:
                e[0] += 1
        self.max_entries = max(self.max_entries, len(self.last))
        self.max_names = max(self.max_names, len(self.name))
        self.max_nodes = max(self.max_nodes, len(self.addr) + len(self.name) + len(self.devs))

    def touch(self, key, h, ts, by):
        if key in self.last:
            self.last[key] = ts
        else:
            self._insert(key, h, ts, by)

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
            self.c["folded_ports"] += 1
            if key in last:
                last[key] = ts
                return
        self._insert(key, h, ts, d)

    def sweep(self, now):
        for k in [k for k, t in self.last.items() if now - t >= W7]:
            self._remove(k)


class Run:
    def __init__(self, clones, ndev, variant):
        self.clones, self.ndev, self.variant = clones, ndev, variant
        self.att0 = ndev * clones
        self.ref, self.pairs = {}, {}
        self.ref_mem = {}                       # (device, address) -> (name, when): unbounded
        self.mems = {m: NameMem(*m) for m in MEMS}
        self.tabs = {a: Table(a, self.att0) for a in ARMS}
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

    def edge(self, ts, kind, a, b):
        k8, hi = kind & 0xFF, kind >> 8
        if k8 == ANSWERED:                      # a = name, b = address, hi = the device answered
            for j in range(self.clones):
                d = hi + j * self.ndev
                self.ref_mem[(d, b)] = (a, ts)
                for m in self.mems.values():
                    m.put(d, b, a, ts)
            return
        devs = (self.att0 - a - 1,) if a < 0 else [a + j * self.ndev for j in range(self.clones)]
        if k8 == ASKED:
            for d in devs:
                key, h = (ASKED, d, b, 0), mix3(ASKED, d, b)
                self.ref[key] = ts
                for t in self.tabs.values():
                    t.touch(key, h, ts, d)
            return
        for d in devs:
            h = mix3(k8, d, b)
            self._ref_conn(k8, d, b, hi, ts)
            p = self.ref_mem.get((d, b))
            if p is not None and ts - p[1] < ANSWER_TTL:
                self.ref[(ANSWERED, p[0], b, 0)] = ts
            names = {m: mem.get(d, b, ts) for m, mem in self.mems.items()}
            for arm, t in self.tabs.items():
                t.conn(k8, d, b, hi, h, ts)
                nm = names[arm[3]]
                if nm is not None and b in t.addr:
                    t.touch((ANSWERED, nm, b, 0), mix3(ANSWERED, nm, b), ts, d)

    def day_end(self, now, query):
        self.ref_mem = {k: v for k, v in self.ref_mem.items() if now - v[1] < ANSWER_TTL}
        for t in self.tabs.values():
            t.sweep(now)
        if query:
            self.query(now)

    def query(self, now):
        ndevs, att0 = self.att0, self.att0
        live = dict.fromkeys(WINDOWS, 0)
        per_dev = [0] * ndevs
        hit = {c: dict.fromkeys(WINDOWS, 0) for c in self.tabs}
        hit_dev = {c: [0] * ndevs for c in self.tabs}
        answers, asked7 = {}, []
        for k, last in self.ref.items():
            age = now - last
            if age >= W7:
                continue
            kind, a = k[0], k[1]
            dev = kind != ANSWERED
            if dev and a >= att0:
                continue
            present = [c for c, t in self.tabs.items() if k in t.last]
            for w in WINDOWS:
                if age < w * DAY:
                    live[w] += 1
                    for c in present:
                        hit[c][w] += 1
            if dev:
                per_dev[a] += 1
                for c in present:
                    hit_dev[c][a] += 1
            elif kind == ANSWERED:
                answers.setdefault(a, []).append(k)
            if kind == ASKED:
                asked7.append(k)
        walks = 0
        walk_hit = dict.fromkeys(self.tabs, 0)
        for k in asked7:
            for k2 in answers.get(k[2], ()):
                walks += 1
                for c, t in self.tabs.items():
                    if k in t.last and k2 in t.last:
                        walk_hit[c] += 1
        rec = {"live": live, "walks7": walks, "dev7": per_dev, "cfg": {}}
        for c, t in self.tabs.items():
            r = [hit_dev[c][d] / per_dev[d] for d in range(ndevs) if per_dev[d]]
            rec["cfg"][c] = {"recall": {w: (hit[c][w] / live[w] if live[w] else 1.0) for w in WINDOWS},
                             "worst": min(r) if r else 1.0, "below": sum(1 for x in r if x < 0.99),
                             "walk": walk_hit[c] / walks if walks else 1.0}
        self.days.append(rec)

    def summary(self):
        out = {"devices": self.att0, "variant": self.variant, "query_days": len(self.days),
               "reference_edges_ever": len(self.ref),
               "answer_memory_lost_early": {"%dx%d" % m: mem.lost for m, mem in self.mems.items()}}
        if not self.days:
            return out
        for w in WINDOWS:
            v = sorted(d["live"][w] for d in self.days)
            out["reference_live_edges_%dd" % w] = {"median": v[len(v) // 2], "max": v[-1]}
        out["walks_7d_max"] = max(d["walks7"] for d in self.days)
        out["per_device_live_edges_7d_max"] = sorted((max(d["dev7"][i] for d in self.days) for i in range(self.att0)), reverse=True)[:5]
        out["cfg"] = {}
        for c, t in self.tabs.items():
            ds = [d["cfg"][c] for d in self.days]
            s = {"node_cap": c[0], "name_cap": c[1], "high_water": c[2], "answer_memory": "%dx%d" % c[3],
                 "bytes": arm_bytes(c), "max_nodes": t.max_nodes, "max_names": t.max_names,
                 "max_entries_used": t.max_entries, "min_walk_recall7": min(d["walk"] for d in ds),
                 "min_worst_device_recall_7d": min(d["worst"] for d in ds),
                 "devices_below_0.99_max": max(d["below"] for d in ds)}
            s.update(t.c)
            for w in WINDOWS:
                s["min_recall_%dd" % w] = min(d["recall"][w] for d in ds)
            s["pass"] = (s["min_recall_7d"] >= 0.999 and s["min_worst_device_recall_7d"] >= 0.99
                         and s["min_walk_recall7"] >= 0.999)
            out["cfg"][arm_name(c)] = s
        return out


def attack(variant, t0):
    """Injected devices' events; device field -(i+1) is attacker i. Deterministic; no random numbers."""
    def hscan(i, t):
        for j in range(H_ADDRS):
            yield (t + j * 3600 // H_ADDRS, CONN_TCP | 23 << 8, -(i + 1), g1.s64(mix3(101, i, j)))

    def vscan(i, t):
        tgt = g1.s64(mix3(102, i, 0))
        for j in range(V_PORTS):
            yield (t + j * 3600 // V_PORTS, CONN_TCP | (j + 1) << 8, -(i + 1), tgt)

    def names(i, t):
        for j in range(N_NAMES):
            yield (t + j * 3600 // N_NAMES, ASKED, -(i + 1), g1.s64(mix3(103, i, j)))

    if variant == "scans1":
        return [hscan(0, t0), vscan(0, t0 + 3600)]
    if variant == "names1":
        return [names(0, t0)]
    if variant in ("both3", "both8"):
        n = int(variant[4:])
        return [hscan(i, t0) for i in range(n)] + [names(i, t0 + 3600) for i in range(n)]
    return []


def replay(job):
    event_files, ndev, clones, variant = job
    run = Run(clones, ndev, variant)
    first = g2.first_ts(event_files)
    if first is None:
        return run.summary()
    day0 = first // DAY * DAY
    streams = [g1.read_events(p) for p in event_files] + attack(variant, day0 + ATTACK_DAY * DAY + 12 * 3600)
    day_end = day0 + DAY
    for ts, kind, a, b in heapq.merge(*streams, key=lambda e: e[0]):
        while ts >= day_end:
            run.day_end(day_end, day_end - first >= WARMUP_DAYS * DAY)
            day_end += DAY
        run.edge(ts, kind, a, b)
    return run.summary()


def verdict(runs):
    """An arm passes when it passes in every judged variant at both device counts."""
    judged = [r for r in runs if r["variant"] in JUDGED]
    return {arm_name(a): bool(judged) and all("cfg" in r and r["cfg"][arm_name(a)]["pass"] for r in judged) for a in ARMS}


def report(res):
    for r in res["runs"]:
        print("\n%d devices, %s: %d query days; answer memory lost early %s" % (
            r["devices"], r["variant"], r["query_days"], r["answer_memory_lost_early"]))
        if "cfg" not in r:
            continue
        print("  reference (attackers excluded): live 7d median %d max %d; heaviest devices %s" % (
            r["reference_live_edges_7d"]["median"], r["reference_live_edges_7d"]["max"], r["per_device_live_edges_7d_max"]))
        print("  %28s %8s %9s %8s %6s %6s %7s %8s %8s %8s  %s" % (
            "arm", "min 7d", "worst-dev", "walk 7d", "nodes", "names", "<0.99", "quota-o", "hw-o", "cap-o", ""))
        for c, s in r["cfg"].items():
            print("  %28s %8.4f %9.4f %8.4f %6d %6d %7d %8d %8d %8d  %s" % (
                c, s["min_recall_7d"], s["min_worst_device_recall_7d"], s["min_walk_recall7"], s["max_nodes"], s["max_names"],
                s["devices_below_0.99_max"], s["node_quota_drop_other"] + s["edge_quota_drop_other"], s["high_water_drop_other"],
                s["cap_drop_other"], "PASS" if s["pass"] else "fail"))
    print("\nverdict (%s; both device counts):" % ", ".join(JUDGED))
    for c, ok in res["verdict"].items():
        print("  %28s %s" % (c, "PASS" if ok else "fail"))


def selftest():
    import tempfile
    ok = True

    def check(name, cond):
        nonlocal ok
        print("  %-70s %s" % (name, "ok" if cond else "FAIL"))
        ok = ok and cond

    global N_ADDR, N_NAME, FLOOR_ADDR, FLOOR_NAME, H_ADDRS, V_PORTS, N_NAMES, ARMS, CAPS, MEMS
    keep = (N_ADDR, N_NAME, FLOOR_ADDR, FLOOR_NAME, H_ADDRS, V_PORTS, N_NAMES, ARMS, CAPS, MEMS)

    # 1. extraction: an answer carries the device it was sent to
    dev, dev2, gw = bytes.fromhex("aabbcc000001"), bytes.fromhex("aabbcc000002"), bytes.fromhex("aabbcc0000fe")
    me, out1, dnss = bytes([192, 168, 1, 11]), bytes([203, 0, 113, 7]), bytes([192, 168, 1, 1])
    x = Extractor([(dev, ""), (dev2, "")])
    x.packet(1.0, u._eth(gw, dev2, 0x0800, u._ipv4(dnss, me, 17, u._udp(53, 5353, u._dnsresp_a(7, "a.vendor.com", [out1])))), 1)
    x.packet(2.0, u._eth(dev2, gw, 0x0800, u._ipv4(me, out1, 6, u._tcp(40000, 443, 0x02))), 1)
    check("extract: the answer event names device 1; the connection is as before",
          list(x.ev) == [1, ANSWERED | 1 << 8, g1.s64(g1.fnv(b"vendor.com")), g1.s64(g1.fnv(out1)), 2, CONN_TCP | 443 << 8, 1, g1.s64(g1.fnv(out1))])

    ip = bytearray(u._ipv4(me, out1, 17, b"\x12\x34\x01\xbb" + bytes(20)))      # payload that reads as ports 4660 -> 443
    first = u._eth(dev2, gw, 0x0800, bytes(ip))
    ip[6:8] = (185).to_bytes(2, "big")                                           # fragment offset 185, no more fragments
    n0 = len(x.ev)
    x.packet(3.0, u._eth(dev2, gw, 0x0800, bytes(ip)), 1)
    skipped = len(x.ev) == n0 and x.later_fragments == 1
    x.packet(4.0, first, 1)
    check("extract: a fragment after the first is skipped and counted; the same bytes at offset 0 are a flow",
          skipped and len(x.ev) == n0 + 4 and x.later_fragments == 1 and x.packets == 4)

    # 2. the answer memory
    m = NameMem(4, 4)
    for i in range(4):
        m.put(0, i, 100 + i, i)
    m.put(0, 9, 109, 10)
    check("answer memory: a full set loses its oldest, counted when inside 24 h", m.get(0, 0, 11) is None and m.get(0, 1, 11) == 101
          and m.get(0, 9, 11) == 109 and m.lost == 1)
    check("answer memory: an answer is good for 24 hours", m.get(0, 9, 10 + ANSWER_TTL - 1) == 109 and m.get(0, 9, 10 + ANSWER_TTL) is None)

    # 3. node accounting
    N_ADDR, N_NAME, FLOOR_ADDR, FLOOR_NAME = 5, 3, 2, 1
    try:
        t = Table((64, 16, False, MEMS[0]), 100)
        for i in range(8):
            t.conn(CONN_TCP, 0, 1000 + i, 443, mix3(CONN_TCP, 0, 1000 + i), i)
        check("node quota: a device creates 5 addresses and no more", len(t.addr) == 5 and t.n_addr[0] == 5 and t.c["node_quota_drop_other"] == 3)
        t.conn(CONN_TCP, 1, 1000, 443, mix3(CONN_TCP, 1, 1000), 20)
        check("node quota: another device's edge to a known address is free", t.n_addr.get(1, 0) == 0 and t.addr[1000] == [2, 0] and len(t.last) == 6)
        t._remove((CONN_TCP, 0, 1000, 443))
        t._remove((CONN_TCP, 0, 1001, 443))
        check("node quota: the charge lasts until the node's last edge goes", t.n_addr[0] == 4 and 1000 in t.addr and 1001 not in t.addr)
        for i in range(5):
            t.touch((ASKED, 100, 2000 + i, 0), mix3(ASKED, 100, 2000 + i), 30, 100)
        check("node quota: names are counted apart, and an attacker's refusals apart", len(t.name) == 3 and t.c["node_quota_drop_att"] == 2)
        t.touch((ANSWERED, 2000, 1002, 0), 1, 40, 0)
        t.touch((ANSWERED, 2999, 1002, 0), 2, 40, 0)
        check("answered edge: its new name is charged to the device that connected", t.name[2000][0] == 2 and t.name[2999] == [1, 0] and t.n_name[0] == 1)

        t = Table((12, 16, False, MEMS[0]), 100)        # hard cap: 12 nodes
        for d in range(4):
            for i in range(4):
                t.conn(CONN_TCP, d, d * 10 + i, 443, mix3(CONN_TCP, d, d * 10 + i), 1)
        check("hard cap: devices + addresses + names never pass the node cap", t.max_nodes <= 12 and t.c["cap_drop_other"] > 0 and len(t.addr) + len(t.devs) == 12)
        t = Table((32, 16, True, MEMS[0]), 100)         # high water above 28 of 32
        for i in range(5):
            t.conn(CONN_TCP, 0, i, 443, mix3(CONN_TCP, 0, i), 1)        # device 0 holds 5 (its quota)
        for d in range(1, 7):                           # six more devices want 3 addresses each: 6 + 24 = 30 nodes
            for i in range(3):
                t.conn(CONN_TCP, d, d * 10 + i, 443, mix3(CONN_TCP, d, d * 10 + i), 2)
        check("high water: above 7/8 a device at its floor gets no new node, one below it does",
              t.c["high_water_drop_other"] == 1 and t.c["cap_drop_other"] == 0 and [t.n_addr[d] for d in range(1, 7)] == [3, 3, 3, 3, 3, 2])
    finally:
        N_ADDR, N_NAME, FLOOR_ADDR, FLOOR_NAME = keep[:4]

    # 4. replay
    H_ADDRS, V_PORTS, N_NAMES = 9000, 500, 3000
    CAPS, MEMS = ((2048, 512), (16384, 4096)), ((4, 4), (4096, 4))
    ARMS = tuple((nc, mc, hw, mem) for nc, mc in CAPS for hw in (False, True) for mem in MEMS)
    try:
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "e.bin")
            evs = []
            for day in range(WARMUP_DAYS + 5):
                for i in range(40):
                    evs.append((day * DAY + i, ASKED, i % 2, 1000 + i))
                    evs.append((day * DAY + 40 + i, ANSWERED | (i % 2) << 8, 1000 + i, 5000 + i))
                    evs.append((day * DAY + 100 + i, CONN_TCP | 443 << 8, i % 2, 5000 + i))
                    evs.append((day * DAY + 200 + i, ANSWERED | (1 - i % 2) << 8, 1000 + i, 5000 + i))
            with open(path, "wb") as f:
                for e in sorted(evs):
                    f.write(g1.EV.pack(*e))
            runs = {(c, v): replay(([path], 2, c, v)) for c, v in ((1, "recorded"), (3, "recorded"), (1, "scans1"), (1, "names1"), (1, "both3"), (1, "both8"))}
        rec = runs[(1, "recorded")]
        check("replay: 5 query days; 120 live edges (40 asked, 40 connected, 40 answered)",
              rec["query_days"] == 5 and rec["reference_live_edges_7d"] == {"median": 120, "max": 120})
        check("replay: with clones each device has its own answers; edges are shared (280)", runs[(3, "recorded")]["reference_live_edges_7d"]["max"] == 280)
        big, small = rec["cfg"]["16384/4096/nohw/4096x4"], rec["cfg"]["16384/4096/nohw/4x4"]
        check("replay: a large arm equals the reference and passes", big["min_recall_7d"] == 1.0 and big["min_walk_recall7"] == 1.0
              and big["pass"] and big["max_nodes"] == 82 and big["max_names"] == 40)
        check("replay: a 4-entry answer memory loses answered edges and fails the walk", small["min_walk_recall7"] < 0.5 and not small["pass"]
              and rec["answer_memory_lost_early"]["4x4"] > 0 and rec["answer_memory_lost_early"]["4096x4"] == 0)
        s1 = runs[(1, "scans1")]["cfg"]["16384/4096/nohw/4096x4"]
        check("scans1: the attacker creates 3,072 addresses; the rest, and its port scan's target, are refused",
              s1["max_nodes"] == 82 + 3072 + 1 and s1["node_quota_drop_att"] == 9000 - 3072 + 500 and s1["min_recall_7d"] == 1.0 and s1["pass"])
        n1 = runs[(1, "names1")]["cfg"]["16384/4096/nohw/4096x4"]
        check("names1: the attacker creates 1,024 names", n1["max_names"] == 40 + 1024 and n1["pass"])
        b8 = runs[(1, "both8")]
        tight, roomy = b8["cfg"]["2048/512/nohw/4096x4"], b8["cfg"]["16384/4096/hw/4096x4"]
        check("both8: a small arm hits its caps and never passes them", tight["max_nodes"] <= 2048 and tight["max_names"] <= 512 and tight["cap_drop_att"] > 0)
        check("both8: high water stops addresses at 7/8; each attacker still gets its floor of names",
              roomy["high_water_drop_att"] > 0 and roomy["cap_drop_att"] == 0 and roomy["max_nodes"] == 16384 * 7 // 8 + 1 + 8 * FLOOR_NAME
              and roomy["max_names"] == 40 + 8 * FLOOR_NAME)
        v = verdict(list(runs.values()))
        check("verdict: judged on recorded, scans1, names1 and both3", v["16384/4096/nohw/4096x4"] and not v["16384/4096/nohw/4x4"])
    finally:
        N_ADDR, N_NAME, FLOOR_ADDR, FLOOR_NAME, H_ADDRS, V_PORTS, N_NAMES, ARMS, CAPS, MEMS = keep
    print("selftest: %s" % ("PASS" if ok else "FAIL"))
    return ok


def extract(src, macs, cache):
    meta_path = os.path.join(cache, "meta.json")
    if os.path.exists(meta_path):
        with open(meta_path) as f:
            meta = json.load(f)
        return [os.path.join(cache, f) for f in meta["files"]], meta["packets"], meta["events"]
    files, packets, events = [], 0, 0
    for i, (name, f) in enumerate(u.iter_sources(src)):
        x = Extractor(macs)
        for ts, fr, lt in u.packets(f):
            x.packet(ts, fr, lt)
        packets += x.packets
        p, n = x.spill(cache, i)
        files.append(p)
        events += n
        print("  %s: %d packets, %d edge events" % (os.path.basename(name), x.packets, n), flush=True)
    with open(meta_path, "w") as f:
        json.dump({"files": [os.path.basename(p) for p in files], "packets": packets, "events": events}, f)
    return files, packets, events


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
    files, packets, events = extract(a.src, macs, a.events)
    jobs = [(files, len(macs), c, v) for c in CLONES for v in VARIANTS]
    with multiprocessing.Pool(min(a.jobs, len(jobs))) as pool:
        runs = pool.map(replay, jobs, chunksize=1)
    res = {"packets": packets, "events": events, "captures": len(files), "runs": runs, "verdict": verdict(runs),
           "fixed": {"edge_entries": SIZE, "edge_quota": QUOTA, "ways": WAYS, "port_cap": PORT_CAP,
                     "node_quota_addresses": N_ADDR, "node_quota_names": N_NAME, "floor_addresses": FLOOR_ADDR,
                     "floor_names": FLOOR_NAME, "high_water": "%d/%d" % (HW_NUM, HW_DEN), "caps": CAPS, "answer_memories": MEMS,
                     "windows_days": WINDOWS, "clones": CLONES, "warmup_days": WARMUP_DAYS, "attack_day": ATTACK_DAY,
                     "answer_ttl_s": ANSWER_TTL, "variants": VARIANTS, "judged": JUDGED, "scan_addresses": H_ADDRS,
                     "scan_ports": V_PORTS, "attack_names": N_NAMES}}
    report(res)
    if a.out:
        with open(a.out, "w") as f:
            json.dump(res, f, indent=1, sort_keys=True)


if __name__ == "__main__":
    main()
