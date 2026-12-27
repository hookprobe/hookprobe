#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 126: how much a device uploads. Counts only; no name and no address is printed.

Usage: upload_share.py lab <file.pcap> BOX OPERATOR            the lab relay: upload, download, the operator's share
       upload_share.py tv HEADER <file.parquet>... <out dir>   the TVs: upload, download, highest hour and 24 hours (needs pyarrow)
       upload_share.py limits <out dir>                        the limits, and which of them are useful
       upload_share.py --selftest
Only packets above 100 bytes (without the 14 of Ethernet) count. Windows slide by one minute."""
import collections, glob, ipaddress, json, os, struct, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
SMALL = 100
RELAY = {"Honeygain": {60: 56.0, 1440: 1345.0}, "PacketStream": {60: 8.4, 1440: 203.0}}        # MB uploaded, doc 126 section 1


def highest(per_minute, w):
    """the largest sum of w minutes in a row, and the minute it starts"""
    best, start, tot, q = 0, None, 0, collections.deque()
    for m, n in sorted(per_minute.items()):
        q.append((m, n)); tot += n
        while q[0][0] <= m - w: tot -= q.popleft()[1]
        if tot > best: best, start = tot, q[0][0]
    return best, start


def lab(path, box, oper):
    f = open(path, "rb"); h = f.read(24); e = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">"}[h[:4]]; c = collections.Counter(); mins = collections.Counter(); al = collections.Counter()
    b, o = ipaddress.ip_address(box).packed, ipaddress.ip_address(oper).packed
    while len(r := f.read(16)) == 16:
        t, _, k, n = struct.unpack(e + "IIII", r); p = f.read(k); n -= 14
        if p[12:14] != b"\x08\x00": continue
        s, d = p[26:30], p[30:34]; way = "up" if s == b else "down" if d == b else None
        if not way: continue
        al[way] += n
        if n <= SMALL: continue
        c[way] += n
        if way == "up": mins[t // 60] += n; c["to operator"] += n * (d == o)
    return c, al, mins


def tv(path, header):
    """per minute: upload to each outside address, download; the TV as in doc 125 section 8"""
    import pyarrow as pa, pyarrow.compute as pc
    import tv_places as T
    a, b = [], []
    for t in T.once(path):
        t = t.append_column("m", pc.cast(pc.floor(pc.divide(t["frame_time_epoch"], 60.0)), pa.int64())).append_column("n", pc.subtract(t["packet_size"], header))
        t = t.append_column("big", pc.if_else(pc.greater(t["n"], SMALL), t["n"], 0))
        a.append(t.group_by(["src_mac", "src_ip", "dst_ip", "m"]).aggregate([("n", "sum"), ("big", "sum")])); b.append(t.group_by(["dst_mac", "src_ip", "m"]).aggregate([("big", "sum")]))
    sent, hrs, out, up, down, small = collections.Counter(), collections.defaultdict(set), {}, collections.Counter(), collections.Counter(), 0
    def o(x):
        if x not in out: out[x] = T.outside(x) if x else None
        return out[x]
    def home(x):
        try: i = ipaddress.ip_address(x or "")
        except ValueError: return False
        return i.version == 4 and i.is_private
    rows = lambda P: (r for t in P for r in zip(*(t[c].to_pylist() for c in t.column_names)))
    names = lambda P, w: [P[0].column_names.index(c) for c in w]
    A = [tuple(r[i] for i in names(a, ["src_mac", "src_ip", "dst_ip", "m", "n_sum", "big_sum"])) for r in rows(a)]
    for x, s, d, m, n, _ in A:
        hrs[x].add(m // 60)
        if home(s) and o(d): sent[x] += n
    top = sent.most_common(1)[0][0]; tot = sum(sent.values()); same = {top} | {x for x, n in sent.items() if n >= 0.05 * tot and not hrs[x] & hrs[top]}; mins = set()
    for x, s, d, m, n, g in A:
        if x not in same: continue
        mins.add(m)
        if o(d): up[o(d), m] += g; small += n - g
    for r in rows(b):
        x, s, m, g = (r[i] for i in names(b, ["dst_mac", "src_ip", "m", "big_sum"]))
        if x in same and o(s): down[m] += g
    return dict(up=[[k, m, n] for (k, m), n in sorted(up.items()) if n], down=sorted([m, n] for m, n in down.items() if n), mins=sorted(mins), small=small)


def readings(d):
    U = collections.Counter(); each = collections.defaultdict(collections.Counter)
    for k, m, n in d["up"]: U[m] += n; each[k][m] += n
    r = {}
    for w in (60, 1440): r["U", w] = highest(U, w)[0] / 1e6; r["O", w] = max([highest(x, w)[0] for x in each.values()] or [0]) / 1e6
    return r


def limits(D):
    """twice the highest reading of any TV; useful for a service if at most half of what the service uploads"""
    best = collections.Counter(); kept = []
    for n, d in sorted(D.items()):
        r = readings(d); up = sum(x[2] for x in d["up"]); dn = sum(x[1] for x in d["down"]); h = len({m // 60 for m in d["mins"]})
        print("%s: %d hours; upload %.0f MB, download %.0f MB, share %.3f; receipts left out %.0f MB; highest MB: all 1 h %.1f, 24 h %.1f; one address 1 h %.1f, 24 h %.1f" % (
            n, h, up / 1e6, dn / 1e6, up / max(dn, 1), d["small"] / 1e6, r["U", 60], r["U", 1440], r["O", 60], r["O", 1440]))
        for k, v in r.items(): best[k] = max(best[k], v)
    for (k, w), v in sorted(best.items()):
        ok = [s for s in RELAY if 2 * v <= RELAY[s][w] / 2]; print("%s, %d h: highest %.1f MB -> limit %.1f MB; useful for %s" % ({"U": "all upload", "O": "one address"}[k], w // 60, v, 2 * v, ", ".join(ok) or "neither"))
        if ok: kept.append((-len(ok), -w, k, 2 * v, ok))
    c = min(kept) if kept else None; print("LIMIT:", "none" if not c else "%s, %d h, %.1f MB, for %s" % (c[2], -c[1] // 60, c[3], ", ".join(c[4]))); return c


def selftest():
    import tempfile
    assert highest({0: 5, 59: 5, 60: 7, 200: 1}, 60) == (12, 59) and highest({}, 60) == (0, None)
    ip = lambda s, d, n: b"\0" * 12 + b"\x08\x00" + b"E\0" + struct.pack(">H", n) + bytes(8) + ipaddress.ip_address(s).packed + ipaddress.ip_address(d).packed
    with tempfile.TemporaryDirectory() as td:
        F = [(0, "10.126.1.3", "10.126.1.4", 1000), (1, "10.126.1.101", "10.126.1.3", 1100), (61, "10.126.1.3", "10.126.1.101", 200), (62, "10.126.1.3", "10.126.1.101", 100), (63, "10.126.1.4", "10.126.1.101", 900)]
        with open(td + "/a.pcap", "wb") as f:
            f.write(b"\xd4\xc3\xb2\xa1" + bytes(20))
            for t, s, d, n in F: p = ip(s, d, n); f.write(struct.pack("<IIII", t, 0, len(p), n + 14) + p)
        c, al, m = lab(td + "/a.pcap", "10.126.1.3", "10.126.1.4"); assert c == {"up": 1200, "down": 1100, "to operator": 1000} and al["up"] == 1300 and m == {0: 1000, 1: 200}
        try: import pyarrow as pa, pyarrow.parquet as pq
        except ImportError: print("PASS (without the TV part: no pyarrow)"); return
        T0 = 1767225600; R = []
        def row(t, a, b, s, d, n): R.append(dict(frame_time_epoch=T0 + t, packet_size=n + 14, src_mac=a, dst_mac=b, src_ip=s, dst_ip=d, is_response=None, rcode=None, qry_name=None, ans_data=None))
        for h in range(48):
            x = "tv" if h < 40 else "tv-b"; i = "192.168.1.5" if h < 40 else "192.168.1.6"
            row(h * 3600, x, "gw", i, "8.8.8.8", 1000); row(h * 3600 + 1, x, "gw", i, "9.9.9.9", 500); row(h * 3600 + 2, x, "gw", i, "9.9.9.9", 52)
            row(h * 3600 + 3, "gw", x, "8.8.8.8", i, 1400); row(h * 3600 + 4, x, "gw", i, "192.168.1.1", 1400); row(h * 3600 + 5, "pc", "gw", "192.168.1.9", "8.8.8.8", 400)
        R.append(dict(R[0])); pq.write_table(pa.Table.from_pylist(R), td + "/x.parquet"); d = tv(td + "/x.parquet", 14); r = readings(d)
        assert sum(x[2] for x in d["up"]) == 48 * 1500 and sum(x[1] for x in d["down"]) == 48 * 1400 and d["small"] == 48 * 52
        assert [round(r[k] * 1e6) for k in (("U", 60), ("U", 1440), ("O", 60), ("O", 1440))] == [1500, 36000, 1000, 24000], r
        big = dict(d, up=[[k, m, n * 1000] for k, m, n in d["up"]]); c = limits({"x": big}); assert c[1:4] == (-1440, "O", 48.0) and c[4] == ["Honeygain", "PacketStream"], c
        assert limits({"x": dict(d, up=[[k, m, n * 10 ** 5] for k, m, n in d["up"]])}) is None
    print("PASS")


if __name__ == "__main__":
    A = sys.argv[1:]
    if A == ["--selftest"]: selftest()
    elif A and A[0] == "lab" and len(A) == 4:
        c, al, m = lab(*A[1:]); v = sorted(m.values(), reverse=True); print("up %.2f MB, down %.2f MB, up/down %.3f (with small packets %.3f); to the operator %.3f of the upload; minutes with upload %d, busiest %.2f MB, median %.2f MB" % (
            c["up"] / 1e6, c["down"] / 1e6, c["up"] / c["down"], al["up"] / al["down"], c["to operator"] / c["up"], len(v), v[0] / 1e6, v[len(v) // 2] / 1e6))
    elif A and A[0] == "tv" and len(A) > 3:
        os.makedirs(A[-1], exist_ok=True)
        for p in A[2:-1]: json.dump(tv(p, int(A[1])), open(os.path.join(A[-1], os.path.basename(p)[:-8] + ".json"), "w")); print("read", os.path.basename(p)[:-8], flush=True)
    elif A and A[0] == "limits" and len(A) == 2: limits({os.path.basename(p)[:-5]: json.load(open(p)) for p in glob.glob(A[1] + "/*.json")})
    else: raise SystemExit(__doc__)
