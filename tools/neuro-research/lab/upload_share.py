#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 126: how much a device uploads. Counts only; no name and no address is printed.

Usage: upload_share.py tv HEADER <file.parquet>... <out dir>   packets -> bytes per minute and TV (needs pyarrow); exact repeats are removed
       upload_share.py limits <out dir>                        the highest 24 hours, the limit, and whether it is useful
       upload_share.py --selftest
Only packets above 100 bytes (without the 14 of Ethernet) count. Windows slide by one minute."""
import collections, glob, ipaddress, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
SMALL = 100
USEFUL = 100                                                            # MB in 24 hours, doc 126 section 4
RELAYS = (3225, 1346, 203, 166, 109, 67, 4)                             # MB uploaded a day, doc 126 section 1


def highest(per_minute, w):
    """the largest sum of w minutes in a row, and the minute it starts"""
    best, start, tot, q = 0, None, 0, collections.deque()
    for m, n in sorted(per_minute.items()):
        q.append((m, n)); tot += n
        while q[0][0] <= m - w: tot -= q.popleft()[1]
        if tot > best: best, start = tot, q[0][0]
    return best, start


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


def limits(D):
    """twice the highest 24 hours of any TV; useful if at most USEFUL"""
    top = 0
    for n, d in sorted(D.items()):
        U = collections.Counter(); hrs = {m // 60 for m in d["mins"]}
        for _, m, b in d["up"]: U[m] += b
        day, s = highest(U, 1440); hour, _ = highest(U, 60); up = sum(U.values()); dn = sum(x[1] for x in d["down"]); top = max(top, day)
        k = len({m // 60 for m in d["mins"] if s is not None and s <= m < s + 1440})
        print("%s: %d hours with a frame; upload %.1f MB, download %.0f MB, upload/download %.3f; receipts left out %.1f MB; highest 24 h %.1f MB (%d clock hours with a frame), highest hour %.1f MB" % (
            n, len(hrs), up / 1e6, dn / 1e6, up / max(dn, 1), d["small"] / 1e6, day / 1e6, k, hour / 1e6))
    x = 2 * top / 1e6; print("highest %.1f MB in 24 h -> LIMIT %.1f MB; useful if at most %d: %s; published relays that upload twice the limit: %d of %d" % (
        x / 2, x, USEFUL, "USEFUL" if x <= USEFUL else "NOT USEFUL, the idea ends", sum(r >= 2 * x for r in RELAYS), len(RELAYS))); return x


def selftest():
    import tempfile
    assert highest({0: 5, 59: 5, 60: 7, 200: 1}, 60) == (12, 59) and highest({}, 60) == (0, None)
    with tempfile.TemporaryDirectory() as td:
        try: import pyarrow as pa, pyarrow.parquet as pq
        except ImportError: print("PASS (without the TV part: no pyarrow)"); return
        T0 = 1767225600; R = []
        def row(t, a, b, s, d, n): R.append(dict(frame_time_epoch=T0 + t, packet_size=n + 14, src_mac=a, dst_mac=b, src_ip=s, dst_ip=d, is_response=None, rcode=None, qry_name=None, ans_data=None))
        for h in range(48):
            x = "tv" if h < 40 else "tv-b"; i = "192.168.1.5" if h < 40 else "192.168.1.6"
            row(h * 3600, x, "gw", i, "8.8.8.8", 1000); row(h * 3600 + 1, x, "gw", i, "9.9.9.9", 500); row(h * 3600 + 2, x, "gw", i, "9.9.9.9", 52)
            row(h * 3600 + 3, "gw", x, "8.8.8.8", i, 1400); row(h * 3600 + 4, x, "gw", i, "192.168.1.1", 1400); row(h * 3600 + 5, "pc", "gw", "192.168.1.9", "8.8.8.8", 400)
        R.append(dict(R[0])); pq.write_table(pa.Table.from_pylist(R), td + "/x.parquet"); d = tv(td + "/x.parquet", 14)
        assert sum(x[2] for x in d["up"]) == 48 * 1500 and sum(x[1] for x in d["down"]) == 48 * 1400 and d["small"] == 48 * 52
        assert round(limits({"x": d}) * 1e6) == 72000                              # 24 hours of 1,500 bytes, twice; the repeat and the 52-byte packets do not count
        assert limits({"x": dict(d, up=[[k, m, n * 1000] for k, m, n in d["up"]])}) == 72 and limits({"x": dict(d, up=[[k, m, n * 2000] for k, m, n in d["up"]])}) == 144
    print("PASS")


if __name__ == "__main__":
    A = sys.argv[1:]
    if A == ["--selftest"]: selftest()
    elif A and A[0] == "tv" and len(A) > 3:
        os.makedirs(A[-1], exist_ok=True)
        for p in A[2:-1]: json.dump(tv(p, int(A[1])), open(os.path.join(A[-1], os.path.basename(p)[:-8] + ".json"), "w")); print("read", os.path.basename(p)[:-8], flush=True)
    elif A and A[0] == "limits" and len(A) == 2: limits({os.path.basename(p)[:-5]: json.load(open(p)) for p in glob.glob(A[1] + "/*.json")})
    else: raise SystemExit(__doc__)
