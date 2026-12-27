#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 125: the three new rules on smart TVs. Counts only; no name and no address is printed. Needs pyarrow.

Usage: tv_places.py peek <file.parquet>                     how sizes and DNS answers are written, first rows of one development file
       tv_places.py read HEADER <file.parquet>... <out dir> packets -> small counts per TV; HEADER bytes are taken off each packet
       tv_places.py dev <out dir>                           questions A and B on the development files, and B's limit
       tv_places.py test <out dir> host=N|ip=N|none         one run on the set-aside files, A and B together
       tv_places.py missing HEADER <file.parquet>...        only the missing-names rule; prints no count of places, stores nothing
       tv_places.py --selftest"""
import collections, glob, ipaddress, json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import failed_names as F, many_places as M, new_place as N  # noqa: E402
MISSING, PLACES = {600: 20, 3600: 20, 86400: 26}, {10: 16, 60: 28, 1440: 48}
BAR, ENOUGH, FULL, USEFUL = 0.14, 21.4, 18, {"host": 145, "ip": 206}
RELAY = {"host": 290, "ip": 412}
COLS = ["frame_time_epoch", "packet_size", "src_mac", "dst_mac", "src_ip", "dst_ip", "is_response", "rcode", "qry_name", "ans_data"]


def outside(a):
    try: i = ipaddress.ip_address(a)
    except ValueError: return None
    return i.packed.hex() if i.is_global and not i.is_multicast else None


def addresses(cell):
    """the addresses in a cell of answers, however the list is written"""
    r = []
    for w in re.split(r"[\s,;|\[\]'\"()]+", cell or ""):
        a = outside(w) if ("." in w or ":" in w) else None
        if a and a not in r: r.append(a)
    return r


def tables(path, columns):
    import pyarrow as pa, pyarrow.parquet as pq
    for b in pq.ParquetFile(path).iter_batches(batch_size=1 << 21, columns=columns): yield pa.Table.from_batches([b])


def once(path):
    """the file's rows without exact repeats (all columns equal), as tables; the number of repeats is left in once.repeats"""
    import pyarrow as pa, pyarrow.compute as pc
    g = pa.concat_tables(tables(path, [COLS[0]])).group_by(COLS[0]).aggregate([([], "count_all")])
    twice = g.filter(pc.greater(g["count_all"], 1))[COLS[0]].combine_chunks(); keep = []; once.repeats = 0
    for t in tables(path, None):
        m = pc.is_in(t[COLS[0]], value_set=twice)
        if pc.any(m).as_py(): keep.append(t.filter(m)); t = t.filter(pc.invert(m))
        yield t.select(COLS)
    if keep:
        k = pa.concat_tables(keep, promote_options="permissive"); u = k.group_by(k.column_names).aggregate([]); once.repeats = len(k) - len(u)
        yield u.select(COLS)


def read(path, header, join=False):
    """The TV is the hardware address that sends most bytes from a home IPv4 address to outside. Nothing else is counted, except with
    `join`: another sender with 5% of the bytes or more that never sends in the same hour is the same TV on its other network port."""
    import pyarrow as pa, pyarrow.compute as pc
    parts, dns = [], []; rows = 0
    for t in once(path):
        rows += len(t)
        t = t.append_column("m", pc.cast(pc.floor(pc.divide(t["frame_time_epoch"], 60.0)), pa.int64())).append_column("n", pc.subtract(t["packet_size"], header))
        parts.append(t.group_by(["src_mac", "src_ip", "dst_ip", "m"]).aggregate([("n", "sum")]))
        r = t.filter(pc.fill_null(pc.equal(t["is_response"], 1.0), False))
        dns.append(r.select(["frame_time_epoch", "dst_mac", "rcode", "qry_name", "ans_data"]))
    v = pa.concat_tables(parts, promote_options="permissive").group_by(["src_mac", "src_ip", "dst_ip", "m"]).aggregate([("n_sum", "sum")])
    ips = {a: outside(a) for c in ("src_ip", "dst_ip") for a in pc.unique(v[c]).to_pylist() if a and re.fullmatch(r"[0-9a-fA-F:.]+", a)}
    home = {a for a in ips if ":" not in a and ipaddress.ip_address(a).is_private}
    L = list(zip(*(v[c].to_pylist() for c in ("src_mac", "src_ip", "dst_ip", "m", "n_sum_sum")))); sent = collections.Counter()
    for mac, s, d, m, n in L:
        if s in home and ips.get(d): sent[mac] += n
    mac, top = sent.most_common(1)[0]; total = sum(sent.values()); vol, mins, ans, nx, c = collections.Counter(), set(), set(), [], collections.Counter()
    same = {mac}; hrs = collections.defaultdict(set)
    for x, s, d, m, n in L: hrs[x].add(m // 60)
    if join: same |= {x for x, n in sent.items() if n >= 0.05 * total and not hrs[x] & hrs[mac]}
    for x, s, d, m, n in L:
        if x not in same: continue
        mins.add(m)
        if ips.get(d): vol[ips[d], m] += n
    for D in dns:
        for t, x, rc, q, a in zip(*(D[k].to_pylist() for k in D.column_names)):
            if x not in same or not q: continue
            q = re.split(r"[,;|]", q)[0].lower().rstrip("."); rc = str(rc).split(".")[0].strip(); c["answers"] += 1
            if rc in ("3", "NXDOMAIN"): nx.append([t, q]); c["code 3"] += 1
            k = addresses(a); c["with an address"] += bool(k)
            for y in k: ans.add((int(t // 60), y, q))
    return dict(vol=[[a, m, n] for (a, m), n in sorted(vol.items())], dns=sorted(ans), mins=sorted(mins), nx=sorted(nx),
                rows=rows, repeats=once.repeats, answers=dict(c), others=sorted((round(n / total, 4) for x, n in sent.items() if x not in same), reverse=True), joined=len(same) - 1)


def missing(paths, header, blind=0.20):
    """doc 123's rule alone; a file whose names are not visible is listed and not judged"""
    tot = dd = 0
    for p in paths:
        d = read(p, header, True); first = {}; un = b = 0
        for m, a, _ in d["dns"]: first[a] = min(m, first.get(a, m))
        for a, m, n in d["vol"]: b += n; un += n * (a not in first or m < first[a])
        h = {m // 60 for m in d["mins"]}; fails = [(t, F.domain(q)) for t, q in d["nx"] if F.domain(q)]; al = {int(t // 3600) for t, _ in F.alerts(fails, MISSING)}
        see = un <= blind * b and d["answers"].get("code 3", 0) > 0; tot += len(al) * see; dd += len(h) / 24 * see
        print("%s: hours %d of %d; same TV on another port %d, other senders %s; DNS %s; without a name %.0f%% of bytes; highest %s, alerts %d; %s" % (os.path.basename(p)[:-8], len(h), max(h) - min(h) + 1,
              d["joined"], [x for x in d["others"] if x >= 0.05], d["answers"], 100 * un / max(b, 1), [max([len(x) for _, x in F.windows(fails, w)] or [0]) for w in MISSING], len(al), "judged" if see else "RULE BLIND HERE, not judged"), flush=True)
    print("missing names:", verdict(tot, dd)); return tot, dd


def peek(path):
    import pyarrow.compute as pc
    t = next(tables(path, None)); print("rows in the first part", len(t), t.schema.names)
    w = t.filter(pc.and_(pc.is_null(t["is_response"]), pc.is_valid(t["src_port"]))); print("smallest sizes of packets with a port:", collections.Counter(w["packet_size"].to_pylist()).most_common(6), "min", pc.min(w["packet_size"]).as_py(), "max", pc.max(w["packet_size"]).as_py())
    d = t.filter(pc.fill_null(pc.equal(t["is_response"], 1.0), False)); print("answers", len(d), "codes", collections.Counter(d["rcode"].to_pylist()).most_common(6))
    for r in d.select(["qry_name", "qry_type", "rcode", "ans_name", "ans_type", "ans_data"]).slice(0, 8).to_pylist(): print("  ", r)


def upper(k):
    """95% upper end of a count (Poisson, one-sided)"""
    import math
    lo, hi = 0.0, 10.0 * k + 100
    for _ in range(100):
        x = (lo + hi) / 2
        if sum(math.exp(-x + i * math.log(x) - math.lgamma(i + 1)) for i in range(k + 1)) > 0.05: lo = x
        else: hi = x
    return hi


def hours(d, lo=0): return len({m // 60 for m in d["mins"] if m >= lo})


def full(d, kind):
    """[(minutes at which each place counted, hours with a frame)] of the full 24-hour windows, and how many windows there are"""
    h = sorted({m // 60 for m in d["mins"]}); w = M.windows(M.keyed(d, kind, 0, 1 << 40), 1440); r = []
    for s, p in w:
        n = sum(s // 60 <= x < s // 60 + 24 for x in h)
        if n >= FULL: r.append((p, n))
    return r, len(w)


def verdict(tot, dd, extra=True):
    if not dd: return "no days"
    e = "%d alerts in %.1f days, %.3f per device-day, upper end %.3f" % (tot, dd, tot / dd, upper(tot) / dd)
    return e + ": " + ("FAIL" if tot / dd > BAR or not extra else "PASS" if dd >= ENOUGH else "NOT SETTLED (under %.1f days)" % ENOUGH)


def report(R, limit=None):
    tot = collections.Counter(); dd = collections.Counter(); best = {"host": 0, "ip": 0}; worst = 0
    for n, d in sorted(R.items()):
        h = sorted({m // 60 for m in d["mins"]}); span = h[-1] - h[0] + 1; s = d["mins"][0] + N.LEARN
        byte = sum(x[2] for x in d["vol"]); K = M.keyed(d, "host", 0, 1 << 40); un = sum(b for _, k, b in K if k.endswith(("/24", "/48")))
        first, last = {}, {}
        for m, a, _ in d["dns"]: first[a] = min(m, first.get(a, m))
        for a, m, _ in d["vol"]: last[a] = max(m, last.get(a, m))
        un_a = sum(a not in first or last[a] < first[a] for a in last)            # no contact of it came after an answer
        print("%s: rows %d, exact repeats left out %d; other senders, share of bytes %s; DNS %s; hours with a frame %d of %d, longest gap %d h; without a name: %.0f%% of bytes, %.0f%% of %d addresses" % (
            n, d["rows"], d["repeats"], d["others"][:5], d["answers"], len(h), span, max([b - a - 1 for a, b in zip(h, h[1:])] or [0]), 100 * un / max(byte, 1), 100 * un_a / max(len(last), 1), len(last)))
        a = N.alerts(d, "host", 1, 0, 1 << 40); tot["new place"] += len(a); dd["new place"] += hours(d, s) / 24
        fails = [(t, F.domain(q)) for t, q in d["nx"] if F.domain(q)]; al = {int(t // 3600) for t, _ in F.alerts(fails, MISSING)}
        tot["missing names"] += len(al); dd["missing names"] += hours(d) / 24
        e = M.keyed(d, "name", 0, 1 << 40); hr = {sorted(p)[x - 1] // 60 for w, x in PLACES.items() for _, p in M.windows(e, w) if len(p) >= x}
        tot["many places"] += len(hr); dd["many places"] += hours(d) / 24
        print("   A: new place %d alerts in %.1f days after learning; missing names %d, highest %s; many places %d, highest %s" % (len(a), hours(d, s) / 24, len(al),
              [max([len(x) for _, x in F.windows(fails, w)] or [0]) for w in MISSING], len(hr), [max([len(p) for _, p in M.windows(e, w)] or [0]) for w in PLACES]))
        line = []
        for k in ("host", "ip"):
            fw, allw = full(d, k); top = sorted((len(p) for p, _ in fw), reverse=True); best[k] = max(best[k], (top or [0])[0]); line.append("%s: full windows %d of %d, readings %s" % (k, len(fw), allw, top))
            if limit and limit[0] == k:
                x = sum(len(p) >= limit[1] for p, _ in fw); tot["TV limit"] += x; dd["TV limit"] += sum(q for _, q in fw) / 24; worst = max(worst, x)
        print("   B:", "; ".join(line))
    for k in ("new place", "missing names", "many places"): print("A, %s: %s" % (k, verdict(tot[k], dd[k])))
    if limit: print("B, %s, limit %d: %s; most alerts of one TV %d" % (*limit, verdict(tot["TV limit"], dd["TV limit"], worst <= 2), worst))
    return best, tot


def choose(best):
    """-> (kind, limit) or None"""
    c = []
    for k in ("host", "ip"):
        x = 2 * best[k]; ok = 0 < x < USEFUL[k]; print("B, %s: highest in a full window %d -> limit %d, useful below %d: %s" % (k, best[k], x, USEFUL[k], "kept" if ok else "dropped"))
        if ok: c.append((-RELAY[k] / x, k, x))
    r = min(c)[1:] if c else None; print("LIMIT:", "%s=%d" % r if r else "none"); return r


def load(o): return {os.path.basename(f)[:-5]: N.sane(d) | {k: d[k] for k in ("nx", "rows", "repeats", "answers", "others")} for f in sorted(glob.glob(o + "/*.json")) for d in [json.load(open(f))]}


def selftest():
    import pyarrow as pa, pyarrow.parquet as pq, tempfile
    assert addresses("['8.8.8.8', '2a00:1450::1', 'x.example.com']") == ["08080808", "2a001450000000000000000000000001"] and addresses("8.8.8.8,1.1.1.1") == ["08080808", "01010101"] and addresses(None) == []
    assert outside("192.168.1.2") is None and outside("224.0.0.1") is None and abs(upper(0) - 2.996) < 0.01 and abs(upper(5) - 10.51) < 0.02
    T = 17000 * 86400.0; R = []
    def row(t, src, dst, n, resp=None, rc=None, q=None, a=None):
        tv = src == "192.168.1.9"; R.append(dict(zip(COLS, (T + t, n, "tv" if tv else "gw", "gw" if tv else "tv", src, dst, resp, rc, q, a))))
    for i in range(5): R.append(dict(zip(COLS, (T + 7000 + i, 500, 'phone', 'gw', '192.168.1.7', '7.7.7.7', None, None, None, None))))
    for h in range(24 * 5):
        if 24 <= h < 32: continue                                                 # a gap of 8 hours; the next window starts after it
        for i in range(30 if h < 48 else 3): row(h * 3600 + i, "192.168.1.9", "8.8.%d.8" % i, 600)
    for i in range(30): row(1, "192.168.1.1", "192.168.1.9", 100, 1.0, "0", "h%d.example.com" % i, "8.8.%d.8" % i)
    for i in range(20): row(90000 * 2 + i, "192.168.1.1", "192.168.1.9", 100, 1.0, "3", "a.gone%d.com" % i)
    row(100 * 3600, "192.168.1.9", "9.9.9.9", 2_000_000); row(5, "192.168.1.9", "192.168.1.1", 9e9)
    with tempfile.TemporaryDirectory() as td:
        R.sort(key=lambda r: r["frame_time_epoch"])
        for r in R: r["packet_size"] = int(r["packet_size"])
        R += [dict(q) for q in R[40:440]] + [dict(R[50], packet_size=R[50]["packet_size"] + 1)]     # 400 repeats, one near repeat
        pq.write_table(pa.Table.from_pylist(R), td + "/x.parquet"); x = read(td + "/x.parquet", 0); y = read(td + "/x.parquet", 14)
        json.dump(x, open(td + "/x-0.json", "w")); D = load(td)
        for q in R:                                                               # the TV's last two days on another port; and a third sender in shared hours
            if q["frame_time_epoch"] >= T + 72 * 3600:
                for c in ("src_mac", "dst_mac"): q[c] = "tv2" if q[c] == "tv" else q[c]
        pq.write_table(pa.Table.from_pylist(R), td + "/y.parquet"); z = read(td + "/y.parquet", 0, True); z0 = read(td + "/y.parquet", 0)
        assert z["joined"] == 1 and z["vol"] == x["vol"] and z["mins"] == x["mins"] and z0["joined"] == 0 and len(z0["mins"]) < len(x["mins"])
        e = R + [dict(q, src_mac="other", src_ip="192.168.1.8", packet_size=300) for q in R if q["src_mac"] in ("tv", "tv2") and outside(q["dst_ip"])]
        pq.write_table(pa.Table.from_pylist(e), td + "/z.parquet"); w = read(td + "/z.parquet", 0, True); assert w["joined"] == 1 and w["vol"] == x["vol"] and w["others"][0] > 0.05
        assert missing([td + "/y.parquet"], 0) == (0, 0)                          # 70% of the bytes have no name: blind
        n = [dict(q, frame_time_epoch=q["frame_time_epoch"] + 2, qry_name="n.example.com", ans_data="9.9.9.9") for q in R if q["ans_data"]][:1]
        k = [q for q in R if q["src_mac"] == "gw" or q["frame_time_epoch"] < T + 72 * 3600 or q["dst_ip"] == "9.9.9.9"]
        k = [dict(q, dst_ip="9.9.9.9", packet_size=600) if q["src_mac"] in ("tv", "tv2") and outside(q["dst_ip"]) else q for q in k] + n
        pq.write_table(pa.Table.from_pylist(k), td + "/k.parquet"); a, g = missing([td + "/k.parquet"], 0); assert a == 1 and g > 2, (a, g)
    d = D["x-0"]; assert hours(d) == 112 and len(d["nx"]) == 20 and len(d["others"]) == 1 and d["repeats"] == 400 and d["rows"] == len(R) - 400
    assert d["answers"] == {"answers": 50, "with an address": 30, "code 3": 20} and upper(1500) > 1500
    b = lambda z: sum(v[2] for v in z["vol"]); sent = {tuple(q.items()): q["packet_size"] for q in R if q["src_mac"] in ("tv", "tv2") and outside(q["dst_ip"])}
    assert b(x) == sum(sent.values()) and b(x) - b(y) == 14 * len(sent)
    f, w = full(d, "host"); assert w == 5 and [len(p) for p, _ in f] == [30, 30, 3, 4], (w, [len(p) for p, _ in f])   # the last window has 16 hours
    best, tot = report(D); assert best == {"host": 30, "ip": 30} and tot == {"new place": 1, "missing names": 1, "many places": 0}, (best, tot)
    assert choose(best) == ("ip", 60) and choose({"host": 80, "ip": 103}) is None and choose({"host": 40, "ip": 90}) == ("host", 80)
    _, tot = report(D, ("host", 30)); assert tot["TV limit"] == 2
    assert "NOT SETTLED" in verdict(0, 20) and "PASS" in verdict(0, 22) and "FAIL" in verdict(4, 22) and "FAIL" in verdict(3, 40, False)
    print("PASS")


if __name__ == "__main__":
    A = sys.argv[1:]
    if A[0] == "--selftest": selftest()
    elif A[0] == "peek": peek(A[1])
    elif A[0] == "missing": missing(A[2:], int(A[1]))
    elif A[0] == "read":
        os.makedirs(A[-1], exist_ok=True)
        for p in A[2:-1]: json.dump(read(p, int(A[1])), open("%s/%s.json" % (A[-1], os.path.basename(p)[:-8]), "w")); print(os.path.basename(p), "read", flush=True)
    elif A[0] == "dev": choose(report(load(A[1]))[0])
    elif A[0] == "test": report(load(A[1]), None if A[2] == "none" else (A[2].split("=")[0], int(A[2].split("=")[1])))
