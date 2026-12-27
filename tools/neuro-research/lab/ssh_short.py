#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 121: length and size of the port 22 connections of addresses that failed to log in. Totals only, no address.

Reads the few Parquet forms the export uses (required flat columns, zstd, data page v1, PLAIN and RLE_DICTIONARY) with
the standard library and the system's libzstd. Anything else stops the program: it never skips.
Usage: python3 -I - <napse_flows.parquet> <btmp_failures.tsv> [--rule dev|aside]   |   python3 -I ssh_short.py --selftest
"""
import array, bisect, collections, ctypes, ctypes.util, datetime as dt, ipaddress, os, struct, sys
DAY = 86400
BORDER = int(dt.datetime(2026, 12, 15, tzinfo=dt.timezone.utc).timestamp())   # from here on: set aside
FIRST = int(dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc).timestamp())
NEAR, MIN_FAIL = 300, 5
PCT = (5, 50, 95, 99)
SHORT, PER_DAY = (11, 16), 10      # fixed 2026-12-27 from the lab and the development part (doc 121, section 6)


def need(ok, what):
    if not ok: raise SystemExit("STOP: " + what)


def _lib():
    for n in (ctypes.util.find_library("zstd"), "/opt/homebrew/lib/libzstd.dylib", "libzstd.so.1"):
        try:
            z = ctypes.CDLL(n) if n else None
        except OSError:
            z = None
        if z:
            for f, a in (("ZSTD_decompress", 4), ("ZSTD_compress", 5)):
                getattr(z, f).restype = ctypes.c_size_t
                getattr(z, f).argtypes = [ctypes.c_char_p, ctypes.c_size_t] * 2 + ([ctypes.c_int] if a == 5 else [])
            z.ZSTD_isError.argtypes = [ctypes.c_size_t]
            return z
    raise SystemExit("STOP: no libzstd")


def unz(z, b, size):
    o = ctypes.create_string_buffer(max(size, 1)); r = z.ZSTD_decompress(o, size, b, len(b))
    need(not z.ZSTD_isError(r) and r == size, "zstd"); return o.raw[:size]


class Thrift:
    def __init__(s, b, i=0): s.b, s.i = b, i
    def u(s):
        r = k = 0
        while True:
            c = s.b[s.i]; s.i += 1; r |= (c & 127) << k; k += 7
            if c < 128: return r
    def z(s): n = s.u(); return (n >> 1) ^ -(n & 1)
    def v(s, t):
        if t in (1, 2): return t == 1
        if t == 3: s.i += 1; return s.b[s.i - 1]
        if t in (4, 5, 6): return s.z()
        if t == 7: s.i += 8; return struct.unpack("<d", s.b[s.i - 8:s.i])[0]
        if t == 8: n = s.u(); s.i += n; return bytes(s.b[s.i - n:s.i])
        if t in (9, 10):
            h = s.b[s.i]; s.i += 1; n, e = h >> 4, h & 15
            if n == 15: n = s.u()
            if e in (1, 2): s.i += n; return [x == 1 for x in s.b[s.i - n:s.i]]
            return [s.v(e) for _ in range(n)]
        need(t == 12, "thrift type %d" % t)
        d, f = {}, 0
        while True:
            h = s.b[s.i]; s.i += 1
            if h == 0: return d
            f = f + (h >> 4) if h >> 4 else s.z(); d[f] = s.v(h & 15)


def hybrid(b, i, end, w, n):
    out = []
    while len(out) < n:
        need(i < end, "index run past the page"); t = Thrift(b, i); h = t.u(); i = t.i
        if h & 1:
            g = h >> 1; k = g * w; m = (1 << w) - 1
            for j in range(g):          # one group of 8 at a time keeps the integers small
                x = int.from_bytes(b[i + j * w:i + (j + 1) * w], "little")
                for _ in range(8): out.append(x & m); x >>= w
            i += k
        else:
            k = (w + 7) // 8; out += [int.from_bytes(b[i:i + k], "little")] * (h >> 1); i += k
    return out[:n]


def table(path, want):
    """Yields {column: array} for every row group."""
    z = _lib(); f = open(path, "rb"); f.seek(-8, 2); n, m = struct.unpack("<I4s", f.read(8)); need(m == b"PAR1", "magic")
    f.seek(-8 - n, 2); M = Thrift(f.read(n)).v(12); rep = {e[4].decode(): e.get(3) for e in M[2][1:]}
    code = {1: ("i", 4), 2: ("q", 8), 5: ("d", 8)}; rows = 0
    for g in M[4]:
        out = {}
        for c in g[1]:
            d = c[3]; name = b".".join(d[3]).decode()
            if name not in want: continue
            need(rep.get(name) == 0, name + " can be null"); need(d[4] == 6, "codec %s" % d[4]); need(d[1] in code, "type")
            t, sz = code[d[1]]; vals, dic = array.array(t), None
            f.seek(min(x for x in (d.get(11), d[9]) if x)); buf = f.read(d[7]); i = 0
            while len(vals) < d[5]:
                th = Thrift(buf, i); h = th.v(12); need(h[1] in (0, 2), "page type %s" % h[1])
                p = unz(z, buf[th.i:th.i + h[3]], h[2]); i = th.i + h[3]
                if h[1] == 2:
                    need(h[7][2] in (0, 2) and dic is None, "dictionary"); dic = array.array(t); dic.frombytes(p)
                    need(len(dic) == h[7][1], "dictionary size"); continue
                k, enc = h[5][1], h[5][2]
                if enc == 0:
                    a = array.array(t); a.frombytes(p); need(len(a) == k, "plain size"); vals += a
                else:
                    need(enc == 8 and dic is not None, "encoding %s" % enc)
                    vals += array.array(t, [dic[x] for x in hybrid(p, 1, len(p), p[0], k)])
            need(len(vals) == d[5] == g[3], "values"); out[name] = vals
        need(set(out) == set(want), "columns"); rows += g[3]; yield out
    need(rows == M[3], "rows")


def pct(v):
    v = sorted(v); return " / ".join("%.6g" % v[min(len(v) - 1, int(p / 100 * len(v)))] for p in PCT)


def most(v, w):
    v = sorted(v); b = j = 0
    for i, x in enumerate(v):
        while x - v[j] >= w: j += 1
        b = max(b, i - j + 1)
    return b


COLS = ("timestamp", "src_ip", "src_port", "dst_port", "duration", "bytes_orig", "bytes_resp", "pkts_orig", "pkts_resp")


def collect(path, lo=0, hi=BORDER):
    con, tot, aside, back = collections.defaultdict(list), 0, 0, 0; span = [1 << 62, 0]
    for g in table(path, COLS):
        T, P, S = g["timestamp"], g["dst_port"], g["src_port"]; tot += len(T)
        for i, t in enumerate(T):
            t /= 1000
            if not lo <= t < hi: aside += 1; continue
            span = [min(span[0], t), max(span[1], t)]
            if S[i] == 22: back += 1
            if P[i] == 22: con[g["src_ip"][i] & 0xffffffff].append((t,) + tuple(g[c][i] for c in COLS[4:]))
    return con, tot, aside, back, span


def failures(path, lo=FIRST, hi=BORDER):
    f = collections.defaultdict(list)
    for l in open(path):
        a, t = l.rstrip("\n").split("\t"); x = ipaddress.ip_address(a)
        s = dt.datetime.strptime("2026 " + t, "%Y %d %b %H:%M:%S").replace(tzinfo=dt.timezone.utc).timestamp()
        if x.version == 4 and lo <= s < hi: f[int(x)].append(s)
    return f


def report(con, tot, aside, back, span, fail):
    iso = lambda t: dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    print("rows %d; set aside, not used: %d; development %s to %s" % (tot, aside, iso(span[0]), iso(span[1])))
    print("port 22: %d connections from %d addresses; records with SOURCE port 22: %d" % (sum(map(len, con.values())), len(con), back))
    n = sum(map(len, fail.values())); hit = 0
    for a, v in fail.items():
        c = sorted(x[0] for x in con.get(a, ()))
        for t in v:
            i = bisect.bisect_left(c, t - NEAR); hit += i < len(c) and c[i] <= t + NEAR
    print("failures 1 to 14 Dec: %d from %d addresses; with a recorded connection within %d s: %d (%.0f%%)" % (n, len(fail), NEAR, hit, 100 * hit / n if n else 0))
    G = {a: con[a] for a, v in fail.items() if len(v) >= MIN_FAIL and a in con}
    k = sum(map(len, G.values()))
    print("guessing sources (>= %d failures): %d, of which with connections: %d; connections: %d" % (MIN_FAIL, sum(len(v) >= MIN_FAIL for v in fail.values()), len(G), k))
    other = {a: v for a, v in con.items() if a not in fail}
    if len(G) < 5 or k < 100: print("TOO FEW: no limit is set")
    med = lambda v: sorted(v)[len(v) // 2]
    print("percentiles %s" % (PCT,))
    for who, X in (("guessing", G), ("all others, unlabelled", other)):
        if not X: continue
        for j, name in enumerate(("seconds", "bytes in", "bytes out", "packets in", "packets out"), 1):
            print("  %-22s %-11s per connection %s | per source %s" % (who, name, pct([x[j] for v in X.values() for x in v]), pct([med([x[j] for x in v]) for v in X.values()])))
    b = {a: (most([x[0] for x in v], 60), most([x[0] for x in v], 1800), most([x[0] for x in v], DAY)) for a, v in G.items()}
    print("connections in the busiest day, per guessing source:", sorted((x[2] for x in b.values()), reverse=True))
    print("reach rule 124 by connections (20/min or 30/30 min): %d of %d" % (sum(x[0] >= 20 or x[1] >= 30 for x in b.values()), len(b)))
    for q in (20, 10, 5): print("  or %d connections in a day: %d" % (q, sum(x[0] >= 20 or x[1] >= 30 or x[2] >= q for x in b.values())))


def rule(con, fail):
    """The fixed rule on one part: are guesses short, and which addresses reach PER_DAY short connections in 24 hours?"""
    sh = lambda x: SHORT[0] <= x[4] <= SHORT[1]
    G = {a: con[a] for a, v in fail.items() if len(v) >= MIN_FAIL and a in con}; k = [x for v in G.values() for x in v]
    if len(G) < 5 or len(k) < 100: print("TOO FEW: %d sources, %d connections" % (len(G), len(k))); return
    a = sum(map(sh, k)) / len(k); b = sum(sh((0, 0, 0, 0, sorted(x[4] for x in v)[len(v) // 2])) for v in G.values())
    print("guessing: %d sources, %d connections; short: %.1f%% of connections, %d of %d sources by median (%.1f%%)" % (len(G), len(k), 100 * a, b, len(G), 100 * b / len(G)))
    print("bars 90%% and 90%%: %s" % ("PASS" if a >= .9 and b / len(G) >= .9 else "FAIL"))
    hot = {a for a, v in con.items() if most([x[0] for x in v if sh(x)], DAY) >= PER_DAY}
    old = {a for a, v in con.items() if most([x[0] for x in v], 60) >= 20 or most([x[0] for x in v], 1800) >= 30}
    print("reach %d short connections in a day: %d of %d guessing sources; rule 124 alone %d; either %d" % (PER_DAY, len(hot & set(G)), len(G), len(old & set(G)), len((hot | old) & set(G))))
    few = {a for a, v in fail.items() if a not in G}
    print("other addresses that reach it: %d with 1 to %d failures, %d with no failure on record (of %d)" % (len(hot & few), MIN_FAIL - 1, len(hot - set(fail)), len(set(con) - set(fail))))


def selftest():
    import random, tempfile
    z = _lib(); R = random.Random(7)
    def uv(n):
        o = b""
        while n > 127: o += bytes([n & 127 | 128]); n >>= 7
        return o + bytes([n])
    zz = lambda n: uv(n << 1 if n >= 0 else (-n << 1) - 1)
    def st(fs):                                         # fs: [(id, type, encoded)]
        o, l = b"", 0
        for i, t, e in fs: o += bytes([(i - l) << 4 | t]) + e; l = i
        return o + b"\0"
    I = lambda i, n: (i, 5, zz(n)); L = lambda i, n: (i, 6, zz(n)); B = lambda s: uv(len(s)) + s
    LS = lambda i, t, es: (i, 9, (bytes([len(es) << 4 | t]) if len(es) < 15 else bytes([0xf0 | t]) + uv(len(es))) + b"".join(es))
    def comp(b):
        o = ctypes.create_string_buffer(len(b) + 1000); r = z.ZSTD_compress(o, len(b) + 1000, b, len(b), 3); return o.raw[:r]
    def page(kind, body, n, enc):
        c = comp(body); inner = st([I(1, n), I(2, enc)] + ([I(3, 3), I(4, 3)] if kind == 0 else []))
        return st([I(1, kind), I(2, len(body)), I(3, len(c)), (5 if kind == 0 else 7, 12, inner)]) + c
    def dictpage(ix, w):                                # half in repeated runs, half bit-packed
        h = len(ix) // 2; o, i = bytes([w]), 0
        while i < h:
            j = i
            while j < h and ix[j] == ix[i]: j += 1
            o += uv((j - i) << 1) + ix[i].to_bytes((w + 7) // 8, "little"); i = j
        r = ix[h:]; r = r + [0] * (-len(r) % 8); o += uv(len(r) // 8 << 1 | 1)
        for i in range(0, len(r), 8): o += sum(x << (w * k) for k, x in enumerate(r[i:i + 8])).to_bytes(w, "little")
        return o
    def write(path, groups, rep=0, codec=6, enc=8):
        ty = {"i": 1, "q": 2, "d": 5}; o, gs = b"PAR1", []
        for g in groups:
            cs = []
            for name, a in g.items():
                s = len(o); u = sorted(set(a)); w = max(1, (len(u) - 1).bit_length()); pos = {x: i for i, x in enumerate(u)}
                if name == "timestamp": o += page(0, a.tobytes(), len(a), 0); dic = []
                else:
                    o += page(2, array.array(a.typecode, u).tobytes(), len(u), 0); dic = [L(11, s)]; h = len(a) // 3
                    o += page(0, dictpage([pos[x] for x in a[:h]], w), h, enc) + page(0, a[h:].tobytes(), len(a) - h, 0)
                md = st([I(1, ty[a.typecode]), LS(2, 5, [zz(0), zz(8)]), LS(3, 8, [B(name.encode())]), I(4, codec), L(5, len(a)), L(6, len(o) - s), L(7, len(o) - s), L(9, s)] + dic)
                cs.append(st([L(2, s), (3, 12, md)]))
            gs.append(st([LS(1, 12, cs), L(2, 1), L(3, len(a))]))
        names = list(groups[0]); sch = [st([(4, 8, B(b"schema")), I(5, len(names))])] + [st([I(1, ty[groups[0][n].typecode]), I(3, rep), (4, 8, B(n.encode()))]) for n in names]
        foot = st([I(1, 1), LS(2, 12, sch), L(3, sum(len(g["timestamp"]) for g in groups)), LS(4, 12, gs)])
        open(path, "wb").write(o + foot + struct.pack("<I", len(foot)) + b"PAR1")
    ip = lambda s: int(ipaddress.ip_address(s)); sg = lambda v: v - (1 << 32) if v >> 31 else v
    bad, good = ip("203.0.113.9"), ip("198.51.100.7"); groups, exp, t0 = [], 0, FIRST + 1000
    for k in range(3):
        n = 4000 + k; g = {c: array.array("i" if c in ("src_ip", "src_port", "dst_port") else "d" if c == "duration" else "q") for c in COLS}
        for i in range(n):
            late = R.random() < .2; p = R.choice((22, 443, 80)); s = R.choice((bad, good, R.getrandbits(32)))
            exp += p == 22 and s == bad and not late
            row = ((BORDER + i if late else t0 + i * 60) * 1000, sg(s), R.randrange(1024, 65536), p, R.choice((1.5, 2.5, R.random() * 9)), R.randrange(5000), R.randrange(9), i, 7)
            for c, x in zip(COLS, row): g[c].append(x)
        groups.append(g)
    d = tempfile.mkdtemp(); p = os.path.join(d, "t.parquet"); write(p, groups)
    for g, r in zip(groups, table(p, COLS)): assert all(g[c] == r[c] for c in COLS)
    con, tot, aside, _, _ = collect(p)
    assert len(con[bad]) == exp and tot == 12003 and 2000 < aside < 2800 and all(x[0] < BORDER for v in con.values() for x in v)
    for kw in (dict(rep=1), dict(codec=1), dict(enc=5)):
        write(p, groups, **kw)
        try: list(table(p, COLS))
        except SystemExit as e: assert "STOP" in str(e)
        else: raise AssertionError(kw)
    os.remove(p); os.rmdir(d); assert most([0, 10, 59, 60, 61], 60) == 4
    import contextlib, io
    con = {a: [(FIRST + i * 3000, 1, 1, 1, 12, 9) for i in range(25)] for a in range(6)}; con[9] = [(FIRST + i * 3000, 1, 1, 1, 20, 9) for i in range(25)]
    o = io.StringIO()
    with contextlib.redirect_stdout(o): rule(con, {a: [FIRST] * 5 for a in range(6)})
    assert "PASS" in o.getvalue() and "6 of 6 guessing sources; rule 124 alone 0; either 6" in o.getvalue() and "0 with no failure on record (of 1)" in o.getvalue(), o.getvalue()
    print("PASS")


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]: selftest()
    elif sys.argv[3:] == ["--rule", "dev"]: rule(collect(sys.argv[1])[0], failures(sys.argv[2]))
    elif sys.argv[3:] == ["--rule", "aside"]: rule(collect(sys.argv[1], BORDER, 1 << 62)[0], failures(sys.argv[2], BORDER, 1 << 62))
    else: need(len(sys.argv) == 3, "arguments"); report(*collect(sys.argv[1]), failures(sys.argv[2]))
