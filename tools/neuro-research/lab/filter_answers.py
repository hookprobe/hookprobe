#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 129: how often would rule 151 report 0.0.0.0 in a home whose DNS service blocks adverts? Counts only; no name is printed.

A name counts as blocked if AdGuard's public DNS list blocks it. An event is what the kernel would raise: at most one per device in 300 s.
Usage: filter_answers.py office <Day-WorkingHours.pcap> <out.tsv>   DNS of the office computers (tcpdump, port 53): second, machine, name;
                                                                    and every inside address that a public name was really answered with
       filter_answers.py score <list.txt> <kind>:<file> ...         kind `office`: files of the first form; `table`: tables of new_place.py
       filter_answers.py --selftest"""
import collections, ipaddress, json, os, statistics, struct, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import unsw_to_d1 as u  # noqa: E402
COOL, STEPS = 300, (1, 3, 5, 10, 20)
OFFICE = {"192.168.10." + str(i) for i in (5, 8, 9, 12, 14, 15, 16, 17, 19, 25, 50, 51)}      # .3 is the DNS server: its questions are the others'
TAKEN = {("Thursday", "192.168.10." + i) for i in ("8", "25")} | {("Friday", "192.168.10." + i) for i in ("5", "8", "9", "14", "15")}  # quietports/score.py
SERVERS = {"192.168.10.50", "192.168.10.51"}
DAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday")
LOCAL = {"local", "lan", "home", "internal", "arpa", "localhost", "localdomain", "test", "invalid", "corp", "private", "intranet"}       # rule 151's own list


def rules(lines):
    """[blocked, allowed, blocked and important, allowed and important] domains, lines not used: whole-domain lines ||name^ and ||name^|, and |name^| for one name alone (kept as =name), with @@ and
    $important or nothing. Until 2026-12-28 the forms with a closing | were not read, and with them most exceptions of AdGuard's list (docs 129 and 130, corrections)"""
    S, odd = [set(), set(), set(), set()], 0
    for l in lines:
        l = l.strip()
        if not l or l[0] in "!#": continue
        k, l = (1, l[2:]) if l.startswith("@@") else (0, l)
        body, _, opt = l.partition("$")
        name = body.removesuffix("|").removesuffix("^"); one = body.startswith("|") and not body.startswith("||")
        if body.startswith("|") and body.endswith("^|" if one else ("^", "^|")) and opt in ("", "important") and not set(name.lstrip("|")) & set("*/|^") and name.lstrip("|"): S[k + 2 * (opt == "important")].add("=" * one + name.lstrip("|").lower())
        else: odd += 1
    return S, odd


def blocked(n, S):
    """an important line beats one that is not; an exception beats a block of the same rank"""
    p = n.lower().rstrip(".").split("."); up = [".".join(p[i:]) for i in range(len(p))] + ["=" + ".".join(p)]
    no, yes, no1, yes1 = (any(x in s for x in up) for s in S)
    return not yes1 and (no1 or (no and not yes))


def public(n): return "." in n.strip(".") and n.lower().rstrip(".").rsplit(".", 1)[-1] not in LOCAL


def inside(a):
    x = ipaddress.ip_address(a); x = getattr(x, "ipv4_mapped", None) or x
    return "zero" if x.is_unspecified else "loopback" if x.is_loopback else "home" if (x in ipaddress.ip_network("10.0.0.0/8") or x in ipaddress.ip_network("172.16.0.0/12") or x in ipaddress.ip_network("192.168.0.0/16") if x.version == 4 else x in ipaddress.ip_network("fc00::/7") or x in ipaddress.ip_network("fe80::/10")) else None


def office(f):
    """questions for an address [(second, machine, name)], inside answers [(second, machine, name, kind)], copies left out: the same addresses, ports, IP number and DNS number less than 1 s apart"""
    q, real, seen, copies = [], [], {}, 0
    for ts, fr, lt in u.packets(f):
        p = fr[14:]
        if fr[12:14] != b"\x08\0" or len(p) < 28 or p[9] != 17: continue
        h = (p[0] & 15) * 4; s, d = (".".join(map(str, p[i:i + 4])) for i in (12, 16)); sp, dp = struct.unpack(">HH", p[h:h + 4]); m = p[h + 8:]; x = u.dns_question(m)
        if not x or not public(x[3]) or not (dp == 53 and s in OFFICE and not x[2] or sp == 53 and d in OFFICE and x[2]): continue
        k = (s, d, sp, dp, p[4:6], x[0])
        if k in seen and abs(ts - seen[k]) < 1: copies += 1; continue
        seen[k] = ts
        if not x[2]:
            e = 12
            while m[e]: e += 1 + m[e]
            if m[e + 1:e + 3] in (b"\0\1", b"\0\x1c"): q.append((ts, s, x[3]))
        else: real += [(ts, d, x[3], inside(a)) for a in u.dns_answers(m) if inside(a)]
    return q, real, copies


def count(asks, S):
    """asks [(second, device, name)] -> per device (lookups, blocked, different blocked names, different blocked registered domains, events), the times at which the n-th blocked domain of all came"""
    per, last, first = collections.defaultdict(lambda: [0, 0, set(), set(), 0]), {}, {}
    for t, d, n in sorted(asks):
        c = per[d]; c[0] += 1
        if not blocked(n, S): continue
        r = u.registered_domain(n); c[1] += 1; c[2].add(n.lower()); c[3].add(r); first.setdefault(r, t)
        if d not in last or t - last[d] >= COOL: c[4] += 1; last[d] = t
    return {d: (a, b, len(x), len(y), e) for d, (a, b, x, y, e) in per.items()}, sorted(first.values())


def show(title, per):
    """per: every machine that counts, the silent ones with zeros"""
    print("%s: %d machines" % (title, len(per))); ev = [c[4] for c in per.values()]
    print("  lookups %d, blocked %d (%.1f%%)" % (sum(c[0] for c in per.values()), sum(c[1] for c in per.values()), 100 * sum(c[1] for c in per.values()) / max(1, sum(c[0] for c in per.values()))))
    print("  events a machine on this day: median %g, highest %d; machines without any: %d" % (statistics.median(ev), max(ev), sum(e == 0 for e in ev)))
    print("  different blocked registered domains a device: median %g, highest %d" % (statistics.median(c[3] for c in per.values()), max(c[3] for c in per.values())))


def score(lst, items):
    S, odd = rules(open(lst, encoding="utf-8", errors="replace")); print("list: blocked, allowed, blocked important, allowed important:", [len(x) for x in S], "lines not used", odd)
    for it in items:
        kind, path = it.split(":", 1); name = os.path.basename(path).split(".")[0]
        if kind == "office":
            if name not in DAYS: sys.exit("%s: the file must be named after its weekday" % path)
            L = [l.rstrip("\n").split("\t") for l in open(path)]; ok = {m for m in OFFICE if (name, m) not in TAKEN}; asks = [(float(t), d, n) for k, t, d, n, _ in L if k == "Q" and d in ok]
            per, f = count(asks, S); per = {m: per.get(m, (0,) * 5) for m in ok}
            show("%s, computers" % name, {m: c for m, c in per.items() if m not in SERVERS}); show("%s, servers .50 and .51" % name, {m: c for m, c in per.items() if m in SERVERS})
            t0 = min(t for t, _, _ in asks); print("  minutes until the n-th different blocked domain of the whole office:", {n: round((f[n - 1] - t0) / 60) for n in STEPS if len(f) >= n})
            print("  really answered with an inside address:", dict(collections.Counter(x[4] for x in L if x[0] == "R" and x[2] in ok)), "different names", len({x[3] for x in L if x[0] == "R" and x[2] in ok}), "machines", len({x[2] for x in L if x[0] == "R" and x[2] in ok}))
        else:
            import new_place as N
            d = N.sane(json.load(open(path))); asks = sorted({(m * 60, name, n) for m, _, n in d["dns"] if public(n)})
            if not asks: print("%s: no name" % name); continue
            days = len({m // 1440 for m in d["mins"]}); per, f = count(asks, S); c = per[name]
            print("%-28s days %3d, answered lookups %6d, blocked %5d, different blocked domains %3d, events a day %.1f" % (name.split("_")[0], days, c[0], c[1], c[3], c[4] / days))


def selftest():
    S, odd = rules(["! note", "||adsx.com^", "||t.example.org^$important", "@@||good.adsx.com^", "/x.*/", "||a*.net^", "||y.com^$dnstype=A", "||Big.COM^", "@@||x.t.example.org^", "@@||z.t.example.org^$important"])
    assert S == [{"adsx.com", "big.com"}, {"good.adsx.com", "x.t.example.org"}, {"t.example.org"}, {"z.t.example.org"}] and odd == 3
    B = lambda n: blocked(n, S); assert B("adsx.com") and B("x.ADSX.com.") and not B("myadsx.com") and not B("a.good.adsx.com") and B("t.example.org") and not B("example.org") and B("x.t.example.org") and not B("z.t.example.org")
    T, odd = rules(["||adsx.com^", "@@||good.adsx.com^|", "@@|one.adsx.com^|", "||two.com^|", "|three.com^|", "@@|four.com^", "@@||a*.com^|", "||^|"]); C = lambda n: blocked(n, T)
    assert odd == 3 and not C("x.good.adsx.com") and not C("one.adsx.com") and C("x.one.adsx.com") and C("a.two.com") and C("three.com") and not C("x.three.com")
    A = [(0, "a", "x.adsx.com"), (299, "a", "y.adsx.com"), (300, "a", "x.adsx.com"), (310, "b", "big.com"), (400, "a", "ok.com")]; per, f = count(A, S)
    assert per == {"a": (4, 3, 2, 1, 2), "b": (1, 1, 1, 1, 1)} and f == [0, 310]
    assert [inside(x) for x in ("0.0.0.0", "::", "127.0.0.2", "192.168.1.1", "172.32.0.1", "fd00::1", "::ffff:10.0.0.1", "8.8.8.8", "2001:db8::1")] == ["zero", "zero", "loopback", "home", None, "home", "home", None, None]
    assert public("a.com") and not public("pc") and not public("nas.LAN")
    import io, gap_cases as G
    Q = lambda n, ty: struct.pack(">6H", 7, 0x100, 1, 0, 0, 0) + G.name(n) + struct.pack(">HH", ty, 1); R = lambda n, a: struct.pack(">6H", 7, 0x8180, 1, 1, 0, 0) + G.name(n) + struct.pack(">HHHHHIH", 1, 1, 0xc00c, 1, 1, 60, 4) + bytes(a)
    m = b"\2" * 6; me, srv = "192.168.10.5", "192.168.10.3"; F = [G.ip(me, srv, 17, G.udp(5000, 53, Q("x.adsx.com", 1)), m, m), G.ip(srv, "8.8.8.8", 17, G.udp(5000, 53, Q("x.adsx.com", 1)), m, m), G.ip(me, srv, 17, G.udp(5000, 53, Q("x.adsx.com", 12)), m, m),
         G.ip(srv, me, 17, G.udp(53, 5000, R("x.adsx.com", [0, 0, 0, 0])), m, m), G.ip(srv, me, 17, G.udp(53, 5000, R("ok.com", [8, 8, 8, 8])), m, m)]
    b = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1) + b"".join(struct.pack("<IIII", 1000 + i, 0, len(x), len(x)) + x for i, x in enumerate(F))
    assert office(io.BytesIO(b)) == ([(1000.0, me, "x.adsx.com")], [(1003.0, me, "x.adsx.com", "zero")], 0)
    b = b[:24] + b"".join(struct.pack("<IIII", t, us, len(F[0]), len(F[0])) + F[0] for t, us in ((1000, 0), (1000, 500000), (1009, 0)))      # a copy, and the same frame 9 s later
    q, _, c = office(io.BytesIO(b)); assert len(q) == 2 and c == 1
    import contextlib, tempfile
    with tempfile.TemporaryDirectory() as t:
        open(t + "/l", "w").write("||adsx.com^\n"); rows = "".join("Q\t%d\t192.168.10.%d\tw.adsx.com\t-\nR\t%d\t192.168.10.%d\tn.com\tzero\n" % (i, h, i, h) for i, h in ((1, 8), (400, 9), (800, 9), (900, 50)))
        def run(day):
            open("%s/%s.tsv" % (t, day), "w").write(rows); o = io.StringIO()
            with contextlib.redirect_stdout(o): score(t + "/l", ["office:%s/%s.tsv" % (t, day)])
            return o.getvalue()
        m, h = run("Monday"), run("Thursday"); assert "Monday, computers: 10 machines" in m and "highest 2; machines without any: 8" in m and "{'zero': 4}" in m and "Thursday, computers: 8 machines" in h and "{'zero': 3}" in h
        try: run("Thursday-WorkingHours")
        except SystemExit: pass
        else: raise AssertionError("a wrong file name passed")
    print("PASS")


if __name__ == "__main__":
    A = sys.argv[1:]
    if A == ["--selftest"]: selftest()
    elif len(A) == 3 and A[0] == "office":
        p = subprocess.Popen(["tcpdump", "-n", "-r", A[1], "-w", "-", "port 53"], stdout=subprocess.PIPE); q, real, copies = office(p.stdout)
        if p.wait(): sys.exit("tcpdump failed")
        with open(A[2], "w") as f:
            for t, d, n in q: f.write("Q\t%.3f\t%s\t%s\t-\n" % (t, d, n.replace("\t", " ").replace("\n", " ")))
            for t, d, n, k in real: f.write("R\t%.3f\t%s\t%s\t%s\n" % (t, d, n.replace("\t", " ").replace("\n", " "), k))
        print(os.path.basename(A[1]), "questions", len(q), "inside answers", len(real), "copies left out", copies)
    elif len(A) >= 3 and A[0] == "score": score(A[1], A[2:])
    else: sys.exit(__doc__)
