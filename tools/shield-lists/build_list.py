#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Builds Shield's BLOCK.TXT (ADR 0052 D5, ADR 0057 D1) from local list files. It downloads nothing and signs nothing.

  build_list.py build --out BLOCK.TXT [--allow ALLOW.TXT] [--never FILE] [--previous BLOCK.TXT] [--level LEVEL] [--allow-out FILE] [--least N] [--credits FILE] <category>:<file> ...
  build_list.py --selftest

Categories: malware, phishing, general, ads, trackers, adult. Lines are read by Shield's own rules (bare, hosts, `||d^`, `*.d`).
What the older dnsXai got wrong is refused here: a source that is empty or shrank by half stops the build and leaves the old
file alone; a name that must never be blocked stops nothing but is left out and named. Shield's table holds 262,144 names and
drops the END of a longer file, so the severe categories come first and names covered by a listed parent are left out.
--credits: this text goes into BLOCK.TXT as comments, so the makers' notices travel with the list. --least: a source with fewer usable names stops the build (100). --allow-out writes the exceptions (`@@||d^`) of the sources plus --allow as ALLOW.TXT, except where a name or its parent is listed as
malware or phishing: in Shield an allow line of the same length wins over every category, so an ad list could open the door.
"""
import hashlib, os, re, sys

CATS = ["malware", "phishing", "general", "ads", "trackers", "adult"]          # most severe first (ADR 0057 D1)
CAP, MAX_FILE = 262_144, 16 << 20                                                   # shield.rs BLOCK_CAP, MAX_FILE
SINKS = {"0.0.0.0", "127.0.0.1", "::", "::1", "0:0:0:0:0:0:0:0"}
LOCAL = {"localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost", "ip6-loopback", "0.0.0.0"}
NAME = re.compile(r"[a-z0-9._-]+\Z")
# shield.rs FLOOR: Shield allows these whatever the list says. A list that names them is noise; it is left out and reported.
FLOOR = """captive.apple.com connectivitycheck.gstatic.com connectivitycheck.android.com clients3.google.com clients1.google.com
msftconnecttest.com msftncsi.com detectportal.firefox.com nmcheck.gnome.org connectivity-check.ubuntu.com network-test.debian.org
time.apple.com time.windows.com pool.ntp.org time.google.com ocsp.apple.com ocsp2.apple.com crl.apple.com ocsp.digicert.com
crl3.digicert.com ocsp.pki.goog ocsp.sectigo.com r3.o.lencr.org x1.c.lencr.org ocsp.globalsign.com hookprobe.com""".split()


def domain(d):
    d = d.lower()
    d = d[:-1] if d.endswith(".") else d
    if not 3 <= len(d) <= 253 or "." not in d or d[0] == "." or d[-1] == "." or ".." in d or not NAME.match(d) or all(c.isdigit() or c == "." for c in d):
        return None
    return d


def line_of(l):
    """shield.rs parse_line: None = nothing in it, False = not usable, (name, is_allow)."""
    l = l.strip(" \t\r\n\f")
    if not l or l[0] in "#![":
        return None
    if len(l.encode("utf-8", "replace")) > 300: return False
    allow = l.startswith("@@")
    b = l[2:] if allow else l
    if b.startswith("||"):
        n, sep, rest = b[2:].partition("^")
        d = domain(n) if sep and not rest.strip() else None
        return (d, allow) if d else False
    if allow: return False
    t = b.split("#", 1)[0].split()
    if not t: return False
    if t[0] in SINKS:
        if len(t) < 2: return False
        if t[1] in LOCAL: return None
        n = t[1]
    elif len(t) > 1: return False
    else: n = t[0]
    d = domain(n[2:] if n.startswith("*.") else n)
    return (d, False) if d else False


def hides(l):
    """`site.example##.banner` and its kin hide a box on a page. Shield takes what follows `#` for a comment and would block the site itself."""
    return re.match(r"[^\s#|]+#[@?$%]*#", l.strip()) is not None or re.match(r"[^\s#|]+#\S", l.strip()) is not None


def adguard(l):
    """Forms Shield does not read but whose meaning fits its tables: `@@||d^|`, `||d^|`; `@@|d^|` (only this name) becomes a little wider."""
    m = re.fullmatch(r"(@@)?(\|\|?)([^\s|^$*/]+)\^\|?", l.strip())
    d = domain(m[3]) if m and (m[1] or m[2] == "||") else None
    return (d, bool(m[1])) if d else False


def ups(d):
    """The name and its parents down to two labels: the order in which Shield looks."""
    while "." in d:
        yield d
        d = d.split(".", 1)[1]


def read(path):
    block, allow, bad = set(), set(), 0
    for l in open(path, encoding="utf-8", errors="replace"):
        r = False if hides(l) else line_of(l)
        if r is False: r = adguard(l)
        if r is False: bad += 1
        elif r: (allow if r[1] else block).add(r[0])
    return block, allow, bad


def counts(path):
    c = {}
    for l in open(path, encoding="utf-8", errors="replace"):
        m = re.match(r"# source (\w+) (\S+) names (\d+)", l)
        if m: c[m[1], m[2]] = int(m[3])
    return c


def build(items, out, allow=None, never=None, previous=None, level="balanced", allow_out=None, least=100, credits=None):
    keep, notes, allowed, src, exc = {}, [], set(), [], set()
    old = counts(previous) if previous else {}
    seen = set()
    for it in items:
        cat, _, path = it.partition(":")
        name = re.sub(r"\s", "_", os.path.basename(path))
        if cat not in CATS: raise SystemExit("unknown category: " + it)
        if (cat, name) in seen: raise SystemExit("two sources with the same name: " + it)
        seen.add((cat, name))
        b, a, bad = read(path)
        if len(b) < least: raise SystemExit("%s: only %d usable names; nothing written" % (path, len(b)))
        if (cat, name) in old and len(b) * 2 < old[cat, name]: raise SystemExit("%s: %d names, %d before; nothing written" % (path, len(b), old[cat, name]))
        if a and not allow_out: notes.append("%s: %d exceptions (@@) not taken over; use --allow-out" % (name, len(a)))
        exc |= a
        src.append((cat, name, len(b), bad, hashlib.sha256(open(path, "rb").read()).hexdigest()))
        for d in b:
            if d not in keep or CATS.index(cat) < keep[d]: keep[d] = CATS.index(cat)
    gone = [c for c in old if c not in seen]
    if gone: raise SystemExit("missing since the last build: %s; nothing written" % ", ".join("%s:%s" % c for c in gone))
    if allow:
        for l in open(allow, encoding="utf-8", errors="replace"):
            r = line_of(l)
            if r: allowed.add(r[0])
    if allow_out:
        evil = sorted(d for d in exc if any(keep.get(p, 9) < 2 for p in ups(d)))
        if evil: notes.append("exceptions refused, listed as malware or phishing: " + ", ".join(evil[:12]))
        allowed |= exc - set(evil)
    must = set(FLOOR) | (read(never)[0] if never else set())
    # a listed parent of a name that must stay reachable would block it too (Shield's own floor is the exception: it wins)
    up = {p for d in must - set(FLOOR) for p in ups(d)} | set(FLOOR)
    hit = sorted(d for d in keep if d in up or any(p in must for p in ups(d)) and any(p in FLOOR for p in ups(d)))
    for d in hit: del keep[d]
    if hit: notes.append("left out, must stay reachable: %d (%s%s)" % (len(hit), ", ".join(hit[:12]), " ..." if len(hit) > 12 else ""))

    def covered(d):
        for p in list(ups(d))[1:]:
            if p in allowed: return False                                             # the owner allows the parent: the name needs its own line
            if p in keep: return keep[p] <= keep[d]                                   # the nearest listed parent, at least as severe
        return False
    cov = {d for d in keep if d not in allowed and covered(d)}
    rows = sorted((c, d) for d, c in keep.items() if d not in cov)
    cut = rows[CAP:]
    rows = rows[:CAP]
    if cut: notes.append("table full: %d names left out, all from: %s" % (len(cut), ", ".join(CATS[c] for c in sorted({c for c, _ in cut}))))
    text = ["# Shield block list. Built by tools/shield-lists/build_list.py; sign it with policy-sign.py sign-blocklist.", "#! level=" + level]
    text += ["# source %s %s names %d skipped %d sha256 %s" % s for s in src]
    # "# | ": never a directive (#!), never a source line of the next build
    if credits: text += [("# | " + l.rstrip()).rstrip() for l in open(credits, encoding="utf-8")]
    last = None
    for c, d in rows:
        if c != last: text.append("#! category=" + CATS[c]); last = c
        text.append(d)
    data = ("\n".join(text) + "\n").encode()
    if len(data) > MAX_FILE: raise SystemExit("%d bytes, Shield reads at most %d; nothing written" % (len(data), MAX_FILE))
    if allow_out:
        with open(allow_out + ".new", "w") as f: f.write("# Shield allow list. Built by tools/shield-lists/build_list.py\n" + "".join(d + "\n" for d in sorted(allowed)))
        os.replace(allow_out + ".new", allow_out)
    with open(out + ".new", "wb") as f: f.write(data)
    os.replace(out + ".new", out)
    per = {CATS[k]: sum(1 for c, _ in rows if c == k) for k in range(len(CATS))}
    return dict(names=len(rows), per=per, covered=len(cov), free=CAP - len(rows), cut=len(cut), notes=notes, sources=src, bytes=len(data), sha256=hashlib.sha256(data).hexdigest())


def selftest():
    import tempfile
    for l, w in [("||a.example^", ("a.example", False)), ("||a.example^$important", False), ("@@||a.example^", ("a.example", True)), ("@@a.example", False), ("0.0.0.0 B.Example # x", ("b.example", False)),
                 ("0.0.0.0 localhost", None), ("*.c.example", ("c.example", False)), ("a.example b.example", False), ("1.2.3.4", False), ("com", False), ("# x", None), ("! x", None), ("a..b", False), ("d.example.", ("d.example", False)), ("bä.example", False)]:
        assert line_of(l) == w, (l, line_of(l))
    for l, w in [("a.example##.ad", True), ("a.example#@#.ad", True), ("a.example#?#x", True), ("a.example#$#x", True), ("a.example,b.example##x", True), ("a.example # note", False), ("0.0.0.0 a.example #note", False), ("# note", False), ("##.ad", False), ("||a.example^", False)]:
        assert hides(l) == w, l
    for l, w in [("@@||a.example^|", ("a.example", True)), ("@@|a.example^|", ("a.example", True)), ("||a.example^|", ("a.example", False)), ("|a.example^", False), ("||a*.example^", False), ("||a.example^$important", False), ("@@/x/", False)]:
        assert adguard(l) == w, (l, adguard(l))
    with tempfile.TemporaryDirectory() as t:
        p = lambda n: os.path.join(t, n)
        w = lambda n, x: open(p(n), "w").write("\n".join(x) + "\n")
        w("ads", ["ads%d.example" % i for i in range(120)] + ["x.ads1.example", "time.apple.com", "deep.evil.example", "shop.example", "t.shop.example"])
        w("mal", ["evil%d.example" % i for i in range(120)] + ["evil.example", "bad.ads2.example", "ads3.example"])
        w("allow", ["shop.example"]); w("never", ["www.bank.example"]); w("empty", ["# nothing"])
        w("bank", ["n%d.example" % i for i in range(120)] + ["bank.example"])
        r = build(["ads:" + p("ads"), "malware:" + p("mal"), "general:" + p("bank")], p("out"), p("allow"), p("never"))
        o = open(p("out")).read().split("\n")
        at = lambda d: max(i for i, l in enumerate(o[:o.index(d)]) if l.startswith("#! category"))
        assert o[at("evil.example")] == "#! category=malware" and o[at("bad.ads2.example")] == "#! category=malware" and o[at("ads3.example")] == "#! category=malware" and o[at("ads2.example")] == "#! category=ads"
        assert "x.ads1.example" not in o and "deep.evil.example" not in o and "time.apple.com" not in o and "bank.example" not in o and "t.shop.example" in o, o
        assert [l for l in o if l.startswith("#! cat")] == ["#! category=" + c for c in ("malware", "general", "ads")] and r["covered"] == 2 and not r["cut"]
        before = open(p("out"), "rb").read()
        for bad in (["ads:" + p("empty")], ["ads:" + p("ads")], ["nonsense:" + p("ads")]):
            try: build(bad, p("out"), previous=p("out")); raise AssertionError("not refused: %s" % bad)
            except SystemExit: pass
        w("ads", ["ads%d.example" % i for i in range(60)])
        try: build(["ads:" + p("ads"), "malware:" + p("mal"), "general:" + p("bank")], p("out"), previous=p("out"), least=10); raise AssertionError("shrunk source not refused")
        except SystemExit: pass
        assert open(p("out"), "rb").read() == before
        w("exc", ["n%d.example" % i for i in range(120)] + ["@@||good.n1.example^", "@@||evil.example^", "@@||sub.evil.example^"])
        r = build(["ads:" + p("exc"), "malware:" + p("mal")], p("out3"), allow_out=p("al")); al = open(p("al")).read().split("\n")
        assert al[1:-1] == ["good.n1.example"] and any("refused" in n for n in r["notes"]), al
        w("cr", ["By A", "", "#! category=adult", "evil-credit.example", "source ads exc names 9 skipped 0 sha256 0"])
        r = build(["ads:" + p("exc")], p("out4"), credits=p("cr")); o = open(p("out4")).read().split("\n")
        assert "# | evil-credit.example" in o and [l for l in o if l.startswith("#!")] == ["#! level=balanced", "#! category=ads"] and "evil-credit.example" not in read(p("out4"))[0] and list(counts(p("out4"))) == [("ads", "exc")], o[:12]
        w("big", ["b%06d.example" % i for i in range(CAP)])
        r = build(["ads:" + p("big"), "malware:" + p("mal")], p("out2"))
        assert r["names"] == CAP and r["per"]["malware"] == 123 and r["cut"] == 123 and any("ads" in n for n in r["notes"])
    print("PASS")


if __name__ == "__main__":
    a = sys.argv[1:]
    if a == ["--selftest"]: selftest(); sys.exit()
    if not a or a[0] != "build": sys.exit(__doc__)
    o, items, i = {}, [], 1
    while i < len(a):
        if a[i] in ("--out", "--allow", "--never", "--previous", "--level", "--allow-out", "--least", "--credits") and i + 1 < len(a): o[a[i][2:].replace("-", "_")] = a[i + 1]; i += 2
        elif a[i].startswith("--"): sys.exit("unknown option: " + a[i])
        else: items.append(a[i]); i += 1
    if "out" not in o or not items or o.get("level", "balanced") not in ("relaxed", "balanced", "strict"): sys.exit(__doc__)
    if "least" in o: o["least"] = int(o["least"])
    r = build(items, o.pop("out"), **o)
    for c, n, k, bad, h in r["sources"]: print("%s %s: %d names, %d lines not used, sha256 %s" % (c, n, k, bad, h))
    print("written: %d names %s; %d covered by a listed parent; room for %d more; %d bytes, sha256 %s" % (r["names"], r["per"], r["covered"], r["free"], r["bytes"], r["sha256"]))
    for n in r["notes"]: print("note: " + n)
