#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Renewing Shield's free list: fetch the sources again, and refuse a new list that looks wrong before anybody signs it.

  renew.py fetch DIR                              downloads the five free sources into the new, empty folder DIR and prints their sums
  renew.py check OLD_BLOCK NEW_BLOCK NEW_ALLOW    compares a newly built list with the one in use; ends in PASS or FAIL
            [--open must_open.txt] [--own own_names.txt] [--exceptions exceptions.txt]
  renew.py weekly WORK [--sources DIR]            the whole renewal in one command, for the weekly job: fetch (or take DIR), build
                                                  WORK/BLOCK.TXT and WORK/ALLOW.TXT, check them against renewal.json, and write
                                                  WORK/report.md and WORK/renewal.json (the record to commit after a PASS)
  renew.py --selftest

Between the two stands build_list.py, as the README says. This tool builds nothing and signs nothing.
check fails when: the new list lost more than 10% of the old names or grew by more than 25% (a source was emptied, replaced or flooded);
a name of must_open.txt would be blocked; an own name is not blocked; an exception is not open; a source's header lost the words that
state its terms. A FAIL is a reason to look, not a verdict: read what changed, then decide. Read the terms again once a year anyway."""
import json, os, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gate as G  # noqa: E402
import build_list as B  # noqa: E402
HERE = os.path.dirname(os.path.abspath(__file__))
CATEGORY = {"adaway": "ads", "tiuxo": "ads", "stevenblack-own": "general", "hostsvn": "ads", "original-trackers": "trackers"}
RAW = "https://raw.githubusercontent.com/"
# file name: (address, words its header must still hold; () when the file carries no statement of terms)
SOURCES = {"adaway": (RAW + "AdAway/adaway.github.io/master/hosts.txt", ("AdAway", "CC Attribution 3.0")),
           "tiuxo": (RAW + "tiuxo/hosts/master/ads", ()),
           "stevenblack-own": (RAW + "StevenBlack/hosts/master/data/StevenBlack/hosts", ("Steven Black",)),
           "hostsvn": (RAW + "bigdargon/hostsVN/master/option/hosts-VN", ("hostsVN",)),
           "original-trackers": (RAW + "AdguardTeam/cname-trackers/master/data/combined_original_trackers_justdomains.txt", ("AdGuard CNAME original trackers",))}
LOSS, GROWTH, BIGGEST = 0.10, 0.25, 30_000_000


def names(path): return [l.split()[-1].lower() for l in open(path, errors="replace") if l.strip() and not l.startswith("#")]


def head(path): return "".join(l for l in list(open(path, errors="replace"))[:60] if l.startswith(("#", "!")))


def terms(folder):
    """sources whose header no longer holds the words that state who made it and under which terms"""
    return [n for n, (_, words) in SOURCES.items() if os.path.exists(os.path.join(folder, n)) and any(w not in head(os.path.join(folder, n)) for w in words)]


def fetch(folder):
    if os.path.exists(folder) and os.listdir(folder): sys.exit("%s is not empty: every renewal gets its own folder" % folder)
    os.makedirs(folder, exist_ok=True); bad = []
    for n, (url, _) in SOURCES.items():
        r = subprocess.run(["curl", "-fsSL", "--proto", "=https", "--max-time", "60", "--max-filesize", str(BIGGEST), "-o", os.path.join(folder, n), url])
        if r.returncode or not os.path.getsize(os.path.join(folder, n)): bad.append(n)
    subprocess.run(["shasum", "-a", "256"] + [n for n in SOURCES if n not in bad], cwd=folder)
    for n in terms(folder): print("LOOK: the header of %s no longer names its maker or terms; read the source's README before building" % n)
    if bad: sys.exit("FAILED to fetch: " + ", ".join(bad) + ". Build nothing from this folder.")


def check(old, new, allow, must=(), own=(), exceptions=(), say=print):
    o, n, L = set(names(old)), set(names(new)), G.lists(new, allow); gone, come, good = o - n, n - o, True
    say("old %d names, new %d: %d gone, %d new" % (len(o), len(n), len(gone), len(come)))
    def fail(why):
        nonlocal good; good = False; say("FAIL: " + why)
    if len(gone) > LOSS * len(o): fail("more than %d%% of the old names are gone" % (LOSS * 100))
    if len(n) > (1 + GROWTH) * len(o): fail("the list grew by more than %d%%" % (GROWTH * 100))
    for m in must:
        if G.verdict(m, L) == "blocked": fail("%s would be blocked (must_open.txt)" % m)
    for m in own:
        if G.verdict(m, L) != "blocked": fail("own name %s is not blocked" % m)
    for m in exceptions:
        if G.verdict(m, L) == "blocked": fail("exception %s is blocked" % m)
    say("PASS" if good else "FAIL"); return good


def weekly(work, sources=None, here=HERE, say=print):
    """fetch, build, check; True on PASS. Signs nothing and sends nothing anywhere: what a device gets is decided elsewhere."""
    os.makedirs(work, exist_ok=True); p = lambda f: os.path.join(here, f); w = lambda f: os.path.join(work, f)
    if not sources: sources = w("src"); fetch(sources)
    r = B.build(["%s:%s" % (CATEGORY[n], os.path.join(sources, n)) for n in SOURCES] + ["trackers:" + p("own_names.txt")], w("BLOCK.TXT"),
                allow=p("exceptions.txt"), allow_out=w("ALLOW.TXT"), least=10, credits=p("credits.txt"))
    new = {"date": time.strftime("%Y-%m-%d", time.gmtime()), "names": r["names"], "sha256": r["sha256"],
           "sources": {s[1]: {"names": s[2], "sha256": s[4]} for s in r["sources"]}}
    old = json.load(open(p("renewal.json"))) if os.path.exists(p("renewal.json")) else None
    out = ["# Shield list renewal, %s" % new["date"], "", "%d names, sha256 `%s`. Unsigned; nothing was sent to a device." % (r["names"], r["sha256"]), ""]
    good = check(w("BLOCK.TXT"), w("BLOCK.TXT"), w("ALLOW.TXT"), names(p("must_open.txt")), names(p("own_names.txt")), names(p("exceptions.txt")), say=lambda l: l.startswith("FAIL: ") and out.append(l))
    for n in terms(sources): good = False; out.append("FAIL: the header of %s no longer names its maker or terms" % n)
    for n in r["notes"]: out.append("note: " + n)
    changed = []
    if old:
        if not 0.9 * old["names"] <= r["names"] <= 1.25 * old["names"]: good = False; out.append("FAIL: %d names, %d at the last renewal" % (r["names"], old["names"]))
        for n, s in new["sources"].items():
            o = old["sources"].get(n)
            if not o: good = False; out.append("FAIL: source %s was not in the last renewal" % n); continue
            if o["sha256"] != s["sha256"]: changed.append("%s %d -> %d names" % (n, o["names"], s["names"]))
            if s["names"] < 0.9 * o["names"] or s["names"] > 1.25 * o["names"]: good = False; out.append("FAIL: %s has %d names, %d at the last renewal" % (n, s["names"], o["names"]))
        out.append("changed since %s: %s" % (old["date"], "; ".join(changed) or "nothing"))
    else: out.append("no renewal.json: nothing to compare with, this is the first record")
    out += ["", "**%s**" % ("PASS" if good else "FAIL: a person looks before anything is built on this")]
    open(w("report.md"), "w").write("\n".join(out) + "\n")
    if good: open(w("renewal.json"), "w").write(json.dumps(new, indent=1, sort_keys=True) + "\n")
    say("\n".join(out)); return good


def selftest():
    import tempfile
    d = tempfile.mkdtemp(); w = lambda f, t: (open(os.path.join(d, f), "w").write(t), os.path.join(d, f))[1]
    base = ["ad%d.example" % i for i in range(100)]; quiet = lambda *a: None
    old = w("old", "#! category=ads\n" + "\n".join(base) + "\n"); al = w("allow", "ok.ad1.example\n")
    t = lambda lines, **k: check(old, w("new", "#! category=ads\n" + "\n".join(lines) + "\n"), al, say=quiet, **k)
    assert t(base + ["new.example"]) and t(base[5:])                                   # small changes pass
    assert not t(base[20:]) and not t(base + ["x%d.example" % i for i in range(40)])   # emptied, flooded
    assert not t(base + ["gov.example"], must=["www.gov.example"])                     # a name people need, also below a listed one
    assert t(base, own=["t.ad3.example"]) and not t(base, own=["own.example"])         # own name must be blocked
    assert t(base, exceptions=["ok.ad1.example"]) and not t(base, exceptions=["ad2.example"])
    os.makedirs(os.path.join(d, "s")); open(os.path.join(d, "s", "adaway"), "w").write("# AdAway default blocklist\n# License: CC Attribution 3.0\n127.0.0.1 a.example\n")
    open(os.path.join(d, "s", "hostsvn"), "w").write("# some other list\n0.0.0.0 a.example\n"); assert terms(os.path.join(d, "s")) == ["hostsvn"]
    # the weekly run, on made-up sources and a made-up tool folder
    h, src, wk = os.path.join(d, "h"), os.path.join(d, "src"), os.path.join(d, "wk"); os.makedirs(h); os.makedirs(src)
    hw = lambda f, t: open(os.path.join(h, f), "w").write(t)
    hw("own_names.txt", "".join("own%d.example\n" % j for j in range(12))); hw("exceptions.txt", "ok.b3.example\n"); hw("must_open.txt", "www.need.example\n"); hw("credits.txt", "made by somebody\n")
    def put(k=20, extra=""):
        for i, n in enumerate(SOURCES):
            open(os.path.join(src, n), "w").write("# %s\n" % " ".join(SOURCES[n][1]) + "".join("0.0.0.0 %s%d.example\n" % ("abcde"[i], j) for j in range(k)) + extra)
    put(); assert weekly(wk, src, h, quiet) and json.load(open(os.path.join(wk, "renewal.json")))["names"] == 112       # first record
    os.replace(os.path.join(wk, "renewal.json"), os.path.join(h, "renewal.json"))
    put(21); assert weekly(wk, src, h, quiet) and "-> 21 names" in open(os.path.join(wk, "report.md")).read()           # a small change passes and is named
    put(12); assert not weekly(wk, src, h, quiet)                                                                       # a source emptied
    put(20, "0.0.0.0 need.example\n"); assert not weekly(wk, src, h, quiet)                                             # a name people need
    put(); open(os.path.join(src, "adaway"), "a").write(""); open(os.path.join(src, "adaway"), "w").write("# no terms\n" + "".join("0.0.0.0 a%d.example\n" % j for j in range(20)))
    assert not weekly(wk, src, h, quiet)                                                                                # terms gone
    print("PASS")


if __name__ == "__main__":
    a = sys.argv[1:]
    def opt(k): return [x for x in names(a[a.index(k) + 1])] if k in a else []
    if a == ["--selftest"]: selftest()
    elif len(a) == 2 and a[0] == "fetch": fetch(a[1])
    elif len(a) in (2, 4) and a[0] == "weekly" and (len(a) == 2 or a[2] == "--sources"): sys.exit(not weekly(a[1], a[3] if len(a) == 4 else None))
    elif len(a) >= 4 and a[0] == "check": sys.exit(not check(a[1], a[2], a[3], opt("--open"), opt("--own"), opt("--exceptions")))
    else: sys.exit(__doc__)
