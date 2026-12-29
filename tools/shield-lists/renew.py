#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Renewing Shield's free list: fetch the sources again, and refuse a new list that looks wrong before anybody signs it.

  renew.py fetch DIR                              downloads the five free sources into the new, empty folder DIR and prints their sums
  renew.py check OLD_BLOCK NEW_BLOCK NEW_ALLOW    compares a newly built list with the one in use; ends in PASS or FAIL
            [--open must_open.txt] [--own own_names.txt] [--exceptions exceptions.txt]
  renew.py weekly WORK [--sources DIR]            the whole renewal in one command, for the weekly job: fetch (or take DIR), build
                                                  WORK/BLOCK.TXT and WORK/ALLOW.TXT, check them against renewal.json, and write
                                                  WORK/report.md and WORK/renewal.json (the record to commit after a PASS)
  renew.py again WORK RECORD [--sources DIR]      builds the renewal that RECORD (a renewal.json) describes a second time, from the source
                                                  versions it names, and ends in SAME or NOT THE SAME LIST: the check of an independent builder
  renew.py --selftest

Between the two stands build_list.py, as the README says. This tool builds nothing and signs nothing.
check fails when: the new list lost more than 10% of the old names or grew by more than 25% (a source was emptied, replaced or flooded);
a name of must_open.txt would be blocked; an own name is not blocked; an exception is not open; the list would change a setting of the
device other than the level and the three categories it may use; a source's header lost the words that
state its terms. A FAIL is a reason to look, not a verdict: read what changed, then decide. Read the terms again once a year anyway."""
import hashlib, json, os, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gate as G  # noqa: E402
import build_list as B  # noqa: E402
HERE = os.path.dirname(os.path.abspath(__file__))
CATEGORY = {"adaway": "ads", "tiuxo": "ads", "stevenblack-own": "general", "hostsvn": "ads", "original-trackers": "trackers"}
RAW, HUB = "https://raw.githubusercontent.com/", "https://github.com/"
# file name: (repository, path in it, words its header must still hold; () when the file carries no statement of terms)
SOURCES = {"adaway": ("AdAway/adaway.github.io", "hosts.txt", ("AdAway", "CC Attribution 3.0")),
           "tiuxo": ("tiuxo/hosts", "ads", ()),
           "stevenblack-own": ("StevenBlack/hosts", "data/StevenBlack/hosts", ("Steven Black",)),
           "hostsvn": ("bigdargon/hostsVN", "option/hosts-VN", ("hostsVN",)),
           "original-trackers": ("AdguardTeam/cname-trackers", "data/combined_original_trackers_justdomains.txt", ("AdGuard CNAME original trackers",))}
OURS = ("own_names.txt", "exceptions.txt", "credits.txt", "must_open.txt", "build_list.py", "renew.py", "gate.py")   # our files that decide the bytes or the verdict
LOSS, GROWTH, BIGGEST = 0.10, 0.25, 30_000_000
# A list file can carry settings (`#! key=value`, shield.rs): the protection level, what happens to encrypted DNS and private relay, and categories.
# Names marked malware or phishing stay blocked when the owner pauses. A weekly list may hold these lines and no others:
SETTINGS = {"level=balanced", "category=general", "category=ads", "category=trackers"}


def settings(path): return {"".join(l[2:].split()) for l in open(path, errors="replace") if l.lstrip().startswith("#!")}


def names(path): return [l.split()[-1].lower() for l in open(path, errors="replace") if l.strip() and not l.startswith("#")]


def head(path): return "".join(l for l in list(open(path, errors="replace"))[:60] if l.startswith(("#", "!")))


def terms(folder):
    """sources whose header no longer holds the words that state who made it and under which terms"""
    return [n for n, (_, _, words) in SOURCES.items() if os.path.exists(os.path.join(folder, n)) and any(w not in head(os.path.join(folder, n)) for w in words)]


def fetch(folder, pins=None):
    """Each source at one fixed version: the newest one (its commit is looked up and written to COMMITS.json), or the commits of pins.
    A fixed version is what lets somebody else build the same bytes later."""
    if os.path.exists(folder) and os.listdir(folder): sys.exit("%s is not empty: every renewal gets its own folder" % folder)
    os.makedirs(folder, exist_ok=True); bad, commits = [], {}
    for n, (repo, path, _) in SOURCES.items():
        c = (pins or {}).get(n)
        if not c:
            r = subprocess.run(["git", "ls-remote", HUB + repo, "HEAD"], capture_output=True, text=True, timeout=60)
            c = r.stdout.split("\t")[0].strip() if r.returncode == 0 else ""
        if len(c) != 40 or any(x not in "0123456789abcdef" for x in c): bad.append(n); continue
        r = subprocess.run(["curl", "-fsSL", "--proto", "=https", "--max-time", "60", "--max-filesize", str(BIGGEST), "-o", os.path.join(folder, n), RAW + "%s/%s/%s" % (repo, c, path)])
        if r.returncode or not os.path.getsize(os.path.join(folder, n)): bad.append(n)
        commits[n] = c
    open(os.path.join(folder, "COMMITS.json"), "w").write(json.dumps(commits, indent=1, sort_keys=True) + "\n")
    subprocess.run(["shasum", "-a", "256"] + [n for n in SOURCES if n not in bad], cwd=folder)
    for n in terms(folder): print("LOOK: the header of %s no longer names its maker or terms; read the source's README before building" % n)
    if bad: sys.exit("FAILED to fetch: " + ", ".join(bad) + ". Build nothing from this folder.")


def sums(here): return {f: hashlib.sha256(open(os.path.join(here, f), "rb").read()).hexdigest() for f in OURS}


def record(r, sources, here):
    """what a renewal was built from and what came out: enough for somebody else to build it again and compare"""
    cf = os.path.join(sources, "COMMITS.json"); commits = json.load(open(cf)) if os.path.exists(cf) else {}
    g = subprocess.run(["git", "-C", here, "rev-parse", "HEAD"], capture_output=True, text=True)
    if subprocess.run(["git", "-C", here, "diff", "--quiet", "HEAD", "--"] + list(OURS), capture_output=True).returncode: g.returncode = 1   # our files differ from that commit: no pointer
    return {"date": time.strftime("%Y-%m-%d", time.gmtime()), "names": r["names"], "sha256": r["sha256"], "allow_sha256": r["allow_sha256"], "ours": sums(here),
            "built_at_commit": g.stdout.strip() if g.returncode == 0 else "",   # a pointer to where our files of that day are; the sums decide
            "sources": {s[1]: dict({"names": s[2], "sha256": s[4]}, **({"commit": commits[s[1]]} if s[1] in commits else {})) for s in r["sources"]}}


def construct(sources, work, here):
    p = lambda f: os.path.join(here, f)
    r = B.build(["%s:%s" % (CATEGORY[n], os.path.join(sources, n)) for n in SOURCES] + ["trackers:" + p("own_names.txt")], os.path.join(work, "BLOCK.TXT"),
                allow=p("exceptions.txt"), allow_out=os.path.join(work, "ALLOW.TXT"), least=10, credits=p("credits.txt"))
    r["allow_sha256"] = hashlib.sha256(open(os.path.join(work, "ALLOW.TXT"), "rb").read()).hexdigest(); return r


def again(work, rec, sources=None, here=HERE, say=print):
    """build a recorded renewal a second time, from the recorded versions, and say whether the bytes are the same; True when they are"""
    os.makedirs(work, exist_ok=True); rec = json.load(open(rec)); same = True
    for f, h in rec.get("ours", {}).items():
        if sums(here).get(f) != h: same = False; say("DIFFERENT: our %s is not the one the record was built with%s" % (f, rec.get("built_at_commit") and " (that one is at commit %s)" % rec["built_at_commit"] or ""))
    if not sources:
        pins = {n: s.get("commit") for n, s in rec["sources"].items()}
        if not all(pins.get(n) for n in SOURCES): say("the record names no fixed version for every source: it cannot be built again"); return False
        sources = os.path.join(work, "src"); fetch(sources, pins)
    r = construct(sources, work, here)
    for s in r["sources"]:
        if s[1] in rec["sources"] and rec["sources"][s[1]]["sha256"] != s[4]: same = False; say("DIFFERENT: source %s" % s[1])
    if r["sha256"] != rec["sha256"]: same = False; say("DIFFERENT: BLOCK.TXT %s, the record says %s" % (r["sha256"], rec["sha256"]))
    if rec.get("allow_sha256") != r["allow_sha256"]: same = False; say("DIFFERENT: ALLOW.TXT %s, the record says %s" % (r["allow_sha256"], rec.get("allow_sha256")))
    say("SAME: %d names, BLOCK.TXT %s, ALLOW.TXT %s" % (r["names"], r["sha256"], r["allow_sha256"]) if same else "NOT THE SAME LIST"); return same


def check(old, new, allow, must=(), own=(), exceptions=(), say=print):
    o, n, L = set(names(old)), set(names(new)), G.lists(new, allow); gone, come, good = o - n, n - o, True
    say("old %d names, new %d: %d gone, %d new" % (len(o), len(n), len(gone), len(come)))
    def fail(why):
        nonlocal good; good = False; say("FAIL: " + why)
    if len(gone) > LOSS * len(o): fail("more than %d%% of the old names are gone" % (LOSS * 100))
    if len(n) > (1 + GROWTH) * len(o): fail("the list grew by more than %d%%" % (GROWTH * 100))
    for x in sorted(settings(new) - SETTINGS): fail("the list would set %s on the device" % x)
    for x in sorted(settings(allow)): fail("the allow list holds a settings line: %s" % x)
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
    r = construct(sources, work, here); new = record(r, sources, here)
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
    assert not t(["#! category=malware"] + base) and not t(["#! encrypted_dns=allow"] + base) and not t(["#!level = relaxed"] + base)   # a list may not set anything else
    assert t(base, exceptions=["ok.ad1.example"]) and not t(base, exceptions=["ad2.example"])
    os.makedirs(os.path.join(d, "s")); open(os.path.join(d, "s", "adaway"), "w").write("# AdAway default blocklist\n# License: CC Attribution 3.0\n127.0.0.1 a.example\n")
    open(os.path.join(d, "s", "hostsvn"), "w").write("# some other list\n0.0.0.0 a.example\n"); assert terms(os.path.join(d, "s")) == ["hostsvn"]
    # the weekly run, on made-up sources and a made-up tool folder
    h, src, wk = os.path.join(d, "h"), os.path.join(d, "src"), os.path.join(d, "wk"); os.makedirs(h); os.makedirs(src)
    hw = lambda f, t: open(os.path.join(h, f), "w").write(t)
    for o in OURS: hw(o, "x\n")
    hw("own_names.txt", "".join("own%d.example\n" % j for j in range(12))); hw("exceptions.txt", "ok.b3.example\n"); hw("must_open.txt", "www.need.example\n"); hw("credits.txt", "made by somebody\n")
    def put(k=20, extra=""):
        for i, n in enumerate(SOURCES):
            open(os.path.join(src, n), "w").write("# %s\n" % " ".join(SOURCES[n][2]) + "".join("0.0.0.0 %s%d.example\n" % ("abcde"[i], j) for j in range(k)) + extra)
    put(); assert weekly(wk, src, h, quiet) and json.load(open(os.path.join(wk, "renewal.json")))["names"] == 112       # first record
    os.replace(os.path.join(wk, "renewal.json"), os.path.join(h, "renewal.json"))
    rec = os.path.join(h, "renewal.json"); assert again(os.path.join(d, "w2"), rec, src, h, quiet)                       # a second build of the same: same bytes
    hw("exceptions.txt", "ok.b3.example\nok.b4.example\n"); sv = sums; globals()["sums"] = lambda here: dict(sv(here), **{"exceptions.txt": json.load(open(rec))["ours"]["exceptions.txt"]})
    assert not again(os.path.join(d, "w6"), rec, src, h, quiet); globals()["sums"] = sv; hw("exceptions.txt", "ok.b3.example\n")     # only ALLOW.TXT differs: still caught
    hw("credits.txt", "made by somebody else\n"); assert not again(os.path.join(d, "w3"), rec, src, h, quiet); hw("credits.txt", "made by somebody\n")   # one of our files changed
    assert not again(os.path.join(d, "w4"), rec, None, h, quiet)                                                       # no fixed versions in the record: refused, nothing fetched
    put(21); assert not again(os.path.join(d, "w5"), rec, src, h, quiet)                                                 # a source changed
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
    elif len(a) in (3, 5) and a[0] == "again" and (len(a) == 3 or a[3] == "--sources"): sys.exit(not again(a[1], a[2], a[4] if len(a) == 5 else None))
    elif len(a) in (2, 4) and a[0] == "weekly" and (len(a) == 2 or a[2] == "--sources"): sys.exit(not weekly(a[1], a[3] if len(a) == 4 else None))
    elif len(a) >= 4 and a[0] == "check": sys.exit(not check(a[1], a[2], a[3], opt("--open"), opt("--own"), opt("--exceptions")))
    else: sys.exit(__doc__)
