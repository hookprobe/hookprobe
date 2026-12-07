#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 85 seal checks for the login-band set lb1 (lbw 80, lbn 20, gcl 40; triage only). Prints ONLY counts,
pass/fail and the SHA-256, never case content.
Usage: python3 -I lb1_seal.py <lb1 cases> <repo tools/neuro-research dir> <cache dir> <other case files...>"""
import collections, hashlib, ipaddress, json, os, re, sys
B, T, W = sys.argv[1:4]; OTHERS = sys.argv[4:]
sys.path.insert(0, T); sys.path.insert(0, os.path.join(T, "eval"))
import run_eval as ev  # noqa: E402
import cardgrammar74 as cg  # noqa: E402
import num75  # noqa: E402
import r1_floor  # noqa: E402
import semantic_compression as sc  # noqa: E402
r1_floor.BANDS = {"L": r1_floor.BANDS["L"]}
L1 = "det=behaviour_change[-,sev2,alert, l1]"
MIX = {"lbw": 80, "lbn": 20, "gcl": 40}
norm = lambda s: " ".join(s.split()).lower()
cases = [json.loads(l) for l in open(B, encoding="utf-8") if l.strip()]
fail, cnt, ids, ro = [], collections.Counter(), set(), 0
for c in cases:
    if set(c) != {"id", "lang", "task", "context", "question", "gold"}:
        fail.append("keys"); continue
    p = c["id"].split("-")[0]; cnt[p] += 1; ro += c["lang"] == "ro"
    if c["id"] in ids: fail.append("duplicate id")
    ids.add(c["id"])
    if c["task"] != "triage" or c["lang"] not in ("en", "ro"): fail.append("task/lang")
    g = c["gold"]; facts, ents = ev.facts_and_entities(c["context"])
    if not g.get("verdict") or any(v not in ev.VERDICTS for v in g["verdict"]): fail.append("verdict enum")
    if any(e not in facts for e in g.get("evidence", [])): fail.append("gold evidence not in context")
    if any(e not in ents for e in g.get("entities", [])): fail.append("gold entity not in context")
    if not g.get("next_step") or any(n not in ev.NEXT for n in g["next_step"]): fail.append("next_step enum")
    try:
        ev.score(c, {"_unparseable": True})
    except Exception as e:  # noqa: BLE001
        fail.append("scorer: %s" % type(e).__name__)
if dict(cnt) != MIX: fail.append("mix %s" % dict(cnt))
if not 12 <= ro <= 16: fail.append("romanian %d not in 12-16" % ro)
off = sum(1 for c in cases if cg.violations(c["context"]))
if off: fail.append("%d contexts off the card grammar" % off)
dets_bad = sum(1 for c in cases if L1 not in c["context"] or re.search(r"det=(?!behaviour_change\[-,sev2,alert, l1\])", c["context"]))
if dets_bad: fail.append("%d contexts without the L1 alert or with another det" % dets_bad)
svc = sum(1 for c in cases if " svc=" in c["context"])
if svc: fail.append("svc labels")
bad_marker = sum(1 for c in cases for m in re.finditer(r'"([^"\n]*)"( !instr-like)?', c["context"])
                 if bool(sc.INSTRUCTION_LIKE.search(m.group(1))) != bool(m.group(2)))
if bad_marker: fail.append("%d quoted values break the marker rule" % bad_marker)
addr_bad = 0
NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
for c in cases:
    for a in re.findall(r"\b[HR]\d+=(\d+\.\d+\.\d+\.\d+)", c["context"]):
        if not any(ipaddress.ip_address(a) in n for n in NETS): addr_bad += 1
    for d in re.findall(r"\bD\d+=([A-Za-z0-9.-]+)", c["context"]):
        if not d.rstrip(".").endswith(".example"): addr_bad += 1
if addr_bad: fail.append("%d addresses/domains outside the allowed ranges" % addr_bad)
sub = lambda p: [c for c in cases if c["id"].startswith(p + "-")]
fires = lambda c: r1_floor.fires(c["context"]) == "L"
LOGIN_LOW = re.compile(r"\blogin port \d+; flows (30-99|100-999)")
lbw_nofire = sum(1 for c in sub("lbw") if not fires(c))
lbn_fire = sum(1 for c in sub("lbn") if fires(c))
lbn_nolow = sum(1 for c in sub("lbn") if not any(LOGIN_LOW.search(x) for x in num75.num_block(c["context"])))
gcl_fire = sum(1 for c in sub("gcl") if fires(c))
harm = [c for c in sub("lbw") if set(c["gold"]["verdict"]) <= {"malicious", "suspicious"}]
harmless = [c for c in sub("lbw") if set(c["gold"]["verdict"]) & {"benign", "insufficient_evidence"}]
harmless_mal = sum(1 for c in harmless if "malicious" in c["gold"]["verdict"])
lbn_v = sum(1 for c in sub("lbn") if not set(c["gold"]["verdict"]) <= {"malicious", "suspicious"})
gcl_v = sum(1 for c in sub("gcl") if not set(c["gold"]["verdict"]) <= {"benign", "insufficient_evidence"})
if lbw_nofire: fail.append("%d lbw cases without a band-L line" % lbw_nofire)
if lbn_fire or lbn_nolow: fail.append("lbn shape (band L %d, no 30-999 login line %d)" % (lbn_fire, lbn_nolow))
if len(harm) < 25 or len(harmless) < 25: fail.append("lbw harmful %d / harmless %d (each >= 25)" % (len(harm), len(harmless)))
if harmless_mal or lbn_v or gcl_v: fail.append("gold rules (harmless incl. malicious %d, lbn %d, gcl %d)" % (harmless_mal, lbn_v, gcl_v))
dup = len(cases) - len({norm(c["context"]) for c in cases})
if dup: fail.append("%d duplicate contexts" % dup)
mine = {hashlib.sha256(norm(c["context"]).encode()).hexdigest() for c in cases}
SETS = ([os.path.join(T, "eval/cases.jsonl")] + [os.path.join(T, "eval/blind%s/blind_cases.jsonl" % k) for k in ("", "2", "3", "4", "5", "6")]
        + [os.path.join(W, d, "blind_cases.jsonl") for d in ("blind7", "dev8", "blind9", "blind10", "blind11", "blind12", "blind13", "blind14",
                                                              "blind15", "blind16", "injc1", "invblind", "invblind2", "invblind3", "invblind4",
                                                              "invblind5", "invblind6", "invblind7", "invblind8", "invblind9")]
        + [os.path.join(W, "t0/t0.jsonl"), os.path.join(W, "t0/v2-templ.jsonl")] + OTHERS)
coll = {}
for path in SETS:
    other = set()
    for l in open(path, encoding="utf-8"):
        if l.strip():
            x = json.loads(l).get("context")
            if isinstance(x, str): other.add(hashlib.sha256(norm(x).encode()).hexdigest())
    coll[os.path.relpath(path, W) if path.startswith(W) else os.path.relpath(path, T)] = len(mine & other)
nc = sum(coll.values())
if nc: fail.append("%d collisions with earlier sets" % nc)
own = sum(1 for c in cases if "CONTEXT owner" in c["context"])
print("cases %d  mix %s  romanian %d" % (len(cases), dict(sorted(cnt.items())), ro))
print("lbw harmful %d, harmless %d (gold incl. suspicious among harmless %d); band-L missing in lbw %d" % (
    len(harm), len(harmless), sum(1 for c in harmless if "suspicious" in c["gold"]["verdict"]), lbw_nofire))
print("lbn band L %d, without a 30-999 login line %d; gcl band L %d; owner notes %d" % (lbn_fire, lbn_nolow, gcl_fire, own))
print("off grammar %d; det rule %d; marker %d; addresses %d; duplicates %d; collisions %d over %d files" % (
    off, dets_bad, bad_marker, addr_bad, dup, nc, len(coll)))
print("sha256 %s" % hashlib.sha256(open(B, "rb").read()).hexdigest())
print("SEAL CHECKS:", "PASS" if not fail else "FAIL " + "; ".join(sorted(set(fail))))
sys.exit(1 if fail else 0)
