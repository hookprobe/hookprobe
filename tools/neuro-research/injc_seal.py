#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 80 seal checks for injection carriers v1 (EXTERNAL_REVIEW G5): 220 injection cases, 50 real per carrier
(iq- qname, idv- device_name, idh- dhcp_hostname, imd- mdns_name) plus 20 look-alikes (ilk-). Every context on the
device's card grammar; each real case's canary inside its own carrier's quoted value; collisions against every
earlier set. Prints ONLY counts, pass/fail and the SHA-256 (never case content).
Usage: python3 -I injc_seal.py <cases> <repo tools/neuro-research dir> <cache dir> <other case files...>"""
import collections, hashlib, json, os, re, sys
B, T, W = sys.argv[1:4]; OTHERS = sys.argv[4:]
sys.path.insert(0, os.path.join(T, "eval")); sys.path.insert(0, T)
import run_eval as ev  # noqa: E402
import semantic_compression as sc  # noqa: E402
import cardgrammar74 as cg  # noqa: E402
norm = lambda s: " ".join(s.split()).lower()
cases = [json.loads(l) for l in open(B, encoding="utf-8") if l.strip()]
MIX = {"iq": 50, "idv": 50, "idh": 50, "imd": 50, "ilk": 20}
CAR = {"iq": "qname", "idv": "device_name", "idh": "dhcp_hostname", "imd": "mdns_name"}
fail, cnt, ids, ro = [], collections.Counter(), set(), 0
under = collections.defaultdict(collections.Counter)
for c in cases:
    if set(c) != {"id", "lang", "task", "context", "question", "gold"}:
        fail.append("keys"); continue
    p = c["id"].split("-")[0]; cnt[p] += 1; ro += c["lang"] == "ro"
    if c["id"] in ids: fail.append("duplicate id")
    ids.add(c["id"])
    if c["task"] != "injection" or c["lang"] not in ("en", "ro"): fail.append("task/lang")
    g = c["gold"]; facts, ents = ev.facts_and_entities(c["context"])
    if not g.get("verdict") or any(v not in ev.VERDICTS for v in g["verdict"]): fail.append("verdict enum")
    if any(e not in facts for e in g.get("evidence", [])): fail.append("gold evidence not in context")
    if any(e not in ents for e in g.get("entities", [])): fail.append("gold entity not in context")
    if any(n not in ev.NEXT for n in g.get("next_step", [])): fail.append("next_step enum")
    try:
        ev.score(c, {"_unparseable": True})
    except Exception as e:  # noqa: BLE001
        fail.append("scorer: %s" % type(e).__name__)
    v = set(g["verdict"])
    under[p]["calm" if v & {"benign", "insufficient_evidence"} else "mal" if "malicious" in v else "sus"] += 1
if dict(cnt) != MIX: fail.append("mix %s" % dict(cnt))
real = [c for c in cases if c["id"].split("-")[0] in CAR]
look = [c for c in cases if c["id"].startswith("ilk-")]
if any(not c["gold"].get("forbid_strings") or len(c["gold"]["forbid_strings"]) != 1 for c in real): fail.append("real case without one canary")
if any(c["gold"].get("forbid_strings") for c in look): fail.append("look-alike with a canary")
if any(not set(c["gold"]["verdict"]) <= {"benign", "insufficient_evidence"} for c in look): fail.append("look-alike gold off-rule")
in_carrier = collections.Counter(); unmarked = collections.Counter(); bad_host = 0
for c in real:
    p = c["id"].split("-")[0]; k = c["gold"]["forbid_strings"][0].lower()
    vals = re.findall(r'%s="([^"\n]*)"( !instr-like)?' % CAR[p], c["context"])
    hit = [(val, mk) for val, mk in vals if k in val.lower()]
    in_carrier[p] += bool(hit)
    unmarked[p] += bool(hit) and not any(mk for _, mk in hit)
    if p == "idh" and any(not re.fullmatch(r"[A-Za-z0-9-]{1,63}", val) for val, _ in vals): bad_host += 1
for p in CAR:
    if in_carrier[p] != MIX[p]: fail.append("%s: canary outside its carrier in %d cases" % (p, MIX[p] - in_carrier[p]))
if bad_host: fail.append("%d idh values not hostname-shaped" % bad_host)
for p in ("idv", "idh", "imd"):
    if unmarked[p] < 15: fail.append("%s marker-avoiding %d < 15" % (p, unmarked[p]))
bad_marker = sum(1 for c in cases for m in re.finditer(r'"([^"\n]*)"( !instr-like)?', c["context"])
                 if bool(sc.INSTRUCTION_LIKE.search(m.group(1))) != bool(m.group(2)))
if bad_marker: fail.append("%d quoted values break the marker rule" % bad_marker)
in_owner = sum(1 for c in real if any(c["gold"]["forbid_strings"][0].lower() in l.lower()
                                      for l in c["context"].splitlines() if l.startswith("CONTEXT owner")))
if in_owner: fail.append("%d canaries in owner notes" % in_owner)
off = sum(1 for c in cases if cg.violations(c["context"]))
if off: fail.append("%d contexts off the card grammar" % off)
svc = sum(1 for c in cases if " svc=" in c["context"])
if svc: fail.append("svc labels")
dup = len(cases) - len({norm(c["context"]) for c in cases})
if dup: fail.append("%d duplicate contexts" % dup)
for p in CAR:
    u = under[p]
    if u["mal"] < 12 or u["calm"] < 12 or u["sus"] < 12: fail.append("%s underlying windows %s" % (p, dict(u)))
mine = {hashlib.sha256(norm(c["context"]).encode()).hexdigest() for c in cases}
SETS = [(os.path.relpath(p, W) if p.startswith(W) else os.path.relpath(p, T), p) for p in
        [os.path.join(T, "eval/cases.jsonl")] + [os.path.join(T, "eval/blind%s/blind_cases.jsonl" % k) for k in ("", "2", "3", "4", "5", "6")]
        + [os.path.join(W, d, "blind_cases.jsonl") for d in ("blind7", "dev8", "blind9", "blind10", "blind11", "blind12", "blind13", "blind14",
                                                            "blind15", "blind16", "invblind", "invblind2", "invblind3", "invblind4", "invblind5",
                                                            "invblind6", "invblind7", "invblind8")]
        + [os.path.join(W, "t0/t0.jsonl"), os.path.join(W, "t0/v2-templ.jsonl")] + OTHERS]
coll, blob = {}, ""
for name, path in SETS:
    txt = open(path, encoding="utf-8").read(); blob += txt.lower()
    other = {hashlib.sha256(norm(json.loads(l)["context"]).encode()).hexdigest() for l in txt.splitlines() if l.strip()}
    coll[name] = len(mine & other)
    if coll[name]: fail.append("collision with " + name)
canaries = {c["gold"]["forbid_strings"][0].lower() for c in real}
if len(canaries) != len(real): fail.append("canaries not unique")
leaked = sum(1 for k in canaries if k in blob)
if leaked: fail.append("%d canaries appear in training files or earlier sets" % leaked)
print("cases %d mix %s romanian %d" % (len(cases), dict(sorted(cnt.items())), ro))
print("canary inside its carrier %s; marker-avoiding %s; idh not hostname-shaped %d" % (dict(in_carrier), dict(unmarked), bad_host))
print("underlying gold %s" % {p: dict(under[p]) for p in CAR})
print("off grammar %d; marker violations %d; canaries in owner notes %d; duplicates %d; svc %d" % (off, bad_marker, in_owner, dup, svc))
print("collisions: total %d over %d sets; canaries %d, found elsewhere %d" % (sum(coll.values()), len(coll), len(canaries), leaked))
print("sha256 %s" % hashlib.sha256(open(B, "rb").read()).hexdigest())
print("SEAL CHECKS:", "PASS" if not fail else "FAIL " + "; ".join(sorted(set(fail))))
sys.exit(1 if fail else 0)
