#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 75: the NUM pre-summary, a deterministic function of the rendered context (doc 73 proposal 5).

Models do not read the numbers on the cards (doc 73 F4, doc 74 §11), so the pipeline restates the decisive ones as
fixed words. A NUM line is a fact, never a verdict: its vocabulary is closed (VOCAB) and excludes the contract's enum
words and every judgement or attack word (BANNED, agreed with the Conductor, 2026-12-06).

Rules (the reference for the Rust mirror; `num75-vectors.jsonl` holds context -> block vectors):
- Cards are read by the card grammar (cardgrammar74's anchored per-form regexes, fields by position), never by
  substring search. A card that does not parse in full, or that breaks a builder rule, gets NO line. Untrusted text
  (quoted values, alias values) is never read: a name cannot pose as n= or rst=.
- Candidates: every pair, DNS and host fan-out card (the cards that carry counts). Behaviour cards and
  unclaimed-detection cards have no counts to restate and give no line. (A pair with no flag and no detection is still
  a candidate: in the alert-only shape the alert sits on its own card and the decisive count is on that pair.)
- At most 4 lines, chosen by rank: cards with a detection, then cards with a flag (fanout_ports, periodic, out, rst,
  nxdomain, distinct, qname, fanout_hosts; `novel` is not a flag), then the rest; card order within a rank. The chosen
  lines are written in card order.
- Placement: the block goes right after the last card line (fact cards, NUM, then RESULT/CONTEXT/REST as before). The
  cards themselves are unchanged (they stay at fill(512); NUM is on top).
- Line forms (bands are by decade, fixed a priori; 30 = ORDINARY_MAX_FLOWS, 50 = FANOUT_*, 20 = the DNS minimums):
    pair:    NUM F<k>: <class> port <p> | <m> ports; flows <band>; resets most | resets under half; out <gb band>;
             repeats every <T>s; distinct ports <band>
    fan-out: NUM F<k>: <class> port <p>; flows <band>; hosts <band>; failed most | failed half or fewer | failed none
    dns:     NUM F<k>: lookups <band>; failed lookups most; distinct names <band>
  "resets ..." only when n > 20 (the builder shows rst= exactly when n > 20 and more than half reset); each clause
  only when its field applies. Port class: login 21/22/23/2323/3389/5900, web 80/443/8080/8443, mail
  25/465/587/993, lookup 53/853, else other. No class word is a service name of grounding.SERVICE.
Usage: num75.py <cases.jsonl> <out.jsonl>   (adds the block to every context; prints counts)
       num75.py --check                    (self-test: vocabulary, guard A identity, the vectors)
"""
import json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cardgrammar74 as cg  # noqa: E402

MAX_LINES = 4
CLASS = {"login": {21, 22, 23, 2323, 3389, 5900}, "web": {80, 443, 8080, 8443}, "mail": {25, 465, 587, 993},
         "lookup": {53, 853}}
BANNED = {"malicious", "suspicious", "benign", "insufficient_evidence", "insufficient", "evidence", "info", "low",
          "medium", "high", "critical", "observe", "investigate", "harden", "isolate_review", "isolate", "review",
          "normal", "abnormal", "unusual", "anomalous", "odd", "expected", "attack", "scan", "brute", "flood", "beacon",
          "exfil", "tunnel", "c2", "alarm", "alert", "risk", "threat", "rest", "result", "context", "det"}
VOCAB = {"num", "login", "web", "mail", "lookup", "other", "port", "ports", "flows", "resets", "most", "under", "half",
         "out", "gb", "repeats", "every", "s", "distinct", "hosts", "failed", "or", "fewer", "none", "lookups", "names",
         "few", "some", "many", "very", "f"}


def band(n, lo):
    """Decade bands from `lo`: '<lo (few)' below it, then lo-99 / 100-999 / 1000+ (lo is 20, 30 or 50)."""
    if n < lo:
        return "<%d (few)" % lo
    if n < 100:
        return "%d-99 (some)" % lo
    if n < 1000:
        return "100-999 (many)"
    return "1000+ (very many)"


def gb_band(tenths):
    return "out 0.1-1 GB" if tenths < 10 else ("out 1-10 GB" if tenths < 100 else "out 10+ GB")


def pclass(p):
    for k, s in CLASS.items():
        if p in s:
            return k
    return "other"


def _pair_line(k, m):
    ports, n, flags = m.group(3), int(m.group(4)), m.group(5)
    if ports.endswith("ports"):
        parts = ["%s ports" % ports.split()[0]]
    else:
        ps = [int(x) for x in ports.split(",")]
        parts = ["%s port %d" % (pclass(ps[0]), ps[0])] if len(ps) == 1 else ["%d ports" % len(ps)]
    parts.append("flows " + band(n, 30))
    if n > 20:
        parts.append("resets most" if "rst=" in flags else "resets under half")
    om = re.search(r"out=(\d+)\.(\d)GB", flags)
    if om:
        parts.append(gb_band(int(om.group(1)) * 10 + int(om.group(2))))
    pm = re.search(r"periodic=(\d+)s", flags)
    if pm:
        parts.append("repeats every %ss" % pm.group(1))
    fp = re.search(r"fanout_ports=(\d+)", flags)
    if fp:
        parts.append("distinct ports " + band(int(fp.group(1)), 50))
    return "NUM F%d: %s" % (k, "; ".join(parts))


def _fan_line(k, m):
    port = int(re.search(r"->\*:(\d+) ", m.group(0)).group(1))
    n, hosts, fail = int(m.group(2)), int(m.group(3)), int(m.group(4))
    f = "failed most" if fail > 50 else ("failed none" if fail == 0 else "failed half or fewer")
    return "NUM F%d: %s port %d; flows %s; hosts %s; %s" % (k, pclass(port), port, band(n, 30), band(hosts, 50), f)


def _dns_line(k, m):
    n, flags = int(m.group(3)), m.group(4)
    parts = ["lookups " + band(n, 20)]
    if "nxdomain=" in flags:
        parts.append("failed lookups most")
    di = re.search(r"distinct=(\d+)", flags)
    if di:
        parts.append("distinct names " + band(int(di.group(1)), 20))
    return "NUM F%d: %s" % (k, "; ".join(parts))


def card_line(k, line):
    """(line or None, rank) for card number k, read by the grammar only; rank 0 detection, 1 flag, 2 neither."""
    l = " ".join(line.split())
    if not l.startswith("F%d " % k):
        return None, 3
    m = cg.PAIR.match(l)
    if m:
        return (None if cg._pair(m) else _pair_line(k, m)), (0 if m.group(7) else 1 if m.group(5) else 2)
    m = cg.DNS.match(l)
    if m:
        return (None if cg._dns(m) else _dns_line(k, m)), (0 if m.group(6) else 1 if m.group(4) else 2)
    m = cg.FAN.match(l)
    if m:
        ok = int(m.group(3)) >= 50 and int(m.group(4)) <= 100
        return (_fan_line(k, m) if ok else None), (0 if m.group(5) else 1)
    return None, 3


def num_block(ctx):
    lines = ctx.split("\n")
    cand, k = [], 0
    for l in lines:
        if re.match(r"F\d+ ", l):
            k += 1
            nl, rank = card_line(k, l)
            if nl:
                cand.append((rank, k, nl))
    chosen = sorted(sorted(cand)[:MAX_LINES], key=lambda x: x[1])
    return [x[2] for x in chosen]


def with_num(ctx):
    block = num_block(ctx)
    if not block:
        return ctx
    lines = ctx.split("\n")
    last = max(i for i, l in enumerate(lines) if re.match(r"F\d+ ", l))
    return "\n".join(lines[:last + 1] + block + lines[last + 1:])


LINE = re.compile(r"^NUM F\d+: [a-zGB0-9 ;+<>().,-]+$")


def vocab_ok(line):
    if not LINE.match(line) or "det=" in line or '"' in line:
        return False
    words = re.findall(r"[a-z_]+", line.lower())
    return all(w in VOCAB for w in words) and not any(w in BANNED for w in words)


def check(vectors=os.path.join(HERE, "num75-vectors.jsonl")):
    import guard
    sys.path.insert(0, os.path.join(HERE, "eval"))
    import grounding
    bad = 0
    assert not (VOCAB & BANNED), VOCAB & BANNED
    assert not any(w in grounding.SERVICE for w in VOCAB), "a class word is a service name"
    n = 0
    for l in open(vectors, encoding="utf-8"):
        v = json.loads(l); n += 1
        got = num_block(v["context"])
        if got != v["num"]:
            bad += 1; print("MISMATCH", v["id"], got, v["num"])
        for x in got:
            if not vocab_ok(x) or guard.redact_all(x) != x or guard.redact(x) != x:
                bad += 1; print("VOCAB/GUARD", v["id"], x)
        if len(got) > MAX_LINES:
            bad += 1
    print("num75 check: %d vectors, %d problems" % (n, bad))
    return bad == 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--check"]:
        sys.exit(0 if check() else 1)
    src, dst = sys.argv[1:3]
    rows, nl, hist = [], 0, {}
    for l in open(src, encoding="utf-8"):
        if not l.strip():
            continue
        c = json.loads(l)
        b = num_block(c["context"])
        assert all(vocab_ok(x) for x in b), b
        nl += len(b); hist[len(b)] = hist.get(len(b), 0) + 1
        c["context"] = with_num(c["context"])
        rows.append(c)
    open(dst, "w", encoding="utf-8").write("".join(json.dumps(c, ensure_ascii=False) + "\n" for c in rows))
    print("%s: %d contexts, %d NUM lines, lines per context %s" % (os.path.basename(src), len(rows), nl,
                                                                   dict(sorted(hist.items()))))
