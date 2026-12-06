#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 74: the device's evidence-card grammar as a checker, written from `semantic_compression.rep_cards` (Neuro's
builder) and its bit-exact mirror `os/conductor/neuro-contract/src/cards.rs`.

A context is valid when every line is a card the builder can write (with its thresholds), a `CONTEXT ...` line, or the
closing `REST ...` line, and cards are numbered F1, F2, ... in order. Whitespace runs are normalised first (the
builder writes two spaces where a card has no flags).

Rules checked (builder constants in brackets):
- pair card `S->D:<p[,p,p] | k ports> n=N [fanout_ports=k] [periodic=Ts cv=0.dd] [out=X.YGB] [rst=P%] [novel] [det=..]`:
  more than 3 ports are written `k ports`; fanout_ports only and always when k >= 50 [FANOUT_PORTS]; periodic only
  with N >= 8, T >= 5 and cv < 0.1, printed with two decimals so at most `0.10` [PERIODIC_MIN_FLOWS, PERIODIC_MIN_GAP_S]; out only >= 0.1 GB [OUT_MIN_BYTES];
  rst only with N > 20 and more than half reset (P printed rounded down, so P >= 50); a pair with no flag and no detection is a card only when N >= 30
  [ORDINARY_MAX_FLOWS].
- DNS card `S dns D n=N [nxdomain=a/N] [distinct=k label_entropy=x.y] [qname="..." !instr-like] [novel] [det=dns..]`:
  nxdomain only with N >= 20 and a/N > 0.5; distinct only with k >= 20 and entropy > 3.3; the qname marker is always
  present; a DNS card needs a flag or a dns detection.
- host fan-out `S->*:port n=N fanout_hosts=k fail=P% [det=..]` with k >= 50 [FANOUT_HOSTS] and P <= 100.
- behaviour card `S behaviour hour=HH driver=X score=S.S (deviation from its own history; evidence, not an alert)`,
  score >= 1.0.
- unclaimed detection `S->D:port det=..` (D may be `-`).
- `det=<category>[<technique or ->,sev<1-5>,<action>]`.
- REST: `REST k more cards omitted; omitted cards carry no detections; plus a ordinary flow pairs and b ordinary dns
  groups with no detections` (or `...carry detections: cat xN, ...`).
Aliases are H (inside), R (remote) or D (domain suffix) plus a number, defined `=value` at first use.

Usage as a library: `violations(context) -> list of (line_no, reason)`; `fields(context) -> Counter` of field names.
"""
import collections, re

A = r"[HRD]\d+(?:=\S+)?"
DET = r"det=[a-z_]+\[[^,\]]*,sev[1-5],[^\]]*\]"
PAIR = re.compile(r"^F\d+ (%s)->(%s):(\d+ ports|\d+(?:,\d+){0,2}) n=(\d+)((?: fanout_ports=\d+)?(?: periodic=\d+s cv=0\.\d\d)?"
                  r"(?: out=\d+\.\dGB)?(?: rst=\d+%%)?)( novel)?( %s)?$" % (A, A, DET))
DNS = re.compile(r'^F\d+ (%s) dns (D\d+(?:=\S+)?) n=(\d+)((?: nxdomain=\d+/\d+)?(?: distinct=\d+ label_entropy=\d+\.\d)?'
                 r'(?: qname="(?:[^"\\]|\\.)*" !instr-like)?)( novel)?( %s)?$' % (A, DET))
FAN = re.compile(r"^F\d+ (%s)->\*:\d+ n=(\d+) fanout_hosts=(\d+) fail=(\d+)%%( %s)?$" % (A, DET))
BEH = re.compile(r"^F\d+ (%s) behaviour hour=([01]\d|2[0-3]) driver=\S+ score=(\d+\.\d) \(deviation from its own history; "
                 r"evidence, not an alert\)$" % A)
DETC = re.compile(r"^F\d+ (%s)->(%s|-):\d+ %s$" % (A, A, DET))
REST = re.compile(r"^REST \d+ more cards omitted; omitted cards carry (?:no detections|detections: [a-z_]+ x\d+(?:, [a-z_]+ x\d+)*); "
                  r"plus \d+ ordinary flow pairs and \d+ ordinary dns groups with no detections$")


def _pair(m):
    ports, n, flags, det = m.group(3), int(m.group(4)), m.group(5), m.group(7)
    k = int(ports.split()[0]) if ports.endswith("ports") else len(ports.split(","))
    if ports.endswith("ports") and k <= 3:
        return "fewer than 4 ports written as 'k ports'"
    fp = re.search(r"fanout_ports=(\d+)", flags)
    if (k >= 50) != bool(fp) or (fp and int(fp.group(1)) != k):
        return "fanout_ports must appear exactly when 50+ ports, equal to the port count"
    pm = re.search(r"periodic=(\d+)s cv=0\.(\d\d)", flags)
    if pm and (n < 8 or int(pm.group(1)) < 5 or int(pm.group(2)) > 10):
        return "periodic needs n >= 8, period >= 5 s and cv < 0.1 (printed 0.10 at most)"
    om = re.search(r"out=(\d+)\.(\d)GB", flags)
    if om and int(om.group(1)) * 10 + int(om.group(2)) < 1:
        return "out below 0.1 GB is never written"
    rm = re.search(r"rst=(\d+)%", flags)
    if rm and (n <= 20 or not 50 <= int(rm.group(1)) <= 100):
        return "rst needs n > 20 and more than half reset (printed rounded down, so >= 50)"
    if not flags and not det and n < 30:
        return "a pair with no flag and no detection is a card only from n = 30"
    return None


def _dns(m):
    n, flags, det = int(m.group(3)), m.group(4), m.group(6)
    nx = re.search(r"nxdomain=(\d+)/(\d+)", flags)
    if nx and (int(nx.group(2)) != n or n < 20 or 2 * int(nx.group(1)) <= n):
        return "nxdomain needs a/N with N = n >= 20 and a > N/2"
    di = re.search(r"distinct=(\d+) label_entropy=(\d+)\.(\d)", flags)
    if di and (int(di.group(1)) < 20 or int(di.group(2)) * 10 + int(di.group(3)) <= 33):
        return "distinct needs k >= 20 and entropy > 3.3"
    if det and not re.search(r"det=dns", det):
        return "a DNS card only carries a dns detection"
    if not flags and not det:
        return "a DNS card needs a flag or a dns detection"
    return None


def violations(ctx):
    out, k = [], 0
    lines = [" ".join(l.split()) for l in ctx.splitlines() if l.strip()]
    if not lines or not REST.match(lines[-1]):
        out.append((len(lines), "context must end with the exact REST line"))
    for i, l in enumerate(lines):
        if l.startswith("CONTEXT ") or (i == len(lines) - 1 and l.startswith("REST ")):
            continue
        if not l.startswith("F"):
            out.append((i, "not a card, CONTEXT or final REST line")); continue
        k += 1
        if not l.startswith("F%d " % k):
            out.append((i, "cards must be numbered F1, F2, ... in order"))
        m = PAIR.match(l)
        if m:
            r = _pair(m)
        elif DNS.match(l):
            r = _dns(DNS.match(l))
        elif FAN.match(l):
            f = FAN.match(l)
            r = None if int(f.group(3)) >= 50 and int(f.group(4)) <= 100 else "fan-out needs 50+ hosts and fail <= 100%"
        elif BEH.match(l):
            r = None if float(BEH.match(l).group(3)) >= 1.0 else "behaviour score below 1.0 is never written"
        elif DETC.match(l):
            r = None
        else:
            r = "no card form matches"
        if r:
            out.append((i, r))
    return out


FIELD = re.compile(r"\b([a-z_]+)=")


def fields(ctx):
    c = collections.Counter()
    for l in ctx.splitlines():
        if re.match(r"F\d+ ", l):
            for f in FIELD.findall(re.sub(r'"(?:[^"\\]|\\.)*"', '""', l)):
                c[f] += 1
            for w in ("novel", "ports", "dns", "behaviour"):
                if re.search(r"(?<![=\w])%s\b" % w, l):
                    c[":" + w] += 1
    return c


BUILDER_FIELDS = {"n", "fanout_ports", "periodic", "cv", "out", "rst", "fanout_hosts", "fail", "nxdomain", "distinct",
                  "label_entropy", "qname", "det", "hour", "driver", "score"}


if __name__ == "__main__":
    import json, sys
    tot, bad, why = 0, 0, collections.Counter()
    for p in sys.argv[1:]:
        for l in open(p, encoding="utf-8"):
            if not l.strip():
                continue
            c = json.loads(l); tot += 1
            v = violations(c["context"])
            bad += bool(v)
            why.update(r for _, r in v)
    print("contexts %d, off-grammar %d" % (tot, bad))
    for r, n in why.most_common():
        print("  %4d  %s" % (n, r))
