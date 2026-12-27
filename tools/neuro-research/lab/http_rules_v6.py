#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 117: HTTP rules v6 = v5 with three changes, after a look at the logs of our own public web server (doc 117 section 2).
Those logs are DEVELOPMENT data for v6. Each change is a general idea; only the two `alfa` back-door names come from them:
  R-W6 H4 sensitive files anywhere: file names that hold secrets or are left-overs (.env, .git/config, *.sql, *.bak ...)
       count at any depth, not only at the root. The generic words of v2 (console, backup, debug ...) stay root-only.
  R-W7 H5 many missing pages: MISS_PATHS distinct paths that the server answered 404 in 10 minutes also count, whatever
       share they are. A scanner that mixes in good pages or follows redirects stays below v5's share of one half.
  R-W8 H7 folder guessing: the same well-known entry point (WordPress API, login pages, phpMyAdmin ...) asked for under
       >= GUESS_BASES different folders in 10 minutes. A visitor of a real installation uses its one folder.
       H1 gains `webshell`: names that only a planted back door has.
Everything else is v5's: H1 scope, H2, H3, H6, thresholds and the incident unit.
Usage: http_rules_v6.py <label> [--before-day D] <pcap> ...   -> one JSON line of aggregates (no addresses)
"""
import collections, json, os, re, sys, urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE); sys.path.insert(0, os.path.dirname(HERE))
import http_rules as V1  # noqa: E402
import http_rules_v5 as V5  # noqa: E402
import unsw_to_d1 as u  # noqa: E402

SIGS = dict(V5.SIGS)
SIGS["webshell"] = rb"/(alfa_data|alfacgiapi|c99|r57|b374k|wso(2\.\d)?)(/|\.php|$|[?\s])"
SIG_RE = {k: re.compile(v, re.I) for k, v in SIGS.items()}       # no re.S (R-W3)
HEAD_SIGS = V5.HEAD_SIGS
SENSITIVE, SENS_MIN, SLOW_PATHS, SLOW_ERR = V5.SENSITIVE, V5.SENS_MIN, V5.SLOW_PATHS, V5.SLOW_ERR
BF_MIN, TEXT_BODY, creds, private = V5.BF_MIN, V5.TEXT_BODY, V5.creds, V5.private
SECRET_FILE = re.compile(rb"/(\.env(\.[\w.-]+)?|\.git/(config|head|index)|\.svn/(entries|wc\.db)|\.hg/hgrc|\.aws/\w+|\.ssh/\w+|id_(rsa|ed25519)|"
                         rb"\.htpasswd|\.htaccess|\.ds_store|\.npmrc|\.netrc|wp-config\.php[\w.~-]*|phpinfo(\.php)?|web\.config|"
                         rb"[^/]+\.(sql|bak|old|swp))$", re.I)
ENTRY = re.compile(rb"(wp-json|rest_route=|wp-login\.php|wp-admin|xmlrpc\.php|phpmyadmin|phpunit|cgi-bin|administrator/|adminer)", re.I)
MISS_PATHS, GUESS_BASES = 20, 3
RULES = ("H1", "H2", "H3", "H4", "H5", "H6", "H7")


def analyse_frames(frames, before_day=None):
    """frames: iterable of (ts seconds, frame bytes, linktype)."""
    n = collections.Counter(); sig_hits = collections.Counter()
    alerts = collections.defaultdict(set)
    w1 = collections.defaultdict(lambda: [0, set(), 0, 0])
    w10 = collections.defaultdict(lambda: [set(), set(), 0, 0, 0])
    bf = collections.defaultdict(set)
    miss = collections.defaultdict(set)                # 10 min: paths answered 404
    guess = collections.defaultdict(set)               # (src, dst, w10, entry point) -> folders it was asked under
    srcs = set(); pend = {}
    for ts, fr, lt in frames:
        if before_day is not None and ts // 86400 >= before_day:
            continue
        q = u.parse(fr, lt)
        if q is None or q[5] != 6 or not q[9]:
            continue
        _, _, _, src, dst, _, sp, dp, _, pl, _ = q
        k1, k10 = (src, dst, int(ts // 60)), (src, dst, int(ts // 600))
        if pl.startswith(V1.METHODS):
            n["requests"] += 1; srcs.add(src)
            parts = pl.split(b"\r\n\r\n", 1)
            head = parts[0][:4096]
            body = parts[1][:4096] if len(parts) > 1 and TEXT_BODY.search(head) else b""
            line = head.split(b"\r\n", 1)[0].split(b" ")
            target = line[1] if len(line) > 1 else b""
            path = target.split(b"?", 1)[0]
            scoped = target + b"\n" + body
            text = scoped + b"\n" + urllib.parse.unquote_to_bytes(scoped)
            htext = head + b"\n" + urllib.parse.unquote_to_bytes(head)
            for k, rx in SIG_RE.items():
                if rx.search(htext if k in HEAD_SIGS else text):
                    sig_hits[k] += 1; alerts["H1"].add(k1)
            ua = re.search(rb"\r\nuser-agent:([^\r\n]*)", head, re.I)
            if ua and V1.TOOL_UA.search(ua.group(1)):
                alerts["H3"].add(k1)
            a = w1[k1]; a[0] += 1; a[1].add(path)
            b = w10[k10]; b[0].add(path); b[2] += 1
            if SENSITIVE.match(path) or SECRET_FILE.search(path):
                b[1].add(path.lower())
            t = urllib.parse.unquote_to_bytes(target)
            e = ENTRY.search(t)
            if e:
                guess[k10 + (e.group(1).lower(),)].add(t[:e.start()].split(b"?", 1)[0].lower())
            c = creds(target, body, head)
            if c:
                n["cred_requests"] += 1
                bf[k10 + (path,)].update(c)
            pend[(src, dst, sp)] = (k1, k10, path)
        elif pl.startswith(b"HTTP/1."):
            kk = pend.pop((dst, src, dp), None)
            if kk:
                n["responses"] += 1
                c = pl[9:10]
                if pl[9:12] == b"404":
                    miss[kk[1]].add(kk[2])
                w1[kk[0]][2] += 1; w1[kk[0]][3] += c == b"4"
                w10[kk[1]][3] += 1; w10[kk[1]][4] += c in (b"4", b"5")
    for k, (r, ps, a, c4) in w1.items():
        if r >= V1.BURST_REQ and len(ps) >= V1.BURST_PATHS and a and c4 / a >= V1.BURST_4XX:
            alerts["H2"].add(k)
    for k, (ps, sens, r, a, e) in w10.items():
        if len(sens) >= SENS_MIN:
            alerts["H4"].add(k)
        if len(ps) >= SLOW_PATHS and r and (e + r - a) / r >= SLOW_ERR:
            alerts["H5"].add(k)
    for k, ps in miss.items():
        if len(ps) >= MISS_PATHS:
            alerts["H5"].add(k)
    for k, folders in guess.items():
        if len(folders) >= GUESS_BASES:
            alerts["H7"].add(k[:3])
    for k, vals in bf.items():
        if len(vals) >= BF_MIN:
            alerts["H6"].add(k[:3])
    inc = ({(s, d, w // 10) for (s, d, w) in alerts["H1"] | alerts["H2"] | alerts["H3"]}
           | alerts["H4"] | alerts["H5"] | alerts["H6"] | alerts["H7"])
    by_rule = {r: len({(s, d, w // 10) for (s, d, w) in alerts[r]} if r in ("H1", "H2", "H3") else alerts[r])
               for r in RULES}
    psrc = {x for x in srcs if private(x)}
    return dict(n, request_sources=len(srcs), private_request_sources=len(psrc),
                incidents_private_src=sum(1 for k in inc if private(k[0])), pairs10=len(w10), alert_windows={k: len(alerts[k]) for k in RULES},
                incidents=len(inc), incidents_by_rule=by_rule, sig_hits=dict(sig_hits))


def _files(paths):
    for p in paths:
        with open(p, "rb") as f:
            yield from u.packets(f)


def analyse(paths, before_day=None):
    return analyse_frames(_files(paths), before_day)


if __name__ == "__main__":
    a = sys.argv[1:]
    bd = None
    if "--before-day" in a:
        i = a.index("--before-day"); bd = int(a[i + 1]); del a[i:i + 2]
    print(json.dumps(dict(label=a[0], files=len(a) - 1, before_day=bd, **analyse(a[1:], bd))))
