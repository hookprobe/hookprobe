#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 97: HTTP rules v5 = v4 with doc 96's request R-W5. Written from our own regex source and dev data only;
nothing here was derived from CIC-IDS2017 traffic (docs 95 and 96 opened no request text).

Doc 96 (v4 on unseen CIC-IDS2017 days) cut benign incidents 95%, but the `xss` signature still fired inside ordinary
request URLs (identical counts in v3 and v4, so the matches were in the target). Change:
  R-W5 xss needs a tag context after decoding: `<script`, a tag with an inline event handler (`<svg onload=`,
       `<img src=x onerror=`, `<body/onload=` ...), or a tag whose href/src/action is a `javascript:` URL. A bare
       `javascript:` or `onload=` in a parameter no longer counts.
Also (mechanics, no rule change): the scoring core takes a frame iterator (`analyse_frames`), so a runner can stream
frames from a multi-host zip without extracting it, and the output counts `request_sources` (distinct sources that
sent an HTTP request), the device count a per-device false-alert bar needs, and splits sources and incidents by
whether the request source is a private address (RFC 1918 / IPv6 ULA: the LAN's own clients) or public (inbound
from the internet).
H1 scope (R-W1), boundaries (R-W2), no DOTALL (R-W3), H2-H6, thresholds and the incident unit are v4's.
Usage: http_rules_v5.py <label> [--before-day D] <pcap> ...   -> one JSON line of aggregates (no addresses)
"""
import collections, json, os, re, sys, urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE); sys.path.insert(0, os.path.dirname(HERE))
import http_rules as V1  # noqa: E402
import http_rules_v4 as V4  # noqa: E402
import unsw_to_d1 as u  # noqa: E402

SIGS = dict(V4.SIGS)
SIGS["xss"] = (rb"(<script\b|<[a-z][a-z0-9]*\b[^>]*?[\s/\"']on[a-z]+\s*=|"
               rb"<[a-z][a-z0-9]*\b[^>]*?\b(href|src|action|formaction)\s*=\s*[\"']?\s*javascript:)")
SIG_RE = {k: re.compile(v, re.I) for k, v in SIGS.items()}       # no re.S (R-W3)
HEAD_SIGS = V4.HEAD_SIGS
SENSITIVE, SENS_MIN, SLOW_PATHS, SLOW_ERR = V4.SENSITIVE, V4.SENS_MIN, V4.SLOW_PATHS, V4.SLOW_ERR
BF_MIN, TEXT_BODY, creds = V4.BF_MIN, V4.TEXT_BODY, V4.creds
RULES = ("H1", "H2", "H3", "H4", "H5", "H6")


def private(ip):
    if len(ip) == 4:
        return ip[0] == 10 or (ip[0] == 172 and 16 <= ip[1] <= 31) or (ip[0] == 192 and ip[1] == 168)
    return len(ip) == 16 and (ip[0] & 0xFE) == 0xFC


def analyse_frames(frames, before_day=None):
    """frames: iterable of (ts seconds, frame bytes, linktype)."""
    n = collections.Counter(); sig_hits = collections.Counter()
    alerts = collections.defaultdict(set)
    w1 = collections.defaultdict(lambda: [0, set(), 0, 0])
    w10 = collections.defaultdict(lambda: [set(), set(), 0, 0, 0])
    bf = collections.defaultdict(set)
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
            if SENSITIVE.match(path):
                b[1].add(path.lower())
            c = creds(target, body, head)
            if c:
                n["cred_requests"] += 1
                bf[k10 + (path,)].update(c)
            pend[(src, dst, sp)] = (k1, k10, ts)
        elif pl.startswith(b"HTTP/1."):
            kk = pend.pop((dst, src, dp), None)
            if kk:
                n["responses"] += 1
                c = pl[9:10]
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
    for k, vals in bf.items():
        if len(vals) >= BF_MIN:
            alerts["H6"].add(k[:3])
    inc = ({(s, d, w // 10) for (s, d, w) in alerts["H1"] | alerts["H2"] | alerts["H3"]}
           | alerts["H4"] | alerts["H5"] | alerts["H6"])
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
