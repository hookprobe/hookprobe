#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 64 §9: HTTP rules v3 = v2 with ONE scoped refinement, after the §8 held-out FAIL (v2 missed both LLM web-probing
agents). The agents evade structurally (low-and-slow, one path repeated, mostly 200s), which no header-pattern rule
catches without firing on normal browsing. v3 does NOT claim to close that gap; it folds in the one principled change
the diagnosis justified:

  H5 (slow scan): a 5xx response now counts as "error-like" alongside 4xx and unanswered. A server-error storm from one
     source (e.g. an agent hammering an API that answers 500) is as much a scan signal as a 404 storm, and on the dev
     scanners + every benign capture this adds no new alert (checked with the real scorer, not a simulation).

Everything else is import-identical to v2 (signatures, H1-H4, thresholds, the incident definition). v2 stays frozen.
Usage: http_rules_v3.py <label> [--before-day D] <pcap> ...   -> one JSON line of aggregates (no addresses)
"""
import collections, json, os, re, sys, urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE); sys.path.insert(0, os.path.dirname(HERE))
import http_rules as V1  # noqa: E402
import http_rules_v2 as V2  # noqa: E402
import unsw_to_d1 as u  # noqa: E402

SIG_RE = V2.SIG_RE
SENSITIVE = V2.SENSITIVE
SENS_MIN, SLOW_PATHS, SLOW_ERR = V2.SENS_MIN, V2.SLOW_PATHS, V2.SLOW_ERR


def analyse(paths, before_day=None):
    n = collections.Counter(); sig_hits = collections.Counter()
    alerts = collections.defaultdict(set)
    w1 = collections.defaultdict(lambda: [0, set(), 0, 0])             # 60 s: req, paths, answered, 4xx
    w10 = collections.defaultdict(lambda: [set(), set(), 0, 0, 0])     # 10 min: paths, sens, req, answered, err(4xx|5xx)
    pend = {}
    for p in paths:
        with open(p, "rb") as f:
            for ts, fr, lt in u.packets(f):
                if before_day is not None and ts // 86400 >= before_day:
                    continue
                q = u.parse(fr, lt)
                if q is None or q[5] != 6 or not q[9]:
                    continue
                _, _, _, src, dst, _, sp, dp, _, pl, _ = q
                k1, k10 = (src, dst, int(ts // 60)), (src, dst, int(ts // 600))
                if pl.startswith(V1.METHODS):
                    n["requests"] += 1
                    head = pl.split(b"\r\n\r\n", 1)[0][:4096]
                    line = head.split(b"\r\n", 1)[0].split(b" ")
                    path = (line[1] if len(line) > 1 else b"").split(b"?", 1)[0]
                    text = head + b"\n" + urllib.parse.unquote_to_bytes(head)
                    for k, rx in SIG_RE.items():
                        if rx.search(text):
                            sig_hits[k] += 1; alerts["H1"].add(k1)
                    ua = re.search(rb"\r\nuser-agent:([^\r\n]*)", head, re.I)
                    if ua and V1.TOOL_UA.search(ua.group(1)):
                        alerts["H3"].add(k1)
                    a = w1[k1]; a[0] += 1; a[1].add(path)
                    b = w10[k10]; b[0].add(path); b[2] += 1
                    if SENSITIVE.match(path):
                        b[1].add(path.lower())
                    pend[(src, dst, sp)] = (k1, k10, ts)
                elif pl.startswith(b"HTTP/1."):
                    kk = pend.pop((dst, src, dp), None)
                    if kk:
                        n["responses"] += 1
                        c = pl[9:10]
                        err = c == b"4"                 # H2 (60 s) keeps the v1/v2 definition: 4xx only
                        w1[kk[0]][2] += 1; w1[kk[0]][3] += err
                        w10[kk[1]][3] += 1
                        w10[kk[1]][4] += c in (b"4", b"5")   # v3: H5 (10 min) counts 4xx OR 5xx
    for k, (r, ps, a, c4) in w1.items():
        if r >= V1.BURST_REQ and len(ps) >= V1.BURST_PATHS and a and c4 / a >= V1.BURST_4XX:
            alerts["H2"].add(k)
    for k, (ps, sens, r, a, e) in w10.items():
        if len(sens) >= SENS_MIN:
            alerts["H4"].add(k)
        unanswered = r - a
        if len(ps) >= SLOW_PATHS and r and (e + unanswered) / r >= SLOW_ERR:
            alerts["H5"].add(k)
    inc = {(s, d, w // 10) for (s, d, w) in alerts["H1"] | alerts["H2"] | alerts["H3"]} | alerts["H4"] | alerts["H5"]
    return dict(n, pairs10=len(w10), alert_windows={k: len(v) for k, v in alerts.items()}, incidents=len(inc),
                sig_hits=dict(sig_hits))


if __name__ == "__main__":
    a = sys.argv[1:]
    bd = None
    if "--before-day" in a:
        i = a.index("--before-day"); bd = int(a[i + 1]); del a[i:i + 2]
    print(json.dumps(dict(label=a[0], files=len(a) - 1, before_day=bd, **analyse(a[1:], bd))))
