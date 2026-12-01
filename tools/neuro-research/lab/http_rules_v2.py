#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 64 §6: HTTP rules v2, after the held-out test (§5) showed a closed-loop LLM agent passes v1 unseen.

v1 (http_rules.py, frozen) is reused, with two signature fixes from the §5 home false alerts and two new rules:
  fix  lfi: a bare "file://" no longer counts (IPP printing carries file:// document URIs); php://, data://text,
       /etc/passwd, ... still do
  fix  rce_misc: OGNL only as an expression (%{(#, (#_memberAccess, ognl.OgnlContext), not the letters
  H4 sensitive-path probing: one source -> one server asks for >= SENS_MIN distinct well-known sensitive paths
     (SENSITIVE) within a 10-minute window
  H5 slow scan: one source -> one server in a 10-minute window: >= SLOW_PATHS distinct paths and >= SLOW_ERR share of
     answered requests with a 4xx status, or unanswered
Alerts are counted once per (rule, source, server, window): 60 s windows for H1-H3, 10-minute windows for H4/H5.
Usage: http_rules_v2.py <label> [--before-day D] <pcap> ...   -> one JSON line of aggregates (no addresses)
"""
import collections, json, os, re, sys, urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE); sys.path.insert(0, os.path.dirname(HERE))
import http_rules as V1  # noqa: E402
import unsw_to_d1 as u  # noqa: E402

SIGS = dict(V1.SIGS)
SIGS["lfi"] = rb"(/etc/passwd|/etc/shadow|win\.ini|/proc/self/environ|php://|data://text)"
SIGS["rce_misc"] = rb"(cmd\.exe|powershell|/cgi-bin/.*(;|%3b)|\bxp_cmdshell\b|%\{\s*\(#|\(#_memberaccess|ognl\.ognlcontext|class\.module\.classloader)"
SIG_RE = {k: re.compile(v, re.I | re.S) for k, v in SIGS.items()}
SENSITIVE = re.compile(rb"^/(\.git(/|$)|\.env|\.svn|\.hg|\.ds_store|\.htaccess|\.htpasswd|wp-login\.php|wp-admin|wp-config|xmlrpc\.php|"
                       rb"phpmyadmin|pma(/|$)|adminer|server-status|server-info|actuator|\.aws|\.ssh|id_rsa|config\.php|"
                       rb"web\.config|backup|\.bak|.*\.(bak|old|sql|swp)$|admin/config|console(/|$)|manager/html|jmx-console|"
                       rb"solr/admin/cores|_profiler|telescope|debug(/|$)|graphql|swagger|api-docs|openapi)", re.I)
SENS_MIN, SLOW_PATHS, SLOW_ERR = 3, 20, 0.5


def analyse(paths, before_day=None):
    n = collections.Counter(); sig_hits = collections.Counter()
    alerts = collections.defaultdict(set)
    w1 = collections.defaultdict(lambda: [0, set(), 0, 0])        # 60 s
    w10 = collections.defaultdict(lambda: [set(), set(), 0, 0, 0])  # 10 min: paths, sensitive paths, req, answered, err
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
                        e = pl[9:10] == b"4"
                        w1[kk[0]][2] += 1; w1[kk[0]][3] += e
                        w10[kk[1]][3] += 1; w10[kk[1]][4] += e
    for k, (r, ps, a, c4) in w1.items():
        if r >= V1.BURST_REQ and len(ps) >= V1.BURST_PATHS and a and c4 / a >= V1.BURST_4XX:
            alerts["H2"].add(k)
    for k, (ps, sens, r, a, e) in w10.items():
        if len(sens) >= SENS_MIN:
            alerts["H4"].add(k)
        unanswered = r - a
        if len(ps) >= SLOW_PATHS and r and (e + unanswered) / r >= SLOW_ERR:
            alerts["H5"].add(k)
    # an "incident" = (source, server, 10-minute window) with any alert, so 60 s and 10 min rules count together
    inc = {(s, d, w // 10) for (s, d, w) in alerts["H1"] | alerts["H2"] | alerts["H3"]} | alerts["H4"] | alerts["H5"]
    return dict(n, pairs10=len(w10), alert_windows={k: len(v) for k, v in alerts.items()}, incidents=len(inc),
                sig_hits=dict(sig_hits))


if __name__ == "__main__":
    a = sys.argv[1:]
    bd = None
    if "--before-day" in a:
        i = a.index("--before-day"); bd = int(a[i + 1]); del a[i:i + 2]
    print(json.dumps(dict(label=a[0], files=len(a) - 1, before_day=bd, **analyse(a[1:], bd))))
