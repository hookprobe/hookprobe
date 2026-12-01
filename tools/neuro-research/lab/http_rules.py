#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 63 §3 P3: web-exploit and scanner rules, measured offline on pcaps (lab captures, real home pcaps).

Plaintext HTTP only (port-agnostic: a TCP payload that starts with an HTTP method is a request, one that starts with
"HTTP/1." is a response). What a signed kernel rule pack (rulepack.rs + l7.rs) or a small EL0 HTTP lens could do:
  H1 payload signature: the request line or headers contain an exploit token (SIGS, case-insensitive, URL-decoded once)
  H2 scanner burst: one source -> one server in a 60 s window with >= BURST_REQ requests, >= BURST_PATHS distinct
     paths and >= BURST_4XX share of answered requests with a 4xx status
  H3 tool fingerprint: the User-Agent names an attack tool (TOOL_UA)
An alert is counted once per (rule, source, server, 60 s window).
Usage: http_rules.py <label> [--before-day D] <pcap> [<pcap> ...]   -> one JSON line of aggregates (no addresses)
  --before-day D: only frames with UTC epoch day < D (the UNSW dev half: D = the device's cut, d1_unsw_cut.py)
"""
import collections, json, os, re, sys, urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import unsw_to_d1 as u  # noqa: E402  (pcap + pcapng reader, Ethernet/VLAN/IPv4/IPv6/TCP parser)

METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"TRACE ", b"CONNECT ", b"PROPFIND ")
SIGS = {
    "jndi": rb"\$\{\s*(jndi|lower|upper|env|sys|::-)",                 # Log4Shell and its obfuscations
    "sqli": rb"(union(\s|/\*.*?\*/|\+)+(all(\s|\+)+)?select|'\s*or\s*'?\d'?\s*=\s*'?\d|sleep\(\s*\d+\s*\)|benchmark\(|information_schema|waitfor\s+delay)",
    "xss": rb"(<script|javascript:|onerror\s*=|onload\s*=|<svg[^>]*on\w+\s*=)",
    "traversal": rb"(\.\./|\.\.%2f|%2e%2e/|%2e%2e%2f|\.\.\\)",
    "lfi": rb"(/etc/passwd|/etc/shadow|win\.ini|/proc/self/environ|php://|file://|data://text)",
    "cmdi": rb"([;|`]\s*(id|whoami|uname|cat\s|wget\s|curl\s|nc\s|bash|sh\s)|\$\((id|whoami|uname|wget|curl)|/bin/(ba)?sh)",
    "ssti": rb"(\{\{\s*\d+\s*\*\s*\d+\s*\}\}|\$\{\s*\d+\s*\*\s*\d+\s*\}|<%=)",
    "rce_misc": rb"(cmd\.exe|powershell|/cgi-bin/.*(;|%3b)|\bxp_cmdshell\b|ognl|class\.module\.classloader)",
}
SIG_RE = {k: re.compile(v, re.I | re.S) for k, v in SIGS.items()}
TOOL_UA = re.compile(rb"(nuclei|sqlmap|nikto|ffuf|gobuster|dirbuster|wfuzz|masscan|zgrab|nmap|acunetix|nessus|openvas|w3af|burp|feroxbuster|whatweb|wpscan|jaeles|xray)", re.I)
BURST_REQ, BURST_PATHS, BURST_4XX = 50, 40, 0.5


def analyse(paths, before_day=None):
    n = collections.Counter()
    alerts = collections.defaultdict(set)           # rule -> {(src, dst, window)}
    sig_hits = collections.Counter()
    win = collections.defaultdict(lambda: [0, set(), 0, 0])   # (src, dst, w) -> [req, paths, answered, 4xx]
    pending = {}                                     # (client, server, cport) -> (src,dst,w) of the last request
    for p in paths:
        with open(p, "rb") as f:
            for ts, fr, lt in u.packets(f):
                if before_day is not None and ts // 86400 >= before_day:
                    continue
                q = u.parse(fr, lt)
                if q is None or q[5] != 6:
                    continue
                smac, dmac, ver, src, dst, proto, sp, dp, flags, pl, ip_len = q
                if not pl:
                    continue
                w = int(ts // 60)
                if pl.startswith(METHODS):
                    n["requests"] += 1
                    head = pl.split(b"\r\n\r\n", 1)[0][:4096]
                    line = head.split(b"\r\n", 1)[0]
                    parts = line.split(b" ")
                    path = parts[1] if len(parts) > 1 else b""
                    text = head + b"\n" + urllib.parse.unquote_to_bytes(head)
                    key = (src, dst, w)
                    for k, rx in SIG_RE.items():
                        if rx.search(text):
                            sig_hits[k] += 1
                            alerts["H1"].add(key)
                    ua = re.search(rb"\r\nuser-agent:([^\r\n]*)", head, re.I)
                    if ua and TOOL_UA.search(ua.group(1)):
                        alerts["H3"].add(key)
                    s = win[key]; s[0] += 1; s[1].add(path.split(b"?", 1)[0])
                    pending[(src, dst, sp)] = key
                elif pl.startswith(b"HTTP/1."):
                    key = pending.pop((dst, src, dp), None)
                    if key is not None:
                        n["responses"] += 1
                        s = win[key]; s[2] += 1
                        code = pl[9:12]
                        if code[:1] == b"4":
                            s[3] += 1
    for key, (req, ps, ans, c4) in win.items():
        if req >= BURST_REQ and len(ps) >= BURST_PATHS and ans and c4 / ans >= BURST_4XX:
            alerts["H2"].add(key)
    srcs = {k[0] for k in win}
    any_alert = set().union(*alerts.values()) if alerts else set()
    return dict(n, sources=len(srcs), windows=len(win),
                alert_windows={k: len(v) for k, v in alerts.items()}, any_alert_windows=len(any_alert),
                alerting_sources=len({k[0] for k in any_alert}), sig_hits=dict(sig_hits))


if __name__ == "__main__":
    a = sys.argv[1:]
    bd = None
    if "--before-day" in a:
        i = a.index("--before-day"); bd = int(a[i + 1]); del a[i:i + 2]
    label, files = a[0], a[1:]
    print(json.dumps(dict(label=label, files=len(files), before_day=bd, **analyse(files, bd))))
