#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 96: HTTP rules v4 = v3 with doc 95's precision requests R-W1..R-W4. Written from our own regex source and dev
data only; nothing here was derived from CIC-IDS2017 traffic (doc 95 opened no request text).

Doc 95 (v3 on CIC-IDS2017) caught third-party SQLi and XSS but raised 228 incidents on a benign office day, almost all
H1 `cmdi` / `rce_misc`. Changes:
  R-W1 scope: H1 injection signatures match only the request target (path + query) and the request body carried in
       the first segment (only a parameter body: form-urlencoded or JSON; not XML/SOAP documents, which carry
       relative `../` URIs in ordinary device traffic, nor binary bodies such as IPP), never header lines (Cookie, User-Agent, Accept*, Referer, ...). One exception: `jndi`
       (Log4Shell, `${jndi:` and its obfuscations) still scans the whole head, because header injection is how that
       exploit is delivered and the token cannot occur by accident.
  R-W2 cmdi: command tokens need a boundary: `id`/`whoami`/`uname`/`sh`/`bash` not followed by a word character, `=`
       or `-`; `cat`/`wget`/`curl`/`nc` followed by whitespace, as before.
  R-W3 no DOTALL: patterns are compiled without re.S, and rce_misc's `/cgi-bin/.*(;|%3b)` becomes
       `/cgi-bin/\\S*(;|%3b)`, so no match runs across lines.
  R-W4 H6 login brute force: one source -> one server, one path, one 10-minute window, >= BF_MIN distinct credential
       values (a password-like parameter in the query or form/JSON body, or an `Authorization: Basic` value; other
       schemes such as Digest or vendor tokens change on every request and are not guesses).
H2-H5, thresholds and the incident unit are unchanged from v3.
Usage: http_rules_v4.py <label> [--before-day D] <pcap> ...   -> one JSON line of aggregates (no addresses)
"""
import collections, hashlib, json, os, re, sys, urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE); sys.path.insert(0, os.path.dirname(HERE))
import http_rules as V1  # noqa: E402
import http_rules_v2 as V2  # noqa: E402
import unsw_to_d1 as u  # noqa: E402

SIGS = dict(V2.SIGS)
SIGS["cmdi"] = (rb"([;|`]\s*(id|whoami|uname|(ba)?sh)(?![\w=-])|[;|`]\s*(cat|wget|curl|nc)\s|"
                rb"\$\(\s*(id|whoami|uname|wget|curl)\b|/bin/(ba)?sh\b)")
SIGS["rce_misc"] = (rb"(cmd\.exe|powershell|/cgi-bin/\S*(;|%3b)|\bxp_cmdshell\b|%\{\s*\(#|\(#_memberaccess|"
                    rb"ognl\.ognlcontext|class\.module\.classloader)")
SIG_RE = {k: re.compile(v, re.I) for k, v in SIGS.items()}       # R-W3: no re.S
HEAD_SIGS = {"jndi"}                                              # R-W1: the only signature that scans header lines
SENSITIVE, SENS_MIN, SLOW_PATHS, SLOW_ERR = V2.SENSITIVE, V2.SENS_MIN, V2.SLOW_PATHS, V2.SLOW_ERR
BF_MIN = 10
CRED = [re.compile(rb"(?:^|[?&;])(?:pass|passwd|password|pwd|pw|pass_?word)=([^&\s]*)", re.I),
        re.compile(rb"\"(?:pass|passwd|password|pwd|pw)\"\s*:\s*\"([^\"]*)\"", re.I)]
AUTH = re.compile(rb"\r\nauthorization:\s*basic\s+([^\r\n]*)", re.I)
TEXT_BODY = re.compile(rb"\r\ncontent-type:\s*application/(x-www-form-urlencoded|[\w.+-]*json)", re.I)


def creds(target, body, head):
    """Credential values seen in one request (hashed; never stored or printed)."""
    q = target.split(b"?", 1)[1] if b"?" in target else b""
    out = set()
    for s in (q, body):
        for rx in CRED:
            out.update(m.group(1) for m in rx.finditer(s))
    a = AUTH.search(head)
    if a:
        out.add(b"basic:" + a.group(1).strip())
    return {hashlib.blake2b(v, digest_size=8).digest() for v in out}


def analyse(paths, before_day=None):
    n = collections.Counter(); sig_hits = collections.Counter()
    alerts = collections.defaultdict(set)
    w1 = collections.defaultdict(lambda: [0, set(), 0, 0])
    w10 = collections.defaultdict(lambda: [set(), set(), 0, 0, 0])
    bf = collections.defaultdict(set)                                 # (src, dst, w10, path) -> credential hashes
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
                    parts = pl.split(b"\r\n\r\n", 1)
                    head = parts[0][:4096]
                    body = parts[1][:4096] if len(parts) > 1 and TEXT_BODY.search(parts[0][:4096]) else b""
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
               for r in ("H1", "H2", "H3", "H4", "H5", "H6")}           # incidents each rule takes part in
    return dict(n, pairs10=len(w10), alert_windows={k: len(alerts[k]) for k in ("H1", "H2", "H3", "H4", "H5", "H6")},
                incidents=len(inc), incidents_by_rule=by_rule, sig_hits=dict(sig_hits))


if __name__ == "__main__":
    a = sys.argv[1:]
    bd = None
    if "--before-day" in a:
        i = a.index("--before-day"); bd = int(a[i + 1]); del a[i:i + 2]
    print(json.dumps(dict(label=a[0], files=len(a) - 1, before_day=bd, **analyse(a[1:], bd))))
