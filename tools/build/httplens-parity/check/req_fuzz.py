#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Per-request equality: http_rules_v5's own objects against hal::httplens (httplens-parity --req-vectors).

Writes N request payloads (pattern fragments, encodings, boundary cases, random bytes), runs the Rust side on them,
and compares, per request: the H1 signature set, H3 (tool User-Agent), H4 (sensitive path), the number of distinct
credential values (H6) and the path. Prints the mismatches (at most 20) and exits 1 if there is any.
Usage: req_fuzz.py <httplens-parity binary> [N] [seed]
"""
import os, random, subprocess, sys, tempfile, urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.join(HERE, "..", "..", "..", "neuro-research", "lab")
sys.path.insert(0, os.path.abspath(LAB)); sys.path.insert(0, os.path.abspath(os.path.dirname(LAB)))
import http_rules as V1  # noqa: E402
import http_rules_v5 as V5  # noqa: E402
import re  # noqa: E402

FRAG = [b"${jndi:ldap://x}", b"${ jndi:", b"${::-j}", b"$%7Bjndi:", b"union select", b"UNION/**/SELECT", b"union+all+select",
        b"union/*x\n*/select", b"' or '1'='1", b"' OR 1=1", b"sleep( 5 )", b"benchmark(", b"information_schema",
        b"waitfor  delay", b"<script>", b"<ScRiPt ", b"<svg onload=", b"<img src=x onerror=", b"<body/onload=",
        b"<a href=javascript:", b"<a href = ' javascript:", b"javascript:alert(1)", b"onload=1", b"<b>", b"<x",
        b"../", b"..%2f", b"%2e%2e/", b"%2e%2e%2f", b"..\\", b"%252e%252e/", b"/etc/passwd", b"/etc/shadow", b"win.ini",
        b"/proc/self/environ", b"php://", b"data://text", b"file://", b";id", b"; id", b";identity", b";id=", b";id-",
        b"|whoami", b"`uname", b";sh", b";bash", b";bashful", b"; cat /x", b";cat", b"; wget ", b"|nc ", b"$(id)",
        b"$( curl", b"/bin/sh", b"/bin/bash", b"/bin/shx", b"{{7*7}}", b"{{ 7 * 7 }}", b"${7*7}", b"<%=", b"cmd.exe",
        b"powershell", b"/cgi-bin/x;", b"/cgi-bin/a%3b", b"/cgi-bin/a b;", b"xp_cmdshell", b"axp_cmdshell",
        b"%{(#", b"(#_memberAccess", b"ognl.OgnlContext", b"class.module.classLoader", b"%3Cscript%3E", b"%3c", b"%",
        b"%4", b"%zz", b"\n", b"\r\n", b" ", b"&", b"?", b";", b"=", b"\"", b"'"]
PATHS = [b"/", b"/index.html", b"/.git/config", b"/.git", b"/.gitx", b"/.env", b"/wp-login.php", b"/WP-ADMIN/",
         b"/a/b.bak", b"/db.SQL", b"/x.swp\n", b"/pma", b"/pmax", b"/console/", b"/debug", b"/debugger", b"/graphql",
         b"/api-docs", b"/backup.tgz", b"/actuator/health", b"/server-status", b"/login", b"/cgi-bin/test"]
UAS = [b"Mozilla/5.0", b"sqlmap/1.7", b"Mozilla nuclei", b"curl/8", b"Nikto", b"xray", b"burpsuite", b"masscanner"]
CREDQ = [b"password=s", b"pass=1", b"pwd=", b"pw=x", b"pass_word=y", b"passwd=z", b"PASSWORD=Q", b"passw=n",
         b"xpassword=a", b"pass=a?pw=b", b"pass=a b", b"user=u"]


def rnd_target(r):
    t = r.choice(PATHS)
    if r.random() < 0.8:
        parts = []
        for _ in range(r.randint(1, 4)):
            f = r.choice(FRAG + CREDQ)
            if r.random() < 0.3:
                f = urllib.parse.quote_from_bytes(f, safe=b"").encode()
            parts.append(r.choice([b"q=", b"a=", b"", b"next="]) + f)
        t += b"?" + r.choice([b"&", b";", b""]).join(parts)
    return t.replace(b" ", b"%20") if r.random() < 0.7 else t


def rnd_request(r):
    m = r.choice(V1.METHODS)
    head = m + rnd_target(r) + b" HTTP/1.1\r\nHost: h\r\n"
    for _ in range(r.randint(0, 4)):
        k = r.choice([b"User-Agent", b"user-agent", b"Cookie", b"Referer", b"Authorization", b"X-Api",
                      b"Content-Type", b"content-type"])
        if k.lower() == b"user-agent":
            v = r.choice(UAS)
        elif k.lower() == b"authorization":
            v = r.choice([b"Basic YWJj", b"basic  dXNlcjpw ", b"Bearer xyz", b"Basic", b"Digest a=b"])
        elif k.lower() == b"content-type":
            v = r.choice([b"application/x-www-form-urlencoded", b"application/json", b"application/vnd.api+json",
                          b"text/xml", b"application/octet-stream", b"  application/json; charset=utf-8"])
        else:
            v = b"".join(r.choice(FRAG) for _ in range(r.randint(0, 2)))
        head += k + b":" + r.choice([b" ", b"", b"  "]) + v + b"\r\n"
    pl = head + b"\r\n"
    if r.random() < 0.5:
        if r.random() < 0.5:
            pl += b"&".join(r.choice(CREDQ + FRAG) for _ in range(r.randint(1, 3)))
        else:
            pl += b'{"user":"u","' + r.choice([b"password", b"pw", b"pwd", b"Pass", b"secret"]) + b'" : "' + \
                r.choice([b"s3", b"", b"x\"y"]) + b'"' + r.choice([b"}", b""])
    if r.random() < 0.1:
        pl += bytes(r.randrange(256) for _ in range(r.randint(1, 40)))
    if r.random() < 0.05:
        pl = pl.replace(b"\r\n\r\n", b"\r\n")
    if r.random() < 0.05:
        pl = pl[: r.randint(len(m), len(pl))]
    return pl


def python_side(pl):
    parts = pl.split(b"\r\n\r\n", 1)
    head = parts[0][:4096]
    body = parts[1][:4096] if len(parts) > 1 and V5.TEXT_BODY.search(head) else b""
    line = head.split(b"\r\n", 1)[0].split(b" ")
    target = line[1] if len(line) > 1 else b""
    path = target.split(b"?", 1)[0]
    scoped = target + b"\n" + body
    text = scoped + b"\n" + urllib.parse.unquote_to_bytes(scoped)
    htext = head + b"\n" + urllib.parse.unquote_to_bytes(head)
    sigs = 0
    for k, (name, rx) in enumerate(V5.SIG_RE.items()):
        if rx.search(htext if name in V5.HEAD_SIGS else text):
            sigs |= 1 << k
    ua = re.search(rb"\r\nuser-agent:([^\r\n]*)", head, re.I)
    tool = 1 if ua and V1.TOOL_UA.search(ua.group(1)) else 0
    sens = 1 if V5.SENSITIVE.match(path) else 0
    return f"{sigs} {tool} {sens} {len(V5.creds(target, body, head))} {path.hex()}"


def main():
    binp = sys.argv[1]
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 20000
    r = random.Random(int(sys.argv[3]) if len(sys.argv) > 3 else 97)
    assert list(V5.SIG_RE) == ["jndi", "sqli", "xss", "traversal", "lfi", "cmdi", "ssti", "rce_misc"]
    reqs = [rnd_request(r) for _ in range(n)]
    with tempfile.NamedTemporaryFile("w", suffix=".hex", delete=False) as f:
        f.write("\n".join(p.hex() for p in reqs) + "\n")
        vec = f.name
    out = subprocess.run([binp, "--req-vectors", vec], capture_output=True, text=True, check=True).stdout.split("\n")
    os.unlink(vec)
    bad = 0
    for i, pl in enumerate(reqs):
        exp = python_side(pl)
        if out[i] != exp:
            bad += 1
            if bad <= 20:
                print(f"MISMATCH {i}: python={exp!r} rust={out[i]!r}\n  {pl[:300]!r}")
    hits = sum(1 for pl in reqs if python_side(pl).split()[0] != "0")
    print(f"req_fuzz: {n} requests, {hits} with an H1 signature, {bad} mismatches")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
