#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 117 section 5: put a web server's access log through the frozen HTTP rules v5 and v6 and write which source each alerts on.
Neither rule file is changed or copied: each source's requests are handed to `analyse_frames` as made-up parsed frames, one
source at a time (every rule counts per source, so the split changes nothing). What a log cannot give stays empty: request
bodies and all headers except User-Agent and Referer. So H6 (password guessing) fires only on passwords in the address, and H1's
header signatures only in User-Agent and Referer. The server writes some bytes escaped (\\" or \\x22); the rules see that form.

Usage: weblog_alerts.py run ACCESS_LOG [ACCESS_LOG ...] OUT.json      logs in "combined" or "common" format, plain or .gz
       weblog_alerts.py --selftest
Prints lines, sources, days and checksums, and NOT how many sources have an alert: the person who starts this may be the reader.
OUT.json holds addresses: it stays on the machine with the log and nobody reads it before the labels are fixed."""
import collections, datetime, gzip, hashlib, json, os, re, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import http_rules_v5 as V5, http_rules_v6 as V6  # noqa: E401,E402

# the same line shape and the same reading of the time as tools/intel-data/blindread.py, so that both count the same lines and sources
LINE = re.compile(rb'(\S+) \S+ \S+ \[([^\]]+)\] "((?:[^"\\]|\\.)*)" (\d{3}) \S+(?: "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)")?')
MAX_BAD = 0.01                                         # more lines than this share that do not parse: stop, write nothing
SRC, DST = bytes([198, 51, 100, 1]), bytes([203, 0, 113, 1])     # one made-up public pair; the rules never see a real address


def when(b):
    """b'02/Jan/2027:10:00:00 +0200' -> seconds UTC, or None."""
    try: return datetime.datetime.strptime(b.decode(), "%d/%b/%Y:%H:%M:%S %z").timestamp()
    except (ValueError, UnicodeDecodeError): return None


def read(paths):
    """-> ({address: [(ts, request line bytes, status, agent bytes, referer bytes)]}, lines, lines that did not parse, sha256 over all files)"""
    by = collections.defaultdict(list); n = bad = 0; h = hashlib.sha256()
    for p in paths:
        with open(p, "rb") as f:
            for blk in iter(lambda: f.read(1 << 20), b""): h.update(blk)
        with (gzip.open if p.endswith(".gz") else open)(p, "rb") as f:
            for raw in f.read().split(b"\n"):
                if not raw.strip(): continue
                n += 1; m = LINE.match(raw); t = when(m.group(2)) if m else None
                if t is None: bad += 1; continue
                by[m.group(1).decode("latin-1")].append((t, m.group(3), int(m.group(4)), m.group(6) or b"", m.group(5) or b""))
    return by, n, bad, h.hexdigest()


def frames(rows):
    """One source's log lines as the parsed frames the rules take: a request and the server's answer, in the order of time."""
    for i, (t, req, code, agent, ref) in enumerate(sorted(rows, key=lambda r: r[0])):
        head = req + b"\r\nUser-Agent: " + agent + (b"\r\nReferer: " + ref if ref and ref != b"-" else b"") + b"\r\n\r\n"
        yield t, (0, 0, 4, SRC, DST, 6, 1024 + i, 80, 0, head, 0), 1
        yield t, (0, 0, 4, DST, SRC, 6, 80, 1024 + i, 0, b"HTTP/1.1 %d" % code, 0), 1


def alerts(by):
    """-> {'v5': {address: [rules]}, 'v6': {address: [rules]}}: only sources with an alert are listed."""
    out = {"v5": {}, "v6": {}}; keep = (V5.u.parse, V6.u.parse)
    V5.u.parse = V6.u.parse = lambda fr, lt: fr        # the frames are parsed already (as in test_http_rules_v6.py)
    try:
        for a, rows in by.items():
            for name, V in (("v5", V5), ("v6", V6)):
                r = sorted(k for k, v in V.analyse_frames(frames(rows))["incidents_by_rule"].items() if v)
                if r: out[name][a] = r
    finally:
        V5.u.parse, V6.u.parse = keep
    return out


def sha(p): return hashlib.sha256(open(p, "rb").read()).hexdigest()


def run(paths, out):
    by, n, bad, lh = read(paths)
    if n == 0 or bad / n > MAX_BAD: sys.exit("STOP: %d of %d lines do not parse as a combined or common log line; nothing written" % (bad, n))
    a = alerts(by); days = sorted({time.strftime("%Y-%m-%d", time.gmtime(r[0])) for rows in by.values() for r in rows})
    doc = dict(log_sha256=lh, v5_sha256=sha(os.path.join(HERE, "http_rules_v5.py")), v6_sha256=sha(os.path.join(HERE, "http_rules_v6.py")),
               runner_sha256=sha(os.path.abspath(__file__)), lines=n, unparsed=bad, sources=len(by), **a)
    if os.path.exists(out): sys.exit("STOP: %s exists already; this is done once" % out)
    with open(os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f: json.dump(doc, f, indent=1, sort_keys=True)
    print("lines %d, not parsed %d, sources %d, days with requests %d (%s to %s) | log %s | v5 %s | v6 %s | runner %s"
          % (n, bad, len(by), len(days), days[0], days[-1], lh[:16], doc["v5_sha256"][:12], doc["v6_sha256"][:12], doc["runner_sha256"][:12]))


def selftest():
    import tempfile
    L = lambda a, sec, path, code, agent="Mozilla/5.0", q='"-" ': '%s - - [02/Jan/2027:10:%02d:%02d +0200] "GET %s HTTP/1.1" %d 512 %s"%s"\n' % (a, sec // 60, sec % 60, path, code, q, agent)
    assert when(b"02/Jan/2027:10:00:00 +0200") == 1798876800 and when(b"x") is None and when(b"\xff") is None
    with tempfile.TemporaryDirectory() as d:
        t = []
        t += [L("192.0.2.10", i, "/p%d" % i, 200) for i in range(100)]                                   # a visitor: nothing
        t += [L("192.0.2.11", i, "/p%d" % i, 200) for i in range(100)] + [L("192.0.2.11", 100 + i, "/m%d" % i, 404) for i in range(20)]   # v6 H5 only
        t += [L("192.0.2.12", i, p, 404) for i, p in enumerate(("/a/.env", "/b/.git/config", "/c/dump.sql"))]                            # v6 H4 only
        t += [L("2001:db8::7", i, p, 404) for i, p in enumerate(("/wp-json/x", "/blog/wp-json/x", "/wp/wp-json/x"))]                     # v6 H7, IPv6
        t += [L("192.0.2.13", 0, "/alfacgiapi/perl.alfa", 404)]                                                                          # v6 H1
        t += [L("192.0.2.14", i, "/s%d" % i, 404, agent="sqlmap/1.7") for i in range(3)]                                                 # tool agent: both
        t += ['192.0.2.15 - - [02/Jan/2027:10:00:00 +0200] "GET /x HTTP/1.1" 200 5\n']                                                   # common format
        t += ['192.0.2.16 - - [02/Jan/2027:10:00:00 +0200] "GET /a\\"b HTTP/1.1" 200 5 "-" "a \\"quoted\\" agent"\n']                    # escaped quotes
        p = os.path.join(d, "access.log"); open(p, "w").write("".join(t))
        g = os.path.join(d, "access.log.1.gz"); gzip.open(g, "wt").write("".join(L("192.0.2.12", 200 + i, "/z%d" % i, 200) for i in range(3)))
        t2 = ['192.0.2.17 - some user [02/Jan/2027:10:00:00 +0200] "GET /y HTTP/1.1" 200 5 "-" "x"\n', '192.0.2.18 - - [02/Jan/2027:10:00:00 +0200] "\\x16\\x03\\x01" 400 0 "-" "-"\n']
        open(p, "a").write("".join(t2))                                                                   # a user name with a blank; a request that is no HTTP
        by, n, bad, _ = read([p, g]); assert bad == 1 and len(by) == 9 and n == len(t) + 5, (n, bad, len(by))
        a = alerts(by)
        assert a["v6"] == {"192.0.2.11": ["H5"], "192.0.2.12": ["H4"], "2001:db8::7": ["H7"], "192.0.2.13": ["H1"], "192.0.2.14": ["H3"]}, a["v6"]
        assert a["v5"] == {"192.0.2.14": ["H3"]}, a["v5"]
        import io, contextlib; buf = io.StringIO()
        o = os.path.join(d, "out.json")
        with contextlib.redirect_stdout(buf): run([p, g], o)
        assert "alert" not in buf.getvalue() and "sources 9" in buf.getvalue(), buf.getvalue()
        j = json.load(open(o))
        try: run([p, g], o); raise AssertionError("a second run must not overwrite the alert file")
        except SystemExit as e: assert "exists already" in str(e)
        # what a log CAN still show: a password in the address (H6) and a signature in the User-Agent (H1)
        pw = {"x": [(1798876800 + i, b"GET /login?username=admin&password=p%d HTTP/1.1" % i, 401, b"Mozilla/5.0", b"") for i in range(60)],
              "y": [(1798876800, b"GET / HTTP/1.1", 200, b"${jndi:ldap://x/a}", b"")]}
        aa = alerts(pw); assert "H6" in aa["v6"]["x"] and "H6" in aa["v5"]["x"] and aa["v6"]["y"] == ["H1"] and aa["v5"]["y"] == ["H1"], aa
        assert set(j) == {"log_sha256", "v5_sha256", "v6_sha256", "runner_sha256", "lines", "unparsed", "sources", "v5", "v6"} and j["sources"] == 9 and j["unparsed"] == 1
        assert j["v6_sha256"] == sha(os.path.join(HERE, "http_rules_v6.py")) and oct(os.stat(o).st_mode & 0o777) == "0o600"
        b = os.path.join(d, "bad.log"); open(b, "w").write("not a log line\n" * 5 + t[0])
        try: run([b], o + "2"); raise AssertionError("a log that does not parse must stop")
        except SystemExit as e: assert "STOP" in str(e) and not os.path.exists(o + "2")
    print("PASS")


if __name__ == "__main__":
    A = sys.argv[1:]
    if A[:1] == ["--selftest"]: selftest()
    elif A[:1] == ["run"] and len(A) >= 3: run(A[1:-1], A[-1])
    else: sys.exit(__doc__)
