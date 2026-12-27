# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Boundary tests of http_rules_v6.py on made-up requests, with v5 beside it. Usage: python3 -I test_http_rules_v6.py"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import http_rules_v5 as V5, http_rules_v6 as V6  # noqa: E401,E402
V6.u.parse = lambda fr, lt: fr                    # the frames below are already parsed
A, B = bytes([10, 0, 0, 2]), bytes([10, 0, 0, 1])


def run(reqs, V=V6, step=1.0):
    def frames():
        for i, (path, code) in enumerate(reqs):
            t = 6000 + i * step
            yield t, (0, 0, 4, A, B, 6, 1000 + i, 80, 0, b"GET " + path.encode() + b" HTTP/1.1\r\nUser-Agent: x\r\n\r\n", 0), 1
            yield t, (0, 0, 4, B, A, 6, 80, 1000 + i, 0, b"HTTP/1.1 %d" % code, 0), 1
    r = V.analyse_frames(frames())
    return {k for k, v in r["incidents_by_rule"].items() if v}


good = [(f"/p{i}", 200) for i in range(100)]
CASES = [
    ("ordinary pages", good, set()),
    ("H4: two secret files in folders", [("/a/.env", 404), ("/b/.git/config", 404)], set()),
    ("H4: three", [("/a/.env", 404), ("/b/.git/config", 404), ("/c/dump.sql", 404)], {"H4"}),
    ("H4: the same file three times is one", [("/a/.env", 404)] * 3, set()),
    ("H4: generic words only count at the root", [("/x/console", 200), ("/x/backup", 200), ("/x/debug", 200)], set()),
    ("H4: names that only look alike", [("/environment", 200), ("/a.env.html", 200), ("/old/x.html", 200), ("/sql", 200)], set()),
    ("H5: 19 missing pages among good ones", good + [(f"/m{i}", 404) for i in range(19)], set()),
    ("H5: 20", good + [(f"/m{i}", 404) for i in range(20)], {"H5"}),
    ("H5: one missing page asked for often", good + [("/favicon.ico", 404)] * 60, set()),
    ("H5: 20 refused pages (403) are not missing ones", good + [(f"/m{i}", 403) for i in range(20)], set()),
    ("H7: a real WordPress in one folder", [(f"/blog/wp-json/wp/v2/posts/{i}", 200) for i in range(30)], set()),
    ("H7: two folders", [("/wp-json/x", 404), ("/blog/wp-json/x", 404)], set()),
    ("H7: three folders", [("/wp-json/x", 404), ("/blog/wp-json/x", 404), ("/wp/wp-json/x", 404)], {"H7"}),
    ("H7: three spellings, one folder", [("/?rest_route=/a", 404), ("/?rest_route=%2Fa", 404), ("/?rest_route=/%61", 404)], set()),
    ("H1: a planted back door", [("/alfacgiapi/perl.alfa", 404)], {"H1"}),
    ("H1: a word that contains one", [("/alfa-romeo", 200), ("/wsop", 200)], set()),
]
bad = 0
for name, reqs, want in CASES:
    got = run(reqs, step=1.0); ok = got == want; bad += not ok
    print("ok  " if ok else "FAIL", name, "" if ok else (got, want))
for name, got, want in (("20 missing pages over more than 10 minutes", run(good + [(f"/m{i}", 404) for i in range(20)], step=61.0), set()),
                        ("v5 is unchanged: three secret files in folders", run(CASES[2][1], V5), set())):
    bad += got != want; print("ok  " if got == want else "FAIL", name)
print("PASS" if not bad else f"{bad} FAILED"); sys.exit(bad > 0)
