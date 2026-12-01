#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 65: what would the doc 64 HTTP pack (http_rules_v3.py) need from heqk's rule plane?

HomePods (#1851): signed rule-pack content needs no kernel change *if* every rule fits the existing rule plane (the
verifier, the L7 window and the JIT). The plane today (os/kernel, read-only): per-packet RFC 9669 programs, forward
jumps only (no loops), no cross-packet state, helpers SYN-rate / IP-blocklist / payload_match, and payload_match is an
EXACT compare of a compiled-in pattern at a pointer the rule supplies (the table holds one pattern). This script sizes
the gap from the lab captures, per H1 signature hit:
  - where the match ends, in bytes from the start of the TCP payload (how big an inspection window must be)
  - whether it matches the raw bytes at all, or only after URL-decoding (needs a decode step)
  - whether it matches case-sensitively, or only case-folded (needs case folding)
  - whether it is inside the request line
and per request: header-block length, and whether the header block is cut by the segment end.
Usage: http_fit.py <label> <pcap> ...   -> one JSON line of aggregates (offsets bucketed; no payloads, no addresses)
"""
import collections, json, os, re, sys, urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE); sys.path.insert(0, os.path.dirname(HERE))
import http_rules as V1  # noqa: E402
import http_rules_v3 as V3  # noqa: E402
import unsw_to_d1 as u  # noqa: E402

CASE = {k: re.compile(rx.pattern, re.S) for k, rx in V3.SIG_RE.items()}   # same patterns, case-sensitive
BUCKETS = (64, 128, 256, 512, 1024, 1460)


def bucket(x):
    for b in BUCKETS:
        if x <= b:
            return "<=%d" % b
    return ">1460"


def analyse(paths):
    n = collections.Counter(); off = collections.Counter(); hl = collections.Counter(); per = collections.Counter()
    for p in paths:
        with open(p, "rb") as f:
            for ts, fr, lt in u.packets(f):
                q = u.parse(fr, lt)
                if q is None or q[5] != 6 or not q[9] or not q[9].startswith(V1.METHODS):
                    continue
                pl = q[9]; n["requests"] += 1
                end = pl.find(b"\r\n\r\n")
                if end < 0:
                    n["head_cut_by_segment"] += 1
                else:
                    hl[bucket(end + 4)] += 1
                head = pl[:end if end >= 0 else 4096][:4096]
                line_end = head.find(b"\r\n"); line_end = len(head) if line_end < 0 else line_end
                dec = urllib.parse.unquote_to_bytes(head)
                hit = False
                for k, rx in V3.SIG_RE.items():
                    m = rx.search(head)
                    if m:
                        hit = True; per[k] += 1; n["sig_hits"] += 1
                        off[bucket(m.end())] += 1
                        n["in_request_line"] += m.end() <= line_end
                        n["needs_casefold"] += CASE[k].search(head) is None
                    elif rx.search(dec):
                        hit = True; per[k] += 1; n["sig_hits"] += 1; n["needs_urldecode"] += 1
                n["requests_with_hit"] += hit
    return dict(n, match_end_offset=dict(off), head_len=dict(hl), hits_by_sig=dict(per))


if __name__ == "__main__":
    print(json.dumps(dict(label=sys.argv[1], files=len(sys.argv) - 2, **analyse(sys.argv[2:]))))
