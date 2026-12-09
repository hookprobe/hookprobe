#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Whole-file equality: http_rules_v5.py against httplens-parity on a synthetic pcap corpus (no real traffic).

Each case is written as a pcap (classic µs, classic ns, big-endian) or pcapng (µs or ns resolution, two sections),
with VLAN / QinQ tags, IPv6, Ethernet padding, keep-alive and pipelined requests, and the window rules exactly at
and just under their thresholds (H2 50 requests / 40 paths / half 4xx in a minute, H4 3 sensitive paths, H5 20
paths / half errors or unanswered, H6 10 credential values), across minute and 10-minute boundaries, with and
without --before-day, and from both the maps and --bounded (hal::httplens::agg, the device's fixed-memory windows).
Both sides' JSON lines are compared as objects. Exits 1 on any difference.
Usage: pcap_corpus.py <httplens-parity binary> [seed]
"""
import json, os, random, struct, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
V5 = os.path.abspath(os.path.join(HERE, "..", "..", "..", "neuro-research", "lab", "http_rules_v5.py"))

A, B, C, S = [192, 168, 1, 10], [93, 184, 216, 34], [10, 0, 0, 7], [45, 33, 32, 156]
A6 = bytes.fromhex("fd000000000000000000000000000010")
B6 = bytes.fromhex("20010db8000000000000000000000001")


def tcp(sp, dp, pl, doff=5):
    return struct.pack(">HHIIBBHHH", sp, dp, 1, 1, doff << 4, 0x18, 1024, 0, 0) + b"\0" * (4 * (doff - 5)) + pl


def ip4(s, d, l4, ihl=5):
    return struct.pack(">BBHHHBBH4s4s", 0x40 | ihl, 0, 4 * ihl + len(l4), 0, 0, 64, 6, 0, bytes(s), bytes(d)) + \
        b"\0" * (4 * (ihl - 5)) + l4


def ip6(s, d, l4):
    return struct.pack(">IHBB", 0x60000000, len(l4), 6, 64) + s + d + l4


def eth(p, v6=False, tags=0, pad=True):
    e = b"\x02" * 6 + b"\x04" * 6
    for t in range(tags):
        e += (b"\x88\xa8" if t == 0 and tags > 1 else b"\x81\x00") + struct.pack(">H", 100 + t)
    f = e + (b"\x86\xdd" if v6 else b"\x08\x00") + p
    if pad and len(f) < 60:
        f += b"\0" * (60 - len(f))
    return f


class Flow:
    def __init__(self, c, s, cp, sp=80, v6=False, tags=0):
        self.c, self.s, self.cp, self.sp, self.v6, self.tags = c, s, cp, sp, v6, tags

    def pkt(self, up, pl):
        a, b = (self.c, self.s) if up else (self.s, self.c)
        p, q = (self.cp, self.sp) if up else (self.sp, self.cp)
        l4 = tcp(p, q, pl)
        return eth(ip6(a, b, l4) if self.v6 else ip4(a, b, l4), self.v6, self.tags)


def req(path, hdr=b"", body=b"", m=b"GET "):
    return m + path + b" HTTP/1.1\r\nHost: h\r\n" + hdr + b"\r\n" + body


def rsp(code):
    return b"HTTP/1.1 " + code + b" X\r\n\r\n"


def exchange(out, t, fl, path, code=b"200", **kw):
    out.append((t, fl.pkt(True, req(path, **kw))))
    if code is not None:
        out.append((t + 0.001, fl.pkt(False, rsp(code))))


def scenarios(r):
    T0 = 1_700_000_000.0  # a minute boundary + 20 s
    cases = {}
    # H2 at the threshold (50 req, 40 paths, 25/50 4xx) and just under (49 req)
    for name, nreq, npath, n4 in [("h2_at", 50, 40, 25), ("h2_under_req", 49, 40, 25), ("h2_under_4xx", 50, 40, 24),
                                  ("h2_under_paths", 50, 39, 25)]:
        o = []
        fl = Flow(S, B, 40000)
        for i in range(nreq):
            exchange(o, T0 + i * 0.5, fl, b"/p%d" % (i % npath), b"404" if i < n4 else b"200")
        cases[name] = o
    # H2 split across a minute boundary: 30 + 30 requests in two minutes -> no alert
    o = []
    fl = Flow(S, B, 40001)
    for i in range(60):
        exchange(o, T0 + 25 + i * 0.5, fl, b"/q%d" % i, b"404")
    cases["h2_split_minute"] = o
    # H4: 3 distinct sensitive paths (case folded) / 2
    for name, ps in [("h4_at", [b"/.git/config", b"/.ENV", b"/wp-login.php"]),
                     ("h4_under_case", [b"/.env", b"/.ENV", b"/.git/HEAD"])]:
        o = []
        fl = Flow(S, B, 40002)
        for i, p in enumerate(ps):
            exchange(o, T0 + i * 30, fl, p, b"404")
        cases[name] = o
    # H5: 20 paths, half unanswered, over 10 minutes; and 19 paths
    for name, npath in [("h5_at", 20), ("h5_under", 19)]:
        o = []
        fl = Flow(S, B, 40003)
        for i in range(npath):
            exchange(o, T0 + i * 15, fl, b"/s%d" % i, b"500" if i % 3 == 0 else (None if i % 2 else b"200"))
        cases[name] = o
    # H6: 10 distinct passwords on one path (form, query, JSON, basic) / 9
    for name, nv in [("h6_at", 10), ("h6_under", 9)]:
        o = []
        fl = Flow(C, B, 40004)
        for i in range(nv):
            kind = i % 4
            if kind == 0:
                exchange(o, T0 + i * 20, fl, b"/login?user=a&password=v%d" % i, b"401")
            elif kind == 1:
                exchange(o, T0 + i * 20, fl, b"/login", b"401", m=b"POST ",
                         hdr=b"Content-Type: application/x-www-form-urlencoded\r\n", body=b"user=a&pass=v%d" % i)
            elif kind == 2:
                exchange(o, T0 + i * 20, fl, b"/login", b"401", m=b"POST ",
                         hdr=b"Content-Type: application/json\r\n", body=b'{"pw": "v%d"}' % i)
            else:
                exchange(o, T0 + i * 20, fl, b"/login", b"401", hdr=b"Authorization: Basic dj%d \r\n" % i)
        cases[name] = o
    # H1 / H3 mixes, IPv6, VLAN and QinQ, keep-alive (two requests, one response), padding, a non-HTTP payload on 80
    o = []
    fl6 = Flow(A6, B6, 50000, v6=True)
    flv = Flow(A, B, 50001, tags=1)
    flq = Flow(A, B, 50002, tags=2)
    exchange(o, T0, fl6, b"/?q=%3Cscript%3E")
    exchange(o, T0 + 1, flv, b"/x", hdr=b"User-Agent: sqlmap/1.7\r\n")
    exchange(o, T0 + 2, flq, b"/x", hdr=b"X-A: ${jndi:ldap://e}\r\n")
    o.append((T0 + 3, flv.pkt(True, req(b"/ka1"))))
    o.append((T0 + 3.1, flv.pkt(True, req(b"/ka2?a=1;id"))))
    o.append((T0 + 3.2, flv.pkt(False, rsp(b"404"))))
    o.append((T0 + 4, Flow(A, B, 50003).pkt(True, b"\x16\x03\x01\x00\x05hello")))
    o.append((T0 + 5, Flow(A, B, 50004).pkt(True, b"GET")))  # too short to be a request: padding follows
    o.append((T0 + 6, Flow(A, B, 50005).pkt(True, b"HTTP/1.1 200 OK")))  # a response with no request
    cases["mix"] = o
    # random traffic: many sources and servers over 3 hours, a sprinkle of attacks
    o = []
    paths = [b"/", b"/a", b"/b?c=d", b"/api/v1/x", b"/.git/config", b"/backup.zip", b"/x.bak", b"/login",
             b"/?q=<svg onload=1>", b"/?n=javascript:x", b"/cgi-bin/a;b", b"/?f=../../etc/passwd", b"/q?id=1 union select"]
    srcs = [A, C, S, [172, 16, 3, 4], [8, 8, 4, 4]]
    for i in range(4000):
        t = T0 + r.random() * 3 * 3600
        fl = Flow(r.choice(srcs), r.choice([B, [52, 1, 2, 3]]), 30000 + r.randrange(200), r.choice([80, 8080, 49152]))
        hdr = r.choice([b"", b"User-Agent: Mozilla\r\n", b"User-Agent: nuclei\r\n", b"Cookie: a=b; id=1\r\n"])
        exchange(o, t, fl, r.choice(paths) if r.random() < 0.7 else b"/r%d" % r.randrange(100),
                 r.choice([b"200", b"404", b"403", b"500", None]), hdr=hdr)
    o.sort(key=lambda x: x[0])
    cases["random"] = o
    return cases


def write_pcap(path, frames, ns=False, be=False):
    e = ">" if be else "<"
    with open(path, "wb") as f:
        f.write(struct.pack(e + "IHHiIII", 0xA1B23C4D if ns else 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for t, fr in frames:
            sec = int(t)
            frac = int(round((t - sec) * (1e9 if ns else 1e6)))
            f.write(struct.pack(e + "IIII", sec, frac, len(fr), len(fr)) + fr)


def write_pcapng(path, frames, ns=False):
    def blk(t, body):
        body += b"\0" * (-len(body) % 4)
        n = 12 + len(body)
        return struct.pack("<II", t, n) + body + struct.pack("<I", n)
    half = len(frames) // 2
    with open(path, "wb") as f:
        for part in (frames[:half], frames[half:]):  # two sections: the interface list restarts
            f.write(struct.pack("<IIIHHq", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1) + struct.pack("<I", 28))
            opts = (struct.pack("<HHB3x", 9, 1, 9) if ns else b"") + struct.pack("<HH", 0, 0)
            f.write(blk(1, struct.pack("<HHI", 1, 0, 65535) + opts))
            for t, fr in part:
                ts = int(round(t * (1e9 if ns else 1e6)))
                f.write(blk(6, struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF, len(fr), len(fr)) + fr))


def run(cmd):
    return json.loads(subprocess.run(cmd, capture_output=True, text=True, check=True).stdout.strip().split("\n")[-1])


def main():
    binp = sys.argv[1]
    r = random.Random(int(sys.argv[2]) if len(sys.argv) > 2 else 64)
    bad = 0
    total = 0
    with tempfile.TemporaryDirectory() as d:
        for name, frames in scenarios(r).items():
            for fmt in ("pcap", "pcap-ns", "pcap-be", "pcapng", "pcapng-ns"):
                p = os.path.join(d, f"{name}.{fmt}")
                if fmt.startswith("pcapng"):
                    write_pcapng(p, frames, ns=fmt.endswith("ns"))
                else:
                    write_pcap(p, frames, ns=fmt.endswith("ns"), be=fmt.endswith("be"))
                for bd in (None, 19676):  # T0 is on UTC day 19675; day 19676 starts 1.78 h later, so "random" is cut part-way
                    extra = [] if bd is None else ["--before-day", str(bd)]
                    lab = f"{name}:{fmt}"
                    py = run(["python3", "-I", V5, lab] + extra + [p])
                    for mode in ([], ["--bounded"]):  # the maps, and the device's fixed-memory aggregator
                        rs = run([binp] + mode + [lab] + extra + [p])
                        total += 1
                        if py != rs:
                            bad += 1
                            print(f"MISMATCH {lab} before_day={bd} {' '.join(mode)}\n  python: {json.dumps(py, sort_keys=True)}\n  rust:   {json.dumps(rs, sort_keys=True)}")
                    if fmt == "pcap" and bd is None:
                        print(f"  {name}: incidents {py['incidents']} {py['alert_windows']} {py.get('sig_hits')}")
    print(f"pcap_corpus: {total} runs, {bad} mismatches")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
