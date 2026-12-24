#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""How often is the name an `answered` edge joins to an address the name the device meant?
(ADR 0089 D2, KN-5: a measured confidence for the `answered` edge kind.)

Pre-registration: docs/research/knir-answered-confidence-preregistration-2026-12-22.md. Read it first.

The join under test is the one of ADR 0089 A2.2 as the kernel's feed does it: when a device opens a
connection to an address, and the answer memory (4,096 entries in sets of 4, keyed (device, address), 24 h)
holds a name for that pair, the edge name -> address is written. The name is the registered domain of the
DNS question whose answer carried the address.

The truth is what the device itself said on that connection: the server name in its TLS ClientHello, or the
Host header of its HTTP request, in the first data packet of the flow. Both are reduced to the registered
domain, as the join is.

  python3 -I answered_truth.py --selftest
  python3 -I answered_truth.py <captures dir> --macs <device list> --out result.json
  python3 -I answered_truth.py <captures dir> --auto-devices --out result.json

`--auto-devices` is for a capture set with no device list in the repository: a device is every MAC address
that sends from a private IPv4 address (10/8, 172.16/12, 192.168/16) to an address that is not local, and a
DNS answer belongs to the MAC it is sent to at a local address (IPv4 or IPv6). Judged frame by frame: what
a gateway forwards inwards has a public source, so the gateway is not a device. Connections are IPv4 only:
a device's connections from a global IPv6 address are not seen.
"""
import argparse
import json
import os
import sys
from concurrent.futures import ProcessPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import graph_budget as g1  # noqa: E402
import graph_budget3 as g3  # noqa: E402
import unsw_to_d1 as u  # noqa: E402

FLOW_WAIT = 30          # seconds a SYN waits for the flow's first data packet
MEM = (4096, 4)         # the answer memory, as it exists (peerkey::NameTable)
MIN_JOINS = 200         # fewer judged joins than this: no number is proposed
METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ")


def tls_sni(p):
    """The server name of a TLS ClientHello that starts this payload, or None. -> (is_client_hello, name)."""
    if len(p) < 43 or p[0] != 0x16 or p[1] != 3 or p[5] != 1:
        return False, None
    i = 5 + 4 + 2 + 32                              # record header, handshake header, version, random
    if i >= len(p):
        return True, None
    i += 1 + p[i]                                   # session id
    if i + 2 > len(p):
        return True, None
    i += 2 + int.from_bytes(p[i:i + 2], "big")      # cipher suites
    if i + 1 > len(p):
        return True, None
    i += 1 + p[i]                                   # compression methods
    if i + 2 > len(p):
        return True, None
    end = min(len(p), i + 2 + int.from_bytes(p[i:i + 2], "big"))
    i += 2
    while i + 4 <= end:
        typ, ln = int.from_bytes(p[i:i + 2], "big"), int.from_bytes(p[i + 2:i + 4], "big")
        i += 4
        if typ == 0:
            if i + 5 <= end and p[i + 2] == 0:
                n = int.from_bytes(p[i + 3:i + 5], "big")
                if i + 5 + n <= end:
                    return True, _name(bytes(p[i + 5:i + 5 + n]))
            return True, None
        i += ln
    return True, None


def http_host(p):
    """The Host of an HTTP request that starts this payload. -> (is_http_request, name)."""
    if not bytes(p[:8]).startswith(METHODS):
        return False, None
    head = bytes(p[:2048])
    j = head.lower().find(b"\r\nhost:")
    if j < 0:
        return True, None
    k = head.find(b"\r\n", j + 2)
    return True, _name(head[j + 7:k if k > 0 else len(head)].strip())


def _name(raw):
    """A host name as text, or None: no port, not an address literal, ASCII with a dot."""
    try:
        s = raw.decode("ascii").strip().lower().rstrip(".")
    except UnicodeDecodeError:
        return None
    if s.startswith("["):
        return None
    s = s.split(":")[0]
    if not s or "." not in s or all(c.isdigit() or c == "." for c in s):
        return None
    if not all(c.isalnum() or c in "-._" for c in s):
        return None
    return s


def _private4(ip):
    return len(ip) == 4 and (ip[0] == 10 or (ip[0] == 172 and 16 <= ip[1] <= 31) or (ip[0] == 192 and ip[1] == 168))


class Pass1:
    """One capture -> answers and truth-bearing connections. Parallel per capture; no table state here."""

    def __init__(self, macs):
        """`macs` None: devices are found in the traffic (`--auto-devices`), and a device's id is its MAC."""
        self.auto = macs is None
        self.dev_of_mac = {} if self.auto else {m: i for i, (m, _) in enumerate(macs)}
        self.pend = {}
        self.out = []                               # ("A", ts, dev, addr, name) / ("C", syn_ts, dev, addr, port, src, name)
        self.c = dict.fromkeys(("packets", "later_fragments", "syn", "first_data", "client_hello", "client_hello_no_sni",
                                "http_request", "http_no_host", "other_first_data", "answers"), 0)

    def packet(self, ts, frame, linktype):
        c = self.c
        c["packets"] += 1
        if g3.later_fragment(frame):
            c["later_fragments"] += 1
            return
        p = u.parse(frame, linktype)
        if p is None:
            return
        smac, dmac, _ver, src, dst, proto, sp, dp, flags, payload, _len = p
        if self.auto:                                   # judged frame by frame: a gateway's forwarded frames have a public source
            dev = int.from_bytes(bytes(smac), "big") if _private4(src) and not u.is_local(bytes(dst)) else None
        else:
            dev = self.dev_of_mac.get(bytes(smac))
        if dev is not None and proto == 6 and not u.is_bcast_mcast(bytes(dst)):
            key = (dev, bytes(src), sp, bytes(dst), dp)
            if flags & 0x02 and not flags & 0x10:
                c["syn"] += 1
                self.pend[key] = ts
                if len(self.pend) > 50000:
                    self.pend = {k: v for k, v in self.pend.items() if ts - v < FLOW_WAIT}
            elif len(payload) and key in self.pend:
                t0 = self.pend.pop(key)
                if ts - t0 < FLOW_WAIT:
                    c["first_data"] += 1
                    is_ch, name = tls_sni(payload)
                    if is_ch:
                        c["client_hello"] += 1
                        c["client_hello_no_sni"] += name is None
                        srcname = "sni"
                    else:
                        is_http, name = http_host(payload)
                        if is_http:
                            c["http_request"] += 1
                            c["http_no_host"] += name is None
                            srcname = "http"
                        else:
                            c["other_first_data"] += 1
                    if name is not None:
                        self.out.append(("C", int(t0), dev, bytes(dst).hex(), dp, srcname, u.registered_domain(name)))
        to = (int.from_bytes(bytes(dmac), "big") if u.is_local(bytes(dst)) else None) if self.auto else self.dev_of_mac.get(bytes(dmac))
        if to is not None and proto == 17 and sp == 53:
            q = u.dns_question(payload)
            if q and q[2]:
                name = u.registered_domain(q[3])
                for addr in u.dns_answers(payload):
                    c["answers"] += 1
                    self.out.append(("A", int(ts), to, bytes(addr).hex(), name))


def pass1(args):
    path, macs_path = args
    x = Pass1(g1.read_macs(macs_path) if macs_path else None)
    with open(path, "rb") as f:
        for ts, fr, lt in u.packets(f):
            x.packet(ts, fr, lt)
    return os.path.basename(path), x.out, x.c


def judge(events, ndev):
    """Answers and connections in time order through the answer memory. -> the result."""
    mem = g3.NameMem(*MEM)
    ref = {}                                        # an answer memory with no size limit, for comparison
    conns = {"match": 0, "mismatch": 0, "no_name": 0}
    by_src = {"sni": dict(conns), "http": dict(conns)}
    ref_conns = dict(conns)
    joins = {}                                      # (dev, addr, joined name) -> [matches, mismatches]
    mism = {}                                       # (joined, truth) -> connections
    for e in sorted(events, key=lambda e: (e[1], e[0])):    # at one second, the answer before the connection
        if e[0] == "A":
            _, ts, dev, addr, name = e
            a = g1.s64(g1.fnv(bytes.fromhex(addr)))
            mem.put(dev, a, name, ts)
            ref[(dev, a)] = (name, ts)
            continue
        _, ts, dev, addr, _port, src, truth = e
        a = g1.s64(g1.fnv(bytes.fromhex(addr)))
        j = mem.get(dev, a, ts)
        r = ref.get((dev, a))
        rj = r[0] if r is not None and ts - r[1] < g3.ANSWER_TTL else None
        ref_conns["no_name" if rj is None else "match" if rj == truth else "mismatch"] += 1
        k = "no_name" if j is None else "match" if j == truth else "mismatch"
        conns[k] += 1
        by_src[src][k] += 1
        if j is not None:
            m = joins.setdefault((dev, addr, j), [0, 0])
            m[k == "mismatch"] += 1
            if k == "mismatch":
                mism[(j, truth)] = mism.get((j, truth), 0) + 1
    correct = sum(1 for m in joins.values() if m[0] > m[1])
    per_dev = {}
    for (dev, _addr, _j), m in joins.items():
        d = per_dev.setdefault(dev, [0, 0])
        d[0] += m[0] > m[1]
        d[1] += 1
    judged = conns["match"] + conns["mismatch"]
    edge_precision = correct / len(joins) if joins else None
    proposed = None
    if len(joins) >= MIN_JOINS:
        proposed = int(edge_precision * 1000) // 50 * 50
    return {
        "connections_with_truth": sum(conns.values()),
        "connections": conns,
        "connections_by_source": by_src,
        "connections_unlimited_memory": ref_conns,
        "connection_precision": conns["match"] / judged if judged else None,
        "joins_judged": len(joins),
        "joins_correct": correct,
        "edge_precision": edge_precision,
        "proposed_permille": proposed,
        "answer_memory_lost_early": mem.lost,
        "devices_with_joins": len(per_dev),
        "per_device": {str(d): {"correct": v[0], "joins": v[1]} for d, v in sorted(per_dev.items())},
        "worst_device_20plus": min((v[0] / v[1] for v in per_dev.values() if v[1] >= 20), default=None),
        "top_mismatches": [{"joined": j, "truth": t, "connections": n}
                           for (j, t), n in sorted(mism.items(), key=lambda x: -x[1])[:25]],
        "ndev": ndev,
    }


def selftest():
    ok = True

    def check(name, cond):
        nonlocal ok
        print("  %-78s %s" % (name, "ok" if cond else "FAIL"))
        ok = ok and cond

    def hello(name, sni=True):
        ext = b""
        if sni:
            n = name.encode()
            ext = b"\x00\x00" + (len(n) + 5).to_bytes(2, "big") + (len(n) + 3).to_bytes(2, "big") + b"\x00" + len(n).to_bytes(2, "big") + n
        ext = b"\x00\x0b\x00\x02\x01\x00" + ext                 # another extension first
        body = b"\x03\x03" + bytes(32) + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + len(ext).to_bytes(2, "big") + ext
        hs = b"\x01" + len(body).to_bytes(3, "big") + body
        return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs

    check("sni: a ClientHello's server name, after another extension", tls_sni(hello("api.vendor.com")) == (True, "api.vendor.com"))
    check("sni: a ClientHello with no server name", tls_sni(hello("", sni=False)) == (True, None))
    check("sni: a cut ClientHello and other bytes do not fail", tls_sni(hello("api.vendor.com")[:60]) == (True, None)
          and tls_sni(b"GET / HTTP/1.1\r\n" + bytes(40)) == (False, None) and tls_sni(b"") == (False, None))
    check("http: the Host header, without its port", http_host(b"GET /x HTTP/1.1\r\nUser-Agent: a\r\nHost: Cam.Vendor.com:8080\r\n\r\n") == (True, "cam.vendor.com"))
    check("http: an address as Host is no name; no Host; not a request",
          http_host(b"POST / HTTP/1.1\r\nHost: 203.0.113.7\r\n\r\n") == (True, None)
          and http_host(b"GET / HTTP/1.0\r\n\r\n") == (True, None) and http_host(b"\x16\x03\x01") == (False, None))

    dev, gw = bytes.fromhex("aabbcc000001"), bytes.fromhex("aabbcc0000fe")
    me, a1, a2, dnss = bytes([192, 168, 1, 11]), bytes([203, 0, 113, 7]), bytes([203, 0, 113, 8]), bytes([192, 168, 1, 1])

    def tcp(sp, dp, flags, payload=b""):
        return u._tcp(sp, dp, flags) + payload

    x = Pass1([(dev, "")])
    pk = [
        (10.0, u._eth(gw, dev, 0x0800, u._ipv4(dnss, me, 17, u._udp(53, 5353, u._dnsresp_a(7, "a.vendor.com", [a1, a2]))))),
        (11.0, u._eth(dev, gw, 0x0800, u._ipv4(me, a1, 6, tcp(40000, 443, 0x02)))),
        (11.1, u._eth(dev, gw, 0x0800, u._ipv4(me, a1, 6, tcp(40000, 443, 0x10)))),                      # bare ACK: not data
        (11.2, u._eth(dev, gw, 0x0800, u._ipv4(me, a1, 6, tcp(40000, 443, 0x18, hello("api.vendor.com"))))),
        (11.3, u._eth(dev, gw, 0x0800, u._ipv4(me, a1, 6, tcp(40000, 443, 0x18, hello("other.com"))))),  # not the first data
        (12.0, u._eth(dev, gw, 0x0800, u._ipv4(me, a2, 6, tcp(40001, 80, 0x02)))),
        (12.1, u._eth(dev, gw, 0x0800, u._ipv4(me, a2, 6, tcp(40001, 80, 0x18, b"GET / HTTP/1.1\r\nHost: cdn.elsewhere.net\r\n\r\n")))),
        (13.0, u._eth(dev, gw, 0x0800, u._ipv4(me, a2, 6, tcp(40002, 9999, 0x02)))),
        (13.1, u._eth(dev, gw, 0x0800, u._ipv4(me, a2, 6, tcp(40002, 9999, 0x18, b"\x00\x01binary")))),
        (14.0, u._eth(dev, gw, 0x0800, u._ipv4(me, a1, 6, tcp(40003, 443, 0x02)))),
        (60.0, u._eth(dev, gw, 0x0800, u._ipv4(me, a1, 6, tcp(40003, 443, 0x18, hello("late.com"))))),   # after the wait
    ]
    for ts, fr in pk:
        x.packet(ts, fr, 1)
    c = x.c
    check("pass 1: two answers; the first data packet of each flow only; a late one and binary are no truth",
          x.out == [("A", 10, 0, a1.hex(), "vendor.com"), ("A", 10, 0, a2.hex(), "vendor.com"),
                    ("C", 11, 0, a1.hex(), 443, "sni", "vendor.com"), ("C", 12, 0, a2.hex(), 80, "http", "elsewhere.net")]
          and (c["syn"], c["first_data"], c["client_hello"], c["http_request"], c["other_first_data"]) == (4, 3, 1, 1, 1))

    y = Pass1(None)
    pub = bytes([198, 51, 100, 9])
    for ts, fr in pk + [(70.0, u._eth(gw, dev, 0x0800, u._ipv4(pub, me, 6, tcp(443, 40000, 0x12)))),      # from outside: no device
                        (71.0, u._eth(gw, dev, 0x0800, u._ipv4(pub, a1, 6, tcp(41000, 443, 0x02))))]:      # forwarded, public source
        y.packet(ts, fr, 1)
    d0 = int.from_bytes(dev, "big")
    check("auto devices: the same events under the device's MAC as id; frames forwarded from outside add none",
          y.out == [(e[0], e[1], d0) + e[3:] for e in x.out])

    r = judge(x.out + [("C", 20, 0, bytes([198, 51, 100, 1]).hex(), 443, "sni", "nowhere.org")], 1)
    check("judge: one match, one mismatch, one with no name; two joins, one correct",
          r["connections"] == {"match": 1, "mismatch": 1, "no_name": 1} and r["joins_judged"] == 2 and r["joins_correct"] == 1
          and r["edge_precision"] == 0.5 and r["connection_precision"] == 0.5 and r["proposed_permille"] is None
          and r["top_mismatches"] == [{"joined": "vendor.com", "truth": "elsewhere.net", "connections": 1}])
    ev = [("A", 5, 0, a1.hex(), "vendor.com"), ("C", 5, 0, a1.hex(), 443, "sni", "vendor.com"),
          ("C", 5 + 86400, 0, a1.hex(), 443, "sni", "vendor.com"),
          ("A", 100, 0, a2.hex(), "one.com"), ("A", 200, 0, a2.hex(), "two.com"),
          ("C", 300, 0, a2.hex(), 443, "sni", "one.com"), ("C", 301, 0, a2.hex(), 443, "sni", "two.com"), ("C", 302, 0, a2.hex(), 443, "sni", "two.com")]
    r = judge(ev, 1)
    check("judge: an answer in the same second counts; after 24 h it does not; a later answer replaces the name",
          r["connections"] == {"match": 3, "mismatch": 1, "no_name": 1} and r["joins_judged"] == 2 and r["joins_correct"] == 2)
    many = [("A", 1, 0, bytes([10, 0, i // 256, i % 256]).hex(), "n%d.com" % i) for i in range(400)]
    many += [("C", 2, 0, bytes([10, 0, i // 256, i % 256]).hex(), 443, "sni", "n%d.com" % (i if i % 10 else 9999)) for i in range(400)]
    r = judge(many, 1)
    check("judge: 360 of 400 joins correct proposes 900",
          r["joins_judged"] == 400 and r["joins_correct"] == 360 and r["proposed_permille"] == 900 and r["worst_device_20plus"] == 0.9)
    print("selftest: %s" % ("PASS" if ok else "FAIL"))
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("src", nargs="?")
    ap.add_argument("--macs")
    ap.add_argument("--auto-devices", action="store_true")
    ap.add_argument("--out")
    ap.add_argument("--jobs", type=int, default=min(8, os.cpu_count() or 1))
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        sys.exit(0 if selftest() else 1)
    if bool(a.macs) == a.auto_devices:
        sys.exit("give --macs <device list> or --auto-devices, one of them")
    files = sorted(os.path.join(a.src, x) for x in os.listdir(a.src) if x.endswith((".pcap", ".pcapng", ".cap")))
    events, totals = [], {}
    with ProcessPoolExecutor(max_workers=a.jobs) as ex:
        for name, out, c in ex.map(pass1, [(p, a.macs) for p in files]):
            events += out
            for k, v in c.items():
                totals[k] = totals.get(k, 0) + v
            print("  %s: %d packets, %d SYN, %d answers, %d connections with a name said" % (
                name, c["packets"], c["syn"], c["answers"], sum(1 for e in out if e[0] == "C")), flush=True)
    res = judge(events, len(g1.read_macs(a.macs)) if a.macs else len({e[2] for e in events}))
    res["devices"] = "auto" if a.auto_devices else "list"
    res["files"] = [os.path.basename(p) for p in files]
    res["pass1"] = totals
    res["captures"] = len(files)
    for k in ("connections_with_truth", "connections", "connections_by_source", "connections_unlimited_memory", "connection_precision",
              "joins_judged", "joins_correct", "edge_precision", "worst_device_20plus", "devices_with_joins", "proposed_permille"):
        print("%-30s %s" % (k, res[k]))
    if a.out:
        with open(a.out, "w") as f:
            json.dump(res, f, indent=1, sort_keys=True)


if __name__ == "__main__":
    main()
