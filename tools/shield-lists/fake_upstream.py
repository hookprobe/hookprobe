#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""A made-up DNS service for comparing filters: loopback only, no lookup leaves the machine. fake_upstream.py [port] [target]

`target` is a listed name (default doubleclick.net). Special names below lab.example, everything else is 198.51.100.7:
  cname / chain       an alias (over one / six steps) to the target    https     an HTTPS record in alias form to the target
  svcb                an HTTPS record in service form with the target   dname     a DNAME to the target
  inside, zero        192.168.1.5, 0.0.0.0                              missing   NXDOMAIN with an SOA record (also anything below .missing)
"""
import socket, struct, sys


def nm(s): return b"".join(bytes([len(x)]) + x.encode() for x in s.strip(".").split(".")) + b"\0"
def rr(n, t, data, ttl=60): return nm(n) + struct.pack(">HHIH", t, 1, ttl, len(data)) + data
def ip(a): return bytes(int(x) for x in a.split("."))


def answer(q, target):
    p, lab = 12, []
    while q[p]: lab.append(q[p + 1:p + 1 + q[p]].decode("latin-1")); p += q[p] + 1
    n, t = ".".join(lab).lower(), struct.unpack(">H", q[p + 1:p + 3])[0]
    an, ns, code = [], [], 0
    a = lambda o, i="198.51.100.7": [rr(o, 1, ip(i))] if t == 1 else []
    k = n.split(".")[0] if n.endswith(".lab.example") else ""
    if n.endswith(".missing") or k == "missing": code, ns = 3, [rr("example" if k else "missing", 6, nm("ns.example") + nm("host.example") + struct.pack(">IIIII", 1, 1800, 900, 604800, 60))]
    elif k == "cname": an = [rr(n, 5, nm(target))] + a(target)
    elif k == "chain":
        s = [n] + ["step%d.other.example" % i for i in range(5)] + [target]
        an = [rr(x, 5, nm(y)) for x, y in zip(s, s[1:])] + a(target)
    elif k == "dname": an = [rr("lab.example", 39, nm(target)), rr(n, 5, nm("dname." + target))] + a("dname." + target)
    elif k in ("https", "svcb") and t == 65: an = [rr(n, 65, struct.pack(">H", k == "svcb") + nm(target))]
    elif k in ("inside", "zero"): an = a(n, "192.168.1.5" if k == "inside" else "0.0.0.0")
    else: an = a(n)
    if not an and not code: ns = [rr("example", 6, nm("ns.example") + nm("host.example") + struct.pack(">IIIII", 1, 1800, 900, 604800, 60))]
    return q[:2] + struct.pack(">HHHHH", 0x8180 | code, 1, len(an), len(ns), 0) + q[12:p + 5] + b"".join(an + ns)


if __name__ == "__main__":
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
    s.bind(("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 5400))
    while True:
        try:
            q, w = s.recvfrom(4096); s.sendto(answer(q, sys.argv[2] if len(sys.argv) > 2 else "doubleclick.net"), w)
        except (IndexError, struct.error, UnicodeError): pass
