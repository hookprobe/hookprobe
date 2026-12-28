#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Asks a local filter for every name on stdin (type A). ask_all.py PORT < names     name TAB blocked|passed|none

The fake upstream answers every name, so NXDOMAIN or 0.0.0.0 can only come from the filter."""
import socket, struct, sys, time
names = [l.strip() for l in sys.stdin if l.strip()]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 21); s.connect(("127.0.0.1", int(sys.argv[1]))); s.settimeout(1.5)
def pack(i, n):
    l = n.split("."); 
    if any(not 0 < len(x.encode()) < 64 for x in l): return None
    return struct.pack(">HHHHHH", i, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(x.encode())]) + x.encode() for x in l) + b"\0\0\1\0\1"
res = {}
for _ in range(3):
    todo = [n for n in names if n not in res]
    for a in range(0, len(todo), 60):
        part = todo[a:a + 60]; open_ = {}
        for i, n in enumerate(part):
            q = pack(i, n)
            if q: open_[i] = n; s.send(q)
        end = time.time() + 1.5
        while open_ and time.time() < end:
            try: r = s.recv(4096)
            except socket.timeout: break
            i, f, _, an = struct.unpack(">HHHH", r[:8])
            if i in open_: res[open_.pop(i)] = "blocked" if f & 15 == 3 or r.endswith(b"\0\4\0\0\0\0") else "passed" if f & 15 == 0 else "code%d" % (f & 15)
for n in names: print("%s\t%s" % (n, res.get(n, "none")))
