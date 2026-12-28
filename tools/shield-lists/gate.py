#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""A local web gate that refuses the names a Shield list blocks, to see what breaks on real sites.

  gate.py PORT LOG [BLOCK.TXT ALLOW.TXT]      loopback only; GATE_DNS=1.1.1.1 asks that service instead of the network's own DNS; log: time TAB client port TAB host TAB passed|blocked|alias|noanswer (the network's own DNS gave no address)
The decision is Shield's order (longest match, a tie goes to the allow line), every alias of a name is checked too (without GATE_DNS only the last).
"""
import asyncio, os, re, socket, struct, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build_list as B


def lists(block, allow):
    b, a, _ = B.read(block); a2, _, _ = B.read(allow)
    return b, a | a2


def verdict(n, L):
    if any(n == f or n.endswith("." + f) for f in B.FLOOR): return "floor"
    for p in B.ups(n):
        if p in L[1]: return "allow"
        if p in L[0]: return "blocked"
    return "passed"


def answer(m):
    """(address, aliases) of a DNS reply"""
    def name(i):
        out, end, hops = [], None, 0
        while (n := m[i]) and hops < 60:
            hops += 1
            if n >= 192: end = end or i + 2; i = (n & 63) << 8 | m[i + 1]; continue
            out.append(m[i + 1:i + 1 + n].decode("ascii", "replace")); i += n + 1
        return ".".join(out).lower(), end or i + 1
    q, a = struct.unpack("!HH", m[4:8]); i, ip, al = 12, None, []
    for _ in range(q): i = name(i)[1] + 4
    for _ in range(a):
        i = name(i)[1]; t, _, _, n = struct.unpack("!HHIH", m[i:i + 10]); i += 10
        if t == 5: al.append(name(i)[0])
        if t == 1 and n == 4 and not ip: ip = socket.inet_ntoa(m[i:i + 4])
        i += n
    return ip, al


async def look(host):
    loop = asyncio.get_running_loop()
    if not (srv := os.environ.get("GATE_DNS")):
        try: ai = await loop.getaddrinfo(host, 80, type=socket.SOCK_STREAM, family=socket.AF_INET, flags=socket.AI_CANONNAME)
        except OSError: return None, []
        return ai[0][4][0], [c] if (c := ai[0][3].lower().rstrip(".")) and c != host else []
    ident = os.urandom(2); q = ident + b"\1\0\0\1\0\0\0\0\0\0" + b"".join(bytes([len(p)]) + p.encode() for p in host.split(".")) + b"\0\0\1\0\1"
    for _ in range(3):
        k = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); k.setblocking(False)
        try:
            k.connect((srv, 53)); await loop.sock_sendall(k, q); m = await asyncio.wait_for(loop.sock_recv(k, 4096), 3)
            if m[:2] == ident: return answer(m)
        except (OSError, asyncio.TimeoutError, IndexError, struct.error): pass
        finally: k.close()
    return None, []


async def pipe(r, w):
    try:
        while d := await r.read(65536): w.write(d); await w.drain()
    except (OSError, asyncio.IncompleteReadError): pass
    finally: w.close()


async def one(r, w, L, log):
    try:
        head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 20)
        m = re.match(rb"CONNECT ([^ :]+):(\d+) ", head) or re.match(rb"[A-Z]+ http://([^/: ]+)(?::(\d+))?", head)
        if not m: return w.close()
        host, port, plain = m[1].decode().lower().rstrip("."), int(m[2] or 80), not head.startswith(b"CONNECT")
        v = verdict(host, L) if L else "passed"
        if v != "blocked":
            ip, al = await look(host)
            if not ip: v = "noanswer"
            if L and v == "passed" and any(verdict(c, L) == "blocked" for c in al): v = "alias"
        log.write("%.2f\t%s\t%s\t%s\n" % (time.time(), w.get_extra_info("peername")[1], host, v)); log.flush()
        if v in ("blocked", "alias", "noanswer"): w.write(b"HTTP/1.1 502 Blocked\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"); await w.drain(); return w.close()
        r2, w2 = await asyncio.wait_for(asyncio.open_connection(ip, port), 10)
        if plain: w2.write(re.sub(rb"^([A-Z]+) http://[^/ ]+", rb"\1 ", head).replace(b"  ", b" ", 1).replace(b"Proxy-Connection", b"Connection"))
        else: w.write(b"HTTP/1.1 200 OK\r\n\r\n")
        await asyncio.gather(pipe(r, w2), pipe(r2, w))
    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, UnicodeError): w.close()


async def main(port, path, *files):
    L = lists(*files) if files else None
    log = open(path, "w")
    s = await asyncio.start_server(lambda r, w: one(r, w, L, log), "127.0.0.1", port)
    async with s: await s.serve_forever()


if __name__ == "__main__":
    if len(sys.argv) not in (3, 5): sys.exit(__doc__)
    try: asyncio.run(main(int(sys.argv[1]), *sys.argv[2:]))
    except KeyboardInterrupt: pass
