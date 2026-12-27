#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 126: a harmless relay of our own, for the lab only. It accepts lab addresses (10.126.0.0/16) and nothing else.

Usage: relay_lab.py shops                                        our own web pages: GET /<bytes>
       relay_lab.py box OPERATOR                                 the relay: calls the operator, fetches what it orders, sends it back
       relay_lab.py operator NET MEAN_KB PER_HOUR MINUTES SEED   gives the orders; prints what came back
Orders and pages travel over the box's one connection to the operator, as frames: number (4 bytes), length (4), content."""
import http.server, ipaddress, math, os, random, socket, struct, sys, threading, time
LAB = ipaddress.ip_network("10.126.0.0/16")


def lab(a):
    if ipaddress.ip_address(a) not in LAB: raise SystemExit("not a lab address: stop")
    return a


def get(s, n):
    b = b""
    while len(b) < n:
        c = s.recv(min(65536, n - len(b)))
        if not c: raise EOFError
        b += c
    return b


class Shop(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        n = min(int(self.path[1:]), 500000); self.send_response(200); self.send_header("Content-Length", str(n)); self.end_headers(); self.wfile.write(os.urandom(n))
    def log_message(self, *a): pass


def box(op):
    s = socket.create_connection((lab(op), 9000)); lock = threading.Lock()
    def work(i, order):
        a, n = order.split(); lab(a)
        with socket.create_connection((a, 80), 20) as w:
            w.sendall(b"GET /%s HTTP/1.0\r\nHost: shop\r\nUser-Agent: lab\r\n\r\n" % n.encode()); page = b""
            while c := w.recv(65536): page += c
        with lock: s.sendall(struct.pack(">II", i, len(page)) + page)
    while True:
        try: i, n = struct.unpack(">II", get(s, 8))
        except EOFError: return
        threading.Thread(target=work, args=(i, get(s, n).decode()), daemon=True).start()


def operator(net, kb, rate, minutes, seed):
    r = random.Random(seed); l = socket.create_server(("", 9000)); s, _ = l.accept(); got = []; sent = 0; end = time.time() + minutes * 60
    def back():
        try:
            while True: i, n = struct.unpack(">II", get(s, 8)); get(s, n); got.append(n)
        except (EOFError, OSError): pass
    threading.Thread(target=back, daemon=True).start()
    while time.time() < end:                                         # sizes: log-normal around the mean, 5 to 500 KB
        n = int(1000 * min(500, max(5, r.lognormvariate(math.log(kb) - 0.5, 1)))); o = b"%s.%d %d" % (net.encode(), r.randint(101, 150), n)
        s.sendall(struct.pack(">II", sent, len(o)) + o); sent += 1; time.sleep(r.expovariate(rate / 3600))
    time.sleep(5); print("orders %d, pages back %d, MB back %.1f" % (sent, len(got), sum(got) / 1e6), flush=True)


if __name__ == "__main__":
    A = sys.argv[1:]
    if A[0] == "shops": http.server.ThreadingHTTPServer(("", 80), Shop).serve_forever()
    elif A[0] == "box": box(A[1])
    elif A[0] == "operator": lab(A[1] + ".1"); operator(A[1], float(A[2]), float(A[3]), float(A[4]), int(A[5]))
    else: raise SystemExit(__doc__)
