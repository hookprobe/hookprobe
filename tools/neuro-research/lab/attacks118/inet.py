# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Stand-in internet: web pages, an upload sink, a harmless ELF header, and a name server that knows nothing."""
import http.server, socket, threading
ELF = b"\x7fELF\x01\x01\x01" + bytes(9) + b"\x02\0\x28\0" + bytes(60000)      # a header and zeros: not a program
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def do_GET(self):
        b = ELF if "bot." in self.path else b"<html>made-up page</html>" * 40
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_PUT(self):
        if self.headers.get("Transfer-Encoding"):
            while (n := int(self.rfile.readline().split(b";")[0], 16)):
                while n: n -= len(self.rfile.read(min(n, 65536)))
                self.rfile.readline()
            self.rfile.readline()
        self.send_response(200); self.send_header("Content-Length", "0"); self.end_headers()
def dns():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("", 53))
    while 1:
        d, a = s.recvfrom(2048); s.sendto(d[:2] + b"\x81\x83" + d[4:6] + bytes(6) + d[12:], a)
threading.Thread(target=dns, daemon=True).start()
http.server.ThreadingHTTPServer(("", 80), H).serve_forever()
