#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# A cloud machine is set up over the serial console, in QEMU: its data disk (ADR 0097 A1) and its first certificate (D5):
#   start 0: an empty second disk. Port 80 says that there is no data disk. Another size than the disk's is refused; the right word
#            lays it out, and the machine starts again. sgdisk finds no fault with the table; the system disk is as it was
#            (start 0b: the same with a disk where the power went before the first table was written: the same table comes)
#   start 1: no certificate, no HTTPS. A name that no public machine can have gives no request. The request is signed by an
#            authority made for this test; a certificate for another key is refused; the right one is taken, its SHA-256 is
#            the one OpenSSL gives, and HTTPS answers with it at once, for a client that trusts only that authority
#   start 2: HTTPS answers from the start, with the same key
#   start 3: another certificate for the same key takes the place of the first one, without a restart
#   start 4: a NEW SYSTEM DISK, as an update is, with the same data disk: the same key, the same certificate, HTTPS from the start
# With SITE=1 (a build with `sitegate`) the machine has a public website too, and every connection comes in at the same doors:
#   the name in the first packet decides between the website and Mission Control; neither answers for the other one's name; a first
#   packet in two halves; many visitors who ask nothing, and many connections that say nothing, do not keep the owner out
#   a visitor sends a form: nobody can before the owner has made a key for it; then the owner reads it, and no other session; it is there after
#   a restart; with a new system disk that has another owner key the former one opens it once more, and from then on the new one does (A2)
#   the owner installs a program (feature `apps`, ADR 0095; its packages are made for this build): one that somebody else signed is refused, and what it
#   keeps is there after an update of it, after a restart and with a new system disk, closed on the disk; taken away, nothing of it is left
#   the owner sets the database of accounts (feature `accounts`, ADR 0092): a program with the right `Line` gets name, user and password and signs in at
#   the one address, here a server of this test; what is wrong is refused by name or said as the reason; the connection comes back by itself, also after a
#   restart and with a new system disk; the password cannot be read on the disk or in an answer; taken away, nothing connects any more
# With SRVGRAPH=1 too (feature `srvgraph`, ADR 0089 A8, a test build only): what the machine began by itself, as its owner reads it. Visitors and a scan
#   leave nothing there, a wrong owner key many times over reaches the owner's alert hook, and one connection that nothing allows is there at once
# Without SITE the features are those of the real image (and `vmgate`, because QEMU has no random numbers): all come in at the
# doors, the owner signs in, and a website that is not signed with the operator's key is refused.
# Usage: cert-gate.sh <out-dir>   env: HEQK_EFI (an efiboot.efi that carries a kernel with cloud,mcserve,wpa3,visitors,vmgate; without
# it one is built, which needs HEQK_UI_DIST or os/mission-control/dist), CERT_PORT (18443)
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:?usage: cert-gate.sh <out-dir>}; mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd)
if [ -z "${HEQK_EFI:-}" ]; then
  HEQK_FEATURES=cloud,mcserve,wpa3,$([ "${SITE:-0}" = 1 ] && echo sitegate,accounts || echo visitors,vmgate)$([ "${SRVGRAPH:-0}" = 1 ] && echo ,srvgraph || true) BOOT=0 "$HERE/boot-heqk.sh" "$OUT/build"
  HEQK_EFI=$OUT/build/efiboot/aarch64-unknown-uefi/release/efiboot.efi
fi
# an owner for this test
python3 -I - "$OUT" <<'PY'
import hashlib, os, secrets, sys
for where in ("", "/next"):   # and another one, for the new system disk at the end
    os.makedirs(sys.argv[1] + where, exist_ok=True)
    salt, key = os.urandom(16), "GATE" + secrets.token_hex(12)
    open(f"{sys.argv[1]}{where}/owner.key", "w").write(key)
    open(f"{sys.argv[1]}{where}/OWNER.TXT", "w").write(f"HQOWN1 {salt.hex()} {hashlib.sha256(salt + key.encode()).hexdigest()}".ljust(127) + "\n")
PY
MKDISK_BOOT_MB=64 "$HERE/mkdisk.sh" "$OUT/image" "$HEQK_EFI" "$OUT/OWNER.TXT" >/dev/null
MKDISK_BOOT_MB=64 "$HERE/mkdisk.sh" "$OUT/next/image" "$HEQK_EFI" "$OUT/next/OWNER.TXT" >/dev/null
cp "$OUT/image.img" "$OUT/cert.img"
rm -f "$OUT/data.img"; truncate -s 10243M "$OUT/data.img"   # the smallest that is laid out; empty space costs nothing
exec python3 -I - "$HERE/run-oci-a1.sh" "$OUT" "${CERT_PORT:-18443}" <<'PY'
import atexit, codecs, concurrent.futures, glob, hashlib, json, os, re, shutil, signal, socket, ssl, subprocess, sys, threading, time, urllib.parse
run, out, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
os.chdir(out)
WAIT = int(os.environ.get("WAIT", "600"))
MIB = 1 << 20


def openssl(*a, give=None):
    return subprocess.run(["openssl", *a], input=give, capture_output=True, check=True).stdout


class Machine:
    def __init__(self, n):
        self.text, self.at = "", 0
        self.p = subprocess.Popen([run, "cert.img", "-pidfile", f"{out}/cert.pid", "-drive", "if=none,id=data,format=raw,file=data.img",
                                   "-device", "scsi-hd,drive=data,bus=scsi0.0,lun=1"],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True,
                                  env={**os.environ, "OCI_NET": f"hostfwd=tcp:127.0.0.1:{port}-:443,hostfwd=tcp:127.0.0.1:{port + 1}-:80"})
        self.log = open(f"cert-{n}.log", "w")
        atexit.register(self.stop)  # also when a check fails
        threading.Thread(target=self.read, daemon=True).start()

    def read(self):
        whole = codecs.getincrementaldecoder("utf-8")("replace")  # a read may end inside a letter
        for b in iter(lambda: self.p.stdout.read1(4096), b""):
            t = whole.decode(b).replace("\r", "")
            self.log.write(t)
            self.log.flush()
            self.text += t

    def until(self, pattern, wait=WAIT):
        end = time.time() + wait
        while time.time() < end:
            m = re.search(pattern, self.text[self.at:], re.S)
            if m:
                self.at += m.end()
                return m
            if self.p.poll() is not None:
                break
            time.sleep(0.1)
        sys.exit(f"[cert-gate] FAIL: not seen: {pattern}\n" + self.text[-1500:])

    def send(self, text):
        self.p.stdin.write(text.encode())
        self.p.stdin.flush()

    def ends(self):
        """The machine starts again, which ends QEMU here (-no-reboot)."""
        self.p.wait(60)
        self.log.close()

    def stop(self):
        if self.p.poll() is None:
            os.killpg(self.p.pid, signal.SIGTERM)
            self.p.wait()
        self.log.close()


def served(name, authority):
    """The certificate that :443 answers with, for a client that trusts only `authority` and asks for `name`."""
    c = ssl.create_default_context(cafile=authority)
    for _ in range(60):
        try:
            with socket.create_connection(("127.0.0.1", port), 20) as s, c.wrap_socket(s, server_hostname=name) as t:
                t.sendall(f"GET /api/health HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode())
                assert t.recv(64).startswith(b"HTTP/1.1 200"), "no answer from Mission Control"
                return t.getpeercert(True)
        except ssl.SSLCertVerificationError:
            raise
        except OSError:
            time.sleep(1)
    sys.exit("[cert-gate] FAIL: :443 does not answer")


def plain(path="/"):
    """What port 80 says."""
    for _ in range(60):
        try:
            with socket.create_connection(("127.0.0.1", port + 1), 20) as s:
                s.sendall(f"GET {path} HTTP/1.1\r\nHost: machine\r\nConnection: close\r\n\r\n".encode())
                got = b"".join(iter(lambda: s.recv(4096), b""))
                if got:
                    return got.decode()
        except OSError:
            pass
        time.sleep(1)
    sys.exit("[cert-gate] FAIL: :80 does not answer")


def ends_of(name):
    """The first and the last MiB of a disk; the disk is almost all empty."""
    with open(name, "rb") as f:
        first = f.read(MIB)
        f.seek(-MIB, 2)
        return first, f.read()


def sign(request, name):
    open("request.pem", "w").write(request)
    text = openssl("x509", "-req", "-in", "request.pem", "-CA", "authority.crt", "-CAkey", "authority.key", "-days", "30", "-copy_extensions", "copyall").decode()
    open(name, "w").write(text)
    return text, ssl.PEM_cert_to_DER_cert(text)


def shown(der):
    return ":".join(f"{b:02X}" for b in hashlib.sha256(der).digest())


SITE = os.environ.get("SITE") == "1"


def reach(name, authority="authority.crt", halves=False, slow=False):
    """A connection to :443 that asks for `name`, or for none. `slow`: with as little room for an answer as it can have."""
    c = ssl.create_default_context(cafile=authority)
    if name is None:
        c.check_hostname = False
    for _ in range(30):
        try:
            s = socket.socket()
            s.settimeout(20)
            if slow:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, 536)
            s.connect(("127.0.0.1", port))
            if not halves:
                return c.wrap_socket(s, server_hostname=name)
            into, back = ssl.MemoryBIO(), ssl.MemoryBIO()
            t = c.wrap_bio(into, back, server_hostname=name)
            try:
                t.do_handshake()
            except ssl.SSLWantReadError:
                pass
            first = back.read()
            s.sendall(first[:60])
            time.sleep(1)
            s.sendall(first[60:])
            while True:
                try:
                    t.do_handshake()
                    s.close()
                    return None
                except ssl.SSLWantReadError:
                    got = s.recv(4096)
                    if not got:
                        raise OSError("closed")
                    into.write(got)
        except ssl.SSLCertVerificationError:
            raise
        except OSError:
            time.sleep(1)
    sys.exit(f"[cert-gate] FAIL: no connection for {name}")


def ask(t, path, host, more=""):
    """One request: the status, and the page."""
    t.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\n{more}\r\n".encode())
    got = b""
    while b"\r\n\r\n" not in got:
        d = t.recv(4096)
        assert d, f"no answer for {host}{path}: {got!r}"
        got += d
    head, body = got.split(b"\r\n\r\n", 1)
    n = re.search(rb"(?i)content-length: (\d+)", head)
    while n and len(body) < int(n.group(1)):
        d = t.recv(65536)
        assert d, f"{host}{path} was broken off after {len(body)} bytes"
        body += d
    return int(head.split()[1]), body


def leads(t, path, host):
    """Where an address leads to for good."""
    t.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
    got = b""
    while b"\r\n\r\n" not in got:
        d = t.recv(4096)
        assert d, f"no answer for {host}{path}: {got!r}"
        got += d
    found = re.match(rb"HTTP/1.1 301 .*?\r\nLocation: ([^\r]*)\r\n", got, re.S)
    return found and found[1].decode()


def website(when):
    """`site.example.org` is the first name of the website in the package, and every name that is not in it is Mission Control."""
    www, control = "site.example.org", "a.example.org"
    made = glob.glob("build/kernel/**/out/app/www/index.html", recursive=True)
    assert made, "the pages of the test website are not there"
    home, picture = (open(os.path.join(os.path.dirname(made[0]), f), "rb").read() for f in ("index.html", "picture.png"))
    with reach(www) as t:
        assert ask(t, "/", www) == (200, home), "another first page"
        assert ask(t, "/picture.png", www) == (200, picture), "another picture"
        assert ask(t, "/api/health", www)[0] == 404, "the website answers for Mission Control"
    with reach(www) as t:
        assert ask(t, "/", control)[0] == 421, "Mission Control over the website's connection"
    with reach("www.example") as t:
        for path in "/", "/picture.png?a=1":
            assert leads(t, path, "www.example") == f"https://{www}{path}", "its other name does not lead to the first one"
    with reach("docs.example") as t:   # the other website of the same package, over one connection
        assert ask(t, "/", "docs.example") == (200, b"<!doctype html><title>the guide</title>"), "another first page of the other website"
        assert leads(t, "/start?a=1", "docs.example") == "/start/?a=1", "the other website leads somewhere else"
        for path in "/picture.png", "/~other/start/":
            assert ask(t, path, "docs.example") == (404, b"<!doctype html>no such chapter"), f"{path} under the other website's name"
    with reach(www) as t:
        for path in "/start/", "/~other/", "/~other/start/":
            assert ask(t, path, www)[0] == 404, f"{path} of the other website under this one's name"
    with reach(control) as t:
        assert ask(t, "/api/health", control)[0] == 200, "no Mission Control"
    with reach(control) as t:
        assert ask(t, "/", www)[0] == 421, "the website over Mission Control's connection"
    with reach(None) as t:
        assert ask(t, "/api/health", control)[0] == 200, "no Mission Control without a name"
    reach(www, halves=True)
    step(f"PASS {when}: two websites of one package and Mission Control, each under its own name and not under another's")


class Owner:
    """Mission Control's own page, signed in."""

    def __init__(self, name, key="owner.key"):
        self.name, self.key, self.more, self.writes = name, open(key).read(), "", []
        self.t = reach(name)
        said = self.post("/api/login", f"token={self.key}", raw=True)
        session = re.search(r"hq_session=\w+", said)
        assert session, f"the owner does not get in: {said!r}"
        self.more = "Cookie: " + session.group(0) + "\r\n"
        self.more += f"Origin: https://{name}\r\nX-HQ-CSRF: {self.get('/api/session')['csrf']}\r\n"

    def get(self, path):
        for _ in range(2):   # an idle connection may have been closed
            try:
                status, body = ask(self.t, path, self.name, self.more)
                assert status == 200, (path, status, body)
                return json.loads(body)
            except (OSError, AssertionError):
                self.t = reach(self.name)
        sys.exit(f"[cert-gate] FAIL: no answer for {path}")

    def post(self, path, body, raw=False):
        body = body if isinstance(body, bytes) else body.encode()
        self.t.sendall(f"POST {path} HTTP/1.1\r\nHost: {self.name}\r\n{self.more}Content-Length: {len(body)}\r\n\r\n".encode() + body)
        got = b""
        while b"\r\n\r\n" not in got:
            d = self.t.recv(4096)
            assert d, f"no answer for {path}: {got!r}"
            got += d
        head, body = got.split(b"\r\n\r\n", 1)
        if raw:
            self.t.close()
            self.t = reach(self.name)
            return head.decode()
        n = int(re.search(rb"(?i)content-length: (\d+)", head).group(1))
        while len(body) < n:
            body += self.t.recv(4096)
        if b"connection: close" in head.lower():   # after so many requests
            self.t.close()
            self.t = reach(self.name)
        return json.loads(body)

    def bring(self, file, generation, change=lambda b: b):
        """A website, as Mission Control will send it; how it ended."""
        b = change(file)
        # two writes of the 20 that a session has in a minute
        self.writes = self.writes[-16:] + [time.time()] * 2
        if len(self.writes) == 18:
            time.sleep(max(0, self.writes[0] + 61 - time.time()))
            self.t.close()   # by now it may have been closed there, with nothing said for so long
            self.t = reach(self.name)
            self.writes[-2:] = [time.time()] * 2
        u = self.post("/api/site/begin", f"size={len(b)}&generation={generation}&owner_key={self.key}")
        if not u["ok"]:
            return u["refused"]
        # of every second one the pieces come backwards, as many at a time as the device takes before their turn
        ahead, most = 1 if generation % 2 else u["ahead"], u["chunk_max"]
        pieces = range(0, len(b), most)
        for at in (at for n in range(0, len(pieces), ahead) for at in reversed(pieces[n:n + ahead])):
            r = self.post(f"/api/site/chunk?id={u['id']}&off={at}", b[at:at + most])
            assert r["ok"], r
        assert self.post(f"/api/site/chunk?id={u['id']}&off=0", b[:most]) == {"ok": True, "received": len(b)}, "a piece whose answer was lost, sent again"
        r = self.post("/api/site/finish", f"id={u['id']}")
        assert r["ok"], r
        for _ in range(100):
            s = self.get("/api/site")
            if not s["coming"]:
                assert s["last"]["generation"] == generation, s
                return s["last"]["why"]
            time.sleep(0.3)
        sys.exit("[cert-gate] FAIL: the check of a website does not end")


def update():
    """The owner brings the next website; nothing else gets in, and visitors always have one."""
    www = "site.example.org"
    made = os.path.dirname(glob.glob("build/kernel/**/out/pages/two", recursive=True)[0])
    one, two, other = (open(os.path.join(made, f), "rb").read() for f in ("one", "two", "other"))
    o = Owner("a.example.org")
    assert o.get("/api/site")["shown"] == {"generation": 1, "names": [www, "www.example", "docs.example"]}, o.get("/api/site")
    with reach("a.example.org") as t:
        assert ask(t, "/api/site", "a.example.org")[0] == 401, "what is shown, for somebody who is not signed in"
    for what, file, generation, change, want in (
            ("another key", other, 3, lambda b: b, "not signed with the key"), ("another number", two, 7, lambda b: b, "generation is not the one"),
            ("a page with one other letter", two, 2, lambda b: b[:-1] + bytes([b[-1] ^ 1]), "a page is not the one"), ("the same again", one, 1, lambda b: b, "a later one is shown")):
        said = o.bring(file, generation, change)
        assert said and want in said, (what, said)
        assert o.get("/api/site")["shown"]["generation"] == 1, what
    u = o.post("/api/site/begin", f"size={len(two)}&generation=2&owner_key={o.key}")
    assert o.post("/api/site/begin", f"size={len(two)}&generation=2&owner_key={o.key}")["replaced"], "an upload was given up without a word"
    assert not o.post(f"/api/site/chunk?id={u['id']}&off=0", b"x")["ok"], "a piece for the upload that was given up"
    assert o.post("/api/site/begin", f"size={len(two)}&generation=2&owner_key=wrong")["refused"] == "re-authentication failed"
    # a visitor who stays on the line while it changes
    with reach(www) as t:
        assert ask(t, "/", www)[0] == 200
        said = o.bring(two, 2)
        assert said is None, said
        assert ask(t, "/", www)[0] == 200, "the visitor on the line lost the website"
    assert o.get("/api/site")["shown"]["generation"] == 2
    assert o.get("/api/site")["servers"] == {"running": PLACES // 8, "places": PLACES}, o.get("/api/site")
    step("PASS the owner brings the next website over HTTPS; one with another key, another number or one changed letter is refused, and the old one stays")


def own_certificate(m):
    """The website's own key: nobody sees it before its certificate is there, and Mission Control's is never shown for it."""
    www, control = "site.example.org", "a.example.org"
    # said when its server starts, and that is already so at the first certificate somebody pastes
    m.at = 0
    m.until(r"\[CERT\] the website has no certificate yet, so nobody sees it")
    c = ssl.create_default_context(cafile="authority.crt")
    try:
        with socket.create_connection(("127.0.0.1", port), 20) as s, c.wrap_socket(s, server_hostname=www):
            sys.exit("[cert-gate] FAIL: the website is there without a certificate of its own")
    except ssl.SSLCertVerificationError:
        raise
    except OSError:
        pass
    m.send("website certificate site.example.org www.example docs.example\n")
    request = m.until(r"the request for the website.*?" + REQUEST).group(1)
    text, own = sign(request, "site.crt")
    m.send(text)
    assert m.until(r"\[CERT\] taken and kept for the website.*?SHA-256 ([0-9A-F:]{95})").group(1) == shown(own), "another SHA-256"
    keys = [openssl("x509", "-in", f, "-noout", "-pubkey") for f in ("one.crt", "site.crt")]
    assert keys[0] != keys[1], "both sides have the same key"
    each(own, one)
    step("PASS the website has a key and a certificate of its own; before that nobody sees it")
    return own


def each(own, control):
    for name, want in (("site.example.org", own), ("a.example.org", control), (None, control)):
        with reach(name) as t:
            assert t.getpeercert(True) == want, f"another certificate for {name}"


def changes(m):
    """Ten websites one after the other. What a change leaves behind would add up."""
    made = os.path.dirname(glob.glob("build/kernel/**/out/pages/two", recursive=True)[0])
    o, line = Owner("a.example.org"), r"\[SITE\] memory: (\d+) pages in use, (\d+) address spaces, (\d+) numbers for them free, (\d+) pages lost"
    m.at, seen = len(m.text), []
    for n in range(4, 14):
        began = time.time()
        while (said := o.bring(open(os.path.join(made, f"g{n}"), "rb").read(), n)) and "try again in a minute" in said and time.time() - began < 75:
            time.sleep(5)   # a slow visitor of the last test still reads the website before this one
        assert said is None, (n, said)
        if time.time() - began > 10:
            print(f"[cert-gate] website {n} had to wait {time.time() - began:.0f} s: an older one was still read, or 20 writes a minute were reached", flush=True)
        seen.append(m.until(line).groups())
        with reach("site.example.org") as t:
            assert ask(t, "/", "site.example.org")[0] == 200, n
    assert len(set(seen)) == 1 and seen[0][3] == "0", f"memory after each of ten changes: {seen}"
    assert "could not be ended" not in m.text
    step(f"PASS ten websites one after the other: {seen[0][0]} pages and {seen[0][1]} address spaces after the first and after the last, none lost")


PLACES = 64   # visitors at a time: `GUESTS` in doors.rs


def crowd():
    """Visitors who ask nothing, and connections that say nothing."""
    www, control = "site.example.org", "a.example.org"
    began = time.time()
    with concurrent.futures.ThreadPoolExecutor(4) as pool:   # an address may wait at 8 doors
        visitors = list(pool.map(lambda _: reach(www), range(PLACES)))
    print(f"[cert-gate] {PLACES} visitors came in {time.time() - began:.0f} s", flush=True)
    with reach(control) as t:
        assert ask(t, "/api/health", control)[0] == 200, "the visitors keep the owner out"
    silent = [socket.create_connection(("127.0.0.1", port), 20) for _ in range(40)]
    began = time.time()
    with reach(control) as t:
        assert ask(t, "/api/health", control)[0] == 200, "silent connections keep the owner out"
    owner = time.time() - began
    with reach(www) as t:
        assert ask(t, "/", www)[0] == 200, "no visitor gets in any more"
    for s in visitors + silent:
        s.close()
    step(f"PASS {PLACES} visitors who ask nothing and 40 connections that say nothing: the owner was in after {owner:.1f} s, and the next visitor too")


def fault(m):
    """24 visitors, so three TLS servers for visitors are full. One of them has a fault."""
    www = "site.example.org"
    time.sleep(3)   # those of the last test have left
    visitors = []
    for _ in range(3):
        visitors += [reach(www) for _ in range(8)]
        for t in visitors:
            assert ask(t, "/", www)[0] == 200, "a visitor was sent away"

    def lives(t):
        try:
            return ask(t, "/", www)[0] == 200
        except (OSError, ValueError, IndexError, AssertionError):
            return False
    control = "a.example.org"
    with reach(control) as owner:
        assert ask(owner, "/api/health", control)[0] == 200
        m.at = len(m.text)
        visitors[20].sendall(f"GET /fault-in-this-server HTTP/1.1\r\nHost: {www}\r\n\r\n".encode())
        m.until(r"a TLS server for visitors begins anew after a fault")
        with reach(www) as t:
            assert ask(t, "/", www)[0] == 200, "no place for a new visitor after the fault"
        alive = [lives(t) for t in visitors]
        assert alive == [True] * 16 + [False] * 8, f"after the fault: {alive}"
        assert ask(owner, "/api/health", control)[0] == 200, "the owner's connection is gone too"
    again = [reach(www) for _ in range(8)]
    assert all(lives(t) for t in again), "the server with the fault takes nobody any more"
    assert "its isolation is not checked" not in m.text, "a server without a row in the isolation check"
    for t in visitors + again:
        t.close()
    step("PASS a fault in one TLS server for visitors: its 8 visitors are gone, the other 16 and the owner keep their connections, and it takes visitors again")


def slow():
    """Visitors who take 2 KiB a second of a page of 1 MiB: eight, as many as one TLS server has places, and then as many as there are places at all."""
    www = "site.example.org"
    made = os.path.dirname(glob.glob("build/kernel/**/out/pages/large", recursive=True)[0])
    page = open(os.path.join(made, "www", "large.png"), "rb").read()
    said = Owner("a.example.org").bring(open(os.path.join(made, "large"), "rb").read(), 3)
    assert said is None, said
    with reach(www) as t:
        assert ask(t, "/large.png", www) == (200, page), "a large page"
    readers, over = [], threading.Event()

    def take():
        while not over.wait(1):
            for t in list(readers):
                try:
                    t.recv(2048)
                except OSError:
                    pass
    threading.Thread(target=take, daemon=True).start()
    took = []
    for many in (8, PLACES):
        while len(readers) < many:
            t = reach(www, slow=True)
            t.settimeout(0.01)
            t.sendall(f"GET /large.png HTTP/1.1\r\nHost: {www}\r\n\r\n".encode())
            readers.append(t)
        began = time.time()
        with reach(www) as t:   # it gives up after three minutes; the slow ones would need eight
            assert ask(t, "/", www)[0] == 200
        took.append(time.time() - began)
    assert took[0] < 10, f"eight slow visitors keep the next one waiting for {took[0]:.0f} s"
    over.set()
    for t in readers:
        t.close()
    step(f"PASS visitors who take a large page slowly: the next one got a page after {took[0]:.1f} s behind 8 of them, after {took[1]:.1f} s behind {PLACES}")


def outgoing(m):
    """What this machine began by itself (ADR 0089 A8): every address it may ask, and nobody who came to it."""
    assert "[P-srvgraph] PASS" in m.text, "the self-test"
    o = Owner("a.example.org")
    at = "/api/graph/outgoing"
    assert o.get("/api/capabilities")["graph_outgoing"] is True
    with reach(o.name) as t:
        assert ask(t, at, o.name)[0] == 401, "for somebody who is not signed in"

    def look(said):
        assert said["complete"] is True, said
        return [r for r in said["records"] if r["expected"]], [r for r in said["records"] if not r["expected"]]
    # the visitors and the silent connections of the last test are behind us; and now somebody who tries every door
    for p in (port, port + 1):
        for _ in range(60):
            s = socket.socket()
            s.settimeout(5)
            try:
                s.connect(("127.0.0.1", p))
            except OSError:
                pass
            s.close()
    allowed, odd = look(o.get(at))
    assert not odd, f"odd, with only the time and the address: {odd}"
    kinds = {(r["purpose"], r["protocol"], r["port"]) for r in allowed}
    assert kinds == {("address", "udp", 67), ("time", "udp", 123)}, kinds
    assert all(r["address"] and r["session"] is None and r["source"] is None for r in allowed), allowed
    step(f"PASS {PLACES} visitors, 40 silent connections and 120 quick ones leave nothing in the list of what this machine began; there is its address and the time: {len(allowed)}")
    # the owner's alert hook: a server of this test, which says nothing but "taken"
    hook = socket.create_server(("127.0.0.1", 0))
    got = []

    def take():
        while True:
            c, _ = hook.accept()
            c.settimeout(20)
            try:
                got.append(c.recv(4096))
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                time.sleep(1)
            except OSError:
                pass
            c.close()
    threading.Thread(target=take, daemon=True).start()
    to = hook.getsockname()[1]
    said = o.post("/api/alert-hook", f"op=set&ip=10.0.2.2&port={to}&format=json&path=/heqk&secret=0123456789abcdef&min_severity=low&reason=test&permanent=true"
                  f"&seq={int(time.time())}&owner_key={o.key}")
    assert said.get("ok"), said
    # ten wrong owner keys in ten minutes are a detection, and that is an alert. One address has five tries a minute
    wrong, end = 0, time.time() + 300
    while wrong < 10 and time.time() < end:
        with reach(o.name) as t:
            body = b"token=wrong"
            t.sendall(f"POST /api/login HTTP/1.1\r\nHost: {o.name}\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)
            counted = b" 303 " in t.recv(4096).split(b"\r\n")[0]
        wrong += counted
        if not counted:
            time.sleep(5)
    assert wrong == 10, wrong
    end = time.time() + 120
    while not got and time.time() < end:
        time.sleep(1)
    assert got and got[0].startswith(b"POST /heqk"), f"no alert came: {got}"
    allowed, odd = look(o.get(at))
    alert = [r for r in allowed if r["purpose"] == "alert"]
    assert not odd and len(alert) == 1, (odd, alert)
    me = [s["session"] for s in o.get("/api/graph/access")["sessions"] if any(d["action"] == "setting" for d in s["did"])]
    assert (alert[0]["address"], alert[0]["port"], alert[0]["count"]) == ("10.0.2.2", to, len(got)) and [alert[0]["session"]] == me and alert[0]["source"] == "10.0.2.2", (alert, me, len(got))
    step("PASS an alert goes to the owner's hook: one allowed connection, with the session that set the hook and where that one was")
    # one connection that nothing allows; its SYN leaves twice
    o.get(at + "?begin-one")
    time.sleep(2)
    allowed, odd = look(o.get(at))
    assert [(r["address"], r["protocol"], r["port"], r["purpose"], r["count"], r["session"]) for r in odd] == [("10.0.2.2", "tcp", 9, None, 1, None)], odd
    step("PASS a connection that nothing allows is there at its first SYN, and the second one is no other")
    time.sleep(61)   # the wrong keys above closed the sign-in for this address for a minute


LETTER = {"name": "Zo\u00eb \u00c5ngstr\u00f6m", "email": "zoe@example.org", "subject": "Partner", "message": "Hello,\r\n<b>this</b> is \u0448 & more \U0001f642.", "more": ""}


def form(fields=LETTER, origin="https://site.example.org", pieces=1, pause=0.3, kind="application/x-www-form-urlencoded", length=None, sender=None):
    """A visitor sends the form: the status, and where the browser is led to."""
    www = "site.example.org"
    body = fields if isinstance(fields, bytes) else urllib.parse.urlencode(fields).encode()
    head = f"POST /contact/send HTTP/1.1\r\nHost: {www}\r\n" + (f"Origin: {origin}\r\n" if origin else "") + (f"CF-Connecting-IP: {sender}\r\n" if sender else "")
    whole = f"{head}Content-Type: {kind}\r\nContent-Length: {len(body) if length is None else length}\r\n\r\n".encode() + body
    with reach(www) as t:
        at = [len(whole) * n // pieces for n in range(pieces + 1)]
        for a, b in zip(at, at[1:]):
            t.sendall(whole[a:b])
            time.sleep(pause if pieces > 1 else 0)
        got = b""
        try:
            while d := t.recv(4096):
                got += d
        except OSError:
            pass
    assert got.startswith(b"HTTP/1.1 "), f"no answer to a form: {got!r}"
    where = re.search(rb"Location: (\S+)", got)
    return int(got.split()[1]), where and where.group(1).decode()


def sent(**k):
    """The same, and again as long as nobody is free to read it."""
    for _ in range(30):
        said = form(**k)
        if said != (303, "/contact/later/#busy"):
            return said
        time.sleep(1)
    sys.exit("[cert-gate] FAIL: nobody is ever free to read a form")


def letters(o, want=None):
    """The list, once the device has gone through it; `want`: so many have to be there."""
    for _ in range(200):
        s = o.get("/api/messages")
        if not s["loading"]:
            assert want is None or s["taken"] == want == len(s["list"]), (want, s)
            return s
        time.sleep(0.3)
    sys.exit("[cert-gate] FAIL: the messages are never ready")


def opens(o, **more):
    """The owner key is stretched for the messages: 6 minutes each in an emulator on a small computer, and two for a former key."""
    o.t.settimeout(1800)
    r = o.post("/api/messages/open", "&".join(f"{k}={v}" for k, v in {"owner_key": o.key, **more}.items()))
    o.t.settimeout(20)
    return r.get("refused")


def letter(o, i):
    """One message, for this session: the status, and what is in it."""
    o.t.close()
    o.t = reach(o.name)
    status, body = ask(o.t, f"/api/messages/one?id={i}", o.name, o.more)
    return status, json.loads(body)


READ = {"ok": True, "name": LETTER["name"], "email": LETTER["email"], "topic": LETTER["subject"], "text": LETTER["message"].replace("\r\n", "\n")}


def messages(m):
    """A form comes in, is closed and written, and the owner reads it. What the readers leave behind would add up."""
    control, line = "a.example.org", r"\[SITE\] memory: (\d+) pages in use, (\d+) address spaces, (\d+) numbers for them free, (\d+) pages lost"
    made = os.path.dirname(glob.glob("build/kernel/**/out/pages/two", recursive=True)[0])
    o = Owner(control)

    def bring(n):
        m.at = len(m.text)
        for _ in range(15):
            said = o.bring(open(os.path.join(made, f"form{n}"), "rb").read(), n)
            if not (said and "try again in a minute" in said):
                break
            time.sleep(5)
        assert said is None, said
        return m.until(line).groups()
    assert form()[0] in (404, 405), "a website without the pages for it takes a form"
    before = bring(14)
    s = letters(o, 0)
    assert s["key"] == "none" and not s["open"] and s["room"] == 4852, s
    assert form() == (303, "/contact/later/#off"), "a form is taken before there is a key for it"
    with reach(control) as t:
        assert ask(t, "/api/messages", control)[0] == 401, "the list, for somebody who is not signed in"
    assert o.post("/api/messages/open", "owner_key=wrong")["refused"] == "re-authentication failed"
    # somebody else with a wrong key, while this one is being stretched, takes nothing from it
    other, went = Owner(control), []
    first = threading.Thread(target=lambda: went.append(opens(o)))
    first.start()
    time.sleep(1)
    assert other.post("/api/messages/open", "owner_key=wrong")["refused"] == "re-authentication failed"
    assert first.is_alive() and not went, "the key was stretched before the other one asked: this proves nothing"
    first.join()
    assert went == [None] and letters(o, 0)["open"], f"the first key: {went}"
    assert sent() == (303, "/contact/sent/"), "a form"
    assert sent(pieces=7, origin=None) == (303, "/contact/sent/"), "a form in seven pieces"
    first = letters(o, 2)["list"][0]
    assert letter(o, first["id"]) == (200, READ), letter(o, first["id"])
    other = Owner(control)
    assert not letters(other)["open"] and letter(other, first["id"])[0] == 403, "another session reads it"
    # what is not stored
    wrong = [(dict(LETTER, name=""), "#name"), (dict(LETTER, email="nobody"), "#email"), (dict(LETTER, subject=""), "#topic"), (dict(LETTER, message="short"), "#message"),
             (dict(LETTER, message="x" * 2001), "#message"), (dict(LETTER, colour="red"), "#form"), (b"%zz=1", "#form")]
    for fields, part in wrong:
        assert sent(fields=fields) == (303, "/contact/again/" + part), (fields, part)
    assert sent(fields=dict(LETTER, more="x")) == (303, "/contact/sent/"), "a robot is told something else"
    for status, k in ((403, {"origin": "https://elsewhere.example"}), (403, {"origin": "null"}), (415, {"kind": "text/plain"}), (413, {"fields": b"x", "length": 25601}), (413, {"fields": b"x", "length": 99999999})):
        assert form(**k)[0] == status, (status, k)
    letters(o, 2)
    # a visitor who sends the head and no more keeps nobody out, and four of them do not either
    www = "site.example.org"
    silent = [reach(www) for _ in range(4)]
    for t in silent[:3]:
        t.sendall(f"POST /contact/send HTTP/1.1\r\nHost: {www}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 2000\r\n\r\nname=".encode())
    assert form(pieces=10, pause=0.5) == (303, "/contact/sent/"), "a form that takes 5 s, while three others hold their places"
    for t in silent:   # the first three have been closed by now, or are soon
        t.close()
    silent = [reach(www) for _ in range(4)]
    for t in silent:
        t.sendall(f"POST /contact/send HTTP/1.1\r\nHost: {www}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 2000\r\n\r\nname=".encode())
    assert sent() == (303, "/contact/sent/"), "four forms that never come keep another one out"
    for t in silent:
        t.close()
    ids = [x["id"] for x in letters(o, 4)["list"]]
    assert len(set(ids)) == 4 and ids == sorted(ids, reverse=True), ids
    assert o.post("/api/messages/answered", f"id={ids[1]}") == {"ok": True, "done": 1} and letters(o, 4)["list"][1]["answered"] is not None
    assert o.post("/api/messages/delete", f"id={ids[1]}") == {"ok": True, "done": 1} and letter(o, ids[1])[0] == 404
    assert o.post("/api/messages/delete", f"id={ids[1]}")["ok"] is False, "deleted twice"
    # one sender has five an hour, also from another address of the same household, and then the others can still write
    told = [sent(sender=f"2001:db8:0:7::{n}") for n in range(6)]
    assert told == 5 * [(303, "/contact/sent/")] + [(303, "/contact/later/#limit")], told
    assert sent(sender="203.0.113.7") == (303, "/contact/sent/"), "one sender closes the form for another one"
    # as many as one hour may bring, and no more
    began, said = time.time(), None
    while said != (303, "/contact/later/#limit"):
        said = sent()
        assert said in ((303, "/contact/sent/"), (303, "/contact/later/#limit")) and time.time() - began < 900, said
    s = letters(o, 29)   # 30 came in, and one of them is deleted
    assert o.post("/api/messages/close", "")["ok"] and letter(o, ids[0])[0] == 403, "closed by hand, and still read"
    assert "said something that no form can say" not in m.text and "could not be ended" not in m.text
    after = bring(15)
    assert before == after and after[3] == "0", f"memory before and after the forms: {before}, {after}"
    step(f"PASS forms: nobody can write before the owner has made a key; then the owner reads what came, and no other session; 5 an hour from one sender and 30 from all, and the readers leave no page of memory behind ({after[0]} before and after)")
    return ids[0]


def messages_stay(i, key="owner.key", former=None):
    """They are there after a restart, and after a new system disk with another owner key."""
    o = Owner("a.example.org", key)
    s = letters(o, 29)
    assert s["key"] == "ready" and not s["open"] and i in [x["id"] for x in s["list"]], s
    assert letter(o, i)[0] == 403
    if former:
        assert "closed with another owner key" in opens(o), "the new owner key opens what it has never closed"
        assert opens(o, former_key="wrong") == "this is not the former owner key"
        assert opens(o, former_key=open(former).read()) is None, "the former owner key"
        assert letter(o, i) == (200, READ)
        o = Owner(o.name, key)   # and from now on the new one does it alone
    assert opens(o) is None
    assert letter(o, i) == (200, READ)
    if former:
        # given up: a new key, and nothing of what was there
        assert opens(o, anew="1") is None and letters(o, 0)["open"]
        assert sent() == (303, "/contact/sent/") and letter(o, letters(o, 1)["list"][0]["id"]) == (200, READ), "after the new key"
        assert letter(o, i)[0] == 404
    step(f"PASS the messages are there after {'a new system disk: the former owner key opens them once, then the new one; and a new key gives them up' if former else 'a restart'}")


PROGRAM = "app-keep"   # `gen_app_packages` in build.rs: a page, 16 blocks of its own, and a call every 10 s


def package(name):
    return open(glob.glob(f"build/kernel/**/out/app/{name}.hqw", recursive=True)[0], "rb").read()


def put_in(o, file):
    """The owner brings a program, as Mission Control does it: what the device says at the end."""
    u = o.post("/api/apps/begin", f"size={len(file)}&sha256={hashlib.sha256(file).hexdigest()}&owner_key={o.key}")
    assert u["ok"], u
    for at in range(0, len(file), u["chunk_max"]):
        r = o.post(f"/api/apps/chunk?id={u['id']}&off={at}", file[at:at + u["chunk_max"]])
        assert r["ok"], r
    return o.post("/api/apps/finish", f"id={u['id']}")


def says(o, path):
    """A page of the program, asked for as its frame in Mission Control does: with the ticket and without the session. An update ends the ticket."""
    for _ in range(2):
        if not (at := getattr(o, "frame", None)):   # one of the 20 writes of a minute
            opened = o.post("/api/apps/open", f"name={PROGRAM}")
            assert opened["ok"], opened
            at = o.frame = opened["path"]
        with reach(o.name) as t:
            status, body = ask(t, at + path, o.name, "Sec-Fetch-Dest: iframe\r\n")
        if status != 404:
            break
        o.frame = None
    assert status == 200, (path, status, body)
    return body


def agrees(o, name=PROGRAM, rights={"io_pages": 2, "web_kib": 8, "store_kib": 64, "timer_s": 10}):
    a = next(a for a in o.get("/api/apps")["apps"] if a["name"] == name)
    assert a["asks"]["rights"] == rights, a
    return o.post("/api/apps", f"op=agree&name={name}&package={a['asks']['package']}&owner_key={o.key}")


def program(m):
    """The owner installs a program, and it keeps something (ADR 0095)."""
    assert "[APPS] programs on the data disk: 0 installed, 0 running, " in m.text, "no place for programs"
    o = Owner("a.example.org")
    assert o.get("/api/apps") == {"available": True, "places": 4, "apps": []}, o.get("/api/apps")
    with reach(o.name) as t:
        assert ask(t, "/api/apps", o.name)[0] == 401, "the list, for somebody who is not signed in"
    said = put_in(o, package("key"))
    assert said.get("refused") == "its package is not signed by HookProbe" and o.get("/api/apps")["apps"] == [], said
    said = put_in(o, package("keep"))
    assert said["ok"] and said["state"] == "waits", said
    assert not o.post("/api/apps/open", f"name={PROGRAM}")["ok"], "a page before the owner's yes"
    said = agrees(o)
    assert said["ok"] and said["state"] == "runs", said
    # the first letter is the kernel's word about the block: 3 written, 1 nothing there, 0 here it is, with how it begins and ends
    assert says(o, "get/a") == b"1--" and says(o, "put/a/x") == b"3--" and says(o, "get/a") == b"0xx"
    end = time.time() + 180
    while (clock := says(o, "get/p"))[:1] != b"0" or clock[2] != 1:   # it counts in there, and notes whether it was told the time
        assert time.time() < end, f"its clock never called it, or without the time: {clock}"
        time.sleep(3)
    said = put_in(o, package("keep2"))
    assert said["ok"] and said["state"] == "runs", said
    assert o.get("/api/apps")["apps"][0]["now"]["version"] == 2 and says(o, "get/a") == b"0xx", "after its update"
    step("PASS the owner installs a program: one that somebody else signed is refused, nothing runs before the yes; it keeps something, its clock calls it with the time, and an update finds what was kept")


def program_stays(m, before, writes=None, key="owner.key"):
    """It runs from the start, and block `before[0]` holds `before[1]`."""
    assert "[APPS] programs on the data disk: 2 installed, 2 running, " in m.text, "the programs did not start by themselves"
    o = Owner("a.example.org", key)
    a = o.get("/api/apps")["apps"][0]
    assert a["state"] == "runs" and a["now"]["version"] == 2, a
    assert says(o, f"get/{before[0]}") == b"0" + before[1].encode() * 2, "what it kept"
    if writes:
        assert says(o, f"put/{writes[0]}/{writes[1]}") == b"3--"
        step("PASS after a restart the program runs by itself and has what it kept")
        return
    said = o.post("/api/apps", f"op=remove&name={PROGRAM}&owner_key={o.key}")
    assert said["ok"] and o.get("/api/apps")["apps"] == [], said
    assert put_in(o, package("keep"))["state"] == "waits" and agrees(o)["state"] == "runs"
    assert says(o, "get/a") == says(o, f"get/{before[0]}") == b"1--", "it still has what was there before it was taken away"
    step("PASS with a new system disk the program runs and has what it kept; taken away and installed again it has nothing")


class Database:
    """Stands for the database of accounts: one line with name, user and password comes in, and it says `ready`, or not."""

    def __init__(self):
        self.lines, self.open = [], None
        self.s = socket.create_server(("127.0.0.1", 0))
        self.address = f"10.0.2.2:{self.s.getsockname()[1]}"   # this computer, as the machine in the emulator sees it
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            c, _ = self.s.accept()
            c.settimeout(60)
            line = b""
            try:
                while not line.endswith(b"\n"):
                    d = c.recv(4096)
                    if not d:
                        break
                    line += d
                self.lines.append(line.decode())
                c.sendall(b"ready\n" if line.decode() == f"Accounts server|connector|{PASSWORD}\n" else b"no\n")
            except OSError as e:
                self.lines.append(f"({e})")
            self.open = c


PASSWORD = "a pass & word+100%"   # with letters that mean something in a form
DATABASE, ACCOUNTS = Database(), "/api/accounts/database"


def enters(o, **other):
    """The form that Mission Control sends, with the headers a browser adds to it."""
    f = dict(op="set", address=DATABASE.address, name="Accounts server", user="connector", password=PASSWORD, authority=open("large.crt").read(), owner_key=o.key) | other
    more, o.more = o.more, o.more + "User-Agent: " + "x" * 120 + "\r\n" + "".join(f"Sec-Header-{i}: " + "x" * 60 + "\r\n" for i in range(6))
    try:
        return o.post(ACCOUNTS, urllib.parse.urlencode(f))
    finally:
        o.more = more


def becomes(o, state, why=None, wait=120):
    end = time.time() + wait
    while (now := o.get(ACCOUNTS))["state"] != state or why and now["why"] != why:
        assert time.time() < end, f"not {state} ({why}): {now}, and the server saw {DATABASE.lines}"
        time.sleep(1)
    assert PASSWORD not in json.dumps(now), now
    return now


def accounts(m):
    assert "[ACCOUNTS] database of accounts: not set, " in m.text, "no place for what the owner enters"
    o = Owner("a.example.org")
    with reach(o.name) as t:
        assert ask(t, ACCOUNTS, o.name)[0] == 401, "the setting, for somebody who is not signed in"
    assert o.get(ACCOUNTS) == {"set": False, "address": None, "name": None, "user": None, "authority_sha256": None, "state": "none", "why": None, "program": False}
    assert enters(o, owner_key="wrong")["refused"] == "re-authentication failed"
    assert "not this machine" in enters(o, address="127.0.0.1:3306")["refused"] and "password" in enters(o, password="short")["refused"]
    assert o.get(ACCOUNTS)["set"] is False, "something that was refused is set"
    assert enters(o)["ok"]
    now = becomes(o, "waiting")
    assert now["program"] is False and "not installed" in now["why"] and not DATABASE.lines, now
    der = ssl.PEM_cert_to_DER_cert(open("large.crt").read())
    assert 1500 < len(der) <= 1600 and now["authority_sha256"] == hashlib.sha256(der).hexdigest(), (len(der), now)
    assert put_in(o, package("line"))["state"] == "waits" and agrees(o, "app-line", {"io_pages": 4, "line": 1})["state"] == "runs"
    now = becomes(o, "ready")
    assert now == {"set": True, "address": DATABASE.address, "name": "Accounts server", "user": "connector", "authority_sha256": now["authority_sha256"], "state": "ready", "why": None, "program": True}
    # the other side goes away: it comes back by itself, with a connection of its own
    n = len(DATABASE.lines)
    DATABASE.open.close()
    end = time.time() + 60
    while len(DATABASE.lines) == n:
        assert time.time() < end, "it does not come back"
        time.sleep(0.5)
    becomes(o, "ready")
    o = Owner(o.name)
    assert enters(o, password="another password")["ok"]
    now = becomes(o, "waiting", "the server does not know this user and password")
    assert enters(o)["ok"] and becomes(o, "ready")["why"] is None
    assert "[ACCOUNTS] owner: database set" in m.text and PASSWORD not in m.text
    step("PASS the owner sets the database of accounts: the program signs in there with what was entered, a wrong password is said as the reason, and a connection that is lost comes back")


def accounts_stay(m, key="owner.key", removes=False):
    assert "[ACCOUNTS] database of accounts: set, " in m.text, "it did not read what was set"
    o = Owner("a.example.org", key)
    assert becomes(o, "ready")["address"] == DATABASE.address
    if not removes:
        step("PASS after a restart it connects to the database of accounts by itself")
        return
    c, n = DATABASE.open, len(DATABASE.lines)
    assert o.post(ACCOUNTS, f"op=remove&owner_key={o.key}")["ok"] and becomes(o, "none")["set"] is False
    c.settimeout(20)
    try:
        assert c.recv(1) == b"", "the connection goes on"
    except ConnectionResetError:
        pass
    time.sleep(5)
    assert len(DATABASE.lines) == n, "it connects without a setting"
    assert o.post("/api/apps", f"op=remove&name=app-line&owner_key={o.key}")["ok"]
    step("PASS with a new system disk it connects too; taken away, the connection ends and none follows")


def step(what):
    print(f"[cert-gate] {what}", flush=True)


EC = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
openssl("req", "-x509", *EC, "-keyout", "authority.key", "-out", "authority.crt", "-days", "30", "-subj", "/CN=an authority for this test",
        "-addext", "keyUsage=critical,keyCertSign")
openssl("req", "-x509", *EC, "-keyout", "other.key", "-out", "other.crt", "-days", "30", "-subj", "/CN=www.example.org")
# the longest authority that the owner can enter is 1,600 bytes: near it, because the form has to fit into one request
openssl("req", "-x509", "-newkey", "rsa:4096", "-nodes", "-keyout", "large.key", "-out", "large.crt", "-days", "30", "-subj", "/CN=an authority of a database",
        "-addext", "subjectAltName=" + ",".join(f"DNS:{'x' * 40}{i}.example.org" for i in range(4)))
REQUEST = r"(-----BEGIN CERTIFICATE REQUEST-----.*?-----END CERTIFICATE REQUEST-----\n)"

was = ends_of("cert.img")
m = Machine(0)
m.until(r"\[DISK\] an empty disk is there: 0:1, 10243 MiB")
m.until(r"type here:  new identity 10243")
m.until(r"Mission Control serving on")
said = plain()
assert said.startswith("HTTP/1.1 503") and "no data disk" in said, said
m.send("certificate www.example.org\n")
m.until(r"\[CERT\] not possible: there is no key")
for wrong in ("51200", "10243 GiB", "1", "yes"):
    m.send(f"new identity {wrong}\n")
    m.until(r"\[DISK\] no: this is not the size of the empty disk. Nothing was changed. The line for it is:  new identity 10243")
assert not any(ends_of("data.img")[0]) and not any(ends_of("data.img")[1]), "written without the word"
m.send("new identity 10243\r")
m.until(r"\[DISK\] the data disk is ready. The machine starts again now")
m.ends()
table = ends_of("data.img")
check = subprocess.run(["sgdisk", "-v", "data.img"], capture_output=True, text=True)
assert check.returncode == 0 and "No problems found" in check.stdout, check.stdout + check.stderr
parts = re.findall(r"^ +(\d+) +(\d+) +(\d+) .*?(heqk .*)$", subprocess.run(["sgdisk", "-p", "data.img"], capture_output=True, text=True, check=True).stdout, re.M)
assert parts == [("1", "2048", "4095", "heqk root secret"), ("2", "4096", "4198399", "heqk programs"), ("3", "4198400", "20975615", "heqk records")], parts
assert ends_of("cert.img") == was, "the system disk was written"
step("PASS an empty disk becomes the data disk on the owner's word and on no other; sgdisk finds no fault with its table")

# the power went when only the second table stood on the disk
with open("data.img", "r+b") as f:
    f.write(bytes(3 * 512))
m = Machine("0b")
m.until(r"type here:  new identity 10243")
m.until(r"Mission Control serving on")
m.send("new identity 10243 MiB\n")
m.until(r"\[DISK\] the data disk is ready")
m.ends()
assert ends_of("data.img") == table, "another table than the one that was begun"
step("PASS a table that was begun is finished, with the numbers it had")

m = Machine(1)
m.until(r"\[ROOT\] a new secret was drawn")
key = m.until(r"TLS key \(P-256[^)]*\) pub=([0-9a-f]{130})").group(1)
m.until(r"\[CERT\] this machine has no certificate yet")
m.until(r"Mission Control serving on")
for path in "/api/health", "/api/detections":
    said = plain(path)
    assert said.startswith("HTTP/1.1 503") and "no HTTPS certificate yet" in said, (path, said)
m.send("certificate localhost\n")
m.until(r"\[CERT\] no request")
m.send("certificate www.example.org *.example.org\r")
request = m.until(REQUEST).group(1)
assert b"OK" in subprocess.run(["openssl", "req", "-verify", "-noout"], input=request.encode(), capture_output=True).stderr, "the request's signature"
step("PASS a request comes, and OpenSSL finds its signature right")
m.send(open("other.crt").read())
m.until(r"\[CERT\] refused: this is not a whole certificate for this machine's key")
text, one = sign(request, "one.crt")
m.send(text.replace("\n", "\r"))
assert m.until(r"\[CERT\] taken and kept.*?SHA-256 ([0-9A-F:]{95})").group(1) == shown(one), "another SHA-256"
assert served("a.example.org", "authority.crt") == one, "another certificate is served"
step("PASS a certificate for another key is refused; the right one is taken, and HTTPS runs without a restart")
early = m.text[:m.text.index("Mission Control up")]
assert early.index("[P-start-numbers] waiting") < early.index("[P-start-numbers] PASS"), "the machine serves without random numbers of its own"
if not SITE:
    assert "[SITE] no website on the data disk yet" in m.text, "no key for pages in this image, or a website from nowhere"
    o = Owner("a.example.org")
    signed = open(glob.glob("build/kernel/**/out/pages/two", recursive=True)[0], "rb").read()
    said = o.bring(signed, 2)   # good in every way, but for who signed it
    assert said and "not signed with the key" in said, said
    said = o.get("/api/site")
    assert said["available"] and said["shown"] is None, said
    said = o.get("/api/messages")
    assert said["key"] == "none" and said["taken"] == 0, said
    step("PASS the real image's features: the owner signs in through the doors, and a website that somebody else signed is refused")
if SITE:
    m.until(r"\[SITE\] site\.example\.org: generation 1")
    own = own_certificate(m)
    website("with the first certificate")
    assert "visitors at a time from now on" not in m.text, "a TLS server for visitors whom nobody needs"
    crowd()
    assert f"{PLACES} visitors at a time from now on\n" in m.text, "not every TLS server for visitors has started"
    if os.environ.get("SRVGRAPH") == "1":
        outgoing(m)
    fault(m)
    update()
    slow()
    changes(m)
    kept = messages(m)
    program(m)
    accounts(m)
m.stop()
if SITE:
    # what lies on the disk: behind 2 MiB, the place for programs and the two places for pages (`hal::pagestore::place`)
    with open("data.img", "rb") as f:
        f.seek((2 + 64 + 65) * MIB)
        lies = f.read(64 * MIB)
    assert len(lies) - lies.count(0) > 29 * 1000, "the messages do not lie there"
    for said in LETTER["name"], LETTER["email"], "</b> is":
        assert said.encode() not in lies, f"{said} can be read on the disk"
    step("PASS the messages lie on the disk, and nothing of them can be read there")
    with open("data.img", "rb") as f:
        f.seek(2 * MIB)
        packages = f.read(64 * MIB)
        f.seek((2 + 64 + 65 + 64 + 64) * MIB)
        lies = f.read(128 * MIB)
    assert PROGRAM.encode() in packages and len(lies) - lies.count(0) > 2 * 4000, "the program and what it keeps do not lie there"
    assert b"x" * 32 not in lies, "what the program keeps can be read on the disk"
    with open("data.img", "rb") as f:
        f.seek((2 + 64 + 65 + 64) * MIB)
        lies = f.read(64 * MIB)
    assert b"heqk: line addr" in lies and PASSWORD.encode() not in lies and b"connector" not in lies, "the setting for the database does not lie there closed"
    step("PASS the program and what it keeps lie on the data disk, and what it keeps cannot be read there")
    turns = [int(us) for us in re.findall(r"\[SITE\] generation \d+: \d+ bytes came, at most (\d+) us at a time", m.text)]
    assert turns, "the console does not say how long the pieces of a website took"
    step(f"PASS {len(turns)} websites came in pieces, every second one backwards; the longest turn to write them: {max(turns)} us in this emulator")

m = Machine(2)
m.until(r"\[ROOT\] the secret of this machine is there")
assert m.until(r"pub=([0-9a-f]{130})").group(1) == key, "another key after the restart"
m.until(r"HTTPS ready on :443 — the certificate beside the root secret")
m.until(r"Mission Control serving on")
assert served("www.example.org", "authority.crt") == one, "another certificate after the restart"
step("PASS after a restart: the same key, the same certificate, HTTPS from the start")
if SITE:
    website("after a restart")
    assert "generation 15" in m.text and "generation 14" not in m.text, "the old website after a restart"
    each(own, one)
    messages_stay(kept)
    program_stays(m, "ax", "by")
    accounts_stay(m)
m.stop()

m = Machine(3)
m.until(r"Mission Control serving on")
m.send("certificate next.example.org *.example.org\n")
text, two = sign(m.until(REQUEST).group(1), "two.crt")
m.send(text)
m.until(r"\[CERT\] taken and kept")
assert served("next.example.org", "authority.crt") == two, "the first certificate is still served"
if SITE:
    each(own, two)
step("PASS a new certificate takes the place of the old one while the machine runs")
m.stop()
assert ends_of("cert.img") == was, "the system disk was written"

# what an update is: a system disk made anew, with numbers of its own. Nothing of the old one is kept
shutil.copyfile("next/image.img", "cert.img")   # its owner has another key too
subprocess.run(["sgdisk", "-G", "cert.img"], capture_output=True, check=True)
m = Machine(4)
m.until(r"\[DISK\] the data disk of this machine: 0:1")
m.until(r"\[ROOT\] the secret of this machine is there")
assert m.until(r"pub=([0-9a-f]{130})").group(1) == key, "another key with the new system disk"
m.until(r"HTTPS ready on :443 — the certificate beside the root secret")
m.until(r"Mission Control serving on")
assert served("next.example.org", "authority.crt") == two, "another certificate with the new system disk"
if SITE:
    each(own, two)
    messages_stay(kept, "next/owner.key", "owner.key")
    accounts_stay(m, "next/owner.key", removes=True)
    program_stays(m, "by", key="next/owner.key")
step("PASS a new system disk: the same key and the same certificate, and nobody has to do anything")
m.stop()
step("PASS")
PY
