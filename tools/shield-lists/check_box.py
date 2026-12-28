#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Does Shield on a device do what its page says? Asks the DNS answers, not the page.

  check_box.py ADDRESS on|paused|off [--ad NAME] [--allowed NAME] [--malware NAME]
  check_box.py --selftest

Run it on a client of the device, with the device's DNS address (on the bench 10.99.0.1). `paused` = this client was
paused in Mission Control, `off` = its profile is off. It reads only: one lookup a name, nothing is changed.
Shield marks its own refusal with the Extended DNS Error 15 "Blocked"; a plain "no such name" from elsewhere is told apart.
Malware and phishing stay blocked in all three states (ADR 0057 D4). The list must hold the test names.
"""
import os, socket, struct, sys, threading

AD, FREE, BAD, OPEN = "doubleclick.net", "tags.tiqcdn.com", "shield-test-malware.example", "www.gov.uk"


def question(name, ident):
    return ident + b"\1\0\0\1\0\0\0\0\0\1" + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0\0\1\0\1" + b"\0\0\x29\x04\xd0\0\0\0\0\0\0"


def skip(m, i):
    while n := m[i]:
        if n >= 192: return i + 2
        i += n + 1
    return i + 1


def read(m):
    """blocked | address | none (no such name, or no address, without Shield's mark)"""
    q, a, n, x = struct.unpack("!4H", m[4:12]); i, ip, mark = 12, False, False
    for _ in range(q): i = skip(m, i) + 4
    for _ in range(a + n + x):
        i = skip(m, i); t, _, _, l = struct.unpack("!HHIH", m[i:i + 10]); i += 10; d = m[i:i + l]; i += l
        if t == 1 and l == 4: ip = ip or d != b"\0\0\0\0"
        while t == 41 and len(d) >= 4:
            o, k = struct.unpack("!HH", d[:4])
            if o == 15 and d[4:6] == b"\0\x0f": mark = True
            d = d[4 + k:]
    return "blocked" if mark else "address" if ip else "none"


def ask(addr, name, port=53):
    fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
    for _ in range(3):
        with socket.socket(fam, socket.SOCK_DGRAM) as k:
            k.settimeout(3); ident = os.urandom(2)
            try:
                k.connect((addr, port)); k.send(question(name, ident)); m = k.recv(4096)
                if m[:2] == ident: return read(m)
            except (OSError, IndexError, struct.error): pass
    return "no answer"


def check(addr, state, ad=AD, allowed=FREE, malware=BAD, port=53, say=print):
    want = [("an ordinary site opens", OPEN, "address"), ("an exception opens", allowed, "address"),
            ("an ad name is blocked" if state == "on" else "an ad name opens", ad, "blocked" if state == "on" else "address"),
            ("malware is blocked", malware, "blocked")]
    good = True
    for what, name, w in want:
        got = ask(addr, name, port); good &= got == w; say("%s  %s: %s, %s%s" % ("ok " if got == w else "BAD", what, name, got, "" if got == w else ", expected " + w))
    say("PASS" if good else "FAIL"); return good


def selftest():
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); srv.bind(("127.0.0.1", 0)); port = srv.getsockname()[1]; mode = ["on"]

    def serve():
        while True:
            m, c = srv.recvfrom(4096); e = skip(m, 12) + 4; q = m[12:e]; n = b".".join(p for p in parts(m)).decode()
            hit = mode[0] != "dead" and (n == BAD and mode[0] != "leak" or n == AD and mode[0] in ("on", "liar"))
            opt = b"\0\0\x29\x04\xd0\0\0\0\0"
            if n == "quit": return srv.close()
            if hit: srv.sendto(m[:2] + b"\x81\x83\0\1\0\0\0\0\0\1" + q + opt + b"\0\6\0\x0f\0\2\0\x0f", c)
            elif n == BAD or mode[0] == "dead": srv.sendto(m[:2] + b"\x81\x83\0\1\0\0\0\0\0\1" + q + opt + b"\0\0", c)
            else: srv.sendto(m[:2] + b"\x81\x80\0\1\0\1\0\0\0\1" + q + b"\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4\1\2\3\4" + opt + b"\0\0", c)

    def parts(m):
        i = 12
        while m[i]: yield m[i + 1:i + 1 + m[i]]; i += m[i] + 1
    threading.Thread(target=serve, daemon=True).start(); quiet = lambda *_: None
    # (what the device really does, what its page says, the test must pass)
    for real, page, ok in (("on", "on", True), ("paused", "paused", True), ("paused", "off", True), ("liar", "off", False), ("liar", "paused", False), ("paused", "on", False), ("leak", "paused", False), ("dead", "on", False), ("dead", "off", False)):
        mode[0] = real; assert check("127.0.0.1", page, port=port, say=quiet) == ok, (real, page)
    ask("127.0.0.1", "x", port); print("PASS")


if __name__ == "__main__":
    a = sys.argv[1:]
    if a == ["--selftest"]: selftest(); sys.exit()
    if len(a) < 2 or a[1] not in ("on", "paused", "off") or len(a) % 2: sys.exit(__doc__)
    o = dict(zip(a[2::2], a[3::2]))
    if set(o) - {"--ad", "--allowed", "--malware"}: sys.exit(__doc__)
    sys.exit(not check(a[0], a[1], **{k[2:]: v for k, v in o.items()}))
