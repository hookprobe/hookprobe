#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Does Shield judge the names an answer leads over (aliases)? Eight made-up answers, and what a device must do with each.

  alias_test.py serve [ADDRESS [PORT]]            the made-up upstream (default 127.0.0.1 5400): give it to the device as its resolver
  alias_test.py check ADDRESS on|paused|off [--port N] [--repair]     run on a client of the device, with the device's DNS address
  alias_test.py --selftest

The upstream knows only the eight names; every other name gets 192.0.2.7, so no lookup leaves it. The device needs the
bench list: doubleclick.net blocked as an ad name, shield-test-malware.example as malware, tags.tiqcdn.com and
cdn.cookielaw.org allowed. `paused` = this client was paused, `off` = its Shield profile is off. It reads only.
Refused means: no such name, or no address. Any other error (the device cannot reach the upstream, say) is shown as `error` and
fails. Shield's alias refusal carries no Extended DNS Error, so only the answer counts. A, AAAA and HTTPS are asked.
The upstream answers anyone who can reach it: bench network only.
--repair adds a ninth answer, for a device whose allow list also holds fixed.shield-test-malware.example: an alias to that name
must get its address in every state. That is how a wrong malware entry behind an alias is repaired: by allowing the alias itself.
"""
import os, socket, struct, sys, threading

AD, BAD, FREE, FREE2, Z = "doubleclick.net", "shield-test-malware.example", "tags.tiqcdn.com", "cdn.cookielaw.org", ".shield-test.example"
# front name: (the aliases in order, wanted when on, wanted when paused or off, what it shows)
CASES = {"plain" + Z: ((), "address", "address", "no alias"),
         "alias-ad" + Z: ((AD,), "refused", "address", "alias to an ad name"),
         "alias-sub" + Z: (("ad." + AD,), "refused", "address", "alias to a name below an ad name"),
         "alias-chain" + Z: (("mid" + Z, AD), "refused", "address", "two aliases, then an ad name"),
         "alias-bad" + Z: ((BAD,), "refused", "refused", "alias to a malware name"),
         "alias-free" + Z: ((FREE,), "address", "address", "alias to an allowed name"),
         FREE: ((AD,), "address", "address", "allowed name in front, alias to an ad name"),
         FREE2: ((BAD,), "refused", "refused", "allowed name in front, alias to a malware name")}
REPAIR = {"alias-fix" + Z: (("fixed." + BAD,), "address", "address", "alias to an allowed name below a malware name")}
KNOWN = {**CASES, **REPAIR}


def nm(s): return b"".join(bytes([len(x)]) + x.encode() for x in s.split(".")) + b"\0"
def rr(n, t, d): return nm(n) + struct.pack("!HHIH", t, 1, 60, len(d)) + d


def skip(m, i):
    while n := m[i]:
        if n >= 192: return i + 2
        i += n + 1
    return i + 1


def question(m):
    i, out = 12, []
    while m[i]: out.append(m[i + 1:i + 1 + m[i]].decode("ascii", "replace")); i += m[i] + 1
    return ".".join(out).lower(), struct.unpack("!H", m[i + 1:i + 3])[0], i + 5


def reply(q):
    """the upstream's answer to one question"""
    n, t, e = question(q); chain = (n,) + KNOWN.get(n, ((),))[0]
    an = [rr(a, 5, nm(b)) for a, b in zip(chain, chain[1:])]
    if t == 1: an.append(rr(chain[-1], 1, bytes([192, 0, 2, 7])))
    if t == 28: an.append(rr(chain[-1], 28, bytes.fromhex("20010db8000000000000000000000007")))
    if t == 65: an.append(rr(chain[-1], 65, struct.pack("!H", 1) + b"\0" + struct.pack("!HH4B", 4, 4, 192, 0, 2, 7)))      # service form, an address hint
    return q[:2] + struct.pack("!HHHHH", 0x8180, 1, len(an), 0, 0) + q[12:e] + b"".join(an)


def serve(addr="127.0.0.1", port=5400, sock=None):
    s = sock or socket.socket(socket.AF_INET6 if ":" in addr else socket.AF_INET, socket.SOCK_DGRAM)
    if not sock: s.bind((addr, int(port))); print("answering on %s port %s" % (addr, port), flush=True)
    while True:
        try: q, w = s.recvfrom(4096)
        except OSError: return print("the upstream's socket is closed: it has stopped", flush=True) if not sock else None
        try: s.sendto(reply(q), w)
        except (IndexError, struct.error, UnicodeError): pass
        except OSError as e: print("could not answer %s: %s" % (w[0], e), flush=True)


def read(m):
    """address | refused (no such name, or no address) | error (any other failure: not Shield's doing)"""
    q, a = struct.unpack("!HH", m[4:8]); i = 12
    if m[3] & 15: return "refused" if m[3] & 15 == 3 else "error"
    for _ in range(q): i = skip(m, i) + 4
    for _ in range(a):
        i = skip(m, i); t, _, _, l = struct.unpack("!HHIH", m[i:i + 10]); i += 10
        if ((t, l) in ((1, 4), (28, 16)) and any(m[i:i + l])) or (t == 65 and l > 3): return "address"
        i += l
    return "refused"


def ask(addr, name, qtype, port=53):
    for _ in range(3):
        with socket.socket(socket.AF_INET6 if ":" in addr else socket.AF_INET, socket.SOCK_DGRAM) as k:
            k.settimeout(3); ident = os.urandom(2)
            try:
                k.connect((addr, port)); k.send(ident + b"\1\0\0\1\0\0\0\0\0\1" + nm(name) + struct.pack("!HH", qtype, 1) + b"\0\0\x29\x04\xd0\0\0\0\0\0\0"); m = k.recv(4096)
                if m[:2] == ident: return read(m)
            except (OSError, IndexError, struct.error): pass
    return "no answer"


def check(addr, state, port=53, say=print, repair=False):
    good = True
    for name, (_, on, other, what) in (KNOWN if repair else CASES).items():
        want = on if state == "on" else other
        got = {ask(addr, name, t, port) for t in (1, 28, 65)}; ok = got == {want}; good &= ok
        say("%s  %-44s %-22s %s%s" % ("ok " if ok else "BAD", what, name, " and ".join(sorted(got)), "" if ok else ", wanted " + want))
    say("PASS" if good else "FAIL"); return good


def selftest():
    up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); up.bind(("127.0.0.1", 0)); threading.Thread(target=serve, kwargs={"sock": up}, daemon=True).start()
    dev = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); dev.bind(("127.0.0.1", 0)); mode = ["fixed", "on", False]       # kind, state, whether its allow list holds the repair name
    block = lambda n, s: any(n == x or n.endswith("." + x) for x in s)

    def device():
        """a small model of a device: `fixed` does what is wanted, `today` has the three faults of doc 132, `open` filters nothing, `cut` cannot reach the upstream"""
        while True:
            try: q, c = dev.recvfrom(4096)
            except OSError: return
            n, _, e = question(q); chain = (n,) + KNOWN.get(n, ((),))[0]; kind, state = mode[:2]
            ad, bad = any(block(x, [AD]) for x in chain[1:]), any(block(x, [BAD]) and not (mode[2] and block(x, ["fixed." + BAD])) for x in chain[1:]); front = n in (FREE, FREE2)
            if kind == "fixed": no = bad or ad and state == "on" and not front
            elif kind == "today": no = not front and state != "paused" and (ad or bad)
            else: no = False
            dev.sendto(q[:2] + (b"\x81\x82" if kind == "cut" else b"\x81\x83") + b"\0\1\0\0\0\0\0\0" + q[12:e] if no or kind == "cut" else reply(q), c)
    threading.Thread(target=device, daemon=True).start(); port, quiet = dev.getsockname()[1], lambda *_: None
    for kind, state, ok in (("fixed", "on", True), ("fixed", "paused", True), ("fixed", "off", True), ("today", "on", False), ("today", "paused", False), ("today", "off", False), ("open", "on", False), ("open", "off", False), ("cut", "on", False), ("cut", "off", False)):
        mode[:] = [kind, state, False]; assert check("127.0.0.1", state, port, quiet) == ok, (kind, state)
    for has, state, ok in ((True, "on", True), (True, "paused", True), (True, "off", True), (False, "on", False), (False, "off", False)):
        mode[:] = ["fixed", state, has]; assert check("127.0.0.1", state, port, quiet, repair=True) == ok, (has, state)
    mode[:] = ["fixed", "on", True]; assert check("127.0.0.1", "on", port, quiet)                     # the repair name does not disturb the eight
    assert ask("127.0.0.1", "other.example", 1, up.getsockname()[1]) == "address" and ask("127.0.0.1", "plain" + Z, 28, up.getsockname()[1]) == "address" and ask("127.0.0.1", "alias-ad" + Z, 65, up.getsockname()[1]) == "address"
    dev.close(); up.close(); print("PASS")


if __name__ == "__main__":
    a = sys.argv[1:]
    if a == ["--selftest"]: selftest()
    elif a[:1] == ["serve"] and len(a) <= 3: serve(*a[1:])
    elif len(a) >= 3 and a[0] == "check" and a[2] in ("on", "paused", "off"):
        o = a[3:]; rep = "--repair" in o; o = [x for x in o if x != "--repair"]
        if o and (len(o) != 2 or o[0] != "--port" or not o[1].isdigit()): sys.exit(__doc__)
        sys.exit(not check(a[1], a[2], int(o[1]) if o else 53, repair=rep))
    else: sys.exit(__doc__)
