# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Self-test of ctlscan on made-up frames. Usage: test_ctlscan.py <ctlscan binary>"""
import random, struct, subprocess, sys

def fr(s, d, sp, dp, body):
    ip = lambda a: bytes(int(x) for x in a.split("."))
    return b"\0" * 12 + b"\x08\0" + struct.pack(">BBHHHBBH", 0x45, 0, 40 + len(body), 0, 0, 64, 6, 0) + ip(s) + ip(d) + struct.pack(">HHIIBBHHH", sp, dp, 0, 0, 0x50, 0x18, 0, 0, 0) + body + (b"\0" * 6 if len(body) < 6 else b"")

def run(fs, *a):
    b = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    for i, f in enumerate(fs):
        t, f = f if isinstance(f, tuple) else (1e6 + i, f)
        b += struct.pack("<IIII", int(t), 0, len(f), len(f)) + f
    o = subprocess.run([sys.argv[1], "t", *a], input=b, capture_output=True, check=True).stdout.decode()
    return [l.split("\t")[3] for l in o.splitlines() if l[0] == "E"]

L, P, Q = "192.168.1.5", "45.0.0.9", "192.168.1.6"
up = lambda body, s=L, d=P, sp=1000: fr(s, d, sp, 6667, body)
down = lambda body, s=P, d=L, sp=1000: fr(s, d, 6667, sp, body)
assert run([up(b"NICK a|1\nUSER x\n"), up(b"USER a b c :d\n")]) == ["irc"]                      # one event per connection
assert run([up(b"NICK a\n"), up(b"NICK a\n", sp=1001)]) == ["irc", "irc"]                 # two connections
assert run([up(b"nick a\n"), up(b"XNICK a"), up(b"NICKEL"), up(b"NICK")]) == []           # start, case and space matter
assert run([up(b"USER bot 8 * :real name\r\n")]) == ["irc"]                               # IRC's USER line
assert run([up(b"USER anonymous\r\n"), up(b"USER me@example.org\r\n", sp=1001), up(b"USER a b c d\r\n", sp=1002), up(b"NICK \r\n", sp=1003)]) == []  # FTP, POP3
assert run([down(b"NICK a\n"), up(b"!* PING")]) == []                                    # wrong direction
assert run([up(b"\0\0\0\1")]) == ["mirai_hello"]                                         # 2 padding bytes are not payload
assert run([up(b"\0\0\0\1\0"), up(b"\0\0\0\2"), up(b"\0\0\1"), down(b"\0\0\0\1")]) == []
assert run([up(b"\0\0"), down(b"\0\0"), up(b"\0\0"), down(b"\0\0")]) == ["mirai_ping"]
assert run([up(b"\0\0")]) == run([down(b"\0\0"), up(b"\0\0")]) == run([up(b"\0\0"), down(b"\0\0", sp=1001)]) == run([up(b"\0\0"), down(b"\0\0\0")]) == []
assert run([down(b"!* SCANNER ON\n")]) == ["gafgyt"] and run([down(b"!*x"), down(b" !* A")]) == []
assert run([down(b"PING"), down(b"\n"), down(b"PING")]) == run([down(b"PING\n")]) == run([down(b"PING\r\n")]) == ["text_ping"]
assert run([down(b"PING :irc.example.org\r\n"), down(b"PING 1"), down(b"ping"), down(b"PINGS"), down(b" PING"), down(b"PONG\n"), up(b"PING\n")]) == []  # real IRC, near misses, client side
assert run([down(b"PING\n", s=Q)]) == []                                                 # from the LAN
assert run([up(b"NICK a\n", d=Q), up(b"NICK a\n", s="45.0.0.7"), up(b"NICK a\n", d="239.1.1.1")]) == []  # LAN, outside client, multicast
assert run([up(b"NICK a\n", s="45.0.0.7")], "--local", "45.0.0.7") == ["irc"]
two = [(5 * 86400 - 1, up(b"NICK a\n")), (5 * 86400, up(b"\0\0\0\1"))]
assert run(two, "--before-day", "5") == ["irc"] and run(two, "--from-day", "5") == ["mirai_hello"]
random.seed(1)
bad = []
for _ in range(100000):
    f = bytearray(random.choice([up(b"NICK a\n"), down(b"!* A"), down(b"PING\n"), up(b"\0\0")]))
    for _ in range(random.randint(1, 4)): f[random.randrange(len(f))] = random.randrange(256)
    bad.append(bytes(f[: random.randint(0, len(f))]))
run(bad)  # damaged frames must not crash it
print("ctlscan self-test: PASS")
