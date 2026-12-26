# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Self-test of doc 114's tools on made-up captures. Usage: test_phones.py <slowscan> <dropscan> <ctlscan> <phone>"""
import hashlib, os, struct, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
D0 = 19409  # 2023-02-21
ip4 = lambda a: bytes(map(int, a.split(".")))
def ip6(a):
    h, _, t = a.partition("::"); h, t = [x.split(":") if x else [] for x in (h, t)]
    return b"".join(struct.pack(">H", int(x, 16)) for x in h + ["0"] * (8 - len(h) - len(t)) + t)
def tcp(sp, dp, body=b"", fl=0x18): return struct.pack(">HHIIBBHHH", sp, dp, 1, 1, 0x50, fl, 0, 0, 0) + body
def ip(s, d, t):
    if ":" in s: return b"\x60\0\0\0" + struct.pack(">HBB", len(t), 6, 64) + ip6(s) + ip6(d) + t
    return struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(t), 0, 0, 64, 6, 0) + ip4(s) + ip4(d) + t
PH, RT, OT = b"\2\0\0\0\0\1", b"\2\0\0\0\0\2", b"\2\0\0\0\0\3"
def eth(src, p, tag=b"", dst=b"\0" * 6): return dst + src + tag + (b"\x86\xdd" if p[0] >> 4 == 6 else b"\x08\0") + p
def cap(fs, link=1):  # (time, mac, src, dst, tcp), or (time, frame, bytes left out by the capture)
    o = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, link)
    for x in fs:
        if len(x) == 3:
            o += struct.pack("<IIII", int(x[0]), 0, len(x[1]), len(x[1]) + x[2]) + x[1]; continue
        t, m, s, d, x = x
        p = ip(s, d, x); et = b"\x86\xdd" if ":" in s else b"\x08\0"
        f = {1: b"\0" * 6 + m + et + p, 101: p, 113: b"\0\0\0\1\0\6" + m + b"\0\0" + et + p}.get(link, b"\0" * 20 + p)
        o += struct.pack("<IIII", int(t), 0, len(f), len(f)) + f
    return o
P, Q, S = "192.168.1.5", "192.168.1.9", "45.0.0.9"
def alive(day, days, m=PH, s=P): return [(86400 * day + 600 * i, m, s, S, tcp(5000, 443, b"x")) for i in range(int(144 * days))]
def slow(t, port=23, s=P, m=PH): return [(t + i, m, s, f"45.1.{i}.7", tcp(6000 + i, port, fl=2)) for i in range(40)]
def elf(t, d=P, sp=80): return [(t, RT, S, d, tcp(sp, 7000, b"HTTP/1.1 200 OK\r\n\r\n\x7fELF\1\1\1" + b"\0" * 20))]
def say(t, b, s=P, m=PH, sp=8000, d=S): return [(t, m, s, d, tcp(sp, 6667, b))]

def go(files, days="", spoil=None, end="\n", chop=0):
    """files: label -> (frames, link). Returns run.sh's exit code and output, and the score."""
    with tempfile.TemporaryDirectory() as t:
        os.mkdir(t + "/c"); L = F = ""
        for l, (fs, link) in files.items():
            fs = sorted(fs, key=lambda x: x[0]); b = cap(fs, link); b = b[:len(b) - chop]
            open(f"{t}/c/{l}.pcap", "wb").write(b)
            L += f"{hashlib.sha256(b).hexdigest()} {l} {l}.pcap {P}\n"; F += f"{l} {len(fs) - (chop > 0)}\n"
        if spoil == "hash": L = "0" * 64 + L[64:]
        if spoil == "frames": F = F.replace(" ", " 1", 1)
        for n, x in (("L", L), ("F", F), ("D", days)): open(f"{t}/{n}", "w").write(x if n != "L" else x[:-1] + end)
        r = subprocess.run(["bash", HERE + "/run.sh", t + "/L", t + "/c", *map(os.path.abspath, sys.argv[1:5]), t + "/o"], capture_output=True, text=True)
        s = subprocess.run([sys.executable, "-I", HERE + "/score.py", t + "/o", t + "/F", t + "/D"], capture_output=True, text=True)
        return r.returncode, r.stdout, s.stdout + s.stderr
def has(o, *want):
    for w in want: assert w in o, (w, o)
    for a in (P, Q, S, "45.1.", "2a00", "fd00"): assert a not in o, ("address printed", a)

T = 86400 * D0
quiet = {"android-01": (alive(D0, 5), 1), "iphone-01": (alive(D0, 5), 1)}
c, o, s = go(quiet); assert c == 0, o
has(s, "together 10.00", "P1 slow         0 alerts", "P3 text_ping    0 alerts", "PASS", "none"); assert "FAIL" not in s and "NOT TESTED" not in s
# one alert in 10 days passes, two fail; the same phone, day and port in two files is one alert
two = dict(quiet); two["android-02"] = (slow(T + 9000), 1); two["android-01"] = (alive(D0, 5) + slow(T + 5000), 1)
has(go(two)[2], "P1 slow         1 alerts, 0.100 per 24 h (android 1, iphone 0) PASS ports {'23': 1}")
two["android-02"] = (slow(T + 9000, 2323), 1)
has(go(two)[2], "P1 slow         2 alerts, 0.200", "FAIL ports")
# a file over midnight: the second day of a repeated alert is counted too
has(go({**quiet, "android-01": (alive(D0, 5) + slow(T + 5000) + slow(T + 90000), 1)})[2], "P1 slow         2 alerts")
# program download, IRC; other clients are reported apart; server names never printed
f = {**quiet, "android-01": (alive(D0, 5) + elf(T + 50) + elf(T + 99, sp=81) + say(T + 60, b"NICK a\n") + say(T + 61, b"NICK b\n", Q, OT) + elf(T + 70, Q), 1)}
has(go(f)[2], "P2 elf_http     1 alerts", "P3 irc          1 alerts", "'irc': 1", "'elf_http': 1")
# the phone changes its address and is still the phone; mode hw
N = "192.168.1.77"
f = {**quiet, "android-01": (alive(D0, 2) + alive(D0 + 2, 3, s=N) + say(T + 2 * 86400 - 9, b"x", N) + say(T + 3 * 86400, b"NICK a\n", N), 1)}
has(go(f)[2], "P3 irc          1 alerts", "android hw link 1", "android 5.00")
# a router's hardware address carries two private addresses at once: only the publisher's address counts
f = {**quiet, "android-01": (alive(D0, 5) + alive(D0, 5, PH, Q) + say(T + 50, b"NICK a\n", Q), 1)}
has(go(f)[2], "P3 irc          0 alerts", "android ip link 1", "'irc': 1")
for link in (101, 113): has(go({**quiet, "iphone-01": (alive(D0, 5) + say(T + 50, b"NICK a\n"), link)})[2], "P3 irc          1 alerts", f"link {link}")
# a slow scan by another client is not the phone's
has(go({**quiet, "android-01": (alive(D0, 5) + slow(T + 5000, s=Q, m=OT), 1)})[2], "P1 slow         0 alerts", "'slow': 1")
# no hardware address: IPv6 traffic could be the phone's, so it counts as blind
has(go({**quiet, "iphone-01": (alive(D0, 5) + [(T + 600 * i, OT, "2a00::5", "2a00::9", tcp(5000, 443, b"x")) for i in range(300)], 101)})[2], "iphone ip link 101", "P3 irc          0 alerts, 0.000 per 24 h (android 0, iphone 0) NOT TESTED (blind on iphone)")
has(go({**quiet, "iphone-01": (alive(D0, 5) + [(T + 600 * i, OT, "fd00::5", "2a00::9", tcp(5000, 443, b"x")) for i in range(300)], 101)})[2], "NOT TESTED (blind on iphone)")
# blind: public IPv6 above 20% of the payload; IPv6 connection attempts blind `slow`; a private IPv6 client is seen
v6 = lambda s, n: [(T + 600 * i, PH, s, "2a00::9", tcp(5000, 443, b"x")) for i in range(n)]
o = go({**quiet, "iphone-01": (alive(D0, 5) + v6("2a00::5", 300), 1)})[2]
has(o, "P2 elf_http     0 alerts, 0.000 per 24 h (android 0, iphone 0) NOT TESTED (blind on iphone)", "P1 slow         0 alerts, 0.000 per 24 h (android 0, iphone 0) PASS")
has(go({**quiet, "iphone-01": (alive(D0, 5) + v6("2a00::5", 100), 1)})[2], "P2 elf_http     0 alerts, 0.000 per 24 h (android 0, iphone 0) PASS")
has(go({**quiet, "iphone-01": (alive(D0, 5) + v6("fd00::5", 300) + say(T + 5, b"NICK a\n", "fd00::5", d="2a00::9"), 1)})[2], "P3 irc          1 alerts, 0.100 per 24 h (android 0, iphone 1) PASS")
has(go({**quiet, "iphone-01": (alive(D0, 5) + [(T + i, PH, "2a00::5", "2a00::9", tcp(5000 + i, 443, fl=2)) for i in range(9)], 1)})[2], "P1 slow         0 alerts, 0.000 per 24 h (android 0, iphone 0) NOT TESTED (blind on iphone)")
# hidden in other ways (intel-data's review): 300 of 1,020 payload frames each time, sent or received
NT = "P3 irc          0 alerts, 0.000 per 24 h (android 0, iphone 0) NOT TESTED (blind on iphone)"
def z(p): return p[:2] + b"\0\0" + p[4:]  # IP length 0: segments joined by the network card
nick, page = ip(P, S, tcp(8000, 6667, b"NICK a\n")), ip(S, P, tcp(80, 7000, b"HTTP/1.1 200 OK\r\n\r\nx"))
many = lambda f, short=0, n=300: [(T + 600 * i + 1, f, short) for i in range(n)]
plain = many(eth(RT, page, dst=PH), n=720)
Q2 = b"\x88\xa8\0\6"; Q1 = b"\x81\0\0\5"
for bad in (eth(PH, z(nick)), eth(PH, nick, Q1 + Q1), eth(PH, nick, Q2 + Q1), eth(PH, nick, Q2), eth(PH, ip("fd00::5", "2a00::9", tcp(1, 2, b"x"))[:4] + b"\0\0" + ip("fd00::5", "2a00::9", tcp(1, 2, b"x"))[6:])):
    o = go({**quiet, "iphone-01": (alive(D0, 5) + many(bad), 1)})[2]; has(o, NT, "iphone: hidden share: payload sent 29.4%", "P3 passed: []")
has(go({**quiet, "iphone-01": (alive(D0, 5) + many(eth(PH, nick)[:56], 400), 1)})[2], NT)           # frames cut by the capture
for bad in (eth(RT, z(page), dst=PH), eth(RT, ip("2a00::9", "2a00::5", tcp(80, 1, b"x")), dst=PH)):
    o = go({**quiet, "iphone-01": (alive(D0, 5) + plain + many(bad), 1)})[2]; has(o, NT, "sent 0.0%, received 29.4%")
has(go({**quiet, "iphone-01": (alive(D0, 5) + many(eth(PH, nick, Q1), n=1), 1)})[2], "P3 irc          1 alerts", "sent 0.0%")  # one plain tag is read
has(go({**quiet, "iphone-01": (alive(D0, 5) + many(eth(PH, ip(P, S, tcp(9, 9, fl=2)), Q1 + Q1)), 1)})[2], "P1 slow         0 alerts, 0.000 per 24 h (android 0, iphone 0) NOT TESTED (blind on iphone)")
# a second hardware address on the same IP, after a reset: its IPv6 traffic is the phone's too
o = go({**quiet, "iphone-01": (alive(D0, 5) + [(T + 600 * i, OT, P, S, tcp(5, 443, b"x")) for i in range(9)] + [(T + 600 * i, OT, "2a00::5", "2a00::9", tcp(5, 443, b"x")) for i in range(300)], 1)})[2]
has(o, NT, "iphone more than one hardware address")
# frames nobody reads are counted
has(go({**quiet, "iphone-01": (alive(D0, 5) + many(b"\0" * 6 + PH + b"\x88\x8e" + b"\0" * 46, n=7) + many(b"\0" * 6 + PH + b"\x08\6" + b"\0" * 46, n=3) + many(b"\0" * 6 + OT + b"\x88\x8e" + b"\0" * 46, n=2), 1)})[2], "frames nobody reads 7")
# a file in which the publisher's IP never sends: said beside every verdict
o = go({**quiet, "iphone-02": (alive(D0 + 5, 1, s=N) + say(T + 5 * 86400, b"NICK a\n", N), 1)})[2]
has(o, "P1 slow         0 alerts, 0.000 per 24 h (android 0, iphone 0) PASS [files without the phone's address: iphone 1]", "these may be the phone's): {'irc': 1}")
# a cut last packet is left out by every tool, and said; a list without a last line end is read to the end
has(go({"iphone-01": quiet["iphone-01"]}, chop=5)[2], "cut at the end: 1", "together 4.99"); has(go(quiet, end="")[2], "together 10.00", "cut at the end: 0")
# a loud rule fails even where it is partly blind
has(go({**quiet, "iphone-01": (alive(D0, 5) + v6("2a00::5", 300) + sum((say(T + i, b"NICK a\n", sp=8000 + i) for i in range(9)), []), 1)})[2], "P3 irc          9 alerts, 0.900 per 24 h (android 0, iphone 9) FAIL")
# three signs, one alert each, pass alone and not together
srv = lambda t, b, sp: [(t, RT, S, P, tcp(6667, sp, b))]
o = go({**quiet, "iphone-01": (alive(D0, 5) + say(T + 1, b"NICK a\n") + srv(T + 2, b"!* A", 1) + srv(T + 3, b"PING\n", 2), 1)})[2]
has(o, "drop irc", "drop gafgyt", "P3 passed: ['mirai_hello', 'mirai_ping', 'text_ping'] | not failed: 3 of 5, together 1")
# days left out: the alert and the time go; the two rules may differ
f = {**quiet, "android-01": (alive(D0, 5) + sum((say(T + i, b"NICK a\n", sp=8000 + i) for i in range(5)), []), 1)}
o = go(f, "seal android 2023-02-21\n")[2]
has(o, "gate rule: android 0, iphone 0", "seal rule: android 1, iphone 0", "together 9.00", "verdict differs between the two rules: ['irc']")
has(go(f, "gate android 2023-02-21\n")[2], "STOP, a day of the gate list")
# too little time; wrong hash; wrong count; a link type nobody reads
has(go({"android-01": (alive(D0, 1), 1), "iphone-01": (alive(D0, 1), 1)})[2], "NOT TESTED (too little time)")
c, o, s = go(quiet, spoil="hash"); assert c == 1 and "hash ok=no" in o and "did not complete" in s
has(go(quiet, spoil="frames")[2], "STOP, packet count differs")
c, o, s = go({**quiet, "iphone-01": (alive(D0, 5), 276)}); assert c == 1 and "phone=3" in o and "did not complete" in s
print("doc 114 self-test: PASS")
