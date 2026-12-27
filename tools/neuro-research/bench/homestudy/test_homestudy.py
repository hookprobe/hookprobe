# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Tests of the doc 116 runner on made-up traffic. Usage: python3 -I test_homestudy.py <folder with the five programs> [second counter] [filter check]"""
import concurrent.futures, ipaddress, os, random, re, resource, signal, struct, subprocess, sys, tempfile, time

BIN = os.path.abspath(sys.argv[1])
ROUTER, GUEST, NAS = "0a:11:22:33:44:01", "0a:11:22:33:44:f0", "0a:11:22:33:44:f1"
DEV = {n: (k, f"192.168.77.{n}", f"0a:11:22:33:44:{n:02x}") for n, k in ((11, "phone"), (12, "phone"), (13, "computer"), (14, "computer"), (15, "camera"), (16, "tv"))}
P6 = "2a0d:1234:5678:9a00"
LIST = f"# made up\nrouter {ROUTER}\nprefix {P6}::/56\n" + "".join(f"device {n} {k} {i} {m}\n" for n, (k, i, m) in DEV.items())
WEB, WEB6 = "93.184.216.34", "2606:2800:220:1::1946"
DAY0 = 1767585600  # 04:00 UTC of a made-up day
SECRET = b"SECRET-NAME.example"
fails = 0


def ok(name, good, info=""):
    global fails
    fails += not good
    print("ok  " if good else "FAIL", name, "" if good else info)


def hw(m): return bytes(int(x, 16) for x in m.split(":"))


class Net:
    def __init__(s, t=DAY0 + 60): s.t, s.f, s.i = t, [], 0
    def raw(s, b, full=0, step=0.01):
        s.t += step
        s.f.append((s.t, b, max(full, len(b))))
    def ip(s, sm, dm, a, b, proto, l4, extra=0, vlan=False, step=0.01, ttl=64, ident=None):
        s.i = (s.i + 1) & 0xffff
        A, B = ipaddress.ip_address(a), ipaddress.ip_address(b)
        n = len(l4) + extra
        if A.version == 4: et, h = 0x800, struct.pack(">BBHHHBBH", 69, 0, 20 + n, s.i if ident is None else ident, 0, ttl, proto, 0) + A.packed + B.packed
        else: et, h = 0x86DD, struct.pack(">IHBB", 6 << 28, n, proto, ttl) + A.packed + B.packed
        s.raw(hw(dm) + hw(sm) + (struct.pack(">HH", 0x8100, 5) if vlan else b"") + struct.pack(">H", et) + h + l4, 14 + 40 + n, step)
    def tcp(s, sm, dm, a, b, sp, dp, fl, pay=b"", extra=0, **k):
        s.i += 1
        s.ip(sm, dm, a, b, 6, struct.pack(">HHIIBBHHH", sp, dp, s.i * 77 & 0xffffffff, 1, 0x50, fl, 1000, 0, 0) + pay, extra, **k)
    def out(s, n, dp, fl, pay=b"", extra=0, to=WEB, sp=40000, via=None, **k): s.tcp(via or DEV[n][2], ROUTER, DEV[n][1], to, sp, dp, fl, pay, extra, **k)
    def back(s, n, dp, pay, to=WEB, sp=40000, via=None): s.tcp(ROUTER, via or DEV[n][2], to, DEV[n][1], dp, sp, 0x18, pay)
    def upload(s, n, mb, six=False, step=0.02, **k):
        for _ in range(int(mb * 1e6 / 50040)):
            if six: s.tcp(DEV[n][2], ROUTER, f"{P6}::{n:x}", WEB6, 41000, 443, 0x10, extra=50000 - 20, step=step)
            else: s.out(n, 443, 0x10, extra=50000, step=step, **k)
    def save(s, path):
        with open(path, "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
            for t, b, n in sorted(s.f, key=lambda x: x[0]): f.write(struct.pack("<IIII", int(t), int(t % 1 * 1e6), len(b), n) + b)


def run(nets, *opt, cmd=None, lst=LIST, keep=None):
    d = tempfile.mkdtemp()
    for i, n in enumerate(nets, 1): n.save(f"{d}/{i}.pcap")
    open(d + "/list", "w").write(lst)
    r = subprocess.run([BIN + "/homestudy", "run", d + "/list", keep or BIN, d + "/out", "--segments", str(len(nets)), "--without-loss-figure", *opt, "--"] + (cmd or ["cat", d + "/{n}.pcap"]), capture_output=True, text=True)
    rows = {f: [l.split("\t") for l in open(f"{d}/out/{f}").read().splitlines()] if os.path.exists(f"{d}/out/{f}") else [] for f in ("health.tsv", "closed/counts.tsv", "closed/questions.tsv")}
    return d, r, rows


def alerts(rows): return {(int(r[1]), r[3], int(r[4])) for r in rows["closed/counts.tsv"] if r[0] == "A"}
def field(rows, kind, n, key): return [int(dict(p.split("=") for p in r[3:] if "=" in p)[key]) for r in rows["closed/counts.tsv"] if r[0] == kind and (kind == "T" or int(r[3]) == n)]
def health(rows): return [dict(p.split("=", 1) for p in r[1:]) for r in rows["health.tsv"] if r[0] == "H"]


def clean(d, r):
    """No address, name or payload in anything written."""
    text = r.stdout + r.stderr if r else ""
    for root, _, fs in os.walk(d + "/out"):
        for f in fs: text += open(os.path.join(root, f), errors="replace").read()
    low = text.lower()
    bad = re.findall(r"\d+\.\d+\.\d+\.\d+|(?:[0-9a-f]{2}:){3}|[0-9a-f]{4}:[0-9a-f:]{4,}|fd99", low)
    bad += [w for w in ("192.168", "10.99", "secret", "2a0d", "http/1") if w in low.replace("http_responses", "")]
    return bad


HELLO, ELF = bytes([0, 0, 0, 1]), b"HTTP/1.1 200 OK\r\nX: " + SECRET + b"\r\n\r\n\x7fELF\x01\x01\x01" + bytes(9) + b"\x02\0\x28\0" + bytes(30)


def all_five(n, t=DAY0 + 60, via=None):
    x = Net(t)
    for k in range(6): x.tcp(DEV[n][2], NAS, DEV[n][1], f"192.168.77.{100 + k}", 42000, 445, 2)
    for k in range(33): x.out(n, 23, 2, to=f"93.184.217.{k + 1}", sp=43000 + k, via=via)
    x.back(n, 80, ELF, via=via)
    x.out(n, 23, 0x18, HELLO, sp=44000, via=via)
    x.upload(n, 52, via=via)
    return x


FIVE = {"117", "118", "slow", "elf_http", "mirai"}
d, r, w = run([all_five(13)])
ok("each rule alerts once, on the right device", alerts(w) == {(1, x, 13) for x in FIVE}, (alerts(w), r.stderr))
ok("the live test sees 5 of 5", health(w)[0]["test"] == "5/5" and not health(w)[0]["dead"], w["health.tsv"])
ok("nothing written names an address, name or payload", not clean(d, r), clean(d, r))
ok("files are for the owner only", all(os.stat(os.path.join(a, x)).st_mode & 0o077 == 0 for a, b, c in os.walk(d + "/out") for x in b + c))
ok("health says nothing about alerts", not re.search("rule|alert|118|slow=", open(d + "/out/health.tsv").read()))
q = [dict(p.split("=") for p in x[1:]) for x in w["closed/questions.tsv"]]
ok("one question per alert, with a 10-minute slot", len(q) == 5 and all(re.fullmatch(r"04:\d0", x["first"]) for x in q), q)

d, r, w = run([all_five(12, via=ROUTER)])
ok("a device behind the router's hardware address is counted", {x for _, x, n in alerts(w) if n == 12} == FIVE, alerts(w))

x = all_five(13)
x.f = [(t, b.replace(hw(DEV[13][2]), hw(GUEST)), n) for t, b, n in x.f]
d, r, w = run([x])
ok("another device on a listed address: dropped and counted", not alerts(w) and int(health(w)[0]["wrong_address"]) == len(x.f) == int(health(w)[0]["dropped"]), (alerts(w), health(w)))

x = Net()  # a guest does everything, also towards a listed device
for k in range(8): x.tcp(GUEST, DEV[11 + k % 6][2], "192.168.77.99", DEV[11 + k % 6][1], 42000, 445, 2)
for k in range(40): x.tcp(GUEST, ROUTER, "192.168.77.99", f"93.184.217.{k + 1}", 43000 + k, 23, 2)
d, r, w = run([x])
ok("a guest never alerts and is not written", not alerts(w) and not clean(d, r) and health(w)[0]["kept"] == "8", (alerts(w), health(w)))

x = Net()
for k in range(5): x.tcp(DEV[13][2], GUEST, DEV[13][1], f"192.168.77.{90 + k}", 42000, 22, 2)
d, r, w = run([x]); five = alerts(w)
x.tcp(DEV[13][2], GUEST, DEV[13][1], "192.168.77.99", 42000, 22, 2)
d, r, w = run([x])
ok("117: unlisted neighbours count as targets, 5 are quiet, 6 alert", not five and alerts(w) == {(1, "117", 13)}, (five, alerts(w)))

# IPv6
x = Net()
for k in range(6):  # neighbours whose IPv4 address is known count once, over IPv4 and IPv6
    m = f"0a:11:22:33:55:{k:02x}"
    x.ip(m, "ff:ff:ff:ff:ff:ff", f"192.168.77.{120 + k}", "255.255.255.255", 17, bytes(8))
for k in range(5): x.tcp(DEV[14][2], f"0a:11:22:33:55:{k:02x}", DEV[14][1], f"192.168.77.{120 + k}", 42000, 445, 2)
for k in range(5): x.tcp(DEV[14][2], f"0a:11:22:33:55:{k:02x}", f"{P6}::e", f"{P6}::{0x20 + k:x}", 42000, 445, 2)
d, r, w = run([x]); before = (alerts(w), field(w, "C", 14, "peers"))
x.tcp(DEV[14][2], "0a:11:22:33:55:05", f"{P6}::e", f"{P6}::25", 42000, 445, 2)
d, r, w = run([x])
ok("117 over IPv6, a neighbour counts once for both addresses", before == (set(), [5]) and alerts(w) == {(1, "117", 14)}, (before, alerts(w)))

x = Net()
x.tcp(DEV[11][2], ROUTER, f"{P6}::b", WEB6, 44000, 23, 0x18, HELLO)
x.tcp(ROUTER, DEV[11][2], WEB6, f"{P6}::b", 80, 40000, 0x18, ELF)
d, r, w = run([x])
ok("a public IPv6 address of a listed device counts as inside", alerts(w) == {(1, "mirai", 11), (1, "elf_http", 11)}, alerts(w))

for mb, want in ((49.5, 0), (50.5, 1)):
    x = Net(); x.upload(15, mb, six=True)
    d, r, w = run([x])
    v = [z for z in w["closed/counts.tsv"] if z[0] == "V"]
    ok(f"IPv6 upload of {mb} MB: not 118, shadow {want}", not alerts(w) and len(v) == want and field(w, "C", 15, "v6_up")[0] >= mb * 0.999e6, (alerts(w), v))
x = Net(); x.upload(15, 26, six=True, step=0.01); x.upload(15, 26, step=0.01)
d, r, w = run([x])
ok("26 MB over each: only the shadow meter alerts", not alerts(w) and [z[3:] for z in w["closed/counts.tsv"] if z[0] == "V"] == [["15", "also_without_ipv6=0"]], w["closed/counts.tsv"])
a = []
for k in (47000, 47300):  # 1,060 bytes each: 49.82 and 50.14 MB, so the header must be in the count
    x = Net()
    for _ in range(k): x.tcp(DEV[15][2], ROUTER, f"{P6}::f", WEB6, 41000, 443, 0x10, extra=1000, step=0.001)
    a.append(sum(z[0] == "V" for z in run([x])[2]["closed/counts.tsv"]))
ok("IPv6 headers count as bytes", a == [0, 1], a)
x = Net()
for _ in range(10): x.tcp(ROUTER, ROUTER, f"{P6}::77", WEB6, 41000, 443, 0x10, extra=980)
d, r, w = run([x])
ok("IPv6 behind the router is one total", field(w, "T", 0, "v6_unplaced") == [10400] and health(w)[0]["kept"] == "0", w["closed/counts.tsv"])

x = Net(); x.upload(16, 49.5)
y = Net(); y.upload(16, 50.5)
z = Net()
for _ in range(700): z.i = 5; z.out(16, 443, 0x10, extra=50000, ident=_); f = z.f[-1]; z.raw(f[1][:22] + b"\x3f" + f[1][23:], f[2], 0.001)
a = [alerts(run([v])[2]) for v in (x, y, z)]
ok("118 at its limit; a packet delivered twice counts once", a == [set(), {(1, "118", 16)}, set()], a)
x = Net(); x.upload(13, 30); x.f = [(t, b[:12] + struct.pack(">HH", 0x8100, 7) + b[12:], n + 4) for t, b, n in x.f]; x.upload(13, 21)
ok("tagged frames count with untagged ones", alerts(run([x])[2]) == {(1, "118", 13)})

x = Net(); x.back(13, 80, b"HTTP/1.1 200 OK\r\nX: " + b"a" * 1200 + ELF[ELF.index(b"\r\n\r\n"):])
y = Net(); y.back(14, 80, b"HTTP/1.1 200 OK\r\nX: " + b"a" * 1200 + b"\r\n\r\n"); y.back(14, 80, ELF[ELF.index(b"\x7fELF"):] + b"b" * 1300)
z = Net(); z.out(15, 23, 0x18, HELLO + b"b" * 1300); z.back(15, 80, ELF[ELF.index(b"\x7fELF"):] + b"b" * 1300)
a = [alerts(run([v])[2]) for v in (x, y, z)]
ok("a program behind a long header, or in the next packet, is seen", a == [{(1, "elf_http", 13)}, {(1, "elf_http", 14)}, set()], a)

# days
x, y = all_five(13, DAY0 + 86400 - 3600), Net(DAY0 + 86400 - 1)
y.out(13, 443, 2); y.t = DAY0 + 86400 + 5; y.out(13, 443, 2)
d, r, w = run([x, y, all_five(14, DAY0 + 86400 + 600), all_five(14, DAY0 + 86400 + 1200)])
ok("days start at 04:00; an alert in two segments is one device-day", {(a, c) for a, _, c in alerts(w)} == {(1, 13), (2, 14)} and [h["day"] for h in health(w)] == ["1", "1", "2", "2"], (alerts(w), health(w)))
x = Net(DAY0 + 10); x.out(11, 443, 2); x.out(11, 443, 2)
y = Net(DAY0 + 100); y.out(11, 443, 2); y.t = DAY0 + 700; y.out(11, 443, 2)
ok("a 10-minute slot split over two segments counts once", field(run([x, y])[2], "C", 11, "slots") == [1, 1])
x = Net(DAY0 - 1800); x.out(11, 443, 2); y = Net(DAY0 + 1800); y.out(11, 443, 2)
ok("the offset moves the day", [h["day"] for h in health(run([x, y], "--offset", "1")[2])] == ["1", "1"] and [h["day"] for h in health(run([x, y])[2])] == ["1", "2"])
x = Net(DAY0 + 1800); x.out(11, 443, 2); y = Net(DAY0 + 5400); y.out(11, 443, 2)
ok("and in the right direction", [h["day"] for h in health(run([x, y], "--offset", "-1")[2])] == ["1", "2"] and [h["day"] for h in health(run([x, y], "--offset", "1")[2])] == ["1", "1"])

ok("nothing is counted past the days agreed", [h["day"] for h in health(run([all_five(13, DAY0 + 86400 * k + 60) for k in (0, 1, 2, 3, 9)], "--days", "2")[2])] == ["1", "2"])
ok("more than 14 days cannot be asked for", run([Net()], "--days", "15")[1].returncode == 1)
x = Net(); [x.tcp(DEV[13][2], ROUTER, a, WEB6, 1, 443, 0x10) for a in (f"{P6}::d", "2a0d:9999::d", "fe80::d", "fd00::d")]
ok("a home prefix that changed is counted", field(run([x])[2], "T", 0, "v6_foreign") == [1])
x = all_five(13); y = all_five(13, DAY0 + 7200)
w = run([x, y])[2]
ok("one question for an alert in two segments of a day", len(w["closed/questions.tsv"]) == 5 and len(alerts(w)) == 5 and sum(r[0] == "A" for r in w["closed/counts.tsv"]) == 10)


def again(d, nets, *opt, lst=LIST, flag=("--resume",)):
    """A second run in the folder of the first, with its own captures, numbered on."""
    done = len([l for l in open(d + "/out/health.tsv") if l[0] == "B"]) if os.path.exists(d + "/out/health.tsv") else 0
    for i, n in enumerate(nets, done + 1): n.save(f"{d}/{i}.pcap")
    open(d + "/list", "w").write(lst)
    r = subprocess.run([BIN + "/homestudy", "run", d + "/list", BIN, d + "/out", "--segments", str(len(nets)), "--without-loss-figure", *flag, *opt, "--", "cat", d + "/{n}.pcap"], capture_output=True, text=True)
    return r, {f: [l.split("\t") for l in open(f"{d}/out/{f}").read().splitlines()] for f in ("health.tsv", "closed/counts.tsv", "closed/questions.tsv")}


d, r, w = run([all_five(13)], "--days", "3")
r, w = again(d, [all_five(13, DAY0 + 200), all_five(14, DAY0 + 86400 + 60), all_five(14, DAY0 + 86400 * 5)])
ok("a resumed run goes on in the same folder: days, agreed end, questions", [(h["day"], h["segment"]) for h in health(w)] == [("1", "1"), ("1", "2"), ("2", "3")] and len(w["closed/questions.tsv"]) == 10 and not clean(d, r), (health(w), r.stderr))
ok("and counts no 10 minutes twice", field(w, "C", 13, "slots")[:2] == [1, 0], field(w, "C", 13, "slots"))
a = [again(d, [Net()], lst=LIST + "device 60 tv 192.168.77.60 0a:00:00:00:00:60\n")[0], again(d, [Net()], lst=LIST.replace("13 computer", "13 phone"))[0], again(d, [Net()], flag=())[0]]
ok("no new device, no changed type, no old folder without the word", all(z.returncode == 1 and z.stderr.startswith("STOP") for z in a), [z.stderr for z in a])
r, w = again(d, [all_five(14, DAY0 + 86400 + 90000 // 10)], lst="".join(l + "\n" for l in LIST.splitlines() if not l.startswith("device 13")))
ok("a device may be taken out", r.returncode == 0 and health(w)[-1]["day"] == "2" and not [z for z in w["closed/counts.tsv"] if z[0] == "C" and z[2] == "4" and z[3] == "13"], r.stderr)

d, r, w = run([all_five(13)], "--days", "4")
keep = open(d + "/out/start.tsv").read(); before = open(d + "/out/health.tsv").read()
for name, text in (("gone", None), ("empty", ""), ("cut", keep[:4])):
    os.remove(d + "/out/start.tsv")
    if text is not None: open(d + "/out/start.tsv", "w").write(text)
    r, _ = again(d, [all_five(13, DAY0 + 9 * 86400)])
    ok(f"start file {name}: no second day 1", r.returncode == 1 and "start file" in r.stderr and open(d + "/out/health.tsv").read() == before, r.stderr)
    open(d + "/out/start.tsv", "w").write(keep)
# a power cut between the counts and the closing row, and in the middle of a line
open(d + "/out/health.tsv", "w").write(before[:before.index("H\t")] + "H\tday=1\tsegm")
r, w = again(d, [all_five(14, DAY0 + 86400 + 60)])
o = subprocess.run([sys.executable, "-I", os.path.join(os.path.dirname(os.path.abspath(__file__)), "score.py"), d + "/out"], capture_output=True, text=True).stdout
ok("after a cut line the study goes on, the cut day is failed and its alerts are shown", r.returncode == 0 and ["H", "day=1", "segm"] in w["health.tsv"] and "days 2: counted 0, frames lost 1, failed 1" in o and "on failed days 1 more" in o, (r.stderr, o))
src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "homestudy.rs")).read()
at = [src.rindex(z) for z in ('format!("C\\t', 'format!("A\\t', 'format!("T\\t', "counts.sync_all()", 'format!("H\\t', "health.sync_all()")]
ok("the closing rows are written last, each after the disk has the rest", at == sorted(at), at)
d = tempfile.mkdtemp(); open(d + "/list", "w").write(LIST); all_five(13).save(d + "/1.pcap"); all_five(13, DAY0 + 7200).save(d + "/2.pcap")
r = subprocess.run([BIN + "/homestudy", "run", d + "/list", BIN, d + "/out", "--segments", "2", "--", "cat", d + "/{n}.pcap"], capture_output=True, text=True)
g = open(d + "/out/health.tsv").read()
ok("a capture without a loss figure stops the study after its first segment", r.returncode == 1 and "no figure for lost frames" in r.stderr and g.count("\nH\t") == 1 and g.count("B\t") == 1, (r.stderr, g))

# faults
x, y = all_five(13), Net(DAY0 + 86400 + 60); y.out(13, 443, 2); x.f += y.f
d = tempfile.mkdtemp(); x.save(d + "/a"); t = time.time()
_, r, w = run([x, x], cmd=["sh", "-c", f"trap '' INT; cat {d}/a; exec sleep 60"])
ok(f"a capture that ignores the signal cannot hang the study ({time.time() - t:.0f} s)", time.time() - t < 45 and [h["lost"] for h in health(w)] == ["unknown"] * 2 and len(alerts(w)) == 5, (r.stderr, health(w)))
b = tempfile.mkdtemp()
for f in ("bulk", "slowscan", "dropscan"): os.symlink(f"{BIN}/{f}", f"{b}/{f}")
open(b + "/ctlscan", "w").write("#!/bin/sh\nexec sleep 20\n"); os.chmod(b + "/ctlscan", 0o755)
t = time.time(); _, r, w = run([x], "--patience", "3", keep=b)
ok("a counter that hangs stops the study aloud", r.returncode == 1 and r.stderr == "STOP, a counter does not answer\n" and time.time() - t < 10, r.stderr)
x = all_five(13)
d = tempfile.mkdtemp(); x.save(d + "/a")
fake = lambda s: ["sh", "-c", f"cat {d}/a; {s}"]
g = [health(run([x], cmd=fake(s))[2])[0]["lost"] for s in ("echo 7 packets dropped by kernel >&2; echo 2 packets dropped by interface >&2", "true")]
ok("lost frames are read from the capture program, else unknown", g == ["9", "unknown"], g)
b = tempfile.mkdtemp()
for f in ("bulk", "slowscan", "dropscan"): os.symlink(f"{BIN}/{f}", f"{b}/{f}")
open(b + "/ctlscan", "w").write("#!/bin/sh\nexit 3\n"); os.chmod(b + "/ctlscan", 0o755)
h = health(run([x], keep=b)[2])[0]
ok("a dead counter is named and fails the live test", h["dead"] == "ctlscan" and h["test"] == "0/5", h)
s = b + "/second"
open(s, "w").write(f"#!{sys.executable} -I\nimport sys\nb = sys.stdin.buffer.read()\nn = 13 if len(b) > 60000 and b[24:28] != (1700000000).to_bytes(4, 'little') else 250\nfor r in ('117', '118', 'slow', 'elf_http') + (('mirai',) if n == 250 else ()): print('ALERT', r, n, sep='\\t')\nif n == 250: print('ALERT\\t117\\t251\\nALERT\\tmirai\\t251')\n"); os.chmod(s, 0o755)
c = b + "/fc"
open(c, "w").write(f"#!{sys.executable} -I\nimport sys\nb = sys.stdin.buffer.read(); i, n = 24, 0\nwhile i < len(b): i += 16 + int.from_bytes(b[i + 8:i + 12], 'little'); n += 1\nprint('KEPT', n, sep='\\t'); print('DROPPED', 0, sep='\\t')\n"); os.chmod(c, 0o755)
d2, r, w = run([x], "--second", s, "--filter-check", c)
ok("the second counter is compared rule by rule, and the filter too", [z[3:] for z in w["closed/counts.tsv"] if z[0] == "X"] == [["117", "differ=0"], ["118", "differ=0"], ["slow", "differ=0"], ["elf_http", "differ=0"], ["mirai", "differ=1"]] and health(w)[0]["filter_agrees"] == "yes" and health(w)[0]["test_second"] == "5/5", (w["closed/counts.tsv"], health(w)))
t = open(s).read(); open(s, "w").write(t[:t.index("if n == 250: print(")])
ok("a counter that is blind over IPv6 fails the live test", health(run([x], "--second", s)[2])[0]["test_second"] == "3/5")
bad = 0
for l in (LIST + "device 13 phone 192.168.77.50 0a:00:00:00:00:50\n", LIST + "device 50 anna 192.168.77.50 0a:00:00:00:00:50\n", LIST + "device 50 phone 8.8.8.8 0a:00:00:00:00:50\n", LIST + f"device 50 phone 192.168.77.50 {ROUTER}\n", LIST.replace("router", "#router"), LIST + "nonsense\n", LIST + f"router {ROUTER}\n", LIST + "router a:b:c:d:e:f\n"):
    d3, r, w = run([x], lst=l)
    bad += r.returncode == 1 and r.stderr.startswith("STOP") and not clean(d3, r)
ok("a wrong list stops the run without naming an address", bad == 8, bad)
for i, data in enumerate((b"", b"junk" * 30, open(d + "/a", "rb").read()[:5000] + os.urandom(3000))):
    open(d + "/j", "wb").write(data)
    d3, r, w = run([x], cmd=["cat", d + "/j"])
    ok(f"damaged capture {i}: no address in any message", not clean(d3, r), clean(d3, r))
hard = resource.getrlimit(resource.RLIMIT_CORE)[1]; resource.setrlimit(resource.RLIMIT_CORE, (hard, hard))
d4 = tempfile.mkdtemp(); open(d4 + "/list", "w").write(LIST)
p = subprocess.Popen([BIN + "/homestudy", "run", d4 + "/list", BIN, d4 + "/out", "--segments", "2", "--without-loss-figure", "--", "sh", "-c", f"cat {d}/a; [ {{n}} = 1 ] || sleep 20"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
time.sleep(4); p.send_signal(signal.SIGABRT); so, se = p.communicate()  # a single SIGSEGV from outside does not end a Rust program
new = [os.path.join(a, f) for a, _, c in os.walk(d4) for f in c]
ok("after a real crash: no address, no core file", p.returncode == -signal.SIGABRT and not os.path.exists(f"/cores/core.{p.pid}") and not clean(d4, subprocess.CompletedProcess([], 0, so, se)) and len(new) == 5 and alerts({"closed/counts.tsv": [l.split("\t") for l in open(d4 + "/out/closed/counts.tsv").read().splitlines()]}), (new, so, se))

x = Net()
for k in range(20): x.out(13, 23, 2, to=f"100.64.3.{k + 1}", sp=43000 + k)
for k in range(20): x.out(13, 23, 2, to=f"93.184.217.{k + 1}", sp=44000 + k)
y = Net(); y.upload(13, 52, to="100.64.3.1")
a = [alerts(run([v])[2]) for v in (x, y)]
ok("100.64.0.0/10: not the internet for slow, but for 118, as in the kernel", a == [set(), {(1, "118", 13)}], a)

# the second counter beside ours, with IPv6
if len(sys.argv) > 2:
    def both(seed):
        rnd, x = random.Random(1000 + seed), Net()
        for k in range(8):  # most neighbours are known by IPv4 first, some only later
            if rnd.random() < .8: x.ip(f"0a:11:22:33:55:{k:02x}", "ff:ff:ff:ff:ff:ff", f"192.168.77.{120 + k}", "255.255.255.255", 17, bytes(8))
        for _ in range(rnd.randint(3, 8)):
            n, k, six = rnd.choice(list(DEV)), rnd.randint(0, 4), rnd.random() < .5
            me, web = (f"{P6}::{n:x}", WEB6) if six else (DEV[n][1], WEB)
            if k == 0: x.upload(n, rnd.uniform(35, 65), six=six, step=rnd.choice((0.01, 0.04)))
            if k == 1:
                for j in range(rnd.randint(4, 8)):
                    v = rnd.random() < .5
                    x.tcp(DEV[n][2], f"0a:11:22:33:55:{j:02x}", f"{P6}::{n:x}" if v else DEV[n][1], f"{P6}::{0x20 + j:x}" if v else f"192.168.77.{120 + j}", 42000, rnd.choice((22, 445)), 2, step=rnd.choice((1, 30)))
            if k == 2:
                for j in range(rnd.randint(28, 45)):
                    to = f"{rnd.choice(('100.64.3', '93.184.217', '93.184.217'))}.{j + 1}"
                    x.out(n, 23, 2, to=to, sp=43000 + j, step=rnd.choice((0.1, 15)))
                    if rnd.random() < .1: x.tcp(ROUTER, DEV[n][2], to, DEV[n][1], 23, 43000 + j, 0x12)
            if k == 3: x.tcp(ROUTER, DEV[n][2], web, me, 80, 40000, 0x18, rnd.choice((ELF, ELF, b"HTTP/1.1 200 OK\r\n\r\nhello")))
            if k == 4:
                x.tcp(DEV[n][2], ROUTER, me, web, 44000, 23, 0x18, rnd.choice((HELLO, HELLO + b"x", b"\0\0")))
                x.tcp(ROUTER, DEV[n][2], web, me, 23, 44000, 0x18, b"\0\0")
        _, r, w = run([x], "--second", os.path.abspath(sys.argv[2]))
        return sum(int(z[4].split("=")[1]) for z in w["closed/counts.tsv"] if z[0] == "X"), len(alerts(w)), health(w)[0]["test_second"], field(w, "T", 0, "v6_unnamed")[0], seed
    with concurrent.futures.ThreadPoolExecutor(4) as pool: got = list(pool.map(both, range(100)))
    ok(f"100 random homes with IPv6: the second counter agrees ({sum(g[1] for g in got)} alerts, {sum(g[3] > 0 for g in got)} homes with an unnamed neighbour)", all(g[0] == 0 and g[2] == "5/5" for g in got), [g for g in got if g[0] or g[2] != "5/5"])

    # and with one rule changed it must not agree: a second counter that does not see port 445
    w1 = b + "/changed"
    open(w1, "w").write(f"""#!{sys.executable} -I
import subprocess, sys
b = sys.stdin.buffer.read(); o, i = b[:24], 24
while i < len(b):
    n = 16 + int.from_bytes(b[i + 8:i + 12], "little"); f = b[i + 16:i + n]
    if not (f[12:14] == b"\\x08\\0" and f[36:38] == (445).to_bytes(2, "big")): o += b[i:i + n]
    i += n
subprocess.run([{os.path.abspath(sys.argv[2])!r}], input=o)
"""); os.chmod(w1, 0o755)
    _, r, w = run([all_five(13)], "--second", w1)
    ok("a second counter with one rule changed differs in that rule only", [z[3:] for z in w["closed/counts.tsv"] if z[0] == "X"] == [[x, f"differ={int(x == '117')}"] for x in ("117", "118", "slow", "elf_http", "mirai")] and health(w)[0]["test_second"] == "4/5", (w["closed/counts.tsv"], health(w)))

# the filter check beside ours, on frames of every kind
if len(sys.argv) > 3:
    fcheck = os.path.abspath(sys.argv[3])
    def frames(seed):
        rnd, x = random.Random(5000 + seed), Net()
        macs = [ROUTER, GUEST, NAS, "ff:ff:ff:ff:ff:ff", "33:33:00:00:00:01"] + [v[2] for v in DEV.values()]
        a4 = [v[1] for v in DEV.values()] + ["192.168.77.99", "192.168.77.255", "255.255.255.255", "224.0.0.251", "100.64.3.1", WEB]
        a6 = [f"{P6}::b", f"{P6}::77", "fe80::1", "ff02::1", "ff02::fb", WEB6]
        for _ in range(400):
            p = a6 if rnd.random() < .4 else a4
            n = rnd.choice(list(DEV))
            x.tcp(rnd.choice(macs) if rnd.random() < .6 else DEV[n][2], rnd.choice(macs + [ROUTER] * 6), DEV[n][1] if p is a4 and rnd.random() < .4 else rnd.choice(p), rnd.choice(p), 4000, 443, 0x10)
            t, f, l = x.f[-1]
            z = rnd.random()
            if z < .15: f = f[:12] + b"".join(rnd.choice((b"\x81\0\0\x07", b"\x88\xa8\0\x07", b"\x91\0\0\x07")) for _ in range(rnd.randint(1, 3))) + f[12:]
            elif z < .3: f = f[:rnd.randint(0, 60)]
            elif z < .35: f = f[:12] + rnd.choice((b"\x08\x06", b"\x86\xdd", b"\x08\0", b"\x88\xcc")) + f[14:]
            x.f[-1] = (t, f, l)
        if seed % 4 == 0: return [x, all_five(12, DAY0 + 86400 - 5, via=ROUTER)]  # over the end of a day
        return [x]
    def filt(seed, prog=fcheck):
        h = health(run(frames(seed), "--filter-check", prog)[2])
        return [z["filter_agrees"] for z in h], int(h[0]["kept"]), int(h[0]["dropped"])
    with concurrent.futures.ThreadPoolExecutor(4) as pool: got = list(pool.map(filt, range(60)))
    ok(f"60 random captures: the filter check agrees ({sum(g[1] for g in got)} kept, {sum(g[2] for g in got)} dropped)", all(set(g[0]) == {"yes"} for g in got) and min(min(g[1:]) for g in got) > 20, [(i, g) for i, g in enumerate(got) if set(g[0]) != {"yes"}][:5])
    w2 = b + "/changed2"  # one rule changed: a device behind the router is not taken for that device
    open(w2, "w").write(f"""#!{sys.executable} -I
import subprocess, sys
l = open(sys.argv[1]).read().replace("router {ROUTER}", "router 0a:00:00:00:00:99")
p = {b + "/list2"!r}; open(p, "w").write(l)
subprocess.run([{fcheck!r}, p], stdin=sys.stdin.buffer)
"""); os.chmod(w2, 0o755)
    d7, _, w = run([all_five(13), all_five(13, via=ROUTER)], "--filter-check", w2)
    h = [z["filter_agrees"] for z in health(w)]
    o = subprocess.run([sys.executable, "-I", os.path.join(os.path.dirname(os.path.abspath(__file__)), "score.py"), d7 + "/out"], capture_output=True, text=True).stdout
    ok("a filter check with one rule changed differs where that rule matters", h == ["yes", "NO"], h)
    ok("and the scorer reports it", "filter check: 2 segments compared, 1 differ" in o, o)

# the same alerts as the counters give without the runner, on random home traffic
def home(seed):
    rnd, x = random.Random(seed), Net()
    for _ in range(rnd.randint(2, 6)):
        n, k = rnd.choice(list(DEV)), rnd.randint(0, 4)
        if k == 0: x.upload(n, rnd.uniform(30, 70), step=rnd.choice((0.01, 0.03, 0.06)))
        if k == 1: [x.tcp(DEV[n][2], NAS, DEV[n][1], f"192.168.77.{100 + j}", 42000, rnd.choice((22, 445, 80)), 2, step=rnd.choice((1, 20))) for j in range(rnd.randint(3, 12))]
        if k == 2: [x.out(n, 23, 2, to=f"93.184.217.{j + 1}", sp=43000 + j, step=rnd.choice((0.1, 10))) for j in range(rnd.randint(25, 60))]
        if k == 3: x.back(n, 80, ELF if rnd.random() < .6 else b"HTTP/1.1 200 OK\r\n\r\nhello")
        if k == 4: x.out(n, 23, 0x18, HELLO if rnd.random() < .6 else HELLO + b"x", sp=44000)
    d5, r, w = run([x])
    want = set()
    for tool, rule in (("bulk", None), ("slowscan", "slow"), ("dropscan", "elf_http"), ("ctlscan", "mirai")):
        for l in subprocess.run([f"{BIN}/{tool}", "x"], stdin=open(d5 + "/1.pcap", "rb"), capture_output=True, text=True).stdout.splitlines():
            c = l.split("\t")
            if tool == "bulk" and c[0] == "A": want.add((1, c[2][:3], int(c[3].split(".")[3])))
            if tool == "slowscan" and c[0] == "R" and c[2] == "slow": want.add((1, rule, int(c[3].split(".")[3])))
            if tool in ("dropscan", "ctlscan") and c[0] == "E" and (c[3] == "elf_http" or c[3].startswith("mirai")): want.add((1, rule, int(c[4].split(".")[3])))
    return alerts(w) == want, len(want)


with concurrent.futures.ThreadPoolExecutor(5) as pool: got = list(pool.map(home, range(40)))
same, total = sum(a for a, _ in got), sum(b for _, b in got)
ok(f"40 random homes: same alerts as the counters alone ({total})", same == 40 and total > 40, (same, total))

# identity check
x = Net()
x.out(11, 443, 2); x.out(12, 443, 2, via=ROUTER); x.tcp(GUEST, ROUTER, DEV[13][1], WEB, 1, 443, 2); x.tcp(DEV[14][2], DEV[15][2], DEV[14][1], DEV[15][1], 1, 22, 2)
d6 = tempfile.mkdtemp(); x.save(d6 + "/1.pcap"); open(d6 + "/list", "w").write(LIST); os.mkdir(d6 + "/out")
r = subprocess.run([BIN + "/homestudy", "check", d6 + "/list", "60", "--", "cat", d6 + "/1.pcap"], capture_output=True, text=True)
o = r.stdout
ok("the identity check names what it cannot place", all(s in o for s in ("device 11 phone: own 1 router 0 wrong 0 ipv6 0: placed\n", "device 12 phone: own 0 router 1 wrong 0 ipv6 0: placed, behind", "device 13 computer: own 0 router 0 wrong 1 ipv6 0: NOT ITS", "device 16 tv: own 0 router 0 wrong 0 ipv6 0: NOT SEEN", "device 14 to device 15, 1", "loss figure: NOT READABLE, do not start")) and not clean(d6, r) and not os.listdir(d6 + "/out"), o)
rd, wr = os.pipe(); os.close(rd)
r = subprocess.run([BIN + "/homestudy", "check", d6 + "/list", "60", "--", "cat", d6 + "/1.pcap"], stdout=wr, stderr=subprocess.PIPE, text=True)
ok("a fault prints a line number and nothing else", r.returncode != 0 and re.fullmatch(r"STOP, a fault in the runner at line \d+\n", r.stderr), r.stderr)
print("PASS" if not fails else f"{fails} FAILED")
sys.exit(fails > 0)
