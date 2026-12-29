#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The kernel's bench counter "upload to a new place" (newplace.rs, Neuro doc 122), tried through the kernel's own packet path: made-up
recordings of one smart-home device each, with days of ordinary traffic before the upload, and the expected answer of each fixed beforehand.

Usage: newplace_cases.py make DIR            one recording per case; prints the arguments for tools/detbench/pcap2hqdb.py
       newplace_cases.py check CONSOLE.txt   the raw console of a replay kernel built with the feature devcounts
       newplace_cases.py --selftest
The counter judges only devices that the device identification calls single-purpose. A replay has no identification, so the replay
kernel needs one throwaway line that gives the addresses 10.99.0.x that class (doc 140). Never commit that line."""
import ipaddress, os, re, struct, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gap_cases as G  # noqa: E402
H, DAY, MB = 3600.0, 86400.0, 8
KNOWN, OTHER = ("cloud.example-cam.com", "93.184.216.34"), ("files.example-drop.net", "93.184.217.60")
# case: (must the counter report?, what it is). The device learns for 3 days; a place is new for 24 hours; the limit is 1 MB.
CASES = {
    "new-name": (True, "day 5: 8 MB to a name the device never used"),
    "new-bare": (True, "day 5: 8 MB to an address it never looked up"),
    "new-name-v6": (True, "day 5: 8 MB over IPv6 to a name it never used"),
    "known-place": (False, "day 5: 8 MB to the place it has used every day"),
    "known-new-addr": (False, "day 5: 8 MB to the known name, which now answers with another address"),
    "learning": (False, "day 1: 8 MB to a new name, while the device is still learning"),
    "small": (False, "day 5: 0.5 MB to a new name, below the limit"),
    "patient": (False, "day 5: one frame to a new name, the 8 MB 25 hours later: the known blind spot of doc 122"),
}


def case(n, k):
    """the frames of a case as (seconds, frame); k numbers the device"""
    me, mac, me6 = "10.99.0.%d" % (20 + k), bytes([2, 0, 0, 0, 1, k]), "2001:db8:ff00::%x" % (0x100 + k); F = []
    def talk(t, d, sp=40000): F.append((t, G.ip(me, d, 6, G.tcp(sp, 443, 1, 0, 2), mac, G.GW)))
    def lookup(t, q, answer, sp):
        a = ipaddress.ip_address(answer); ty = 1 if a.version == 4 else 28; Q = G.name(q) + struct.pack(">HH", ty, 1)
        F.append((t, G.ip(me, "9.9.9.9", 17, G.udp(sp, 53, struct.pack(">6H", sp, 0x100, 1, 0, 0, 0) + Q), mac, G.GW)))
        F.append((t + .02, G.ip("9.9.9.9", me, 17, G.udp(53, sp, struct.pack(">6H", sp, 0x8180, 1, 1, 0, 0) + Q + struct.pack(">HHHIH", 0xc00c, ty, 1, 60, len(a.packed)) + a.packed), G.GW, mac)))
    def upload(t0, d, mb, secs=120.0):
        v6 = ":" in d; body = bytes(1492 - (60 if v6 else 40)); c = int(mb * 1e6 / 1492)
        for i in range(c): F.append((t0 + secs * i / c, G.ip(me6 if v6 else me, d, 6, G.tcp(42000, 443, 1 + i * len(body) & 0xffffffff, 1, 16, body), mac, G.GW)))
    for i in range(0, 6 * 4):                                                   # six days of ordinary life: a lookup and a contact every six hours
        lookup(i * 6 * H, KNOWN[0], KNOWN[1], 5000 + i); talk(i * 6 * H + 1, KNOWN[1], 40000 + i)
    t = 4 * DAY + 2 * H                                                         # day 5, two hours in
    if n == "new-name": lookup(t, *OTHER, 5900); upload(t + 1, OTHER[1], MB)
    elif n == "new-bare": upload(t + 1, OTHER[1], MB)
    elif n == "new-name-v6": lookup(t, OTHER[0], "2606:2800:220:1::60", 5900); upload(t + 1, "2606:2800:220:1::60", MB)
    elif n == "known-place": upload(t + 1, KNOWN[1], MB)
    elif n == "known-new-addr": lookup(t, KNOWN[0], "93.184.218.77", 5900); upload(t + 1, "93.184.218.77", MB)
    elif n == "learning": lookup(2 * H, *OTHER, 5900); upload(2 * H + 1, OTHER[1], MB)
    elif n == "small": lookup(t, *OTHER, 5900); upload(t + 1, OTHER[1], 0.5)
    elif n == "patient": lookup(t, *OTHER, 5900); talk(t + 1, OTHER[1], 42000); upload(t + 25 * H, OTHER[1], MB)
    return sorted(F, key=lambda x: x[0])


def make(d):
    os.makedirs(d, exist_ok=True)
    for k, n in enumerate(CASES):
        with open(os.path.join(d, n + ".pcap"), "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
            for t, p in case(n, k): f.write(struct.pack("<IIII", 1767225600 + k * 7 * 86400 + int(t), int(t % 1 * 1e6), len(p), len(p)) + p)   # a week apart: time only runs forward
    print(" ".join("%s:%s" % (G.LABEL(n), os.path.join(d, n + ".pcap")) for n in CASES))


def check(text):
    said = {int(x) for x in re.findall(r"\[NEWPLACE\] report \| device 10\.99\.0\.(\d+) ", text)}; ok = True
    for k, (n, (want, what)) in enumerate(CASES.items()):
        got = 20 + k in said; ok &= got == want
        print("%-15s wanted %-6s got %-6s %s  %s" % (n, "report" if want else "quiet", "report" if got else "quiet", "ok   " if got == want else "WRONG", what))
    print("%d of %d as wanted" % (sum((20 + k in said) == w for k, (w, _) in enumerate(CASES.values())), len(CASES)))
    return ok


def selftest():
    for k, n in enumerate(CASES):
        F = case(n, k); assert F == sorted(F, key=lambda x: x[0]) and all(len(p) <= 1514 for _, p in F), n
        up = sum(len(p) - 14 for t, p in F if len(p) > 1000)
        assert (up > 7.9e6) == (n != "small") and (n != "small" or 4e5 < up < 6e5), (n, up)
    assert sum(w for w, _ in CASES.values()) == 3
    t = " [NEWPLACE] report | device 10.99.0.20 sent 1 bytes\n [NEWPLACE] report | device 10.99.0.21 sent\n [NEWPLACE] report | device 10.99.0.22 sent\n"
    assert check(t) and not check(t + " [NEWPLACE] report | device 10.99.0.27 sent\n") and not check("")
    print("PASS")


if __name__ == "__main__":
    A = sys.argv[1:]
    if A[0] == "--selftest": selftest()
    elif A[0] == "make": make(A[1])
    else: sys.exit(0 if check(open(A[1], errors="replace").read()) else 1)
