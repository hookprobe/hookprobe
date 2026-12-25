# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 110: made-up captures for dropscan. Usage: test_dropscan.py <dropscan binary>. All addresses are examples."""
import random, struct, subprocess, sys

L, P = (192, 168, 1, 5), (203, 0, 113, 9)
ELF = b"\x7fELF\x01\x01\x01" + b"\0" * 9 + b"\2\0\x28\0" + b"x" * 40
OK = b"HTTP/1.1 200 OK\r\nServer: x\r\n\r\n"


def fr(src, dst, sp, dp, b):
    t = struct.pack(">HHIIBBHHH", sp, dp, 0, 0, 0x50, 24, 0, 0, 0) + b
    return b"\0" * 12 + b"\x08\0" + struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(t), 0, 0, 64, 6, 0, bytes(src), bytes(dst)) + t


def run(frames, *a):
    o = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for i, x in enumerate(frames):
        o += struct.pack("<IIII", 86400 * 10 + i, 0, len(x), len(x)) + x
    r = subprocess.run([sys.argv[1], "t", *a], input=o, capture_output=True)
    assert r.returncode == 0, r.stderr.decode()
    return [l.split("\t")[3] for l in r.stdout.decode().splitlines() if l[0] == "E"]


CASES = [
    ("program in the header's frame", [fr(P, L, 80, 1, OK + ELF)], ["elf_http"]),
    ("program in the next frame", [fr(P, L, 80, 1, OK), fr(P, L, 80, 1, ELF)], ["elf_http"]),
    ("the same flow counts once", [fr(P, L, 80, 1, OK + ELF)] * 3, ["elf_http"]),
    ("no HTTP header before it", [fr(P, L, 4000, 1, ELF)], ["elf_raw"]),
    ("program deeper in the body", [fr(P, L, 80, 1, OK + b"abc" + ELF)], []),
    ("the four letters alone", [fr(P, L, 80, 1, OK + b"\x7fELF is a file format, says this page")], []),
    ("a web page", [fr(P, L, 80, 1, OK + b"<html>wget</html>")], []),
    ("a script", [fr(P, L, 80, 1, OK + b"#!/bin/sh\necho")], ["script_http"]),
    ("chunked body (missed, known limit)", [fr(P, L, 80, 1, b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n40\r\n" + ELF)], []),
    ("/alarm is not a processor name", [fr(L, P, 1, 80, b"GET /alarm HTTP/1.1\r\nHost: a.example\r\n\r\n")], []),
    ("bot.arm7 is", [fr(L, P, 1, 80, b"GET /b/bot.arm7 HTTP/1.1\r\nHost: a.example\r\n\r\n")], ["arch_name"]),
]
bad = [(n, g) for n, f, w in CASES if (g := run(f)) != w]
assert run([fr(P, L, 80, 1, OK + ELF)], "--before-day", "10") == [], "the day cut"
rnd = random.Random(110)
fuzz = []
for _ in range(100_000):
    f = bytearray(fr(P, L, 80, rnd.randrange(65536), OK + ELF))
    for _ in range(rnd.randrange(1, 6)):
        f[rnd.randrange(12, len(f))] = rnd.randrange(256)
    fuzz.append(bytes(f[: rnd.randrange(1, len(f) + 1)]))
run(fuzz)
print("FAIL" if bad else "PASS", len(CASES), "cases, the day cut, 100000 damaged frames", bad)
sys.exit(bool(bad))
