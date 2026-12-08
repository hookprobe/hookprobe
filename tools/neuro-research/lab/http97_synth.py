#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 97 section 9: a SYNTHETIC CSE-CIC-IDS2018-like pcap.zip for the mechanics check only. Never the real data.

Members: the victim's capture (pcapng), a client's capture (classic pcap), a README (not a pcap; must be skipped).
  attacker 18.218.115.60 -> victim 172.31.69.28: a web brute force (12 distinct passwords), 3 h later an XSS
     (`<script>` in the query), 3 h later a SQL injection (UNION SELECT)
  benign client 172.31.64.17 -> victim: ordinary GETs (in both captures: must count as one pair)
  benign client -> an outside server: an ad beacon whose parameters carry a bare `javascript:` and `onload=` (v4
     flags it as xss, v5 must not), and a cookie `; id=` (v3 flags it as cmdi)
  an internet scanner 45.33.32.156 -> victim: sensitive-path probing (H4; a public-source incident, outside P1)
Usage: http97_synth.py <out dir> [--one-session | --no-pcap]   -> <out dir>/pcap.zip
"""
import struct, sys, zipfile

ATT, VIC, CLI, EXT, SCAN = [18, 218, 115, 60], [172, 31, 69, 28], [172, 31, 64, 17], [52, 1, 2, 3], [45, 33, 32, 156]


def ip(s, d, l4): return struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 0, 0, 64, 6, 0, bytes(s), bytes(d)) + l4
def tcp(sp, dp, pl): return struct.pack(">HHIIBBHHH", sp, dp, 1, 1, 0x50, 0x18, 1024, 0, 0) + pl
def eth(p): return b"\x02" * 6 + b"\x04" * 6 + b"\x08\x00" + p


def pair(t, s, d, sp, target, headers=b"", code=b"200"):
    req = eth(ip(s, d, tcp(sp, 80, b"GET " + target + b" HTTP/1.1\r\nHost: x\r\n" + headers + b"\r\n")))
    rsp = eth(ip(d, s, tcp(80, sp, b"HTTP/1.1 " + code + b" OK\r\n\r\n")))
    return [(t, req), (t + .01, rsp)]


def classic(frames):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for ts, f in sorted(frames, key=lambda x: x[0]):
        out += struct.pack("<IIII", int(ts), int(round((ts % 1) * 1e6)), len(f), len(f)) + f
    return out


def pcapng(frames):
    def blk(t, body):
        body += b"\0" * (-len(body) % 4)
        return struct.pack("<II", t, 12 + len(body)) + body + struct.pack("<I", 12 + len(body))
    out = blk(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)) + blk(1, struct.pack("<HHI", 1, 0, 262144))
    for ts, f in sorted(frames, key=lambda x: x[0]):
        us = int(round(ts * 1e6))
        out += blk(6, struct.pack("<IIIII", 0, us >> 32, us & 0xFFFFFFFF, len(f), len(f)) + f)
    return out


t0 = 1519308000                                                     # 2018-02-22 14:00 UTC
one = "--one-session" in sys.argv
victim, client, sp = [], [], [40000]
def nsp():
    sp[0] += 1; return sp[0]
for i in range(12):
    victim += pair(t0 + i, ATT, VIC, nsp(), b"/dvwa/vulnerabilities/brute/?username=admin&password=g%d&Login=Login" % i)
dx = 60 if one else 3 * 3600
for i in range(5):
    victim += pair(t0 + dx + i, ATT, VIC, nsp(), b"/dvwa/vulnerabilities/xss_r/?name=%3Cscript%3Ealert(1)%3C%2Fscript%3E")
for i in range(5):
    victim += pair(t0 + 2 * dx + i, ATT, VIC, nsp(), b"/dvwa/vulnerabilities/sqli/?id=1%27+UNION+SELECT+user,password+FROM+users--")
for i in range(30):
    f = pair(t0 + 600 + i * 300, CLI, VIC, nsp(), b"/intranet/page%d" % (i % 5))
    victim += f; client += f
for i in range(30):
    client += pair(t0 + 700 + i * 300, CLI, EXT, nsp(),
                   b"/beacon?u=javascript:void(0)&ev=onload=1&r=%d" % i, b"Cookie: a=1; id=7\r\n")
for i, p in enumerate((b"/.env", b"/.git/config", b"/wp-login.php", b"/phpmyadmin/")):
    victim += pair(t0 + 5000 + i, SCAN, VIC, nsp(), p, code=b"404")
with zipfile.ZipFile(sys.argv[1] + "/pcap.zip", "w", zipfile.ZIP_DEFLATED) as z:
    z.writestr("pcap/README.txt", b"not a capture\n")
    if "--no-pcap" not in sys.argv:
        z.writestr("pcap/capVICTIM-172.31.69.28", pcapng(victim))
        z.writestr("pcap/capCLIENT-172.31.64.17", classic(client))
