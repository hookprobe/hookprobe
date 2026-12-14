#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 95 section 9: SYNTHETIC Thursday/Monday pcaps for the mechanics check only (a brute-force, an XSS and a SQLi
burst at the scheduled UTC times, plus other traffic; a benign Monday). Never the real data.
Usage: http95_synth.py <out dir>   (then write SHA256SUMS there and run http95_run.sh <out> <dir>)"""
import struct, sys
A, V, C, W = [172,16,0,1], [192,168,10,50], [192,168,10,9], [192,168,10,3]
def ip(s, d, l4): return struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20+len(l4), 0, 0, 64, 6, 0, bytes(s), bytes(d)) + l4
def tcp(sp, dp, pl): return struct.pack(">HHIIBBHHH", sp, dp, 1, 1, 0x50, 0x18, 1024, 0, 0) + pl
def eth(p): return b"\x02"*6 + b"\x04"*6 + b"\x08\x00" + p
def req(s, d, sp, path): return eth(ip(s, d, tcp(sp, 80, b"GET " + path + b" HTTP/1.1\r\nHost: x\r\nUser-Agent: Mozilla/5.0\r\n\r\n")))
def rsp(s, d, sp, code): return eth(ip(d, s, tcp(80, sp, b"HTTP/1.1 " + code + b" OK\r\n\r\n")))
def write(path, fr):
    with open(path, "wb") as o:
        o.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for ts, f in sorted(fr, key=lambda x: x[0]):
            o.write(struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(f), len(f)) + f)
day = 1499299200   # 2017-07-06 00:00 UTC
th = []
for i in range(200):                      # brute force 12:30 UTC: repeated GET login, 200s
    t = day + 12*3600 + 1800 + i; sp = 40000 + i
    th += [(t, req(A, V, sp, b"/dvwa/vulnerabilities/brute/?username=admin&password=p%d&Login=Login" % i)), (t + .01, rsp(A, V, sp, b"200"))]
for i in range(5):                        # xss 13:20 UTC
    t = day + 13*3600 + 1200 + i; sp = 41000 + i
    th += [(t, req(A, V, sp, b"/dvwa/vulnerabilities/xss_r/?name=%3Cscript%3Ealert(1)%3C/script%3E")), (t + .01, rsp(A, V, sp, b"200"))]
for i in range(5):                        # sqli 13:40 UTC
    t = day + 13*3600 + 2400 + i; sp = 42000 + i
    th += [(t, req(A, V, sp, b"/dvwa/vulnerabilities/sqli/?id=1'+UNION+SELECT+user,password+FROM+users--")), (t + .01, rsp(A, V, sp, b"200"))]
for i in range(300):                      # other: an ordinary client browsing another server
    t = day + 12*3600 + i * 20; sp = 43000 + i
    th += [(t, req(C, W, sp, b"/index%d.html" % (i % 7))), (t + .01, rsp(C, W, sp, b"200"))]
write(sys.argv[1] + "/Thursday-WorkingHours.pcap", th)
mo = []
for i in range(500):
    t = day - 3*86400 + 12*3600 + i * 30; sp = 44000 + i
    mo += [(t, req(C, W, sp, b"/news/%d" % (i % 11))), (t + .01, rsp(C, W, sp, b"200"))]
write(sys.argv[1] + "/Monday-WorkingHours.pcap", mo)
