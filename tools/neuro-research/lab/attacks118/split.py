# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Split the lab capture into one file per attacker (by its network card address), for the kernel replay."""
import os, struct, sys
src, who, out = sys.argv[1:4]; os.makedirs(out, exist_ok=True)
names = dict(reversed(l.rstrip("\n").split("\t")) for l in open(who))
d = open(src, "rb").read(); assert d[:4] == b"\xd4\xc3\xb2\xa1" and struct.unpack("<I", d[20:24])[0] == 1
recs, o, mac = [], 24, {}
while o + 16 <= len(d):
    n, w = struct.unpack("<II", d[o + 8:o + 16]); f = d[o + 16:o + 16 + n]; recs.append((d[o:o + 16], f, w)); o += 16 + n
    if f[12:14] == b"\x08\0": mac.setdefault(".".join(map(str, f[26:30])), f[6:12])
of = {mac[ip]: nm for ip, nm in names.items() if ip in mac}; files, cnt, big = {}, {}, {}
for h, f, w in recs:
    nm = of.get(f[6:12]) or of.get(f[:6])
    if nm:
        files.setdefault(nm, [d[:24]]).extend((h, f)); cnt[nm] = cnt.get(nm, 0) + 1; big[nm] = big.get(nm, 0) + (w > 1518)
for nm in names.values():
    if nm in files: open(f"{out}/{nm}.pcap", "wb").write(b"".join(files[nm]))
    print(nm, cnt.get(nm, 0), "too big:", big.get(nm, 0))
