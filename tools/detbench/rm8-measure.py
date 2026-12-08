#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# rm8-measure.py <pcap or pcap.gz>...: Neuro doc 94 R-M8 candidate meter measured on BENIGN captures.
# Per LAN host and per second: frames received (any protocol, IPv4) and frames sent. Reports the distribution and how
# often each candidate (in-rate T, asymmetry R = in / (out + 1), sustained S seconds) would trip.
import collections, gzip, struct, sys


def lan(a):
    return a[0] == 10 or (a[0] == 192 and a[1] == 168) or (a[0] == 172 and 16 <= a[1] < 32)


def frames(path):
    f = gzip.open(path, "rb") if path.endswith(".gz") else open(path, "rb")
    gh = f.read(24)
    if len(gh) < 24:
        return
    magic = struct.unpack("<I", gh[:4])[0]
    e = "<" if magic in (0xA1B2C3D4, 0xA1B23C4D) else ">"
    nano = magic in (0xA1B23C4D, 0x4D3CB2A1)
    link = struct.unpack(e + "I", gh[20:24])[0]
    while True:
        h = f.read(16)
        if len(h) < 16:
            break
        ts, tf, incl, _orig = struct.unpack(e + "IIII", h)
        d = f.read(incl)
        if len(d) < incl:
            break
        yield ts, link, d


def ipv4(link, d):
    if link == 1:  # Ethernet, optional 802.1Q tags
        off, et = 12, None
        while off + 2 <= len(d):
            et = struct.unpack(">H", d[off:off + 2])[0]
            if et in (0x8100, 0x88A8):
                off += 4
                continue
            off += 2
            break
        if et != 0x0800:
            return None
        ip = d[off:]
    elif link in (101, 228):  # raw IPv4
        ip = d
    elif link == 113:  # Linux cooked
        if struct.unpack(">H", d[14:16])[0] != 0x0800:
            return None
        ip = d[16:]
    else:
        return None
    if len(ip) < 20 or ip[0] >> 4 != 4:
        return None
    ihl = (ip[0] & 15) * 4
    frag = struct.unpack(">H", ip[6:8])[0] & 0x1FFF
    sp = dp = 0
    flags = icmp_type = -1
    if frag == 0 and ip[9] in (6, 17) and len(ip) >= ihl + 4:
        sp, dp = struct.unpack(">HH", ip[ihl:ihl + 4])
        if ip[9] == 6 and len(ip) >= ihl + 14:
            flags = ip[ihl + 13]
    if frag == 0 and ip[9] == 1 and len(ip) > ihl:
        icmp_type = ip[ihl]
    return ip[12:16], ip[16:20], ip[9], sp, dp, flags, icmp_type


def main():
    cnt = collections.defaultdict(lambda: [0, 0])  # (host, second) -> [in, out]
    proto_in = collections.defaultdict(collections.Counter)
    n = 0
    spoke, unans = {}, collections.Counter()
    for p in sys.argv[1:]:
        for ts, link, d in frames(p):
            r = ipv4(link, d)
            if not r:
                continue
            s, t, pr, sp, dp, flags, ity = r
            n += 1
            # the conversation view: what the host INITIATES marks the pair (host, peer, proto); any send that is not a
            # reaction marks the flow. A reaction (TCP RST, ICMP echo reply or error) marks nothing: a flood's victim
            # answering it must not make the flood look like a conversation. (Same policy as kernel rule 135.)
            if lan(s):
                rst = pr == 6 and flags >= 0 and flags & 0x04
                syn_only = pr == 6 and flags >= 0 and flags & 0x12 == 0x02
                reaction = rst or (pr == 1 and ity != 8)
                if not reaction:
                    spoke[(bytes(s), bytes(t), pr, sp, dp)] = ts
                if syn_only or pr == 17 or (pr == 1 and ity == 8):
                    spoke[(bytes(s), bytes(t), pr, 0, 0)] = ts
            if lan(t) and t[3] not in (0, 255):
                k = (bytes(t), bytes(s), pr, dp, sp) if sp or dp else (bytes(t), bytes(s), pr, 0, 0)
                last = spoke.get(k)
                if last is None or ts - last > 30:
                    unans[(bytes(t), ts)] += 1
            if lan(t) and t[3] not in (0, 255):
                cnt[(bytes(t), ts)][0] += 1
                proto_in[(bytes(t), ts)][pr] += 1
            if lan(s):
                cnt[(bytes(s), ts)][1] += 1
    secs = len({k[1] for k in cnt})
    print(f"IPv4 frames {n}, seconds with traffic {secs}, LAN hosts {len({k[0] for k in cnt})}")
    ins = sorted((v[0] for v in cnt.values()), reverse=True)
    print("top per-host-second in-rates:", ins[:10])
    for q in (0.999, 0.9999):
        print(f"  p{q*100:g} in-rate: {ins[int(len(ins) * (1 - q))] if ins else 0}")
    top = sorted(cnt.items(), key=lambda kv: -kv[1][0])[:8]
    for (h, ts), (i, o) in top:
        print(f"  {'.'.join(map(str, h))} t={ts} in={i} out={o} ratio={i / (o + 1):.1f} protos={dict(proto_in[(h, ts)].most_common(3))}")
    by_host = collections.defaultdict(dict)
    for (h, ts), v in cnt.items():
        by_host[h][ts] = v
    print("candidate (T in/s, R in/(out+1), S s sustained): trips on this benign data")
    for T in (200, 500, 1000, 2000):
        for R in (4, 8, 16):
            for S in (3, 5):
                trips = 0
                for h, m in by_host.items():
                    run, prev = 0, None
                    for ts in sorted(m):
                        i, o = m[ts]
                        if i > T and i > R * (o + 1):
                            run = run + 1 if prev == ts - 1 else 1
                            prev = ts
                            if run == S:
                                trips += 1
                        else:
                            run, prev = 0, None
                print(f"  T={T:5} R={R:2} S={S}: {trips}")


    u = sorted(unans.items(), key=lambda kv: -kv[1])
    print("conversation view: top per-host-second frames that are in no conversation the host spoke in (30 s):")
    for (h, ts), c in u[:8]:
        print(f"  {'.'.join(map(str, h))} t={ts} unanswered={c} (all in {cnt[(h, ts)][0]})")
    uh = collections.defaultdict(dict)
    for (h, ts), c in unans.items():
        uh[h][ts] = c
    for T in (50, 100, 200, 500, 1000):
        for S in (1, 3, 5):
            trips = 0
            for h, m in uh.items():
                run, prev = 0, None
                for ts in sorted(m):
                    if m[ts] > T:
                        run = run + 1 if prev == ts - 1 else 1
                        prev = ts
                        if run == S:
                            trips += 1
                    else:
                        run, prev = 0, None
            print(f"  unanswered T={T:4} S={S}: {trips}")


main()
