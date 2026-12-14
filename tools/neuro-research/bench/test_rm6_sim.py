#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Unit test for rm6_sim.py: the meter must behave like ratelimit::udp_flood_step on synthetic UDP frames.
Addresses are RFC 1918 / RFC 5737 documentation addresses only."""
import os, struct, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rm6_sim as r  # noqa: E402


def udp(src, dst, dport=5004, bcast=False):
    dmac = b"\xff" * 6 if bcast else b"\x02\x00\x00\x00\x00\x02"
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28, 0, 0, 64, 17, 0, bytes(src), bytes(dst))
    return dmac + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00" + ip + struct.pack("!HHHH", 40000, dport, 8, 0)


def run(frames):
    meters = {m: r.Meter() for m in r.MODES}
    for ts, fr in frames:
        r.feed(meters, fr, 1, ts)
    return {m: sum(1 for a in me.alerts if a[2] == "trip") for m, me in meters.items()}


A, B, BC, MC, NET = [192, 168, 1, 10], [192, 168, 1, 20], [192, 168, 1, 255], [239, 255, 255, 250], [198, 51, 100, 7]


def flood(src, dst, secs=5, pps=3000, **kw):
    return [(s + i / pps, udp(src, dst, **kw)) for s in range(secs) for i in range(pps)]


def test():
    # 1. LAN -> LAN unicast flood, no reply: only the R-M6 modes see it
    assert run(flood(A, B)) == {"current": 0, "rm6": 1, "rm6_l2": 1}
    # 2. the same with 1 reply per 10 frames: a conversation, nobody alerts
    f = flood(A, B) + [(s + i / 300, udp(B, A)) for s in range(5) for i in range(300)]
    assert run(sorted(f, key=lambda x: x[0])) == {"current": 0, "rm6": 0, "rm6_l2": 0}
    # 3. subnet-directed broadcast (x.x.x.255, Ethernet broadcast): rm6 alerts, rm6_l2 does not
    assert run(flood(A, BC, bcast=True)) == {"current": 0, "rm6": 1, "rm6_l2": 0}
    # 4. multicast is excluded everywhere
    assert run(flood(A, MC)) == {"current": 0, "rm6": 0, "rm6_l2": 0}
    # 5. LAN -> internet flood: every mode (the shipping rule) alerts
    assert run(flood(A, NET)) == {"current": 1, "rm6": 1, "rm6_l2": 1}
    # 6. 2,000 frames/s exactly is not over the threshold
    assert run(flood(A, B, pps=2000))["rm6"] == 0
    # 7. two flood seconds, a quiet second, two more: never 3 consecutive -> no alert
    f = flood(A, B, secs=2) + [(s + 3 + i / 3000, udp(A, B)) for s in range(2) for i in range(3000)] + [(6.0, udp(A, B))]
    assert run(f)["rm6"] == 0
    print("test_rm6_sim: 7/7 ok")


if __name__ == "__main__":
    test()
