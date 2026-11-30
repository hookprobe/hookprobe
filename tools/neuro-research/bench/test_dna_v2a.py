#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 61 D0: synthetic tests for dna_v2a (no dataset). Run: python3 -I test_dna_v2a.py"""
import math, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dna_features as D  # noqa: E402
import dna_v2a as V  # noqa: E402

H = "10.0.0.5"


def fl(dst, port, proto="udp", bo=60, bi=120, src=H, t="2020-01-01T10:00:01"):
    return {"type": "flow", "ts": t, "src_ip": src, "dst_ip": dst, "dst_port": port, "proto": proto,
            "bytes_out": bo, "bytes_in": bi, "conn_state": "SF", "orig_pkts": 1, "duration": 0.1}


def vec(events, cls):
    a = cls({"window_id": "w", "dataset": "t", "capture": "c", "host": H, "hour": "h", "split": "dev"})
    a.add({"events": events, "labels": {"benign": len(events)}})
    return a.vector()["x"]


EV = [fl("10.0.0.1", 53), fl("10.0.0.1", 53, bi=0), fl("8.8.8.8", 53, proto="tcp", bo=100, bi=900),
      fl("1.2.3.4", 443), fl("1.2.3.5", 443), fl("1.2.3.6", 23), fl("1.2.3.7", 53, src="1.2.3.7") | {"dst_ip": H}]


def test_first_32_unchanged():
    assert vec(EV, V.AggV2a)[:32] == vec(EV, D.Agg)


def test_dns_features():
    x = vec(EV, V.AggV2a)[32:]
    assert len(x) == 7 == len(V.V2A)
    lg = math.log1p
    want = [lg(3), 1 / 3, lg(2), 1 / 3, 1 / 3, lg((180 + 60 + 1000) / 3), lg(3 / 4)]   # inbound DNS flow ignored
    assert all(abs(a - round(b, 5)) < 1e-9 for a, b in zip(x, want)), (x, want)


def test_no_dns_is_zero_except_ratio():
    x = vec([fl("1.2.3.4", 443), fl("1.2.3.5", 80)], V.AggV2a)[32:]
    assert x[:6] == [0.0] * 6 and abs(x[6] - round(math.log1p(2), 5)) < 1e-9


def test_feature_names():
    assert V.FEATURES[:32] == list(D.FEATURES) and len(V.FEATURES) == 39


if __name__ == "__main__":
    for k, f in sorted(globals().items()):
        if k.startswith("test_"):
            f(); print("ok", k)
