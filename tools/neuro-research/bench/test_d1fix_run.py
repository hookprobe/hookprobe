#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 61 §10 (D1-fix): synthetic test for d1fix_run.py (made-up names). Run: <venv python> -I test_d1fix_run.py"""
import os, struct, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import d1fix_run as F  # noqa: E402


def q(name, qtype):
    body = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack(">HH", qtype, 1)
    return struct.pack(">HHHHHH", 7, 0x0100, 1, 0, 0, 0) + body


def test_qtype():
    assert F.qtype_of(q("mail.example.com", 15)) == "MX"
    assert F.qtype_of(q("a.example.com", 28)) == "AAAA"
    assert F.qtype_of(b"\x00" * 5) == "?"


def test_rules_and_floors():
    benign = [dict(src="unsw", host="d", role="benign", hour=h, n=5, fail=0.0, n_mx=0, n_dga=0) for h in range(100)]
    benign += [dict(src="ctu1", host="n", role="normal", hour=h, n=50, fail=0.05, n_mx=0, n_dga=1) for h in range(50)]
    t = F.thresholds(benign)
    assert t["n_mx"] == 20 and t["n_dga"] == 3, t                     # floors win over all-zero benign
    spam = dict(n=500, fail=0.1, n_mx=400, n_dga=0)
    dga = dict(n=200, fail=0.9, n_mx=0, n_dga=40)
    quiet = dict(n=30, fail=0.0, n_mx=2, n_dga=1)
    assert F.fires(spam, t)["R2mx"] and F.fires(dga, t)["R3"] and not any(F.fires(quiet, t).values())


if __name__ == "__main__":
    for k, f in sorted(globals().items()):
        if k.startswith("test_"):
            f(); print("ok", k)
