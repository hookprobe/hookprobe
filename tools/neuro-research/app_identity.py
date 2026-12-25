#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Can the gateway name a connection whose name is hidden? (ADR 0089 D7)

The pre-registration is docs/research/knir-app-identity-preregistration-2026-12-25.md; the definitions,
the six predictors and the four rules are there and are not repeated here.

  python3 -I app_identity.py --selftest
  python3 -I app_identity.py <captures dir> --macs <device list> --split <first test file> --out result.json

Captures are read in name order; files before `--split` are the learning half, it and those after it the
test half.
"""
import argparse
import hashlib
import json
import multiprocessing as mp
import os
import statistics
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import answered_truth as at  # noqa: E402
import graph_budget as g1  # noqa: E402
import graph_budget3 as g3  # noqa: E402
import unsw_to_d1 as u  # noqa: E402

MIN_CONNS, MIN_DEVS, DEV_MIN = 2000, 8, 50


def _grease(v):
    return v & 0x0F0F == 0x0A0A and v >> 8 == v & 0xFF


def hello(p):
    """A TLS ClientHello that starts this payload -> (server name or None, has ALPN, fingerprint), or None.

    The fingerprint is a 16-hex digest of JA4's inputs (see the pre-registration); a hello cut short by the
    packet's end is fingerprinted from what is there."""
    if len(p) < 43 or p[0] != 0x16 or p[1] != 3 or p[5] != 1:
        return None
    ver = int.from_bytes(p[9:11], "big")
    i = 5 + 4 + 2 + 32
    if i >= len(p):
        return None
    i += 1 + p[i]
    if i + 2 > len(p):
        return None
    n = int.from_bytes(p[i:i + 2], "big")
    ciphers = sorted(c for c in (int.from_bytes(p[j:j + 2], "big") for j in range(i + 2, min(len(p) - 1, i + 2 + n), 2)) if not _grease(c))
    i += 2 + n
    if i + 1 > len(p):
        return None
    i += 1 + p[i]
    name, alpn, exts, sigs = None, None, [], []
    if i + 2 <= len(p):
        end = min(len(p), i + 2 + int.from_bytes(p[i:i + 2], "big"))
        i += 2
        while i + 4 <= end:
            typ, ln = int.from_bytes(p[i:i + 2], "big"), int.from_bytes(p[i + 2:i + 4], "big")
            i += 4
            body = p[i:min(end, i + ln)]
            if typ == 0:
                if len(body) >= 5 and body[2] == 0:
                    k = int.from_bytes(body[3:5], "big")
                    if 5 + k <= len(body):
                        name = at._name(bytes(body[5:5 + k]))
            elif typ == 16:
                if len(body) >= 3 and 3 + body[2] <= len(body):
                    alpn = bytes(body[3:3 + body[2]])
            elif not _grease(typ):
                exts.append(typ)
                if typ == 13 and len(body) >= 2:
                    sigs = [int.from_bytes(body[j:j + 2], "big") for j in range(2, min(len(body) - 1, 2 + int.from_bytes(body[:2], "big")), 2)]
                    sigs = [s for s in sigs if not _grease(s)]
                elif typ == 43 and len(body) >= 1:
                    vs = [int.from_bytes(body[j:j + 2], "big") for j in range(1, min(len(body) - 1, 1 + body[0]), 2)]
                    vs = [v for v in vs if not _grease(v)]
                    if vs:
                        ver = max(vs)
            i += ln
    h = hashlib.sha256(repr((ver, ciphers, sorted(exts), sigs, alpn)).encode()).hexdigest()[:16]
    return name, alpn is not None, h


class Pass1(at.Pass1):
    """As answered_truth's, with the ClientHello's fingerprint on a connection. HTTP is not a connection here."""

    def __init__(self, macs):
        super().__init__(macs)
        self.c.update(hello_alpn=0)

    def packet(self, ts, frame, linktype):
        c = self.c
        c["packets"] += 1
        if g3.later_fragment(frame):
            c["later_fragments"] += 1
            return
        p = u.parse(frame, linktype)
        if p is None:
            return
        smac, dmac, _ver, src, dst, proto, sp, dp, flags, payload, _len = p
        dev = self.dev_of_mac.get(bytes(smac))
        if dev is not None and proto == 6 and not u.is_bcast_mcast(bytes(dst)):
            key = (dev, bytes(src), sp, bytes(dst), dp)
            if flags & 0x02 and not flags & 0x10:
                c["syn"] += 1
                self.pend[key] = ts
                if len(self.pend) > 50000:
                    self.pend = {k: v for k, v in self.pend.items() if ts - v < at.FLOW_WAIT}
            elif len(payload) and key in self.pend:
                t0 = self.pend.pop(key)
                if ts - t0 < at.FLOW_WAIT:
                    c["first_data"] += 1
                    h = hello(payload)
                    if h is not None:
                        c["client_hello"] += 1
                        c["client_hello_no_sni"] += h[0] is None
                        c["hello_alpn"] += h[1]
                        if h[0] is not None:
                            self.out.append(("C", int(t0), dev, bytes(dst).hex(), dp, h[2], u.registered_domain(h[0])))
        to = self.dev_of_mac.get(bytes(dmac))
        if to is not None and proto == 17 and sp == 53:
            q = u.dns_question(payload)
            if q and q[2]:
                name = u.registered_domain(q[3])
                for addr in u.dns_answers(payload):
                    c["answers"] += 1
                    self.out.append(("A", int(ts), to, bytes(addr).hex(), name))


def pass1(args):
    path, macs_path = args
    x = Pass1(g1.read_macs(macs_path))
    with open(path, "rb") as f:
        for ts, fr, lt in u.packets(f):
            x.packet(ts, fr, lt)
    return os.path.basename(path), x.out, x.c


KEYS = {"P0": lambda dev, addr, fp: dev, "P1": lambda dev, addr, fp: (dev, fp),
        "P2": lambda dev, addr, fp: (dev, addr), "P3": lambda dev, addr, fp: (dev, addr, fp)}
ORDER = ("P0", "P1", "P2", "P3", "P4", "P5")


def judge(learn, test):
    """`learn`, `test`: lists of events. The answer memory runs over both in time order; only test
    connections are scored. -> the result."""
    counts = {k: {} for k in KEYS}                  # predictor -> key -> {domain: n}
    for e in learn:
        if e[0] == "C":
            _, _ts, dev, addr, _port, fp, truth = e
            for k, f in KEYS.items():
                d = counts[k].setdefault(f(dev, addr, fp), {})
                d[truth] = d.get(truth, 0) + 1
    table = {k: {key: min(d, key=lambda x: (-d[x], x)) for key, d in c.items()} for k, c in counts.items()}
    mem = g3.NameMem(*at.MEM)
    tally = {k: {} for k in ORDER}                  # predictor -> dev -> [predicted, right, all]
    fps, doms = {}, {}                              # dev -> fingerprints; (dev, fp) -> domains (test half)
    marked = [(e, False) for e in learn] + [(e, True) for e in test]
    for e, is_test in sorted(marked, key=lambda x: (x[0][1], x[0][0])):
        if e[0] == "A":
            _, ts, dev, addr, name = e
            mem.put(dev, g1.s64(g1.fnv(bytes.fromhex(addr))), name, ts)
            continue
        if not is_test:
            continue
        _, ts, dev, addr, _port, fp, truth = e
        fps.setdefault(dev, set()).add(fp)
        doms.setdefault((dev, fp), set()).add(truth)
        pred = {k: table[k].get(f(dev, addr, fp)) for k, f in KEYS.items()}
        pred["P4"] = mem.get(dev, g1.s64(g1.fnv(bytes.fromhex(addr))), ts)
        pred["P5"] = pred["P4"] or pred["P3"] or pred["P1"]
        for k in ORDER:
            t = tally[k].setdefault(dev, [0, 0, 0])
            t[0] += pred[k] is not None
            t[1] += pred[k] == truth
            t[2] += 1
    res = {"predictors": {}}
    n = sum(t[2] for t in tally["P0"].values())
    big = sorted(d for d, t in tally["P0"].items() if t[2] >= DEV_MIN)
    for k in ORDER:
        p, r = (sum(t[i] for t in tally[k].values()) for i in (0, 1))
        res["predictors"][k] = {
            "predicted": p, "right": r,
            "coverage": p / n if n else None, "precision": r / p if p else None, "accuracy": r / n if n else None,
            "median_device_precision": statistics.median(tally[k][d][1] / tally[k][d][0] if tally[k][d][0] else 0.0 for d in big) if big else None,
            "median_device_accuracy": statistics.median(tally[k][d][1] / tally[k][d][2] for d in big) if big else None,
        }
    P = res["predictors"]
    enough = n >= MIN_CONNS and len(big) >= MIN_DEVS
    res.update({
        "test_connections": n, "devices": len(tally["P0"]), "devices_50plus": len(big), "enough": enough,
        "learn_connections": sum(1 for e in learn if e[0] == "C"),
        "fingerprints_per_device": {str(d): len(s) for d, s in sorted(fps.items())},
        "domains_per_device_fingerprint": sorted((len(s) for s in doms.values()), reverse=True)[:40],
        "per_device": {str(d): {k: tally[k][d] for k in ORDER} for d in sorted(tally["P0"])},
        "answer_memory_lost_early": mem.lost,
    })
    if enough:
        d1 = P["P1"]["precision"] - P["P0"]["precision"]
        d1m = P["P1"]["median_device_precision"] - P["P0"]["median_device_precision"]
        acc = P["P5"]["accuracy"]
        res["rules"] = {
            "1_fingerprint_names_an_application": d1 >= 0.10 and d1m >= 0.10,
            "1_pooled_gain": d1, "1_median_gain": d1m,
            "2_fingerprint_adds_to_the_address": P["P3"]["accuracy"] - P["P2"]["accuracy"] >= 0.02,
            "2_gain": P["P3"]["accuracy"] - P["P2"]["accuracy"],
            "3_identity_for_nameless": "build" if acc >= 0.80 else "hint only" if acc >= 0.50 else "not built",
            "4_confidence_permille": min(850, int(P["P5"]["precision"] * 1000) // 50 * 50),
        }
    return res


def selftest():
    ok = True

    def check(what, cond):
        nonlocal ok
        print("  %-92s %s" % (what, "ok" if cond else "FAIL"))
        ok &= bool(cond)

    def ch(name=b"www.example.com", ciphers=(0x1301, 0xC02F), alpn=b"h2", extra=(), grease=False, ver43=None):
        cs = b"".join(c.to_bytes(2, "big") for c in ((0x0A0A,) if grease else ()) + tuple(ciphers))
        ex = b""
        if grease:
            ex += (0x1A1A).to_bytes(2, "big") + b"\0\0"
        if name is not None:
            sn = b"\0" + len(name).to_bytes(2, "big") + name
            ex += b"\0\0" + (len(sn) + 2).to_bytes(2, "big") + len(sn).to_bytes(2, "big") + sn
        if alpn is not None:
            al = bytes([len(alpn)]) + alpn
            ex += b"\0\x10" + (len(al) + 2).to_bytes(2, "big") + len(al).to_bytes(2, "big") + al
        ex += b"\0\x0d\0\x06\0\x04\x04\x03\x08\x04"
        if ver43:
            ex += b"\0\x2b\0\x03\x02" + ver43.to_bytes(2, "big")
        for t in extra:
            ex += t.to_bytes(2, "big") + b"\0\0"
        body = b"\x03\x03" + bytes(32) + b"\0" + len(cs).to_bytes(2, "big") + cs + b"\x01\0" + len(ex).to_bytes(2, "big") + ex
        hs = b"\x01" + len(body).to_bytes(3, "big") + body
        return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs

    a = hello(ch())
    check("hello: the name, ALPN seen, a fingerprint", a is not None and a[0] == "www.example.com" and a[1] and len(a[2]) == 16)
    check("fingerprint: the name does not change it; GREASE and cipher order do not", a[2] == hello(ch(name=b"other.example.org"))[2] == hello(ch(grease=True))[2] == hello(ch(ciphers=(0xC02F, 0x1301)))[2])
    check("fingerprint: another cipher, ALPN, extension or offered version changes it",
          len({a[2], hello(ch(ciphers=(0x1301,)))[2], hello(ch(alpn=b"http/1.1"))[2], hello(ch(alpn=None))[2], hello(ch(extra=(23,)))[2], hello(ch(ver43=0x0304))[2]}) == 6)
    check("hello: no name gives None and still a fingerprint; not a hello gives None", hello(ch(name=None))[0] is None and hello(b"GET / HTTP/1.1\r\n\r\n" + bytes(40)) is None)
    check("hello: every cut of a hello returns without error", all(hello(ch()[:k]) is None or True for k in range(len(ch()) + 1)))

    def C(ts, dev, addr, fp, truth):
        return ("C", ts, dev, addr, 443, fp, truth)

    learn = [C(10, 0, "0a000001", "f1", "a.com")] * 3 + [C(11, 0, "0a000002", "f1", "b.com")] + [C(12, 0, "0a000003", "f2", "c.com")] * 2 + [C(13, 1, "0a000001", "f1", "z.com")]
    test = [C(100, 0, "0a000001", "f1", "a.com"),      # every table right
            C(101, 0, "0a000002", "f1", "b.com"),      # P0, P1 say a.com (wrong); P2, P3 right
            C(102, 0, "0a000009", "f2", "c.com"),      # a new address: P1 right, P2, P3 silent; P5 falls to P1
            C(103, 0, "0a000009", "f9", "d.com"),      # new address and fingerprint: only P0 speaks, wrong
            ("A", 104, 0, "0a000008", "e.com"), C(105, 0, "0a000008", "f9", "e.com"),   # the join alone knows
            C(106, 2, "0a000001", "f1", "a.com")]      # a device not in the learning half
    r = judge(learn, test)["predictors"]
    got = {k: (r[k]["predicted"], r[k]["right"]) for k in ORDER}
    check("judge: the six predictors on six connections", got == {"P0": (5, 1), "P1": (3, 2), "P2": (2, 2), "P3": (2, 2), "P4": (1, 1), "P5": (4, 4)})
    check("judge: coverage, precision and accuracy", (r["P1"]["coverage"], r["P1"]["precision"], r["P5"]["accuracy"]) == (3 / 6, 2 / 3, 4 / 6))
    check("judge: too little data gives no rule", "rules" not in judge(learn, test))
    big_l = [C(1, d, "0a0000%02x" % (d * 4 + i % 2), "f%d" % (i % 2), "n%d-%d.com" % (d, i % 2)) for d in range(8) for i in range(100)]
    big_t = [C(1000 + i, d, "0b0000%02x" % d, "f%d" % (i % 2), "n%d-%d.com" % (d, i % 2)) for d in range(8) for i in range(300)]
    rr = judge(big_l, big_t)
    check("judge: 8 devices, 2 fingerprints each for 2 names, new addresses: P1 names them, P2 is silent, the rules say so",
          rr["enough"] and rr["predictors"]["P1"]["accuracy"] == 1.0 and rr["predictors"]["P2"]["predicted"] == 0 and rr["predictors"]["P0"]["precision"] == 0.5
          and rr["rules"]["1_fingerprint_names_an_application"] is True and rr["rules"]["2_fingerprint_adds_to_the_address"] is False and rr["rules"]["3_identity_for_nameless"] == "build")
    check("judge: the confidence is capped at 850", rr["rules"]["4_confidence_permille"] == 850)
    print("selftest:", "PASS" if ok else "FAIL")
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("src", nargs="?")
    ap.add_argument("--macs")
    ap.add_argument("--split")
    ap.add_argument("--out")
    ap.add_argument("--jobs", type=int, default=os.cpu_count())
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        sys.exit(0 if selftest() else 1)
    files = sorted(x for x in os.listdir(a.src) if x.endswith((".pcap", ".pcapng", ".cap")))
    if a.split not in files or not a.macs:
        sys.exit("--macs <device list> and --split <a file of the directory> are needed")
    with mp.Pool(a.jobs) as pool:
        parts = pool.map(pass1, [(os.path.join(a.src, f), a.macs) for f in files])
    learn, test, counts = [], [], {}
    for name, out, c in parts:
        (test if name >= a.split else learn).extend(out)
        for k, v in c.items():
            counts[k] = counts.get(k, 0) + v
    res = judge(learn, test)
    res.update(pass1=counts, files_learn=[f for f in files if f < a.split], files_test=[f for f in files if f >= a.split])
    for k in ORDER:
        p = res["predictors"][k]
        print("%s  coverage %.4f  precision %s  accuracy %.4f  median device precision %s" % (k, p["coverage"], "%.4f" % p["precision"] if p["precision"] is not None else "-", p["accuracy"], p["median_device_precision"]))
    for k in ("test_connections", "learn_connections", "devices", "devices_50plus", "enough", "rules"):
        print("%-22s %s" % (k, res.get(k)))
    if a.out:
        with open(a.out, "w") as f:
            json.dump(res, f, indent=1, sort_keys=True)
            f.write("\n")


if __name__ == "__main__":
    main()
