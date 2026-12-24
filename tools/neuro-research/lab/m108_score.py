#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 108: doc 107's test on Neuro's own lab captures (local attackers, labels by construction).

  extract <manifest.json> --out flows.tsv    read the manifest's captures, keep TCP flows to a login port from a
                                             private source, one line per flow
  counts  flows.tsv <manifest.json>          cards per device and stage, by flow count only (the pilot's one look)
  stage1  flows.tsv <manifest.json> --out t.json            thresholds fixed on the stage 1 devices
  stage2  flows.tsv <manifest.json> --thresholds t.json --out r.json     S1..S5 on the stage 2 devices, frozen

The manifest, written by the lab script: {"captures": ["a.pcap", ...], "devices": {"<address>": {"harmful": bool,
"stage": 1 or 2, "kind": "<tool or activity>"}}}. A flow from an address not in the manifest is counted and dropped.
The rules for flows, windows, cards, facts and thresholds are doc 107's, imported from m107_score.py unchanged.
Run with `python3 -I`; `--selftest` checks all commands on synthetic captures.
"""
import argparse
import hashlib
import ipaddress
import json
import os
import struct
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import m107_score as m                                # noqa: E402

MIN_SIDE, MIN_DEVS = 30, 3                            # S1 as doc 107 first registered it: both sides


def file_flows(path):
    live, done, n = {}, [], 0
    with open(path, "rb") as f:
        for ts, fr, link in m.frames(f):
            n += 1
            p = m.tcp_of(fr, link)
            if p is None:
                continue
            src, dst, sp, dp, ln, fl = p
            if dp in m.LOGIN_PORTS and m.private(src):
                k, out = (src, dst, sp, dp), True
            elif sp in m.LOGIN_PORTS and m.private(dst):
                k, out = (dst, src, dp, sp), False
            else:
                continue
            r = live.get(k)
            if r is not None and ts - r[1] > m.IDLE_S:
                done.append(k + tuple(r))
                r = None
            if r is None:
                if not out:
                    continue
                r = live[k] = [ts, ts, 0, 0, 0, 0]
            r[1] = ts
            r[5] += 1
            if out:
                r[2] += ln
                if fl & m.RST:
                    r[4] |= 4
            else:
                r[3] += ln
                if fl & m.SYN and fl & m.ACK:
                    r[4] |= 1
                if fl & m.RST:
                    r[4] |= 2
    return n, done + [k + tuple(r) for k, r in live.items()]


def extract(manifest, out):
    man = json.load(open(manifest))
    base = os.path.dirname(os.path.abspath(manifest))
    rows, frames = [], 0
    for c in man["captures"]:
        n, fl = file_flows(os.path.join(base, c))
        frames += n
        rows += fl
    rows.sort(key=lambda r: (r[4], r[0], r[1], r[2]))
    with open(out, "w") as f:
        for r in rows:
            f.write("%d\t%d\t%d\t%d\t%.6f\t%.6f\t%d\t%d\t%d\n" % tuple(r[:9]))
    st = {"captures": len(man["captures"]), "frames": frames, "flows": len(rows)}
    print(json.dumps(st))
    return st


def devices(manifest):
    man = json.load(open(manifest))
    return {int(ipaddress.IPv4Address(a)): d for a, d in man["devices"].items()}


def cards(rows, devs):
    """-> [(stage, harmful, source, numbers, kind)], and the count of flows from addresses not in the manifest."""
    groups, other = {}, 0
    for r in rows:
        if r[0] not in devs:
            other += 1
            continue
        if (r[0] >> 8) == (r[1] >> 8) and m.private(r[1]):
            continue
        groups.setdefault((r[0], r[1], r[3], int(r[4] // m.WINDOW_S)), []).append(r)
    out = []
    for (src, dst, port, win), g in groups.items():
        if len(g) < m.MIN_FLOWS:
            continue
        n = len(g)
        ends = [m.ending(r) for r in g]
        bo, bi = sum(r[6] for r in g), sum(r[7] for r in g)
        num = {
            "n": n, "fail": 100 * sum(e != m.ANSWERED for e in ends) // n, "out": bo,
            "a_answered": 100 * ends.count(m.ANSWERED) // n, "a_noreply": 100 * ends.count(m.NOREPLY) // n,
            "a_rst_far": 100 * ends.count(m.RST_FAR) // n, "a_rst_dev": 100 * ends.count(m.RST_DEV) // n,
            "b_med_in": m.lower_median([r[7] for r in g]),
            "b_ratio": min(9999, 100 * bi // bo) if bo else None,
            "c_med_ms": m.lower_median([int((r[5] - r[4]) * 1000) for r in g]),
        }
        d = devs[src]
        out.append((d["stage"], bool(d["harmful"]), src, num, d["kind"]))
    return out, other


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def counts(flows, manifest):
    cs, other = cards(m.load(flows), devices(manifest))
    res = {"doc": 108, "command": "counts", "flows_not_from_a_device": other, "cards": {}}
    for st, harmful, _, _, kind in cs:
        k = "stage%d %s %s" % (st, "harmful" if harmful else "harmless", kind)
        res["cards"][k] = res["cards"].get(k, 0) + 1
    print(json.dumps(res, indent=1, sort_keys=True))
    return res


def stage1(flows, manifest, out):
    cs, other = cards(m.load(flows), devices(manifest))
    s1 = [c[:4] for c in cs if c[0] == 1]
    res = {"doc": 108, "command": "stage1", "window_s": m.WINDOW_S, "flows_sha256": sha(flows),
           "manifest_sha256": sha(manifest), "flows_not_from_a_device": other, "stage1": m.sides(s1),
           "stage2_cards_not_scored": len(cs) - len(s1), "rules": {k: m.fit(s1, k) for k in m.FACTS + m.TODAY}}
    json.dump(res, open(out, "w"), indent=1, sort_keys=True)
    print(json.dumps(res, indent=1, sort_keys=True))
    return res


def stage2(flows, manifest, thr_path, out):
    th = json.load(open(thr_path))
    if th["flows_sha256"] != sha(flows) or th["manifest_sha256"] != sha(manifest):
        sys.exit("STOP: the flow table or the manifest is not the one stage 1 read")
    cs, _ = cards(m.load(flows), devices(manifest))
    full = [c for c in cs if c[0] == 2]
    s2 = [c[:4] for c in full]
    sd = m.sides(s2)
    s1ok = (sd["harmful"] >= MIN_SIDE and sd["harmless"] >= MIN_SIDE and sd["harmful_sources"] >= MIN_DEVS
            and sd["harmless_sources"] >= MIN_DEVS)
    scored = {k: (m.rule_stats(s2, k, r["threshold"], r["ge"]) if r else None) for k, r in th["rules"].items()}
    today = max((scored[k]["bal_acc"] for k in m.TODAY if scored[k]), default=0.0)
    facts = {}
    for k in m.FACTS:
        s, r = scored[k], th["rules"][k]
        if s is None:
            facts[k] = {"separates": False, "why": "no threshold from stage 1"}
            continue
        c = {"S2": s["precision"] >= m.S2_PREC, "S3": s["recall"] >= m.S3_RECALL, "S4": s["false_rate"] <= m.S4_FALSE,
             "S5": s["bal_acc"] >= today + m.S5_MARGIN}
        by_kind = {}
        for _, harmful, _, num, kind in full:                 # descriptive only: which kinds the rule calls harmful
            x = num[k]
            if x is None:
                continue
            hit = x >= r["threshold"] if r["ge"] else x <= r["threshold"]
            a = by_kind.setdefault(("harmful " if harmful else "harmless ") + kind, [0, 0])
            a[0] += hit
            a[1] += 1
        facts[k] = dict(s, conditions=c, separates=bool(s1ok and all(c.values())),
                        called_harmful_by_kind={kk: "%d of %d" % tuple(v) for kk, v in sorted(by_kind.items())})
    verdict = "INCONCLUSIVE" if not s1ok else ("SIGNAL" if any(f["separates"] for f in facts.values()) else "NO SIGNAL")
    res = {"doc": 108, "command": "stage2", "thresholds_sha256": sha(thr_path), "stage2": sd, "S1": s1ok,
           "best_today_bal_acc": today, "today": {k: scored[k] for k in m.TODAY}, "facts": facts, "verdict": verdict}
    json.dump(res, open(out, "w"), indent=1, sort_keys=True)
    print(json.dumps(res, indent=1, sort_keys=True))
    return res


def selftest():
    ok = True

    def check(name, cond):
        nonlocal ok
        ok &= bool(cond)
        print("  %-78s %s" % (name, "ok" if cond else "FAIL"))

    hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    base = 1800000000 - 1800000000 % 3600
    d = tempfile.mkdtemp(prefix="m108-")
    devs, caps = {}, []
    for stage in (1, 2):
        fr = []
        for i in range(3):                                    # three harmful and three harmless devices a stage
            bad, good = "172.31.61.%d" % (10 * stage + i), "172.31.61.%d" % (100 + 10 * stage + i)
            devs[bad] = {"harmful": True, "stage": stage, "kind": "tool%d" % i}
            devs[good] = {"harmful": False, "stage": stage, "kind": "admin%d" % i}
            for w in range(10):
                t0 = base + stage * 86400 + w * 300
                for j in range(1000):
                    fr += m._conn(t0 + j * 0.25, bad, "172.31.62.5", 20000 + w * 1000 + j, 22 if stage == 1 else 21, "short")
                    fr += m._conn(t0 + j * 0.25 + 0.1, good, "172.31.62.5", 40000 + w * 1000 + j, 22, "long")
        fr += m._conn(base + stage * 86400, "172.31.61.250", "172.31.62.5", 999, 22, "long")      # not in the manifest
        fr.sort(key=lambda b: struct.unpack("<II", b[:8]))
        open(os.path.join(d, "s%d.pcap" % stage), "wb").write(hdr + b"".join(fr))
        caps.append("s%d.pcap" % stage)
    man = os.path.join(d, "manifest.json")
    json.dump({"captures": caps, "devices": devs}, open(man, "w"))
    f = os.path.join(d, "f.tsv")
    st = extract(man, f)
    check("extract: 120,002 flows from two captures", st["flows"] == 120002)
    c = counts(f, man)
    check("counts: 10 cards per device, 12 device rows; 2 flows from no device", len(c["cards"]) == 12
          and set(c["cards"].values()) == {10} and c["flows_not_from_a_device"] == 2)
    r1 = stage1(f, man, os.path.join(d, "t.json"))
    check("stage1: 30 harmful and 30 harmless cards from 3 sources each", r1["stage1"] == {
        "harmful": 30, "harmless": 30, "harmful_sources": 3, "harmless_sources": 3})
    check("stage1: duration separates", r1["rules"]["c_med_ms"]["stage1"]["bal_acc"] == 1.0)
    r2 = stage2(f, man, os.path.join(d, "t.json"), os.path.join(d, "r.json"))
    check("stage2: S1 holds; SIGNAL on the other service", r2["S1"] and r2["verdict"] == "SIGNAL")
    check("stage2: per-kind lines present", r2["facts"]["c_med_ms"]["called_harmful_by_kind"]["harmful tool0"] == "10 of 10")
    man2 = os.path.join(d, "m2.json")
    devs2 = {a: v for a, v in devs.items() if a != "172.31.61.120"}
    json.dump({"captures": caps, "devices": devs2}, open(man2, "w"))
    stage1(f, man2, os.path.join(d, "t2.json"))
    r3 = stage2(f, man2, os.path.join(d, "t2.json"), os.path.join(d, "r3.json"))
    check("stage2: two harmless sources: INCONCLUSIVE", r3["verdict"] == "INCONCLUSIVE")
    try:
        stage2(f, man2, os.path.join(d, "t.json"), os.path.join(d, "r4.json"))
        check("stage2: a changed manifest is refused", False)
    except SystemExit as e:
        check("stage2: a changed manifest is refused", "not the one stage 1 read" in str(e))
    print("selftest:", "PASS" if ok else "FAIL")
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("command", nargs="?", choices=("extract", "counts", "stage1", "stage2"))
    ap.add_argument("src", nargs="?")
    ap.add_argument("manifest", nargs="?")
    ap.add_argument("--out")
    ap.add_argument("--thresholds")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        sys.exit(0 if selftest() else 1)
    if a.command == "extract":
        extract(a.src, a.out)
    elif a.command == "counts":
        counts(a.src, a.manifest)
    elif a.command == "stage1":
        stage1(a.src, a.manifest, a.out)
    elif a.command == "stage2":
        stage2(a.src, a.manifest, a.thresholds, a.out)
    else:
        ap.error("a command or --selftest")


if __name__ == "__main__":
    main()
