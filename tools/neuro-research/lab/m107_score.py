#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 107: can a flow fact the kernel already holds separate harmful from harmless class L cards?

Three commands, in this order. Read docs/research/neuro/107_CARD_SIGNAL_SEPARABILITY_PREREGISTRATION.md first.

  extract <zip> --out flows.tsv     read every member of the capture zip (streamed, CRC checked, no name printed),
                                    keep TCP flows to a login port from a private source, one line per flow
  stage1  flows.tsv --out t.json    boundary, labels, class L cards, thresholds fixed on stage 1
  stage2  flows.tsv --thresholds t.json --out r.json     the conditions S1..S5 on stage 2, thresholds frozen

flows.tsv holds addresses and stays in the cache. t.json and r.json hold counts, thresholds and rates only.
Run with `python3 -I`. `--selftest` builds a small zip of synthetic captures and checks all three commands.
"""
import argparse
import hashlib
import ipaddress
import json
import os
import struct
import sys
import tempfile
import zipfile
from concurrent.futures import ProcessPoolExecutor

LOGIN_PORTS = (21, 22, 23, 2323, 3389, 5900)        # doc 85's band L
MIN_FLOWS = 1000                                    # flows on one pair, one port, one window: a class L card
WINDOW_S = 300                                      # the window: as long as the kernel keeps a finished TCP mapping
IDLE_S = 300                                        # the kernel's TCP mapping timeout: a later packet starts a new flow
DUP_S = 2.0                                         # the same five values starting this close in two members: one flow
MIN_HARMLESS, MIN_DEVS = 30, 3                      # S1, harmless side
MIN_HARMFUL = 15                                    # S1, harmful side: one published attacker per stage (amendment 1)
LABEL = "one attacker per stage"
S2_PREC, S3_RECALL, S4_FALSE, S5_MARGIN = 0.80, 0.60, 0.10, 0.10
# The dataset's published schedule for Wednesday 14-02-2018 (doc 107 section 9); either form of an address counts.
ATTACKERS = (("172.31.70.4", "18.221.219.4"), ("172.31.70.6", "13.58.98.64"))
VICTIMS = ("172.31.69.25", "18.217.21.148")
SYN, RST, ACK = 0x02, 0x04, 0x10
ANSWERED, NOREPLY, RST_FAR, RST_DEV = range(4)
FACTS = ("a_answered", "a_noreply", "a_rst_far", "a_rst_dev", "b_med_in", "b_ratio", "c_med_ms")
TODAY = ("n", "fail", "out")


def ip4(b):
    return int.from_bytes(b, "big")


def private(a):
    return (a >> 24) == 10 or (a >> 20) == 0xAC1 or (a >> 16) == 0xC0A8


def frames(f):
    """Yield (ts, frame, linktype) from a classic pcap stream; stops at a partial final record."""
    head = f.read(24)
    if len(head) < 24:
        raise ValueError("not a classic pcap")
    magic = struct.unpack("<I", head[:4])[0]
    if magic in (0xA1B2C3D4, 0xA1B23C4D):
        e = "<"
    elif magic in (0xD4C3B2A1, 0x4D3CB2A1):
        e = ">"
    else:
        raise ValueError("not a classic pcap")
    div = 1e9 if magic in (0xA1B23C4D, 0x4D3CB2A1) else 1e6
    link = struct.unpack(e + "I", head[20:24])[0] & 0x0FFFFFFF
    while True:
        h = f.read(16)
        if len(h) < 16:
            return
        sec, frac, incl, _ = struct.unpack(e + "IIII", h)
        data = f.read(incl)
        if len(data) < incl:
            return
        yield sec + frac / div, data, link


def tcp_of(fr, link):
    """-> (src, dst, sport, dport, ip_len, flags) for an IPv4 TCP frame, else None."""
    if link == 1:
        off = 14
        et = fr[12:14]
        while et in (b"\x81\x00", b"\x88\xa8") and len(fr) >= off + 4:
            et = fr[off + 2:off + 4]
            off += 4
        if et != b"\x08\x00":
            return None
    elif link == 101:
        off = 0
    elif link == 113:
        off = 16
        if fr[14:16] != b"\x08\x00":
            return None
    else:
        return None
    if len(fr) < off + 20 or fr[off] >> 4 != 4 or fr[off + 9] != 6:
        return None
    if struct.unpack(">H", fr[off + 6:off + 8])[0] & 0x1FFF:            # a later fragment has no TCP header
        return None
    ihl = (fr[off] & 15) * 4
    t = off + ihl
    if len(fr) < t + 14:
        return None
    return (ip4(fr[off + 12:off + 16]), ip4(fr[off + 16:off + 20]), struct.unpack(">H", fr[t:t + 2])[0],
            struct.unpack(">H", fr[t + 2:t + 4])[0], struct.unpack(">H", fr[off + 2:off + 4])[0], fr[t + 13])


def member_flows(args):
    """One member -> [(src, dst, sport, dport, first, last, out, in, bits, pkts)] for TCP flows to a login port."""
    zpath, idx = args
    live, done, n, bad = {}, [], 0, ""
    with zipfile.ZipFile(zpath) as z:
        info = z.infolist()[idx]
        try:
            with z.open(info) as f:                 # zipfile checks the CRC-32 when the end is read
                for ts, fr, link in frames(f):
                    n += 1
                    p = tcp_of(fr, link)
                    if p is None:
                        continue
                    src, dst, sp, dp, ln, fl = p
                    if dp in LOGIN_PORTS and private(src):
                        k, out = (src, dst, sp, dp), True
                    elif sp in LOGIN_PORTS and private(dst):
                        k, out = (dst, src, dp, sp), False
                    else:
                        continue
                    r = live.get(k)
                    if r is not None and ts - r[1] > IDLE_S:
                        done.append(k + tuple(r))
                        r = None
                    if r is None:
                        if not out:                 # a reply with no flow of ours before it: not a flow we saw start
                            continue
                        r = live[k] = [ts, ts, 0, 0, 0, 0]
                    r[1] = ts
                    r[5] += 1
                    if out:
                        r[2] += ln
                        if fl & RST:
                            r[4] |= 4
                    else:
                        r[3] += ln
                        if fl & SYN and fl & ACK:
                            r[4] |= 1
                        if fl & RST:
                            r[4] |= 2
                while f.read(1 << 20):              # past a partial final record, to the member's end and its CRC
                    pass
        except ValueError:
            bad = "not a pcap"
        except zipfile.BadZipFile as e:
            bad = "crc: %s" % e
    done += [k + tuple(r) for k, r in live.items()]
    return idx, n, done, bad, info.file_size


def extract(zpath, out, jobs):
    with zipfile.ZipFile(zpath) as z:
        count = len(z.infolist())
    best, stats = {}, {"members": count, "read": 0, "skipped": 0, "frames": 0, "bytes": 0, "views": 0}
    with ProcessPoolExecutor(max_workers=jobs) as ex:
        for idx, n, flows, bad, size in ex.map(member_flows, [(zpath, i) for i in range(count)]):
            if bad.startswith("crc"):
                sys.exit("STOP: a member failed its CRC")
            stats["skipped" if bad else "read"] += 1
            stats["frames"] += n
            stats["bytes"] += size
            stats["views"] += len(flows)
            for r in flows:                         # two members can hold the same flow: keep the fuller view
                k = r[:4]
                for slot in best.setdefault(k, []):
                    if abs(slot[4] - r[4]) <= DUP_S:
                        if r[9] > slot[9]:
                            slot[:] = r
                        break
                else:
                    best[k].append(list(r))
            print("  member %d of %d: %d frames" % (idx + 1, count, n), flush=True)
    if not stats["read"]:
        sys.exit("STOP: no pcap member")
    rows = sorted((r for v in best.values() for r in v), key=lambda r: (r[4], r[0], r[1], r[2]))
    with open(out, "w") as f:
        for r in rows:
            f.write("%d\t%d\t%d\t%d\t%.6f\t%.6f\t%d\t%d\t%d\n" % tuple(r[:9]))
    stats["flows"] = len(rows)
    print(json.dumps(stats))
    return stats


# ------------------------------------------------------------------------------------------------ scoring
def load(path):
    rows = []
    for line in open(path):
        a = line.split("\t")
        rows.append((int(a[0]), int(a[1]), int(a[2]), int(a[3]), float(a[4]), float(a[5]), int(a[6]), int(a[7]), int(a[8])))
    return rows


def addr_set(names):
    return {int(ipaddress.IPv4Address(n)) for n in names}


def boundary(rows):
    """Midway between the first attacker's last flow to the victim and the second attacker's first (section 4)."""
    vic = addr_set(VICTIMS)
    a1, a2 = addr_set(ATTACKERS[0]), addr_set(ATTACKERS[1])
    t1 = [r[4] for r in rows if r[0] in a1 and r[1] in vic]
    t2 = [r[4] for r in rows if r[0] in a2 and r[1] in vic]
    if not t1 or not t2:
        return None, "an attacker has no flow to the victim from a private source (run 1: %d, run 2: %d)" % (len(t1), len(t2))
    if max(t1) >= min(t2):
        return None, "the two runs overlap"
    return (max(t1) + min(t2)) / 2, ""


def ending(r):
    bits, bin_ = r[8], r[7]
    if bits & 2:
        return RST_FAR
    if bits & 4:
        return RST_DEV
    if not bits & 1 and bin_ == 0:
        return NOREPLY
    return ANSWERED


def lower_median(v):
    v = sorted(v)
    return v[(len(v) - 1) // 2]


def cards(rows, t_cut):
    """Class L cards: (stage, harmful, source, numbers). A card with harmful and harmless flows is dropped."""
    atk = addr_set(ATTACKERS[0]) | addr_set(ATTACKERS[1])
    vic = addr_set(VICTIMS)
    groups = {}
    for r in rows:
        if (r[0] >> 8) == (r[1] >> 8) and private(r[1]):      # two local devices on one /24: never crosses a gateway
            continue
        groups.setdefault((r[0], r[1], r[3], int(r[4] // WINDOW_S)), []).append(r)
    out, mixed, split = [], 0, 0
    for (src, dst, port, hour), g in groups.items():
        if len(g) < MIN_FLOWS:
            continue
        st = {1 if r[4] < t_cut else 2 for r in g}
        if len(st) > 1:
            split += 1                              # a window that straddles the boundary: counted, not used
            continue
        lab = {(r[0] in atk and r[1] in vic) for r in g}
        if len(lab) > 1:
            mixed += 1
            continue
        n = len(g)
        ends = [ending(r) for r in g]
        bo, bi = sum(r[6] for r in g), sum(r[7] for r in g)
        num = {
            "n": n, "fail": 100 * sum(e != ANSWERED for e in ends) // n, "out": bo,
            "a_answered": 100 * ends.count(ANSWERED) // n, "a_noreply": 100 * ends.count(NOREPLY) // n,
            "a_rst_far": 100 * ends.count(RST_FAR) // n, "a_rst_dev": 100 * ends.count(RST_DEV) // n,
            "b_med_in": lower_median([r[7] for r in g]),
            "b_ratio": min(9999, 100 * bi // bo) if bo else None,
            "c_med_ms": lower_median([int((r[5] - r[4]) * 1000) for r in g]),
        }
        out.append((st.pop(), lab.pop(), src, num))
    return out, mixed, split


def rule_stats(cs, key, thr, ge):
    tp = fp = fn = tn = 0
    for _, harmful, _, num in cs:
        x = num[key]
        if x is None:
            continue
        hit = x >= thr if ge else x <= thr
        if harmful:
            tp += hit
            fn += not hit
        else:
            fp += hit
            tn += not hit
    rec = tp / (tp + fn) if tp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": tp / (tp + fp) if tp + fp else 0.0,
            "recall": rec, "false_rate": fpr, "bal_acc": (rec + 1 - fpr) / 2}


def fit(cs, key):
    """The threshold and direction with the best balanced accuracy on these cards; the first found on a tie."""
    vals = sorted({num[key] for _, _, _, num in cs if num[key] is not None})
    best = None
    cuts = [(a + b) / 2 for a, b in zip(vals, vals[1:])] or [float(v) for v in vals]
    for thr in cuts:
        for ge in (True, False):
            s = rule_stats(cs, key, thr, ge)
            if best is None or s["bal_acc"] > best[2]["bal_acc"]:
                best = (thr, ge, s)
    return None if best is None else {"threshold": best[0], "ge": best[1], "stage1": best[2]}


def sides(cs):
    h = [c for c in cs if c[1]]
    b = [c for c in cs if not c[1]]
    return {"harmful": len(h), "harmless": len(b), "harmful_sources": len({c[2] for c in h}),
            "harmless_sources": len({c[2] for c in b})}


def stage1(flows, out):
    rows = load(flows)
    t_cut, why = boundary(rows)
    res = {"doc": 107, "command": "stage1", "window_s": WINDOW_S, "flows": len(rows), "flows_sha256": hashlib.sha256(open(flows, "rb").read()).hexdigest()}
    if t_cut is None:
        res["stop"] = why
    else:
        cs, mixed, split = cards(rows, t_cut)
        s1 = [c for c in cs if c[0] == 1]
        res.update(boundary_epoch=round(t_cut, 3), mixed_cards_dropped=mixed, boundary_window_cards_dropped=split,
                   stage1=sides(s1), stage2_cards_not_scored=len(cs) - len(s1),
                   rules={k: fit(s1, k) for k in FACTS + TODAY})
    json.dump(res, open(out, "w"), indent=1, sort_keys=True)
    print(json.dumps(res, indent=1, sort_keys=True))
    return res


def stage2(flows, thr_path, out):
    th = json.load(open(thr_path))
    if "stop" in th:
        sys.exit("STOP: stage 1 stopped: %s" % th["stop"])
    if th["flows_sha256"] != hashlib.sha256(open(flows, "rb").read()).hexdigest():
        sys.exit("STOP: the flow table is not the one stage 1 read")
    cs, _, _ = cards(load(flows), th["boundary_epoch"])
    s2 = [c for c in cs if c[0] == 2]
    sd = sides(s2)
    s1ok = sd["harmful"] >= MIN_HARMFUL and sd["harmless"] >= MIN_HARMLESS and sd["harmless_sources"] >= MIN_DEVS
    scored = {k: (rule_stats(s2, k, r["threshold"], r["ge"]) if r else None) for k, r in th["rules"].items()}
    today = max((scored[k]["bal_acc"] for k in TODAY if scored[k]), default=0.0)
    facts = {}
    for k in FACTS:
        s = scored[k]
        if s is None:
            facts[k] = {"separates": False, "why": "no threshold from stage 1"}
            continue
        c = {"S2": s["precision"] >= S2_PREC, "S3": s["recall"] >= S3_RECALL, "S4": s["false_rate"] <= S4_FALSE,
             "S5": s["bal_acc"] >= today + S5_MARGIN}
        facts[k] = dict(s, conditions=c, separates=bool(s1ok and all(c.values())))
    verdict = "INCONCLUSIVE" if not s1ok else ("SIGNAL" if any(f["separates"] for f in facts.values()) else "NO SIGNAL")
    res = {"doc": 107, "command": "stage2", "thresholds_sha256": hashlib.sha256(open(thr_path, "rb").read()).hexdigest(),
           "stage2": sd, "S1": s1ok, "best_today_bal_acc": today,
           "today": {k: scored[k] for k in TODAY}, "facts": facts, "verdict": verdict, "label": LABEL}
    json.dump(res, open(out, "w"), indent=1, sort_keys=True)
    print(json.dumps(res, indent=1, sort_keys=True))
    return res


# ------------------------------------------------------------------------------------------------ selftest
def _frame(ts, src, dst, sp, dp, flags, payload=0):
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 40 + payload, 0, 0, 64, 6, 0, ipaddress.IPv4Address(src).packed,
                     ipaddress.IPv4Address(dst).packed)
    tcp = struct.pack(">HHIIBBHHH", sp, dp, 0, 0, 0x50, flags, 0, 0, 0)
    fr = b"\0" * 12 + b"\x08\x00" + ip + tcp + b"\0" * payload
    return struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(fr), len(fr)) + fr


def _conn(t, src, dst, sp, dp, kind):
    f = [_frame(t, src, dst, sp, dp, SYN)]
    if kind == "noreply":
        return f
    if kind == "rstfar":
        return f + [_frame(t + 0.01, dst, src, dp, sp, RST | ACK)]
    f += [_frame(t + 0.01, dst, src, dp, sp, SYN | ACK), _frame(t + 0.02, src, dst, sp, dp, ACK, 50),
          _frame(t + (0.05 if kind == "short" else 2.0), dst, src, dp, sp, ACK, 30 if kind == "short" else 900)]
    return f


def selftest():
    ok = True

    def check(name, cond):
        nonlocal ok
        ok &= bool(cond)
        print("  %-78s %s" % (name, "ok" if cond else "FAIL"))

    hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    base = 1518600000 - 1518600000 % 3600
    a, b = [], []                                   # two members; member b repeats part of member a's traffic
    for stage, atk, port in ((0, "172.31.70.4", 21), (1, "172.31.70.6", 22)):
        for h in range(40):                         # 40 windows a stage: harmful and harmless cards in each
            t0 = base + (stage * 50 + h) * 3600
            for i in range(1000):                   # harmful: short answered attempts
                a += _conn(t0 + i * 0.25, atk, "172.31.69.25", 20000 + i, port, "short")
            src = "172.31.6%d.%d" % (4 + h % 4, 10 + h % 4)   # four harmless sources, long sessions
            for i in range(1000):
                a += _conn(t0 + i * 0.25 + 1, src, "172.31.80.9", 30000 + i, port, "long")
            if h == 0:
                b += _conn(t0, atk, "172.31.69.25", 20000, port, "short")     # the same flow in a second member
    b += _conn(base + 5, "172.31.64.10", "172.31.64.11", 4000, 22, "long")    # one /24: never a card
    b += [struct.pack("<IIII", base, 0, 400, 400)]                           # a partial final record
    d = tempfile.mkdtemp(prefix="m107-")
    z = os.path.join(d, "t.zip")
    with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("x/a.pcap", hdr + b"".join(a))
        zf.writestr("x/b.pcap", hdr + b"".join(b))
        zf.writestr("x/README.txt", "not a capture")
    st = extract(z, os.path.join(d, "f.tsv"), 2)
    check("extract: two members read, the text file skipped", st["read"] == 2 and st["skipped"] == 1)
    check("extract: a flow seen in two members is one flow (160,001 flows)", st["flows"] == 160001)
    r1 = stage1(os.path.join(d, "f.tsv"), os.path.join(d, "t.json"))
    check("stage1: a boundary between the two runs; 40 harmful and 40 harmless cards", r1.get("stage1", {}).get("harmful") == 40
          and r1["stage1"]["harmless"] == 40)
    check("stage1: duration separates stage 1 perfectly", r1["rules"]["c_med_ms"]["stage1"]["bal_acc"] == 1.0)
    check("stage1: the flow count does not", r1["rules"]["n"]["stage1"]["bal_acc"] <= 0.5)
    r2 = stage2(os.path.join(d, "f.tsv"), os.path.join(d, "t.json"), os.path.join(d, "r.json"))
    check("stage2: S1 holds with one attacker and four harmless sources: SIGNAL", r2["verdict"] == "SIGNAL" and r2["S1"])
    check("stage2: no today-rule separates (best balanced accuracy 0.5)", r2["best_today_bal_acc"] == 0.5)
    check("stage2: duration still meets S2 to S5 on the other service", all(r2["facts"]["c_med_ms"]["conditions"].values()))
    few = [ln for ln in open(os.path.join(d, "f.tsv")) if not ln.startswith("%d\t" % int(ipaddress.IPv4Address("172.31.65.11")))]
    open(os.path.join(d, "g.tsv"), "w").writelines(few)                       # one harmless source removed: three left
    g1 = stage1(os.path.join(d, "g.tsv"), os.path.join(d, "u.json"))
    g2 = stage2(os.path.join(d, "g.tsv"), os.path.join(d, "u.json"), os.path.join(d, "v.json"))
    check("stage2: three harmless sources still hold S1", g2["S1"] and g1["stage1"]["harmless_sources"] == 3)
    two = [ln for ln in few if not ln.startswith("%d\t" % int(ipaddress.IPv4Address("172.31.66.12")))]
    open(os.path.join(d, "h.tsv"), "w").writelines(two)
    stage1(os.path.join(d, "h.tsv"), os.path.join(d, "w.json"))
    h2 = stage2(os.path.join(d, "h.tsv"), os.path.join(d, "w.json"), os.path.join(d, "x.json"))
    check("stage2: two harmless sources: INCONCLUSIVE", h2["verdict"] == "INCONCLUSIVE")
    open(os.path.join(d, "f.tsv"), "a").write("1\t2\t3\t22\t1.0\t2.0\t1\t1\t1\n")
    try:
        stage2(os.path.join(d, "f.tsv"), os.path.join(d, "t.json"), os.path.join(d, "r.json"))
        check("stage2: a changed flow table is refused", False)
    except SystemExit as e:
        check("stage2: a changed flow table is refused", "not the one stage 1 read" in str(e))
    print("selftest:", "PASS" if ok else "FAIL")
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("command", nargs="?", choices=("extract", "stage1", "stage2"))
    ap.add_argument("src", nargs="?")
    ap.add_argument("--out")
    ap.add_argument("--thresholds")
    ap.add_argument("--jobs", type=int, default=min(8, os.cpu_count() or 1))
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        sys.exit(0 if selftest() else 1)
    if a.command == "extract":
        extract(a.src, a.out, a.jobs)
    elif a.command == "stage1":
        stage1(a.src, a.out)
    elif a.command == "stage2":
        stage2(a.src, a.thresholds, a.out)
    else:
        ap.error("a command or --selftest")


if __name__ == "__main__":
    main()
