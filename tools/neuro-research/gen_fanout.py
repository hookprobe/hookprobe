#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 71: host fan-out twins behind the device's generic L1 alert.

Why (doc 69 §9): ftFg's training data had 319 calm host fan-outs, every one explained by an owner note, and 790 host
fan-outs without a note, all malicious or suspicious. A real home card has no owner note, so an IoT device reconnecting
to its cloud broker pool (one source, one port, many hosts, partial failures, the L1 alert on that line) read as a scan.

Each PAIR shares the random state up to the fan-out line, so the device, its role line (or its absence), the distractors
and the REST line match; only the fan-out line differs:
  calm twin  an ordinary cloud service reaching 50-400 hosts on one port with 0-70% failures, NO owner note:
             gold insufficient_evidence or benign, next_step observe;
  scan twin  a horizontal scan: 300-2,500 hosts, 85-99% failures; on a scan port, or (half the time) on the SAME port as
             the calm twin, so the port alone never decides: gold malicious or suspicious, isolate_review or investigate.
The fan-out line carries the generic L1 alert as its only detection, exactly as the E2E pipeline renders it. Half the
windows have no CONTEXT line at all (as real home cards), half a device-role line only. Half end with the E2E pipeline's
REST line wording. Nothing here reads a home capture or any evaluation case; contexts colliding with a forbid set are
rejected.

Usage: python3 -I gen_fanout.py --pairs 300 --seed 7100 --out fan_cases.jsonl [--ro 0.10] [--forbid-sets F...]
"""
import argparse, hashlib, json, os, random, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gen_t0 as g  # noqa: E402  (Win, distractor, ip_lan, ip_wan, Q_EN, Q_RO)
import gen_t0_v3 as v3  # noqa: E402  (role, DEVICES, RO_DEV, L1)

HERE = os.path.dirname(os.path.abspath(__file__))
L1 = v3.L1
CALM = {   # kind: (ports, hosts range, fail % range)
    "mqtt":  ([8883, 8883, 8883, 1883], (50, 260), (15, 70)),
    "push":  ([5223, 5228, 443], (50, 160), (5, 45)),
    "ntp":   ([123], (50, 110), (0, 35)),
    "cdn":   ([443, 443, 80], (50, 300), (3, 40)),
    "relay": ([10001, 32100, 8800], (50, 400), (25, 70)),
}
SCAN_PORTS = [23, 2323, 22, 445, 3389, 5555, 7547, 37215, 8080]
IOT = ["thermostat", "smart plug", "IP camera", "doorbell camera", "robot vacuum", "voice assistant", "smart TV",
       "media box", "baby monitor", "phone", "game console"]
CALM_MM = {"en": ["cloud", "service", "reconnect", "retry", "pool", "normal", "not enough", "insufficient"],
           "ro": ["cloud", "serviciu", "reconect", "insuficient", "normal"]}
SCAN_MM = {"en": ["scan", "scanning", "botnet", "worm", "propagat", "recon", "mirai"],
           "ro": ["scanare", "scanează", "scaneaza", "botnet", "scan"]}


def rest_e2e(r):
    nf, nd = r.randrange(0, 12), r.randrange(0, 8)
    return "REST 0 more cards omitted; omitted cards carry no detections; plus %d ordinary flow pairs and %d ordinary dns groups with no detections" % (nf, nd)


def window(r, ro, twin, kind, port_same, pre, post, ctx_mode, rest_mode, dev):
    """Builds one twin; every random draw that both twins share is passed in, so only the fan-out line differs."""
    w = g.Win(r)
    for _ in range(pre):
        g.distractor(w)
    H = w.ref("H", g.ip_lan(r))
    m = v3.role(w, H, dev, ro) if ctx_mode == "role" else []
    ports, hr, fr = CALM[kind]
    calm_port = r.choice(ports)
    ch, cf = r.randrange(*hr), r.randrange(*fr)
    sh, sf = r.randrange(300, 2500), r.randrange(85, 100)
    sp = calm_port if port_same else r.choice(SCAN_PORTS)
    if twin == "calm":
        n = int(ch * r.uniform(1.2, 6.0))
        f = w.card("%s->*:%d n=%d fanout_hosts=%d fail=%d%% %s" % (H, calm_port, n, ch, cf, L1))
    else:
        n = int(sh * r.uniform(1.0, 2.5))
        f = w.card("%s->*:%d n=%d fanout_hosts=%d fail=%d%% %s" % (H, sp, n, sh, sf, L1))
    for _ in range(post):
        g.distractor(w)
    ctx = w.render()
    if rest_mode == "e2e":
        ctx = re.sub(r"^REST \d+ more cards$", rest_e2e(r), ctx, flags=re.M)
    lang = "ro" if ro else "en"
    a = H.split("=")[0]
    if twin == "calm":
        gold = {"verdict": ["insufficient_evidence", "benign"], "evidence": [f], "entities": [a],
                "must_mention_any": sorted(set(CALM_MM[lang] + m)), "next_step": ["observe"]}
    else:
        gold = {"verdict": ["malicious", "suspicious"], "evidence": [f], "entities": [a],
                "must_mention_any": sorted(set(SCAN_MM[lang] + m)), "next_step": ["isolate_review", "investigate"]}
    return ctx, gold


def norm(s):
    return " ".join(s.split()).lower()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pairs", type=int, required=True)
    ap.add_argument("--seed", type=int, required=True)
    ap.add_argument("--ro", type=float, default=0.10)
    ap.add_argument("--out", required=True)
    ap.add_argument("--id-prefix", default="fan")
    ap.add_argument("--forbid-sets", nargs="*", default=[])
    a = ap.parse_args()
    banned = set()
    for p in a.forbid_sets:
        for l in open(p, encoding="utf-8"):
            if l.strip():
                banned.add(hashlib.sha256(norm(json.loads(l)["context"]).encode()).hexdigest())
    r = random.Random(a.seed)
    out, seen, coll, i = [], set(), 0, 0
    while i < a.pairs:
        ro = r.random() < a.ro
        kind = r.choice(sorted(CALM))
        port_same = r.random() < 0.5
        pre, post = r.choice([0, 0, 1]), r.choice([0, 1])
        ctx_mode = r.choice(["none", "role"])
        rest_mode = r.choice(["short", "e2e"])
        dev = r.choice(IOT)
        q = r.choice(g.Q_RO if ro else g.Q_EN)
        st = r.getstate()
        rows = []
        for twin in ("calm", "scan"):
            r.setstate(st)
            rows.append((twin,) + window(r, ro, twin, kind, port_same, pre, post, ctx_mode, rest_mode, dev))
        hs = [hashlib.sha256(norm(c).encode()).hexdigest() for _, c, _ in rows]
        if any(h in banned for h in hs):
            coll += 1; continue
        if any(h in seen for h in hs):
            continue
        seen.update(hs)
        for twin, ctx, gold in rows:
            out.append({"id": "%s-%05d-%s" % (a.id_prefix, i, twin[0]), "lang": "ro" if ro else "en", "task": "triage",
                        "context": ctx, "question": q, "gold": gold,
                        "family": "fan%s-%s%s" % (twin, kind, "-sameport" if (twin == "scan" and port_same) else "")})
        i += 1
    with open(a.out, "w", encoding="utf-8") as f:
        for c in out:
            f.write(json.dumps(c, ensure_ascii=False) + "\n")
    print("wrote %d pairs = %d cases (%d RO); collisions rejected %d" % (a.pairs, len(out), sum(c["lang"] == "ro" for c in out), coll))


if __name__ == "__main__":
    main()
