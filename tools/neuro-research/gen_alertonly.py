#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 72: alert-only twins away from the host fan-out, behind the device's generic L1 alert.

Why (doc 71 §11): the host fan-out delta (ftW) calmed calm fan-outs but also turned 23 of 30 attacks behind the generic
alert (no fan-out line) into insufficient_evidence. In doc 71's training data, every window whose only detection was the
L1 alert and that had no naming CONTEXT came from the fan-out twins; every other alert-only attack (repa) carried CONTEXT
(a role line, and often a named signature, JA3 match or destination label). So "alert, little else" could be read as
"not enough". These twins break that: the same card shape with the alert as its only detection and no naming CONTEXT
appears with calm numbers AND with attack numbers, on six line kinds that are not a host fan-out scan.

Each PAIR shares the random state for everything except the chosen numbers (both twins draw both number sets in the
same order), so device, role line (or none), port, peers, distractors and REST line match; only the evidence line's
numbers differ:
  brute   R->H:p (inbound to an SSH/Telnet/RDP/VNC/router-admin port): attack n 300-3000, fail 95-100%;
          calm n 2-30, fail 0-40%
  beacon  H->R:p: attack n 200-1500, periodic 30-300 s, cv 0.00-0.05; calm n 10-120, periodic 600-3600 s, cv 0.20-0.70
  upload  H->R:443: attack out 5-60 GB; calm out 20-600 MB
  dga     H dns D: attack n 200-1500, nxdomain >= 90%, distinct ~ n, label_entropy 3.6-4.3;
          calm n 20-200, nxdomain 0-8%, distinct 1-6, label_entropy 2.0-3.0
  proxy   H->*:443 with out=: attack fanout 300-2000 hosts, out 5-40 GB; calm fanout 50-200, out 0.1-0.9 GB
  vscan   H->N:<port list> (one LAN host): attack 15-30 ports; calm 2-4 ordinary discovery ports
Attack gold malicious or suspicious, isolate_review or investigate; calm gold insufficient_evidence or benign, observe.
CONTEXT is none (half) or a device-role line only; never an owner note, signature, JA3 or destination label. Half end
with the E2E pipeline's REST wording. Nothing here reads a home capture or an evaluation case; contexts colliding with a
forbid set are rejected.

Usage: python3 -I gen_alertonly.py --pairs 300 --seed 7200 --out alt_cases.jsonl [--ro 0.10] [--kinds K,...] [--forbid-sets F...]
"""
import argparse, hashlib, json, os, random, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gen_t0 as g  # noqa: E402  (Win, distractor, ip_lan, ip_wan, Q_EN, Q_RO)
import gen_t0_v3 as v3  # noqa: E402  (role, RO_DEV, L1)
import gen_fanout as gf  # noqa: E402  (rest_e2e)

L1 = v3.L1
KINDS = ["brute", "beacon", "upload", "dga", "proxy", "vscan"]
DEVS = {
    "brute": ["home server", "NAS", "Raspberry Pi", "router", "IP camera", "office desktop"],
    "beacon": ["work laptop", "office desktop", "smart TV", "media box", "IP camera", "smart plug", "phone"],
    "upload": ["work laptop", "office desktop", "NAS", "phone", "IP camera", "home server"],
    "dga": ["work laptop", "office desktop", "media box", "smart TV", "kids' tablet", "phone"],
    "proxy": ["media box", "smart TV", "Raspberry Pi", "game console", "kids' tablet", "home server"],
    "vscan": ["smart plug", "IP camera", "media box", "robot vacuum", "work laptop", "Raspberry Pi"],
}
ATT_MM = {
    "brute": (["brute", "password", "login", "credential", "guess"], ["forță brută", "parol", "autentific", "brute"]),
    "beacon": (["beacon", "c2", "command and control", "periodic", "check-in"], ["beacon", "c2", "comandă", "periodic"]),
    "upload": (["exfil", "upload", "data theft", "leak"], ["exfiltr", "încărc", "date", "scurgere"]),
    "dga": (["dga", "domain generation", "nxdomain", "random domain"], ["dga", "domenii", "nxdomain", "aleato"]),
    "proxy": (["proxy", "relay", "residential", "proxyware"], ["proxy", "releu", "proxyware"]),
    "vscan": (["scan", "port", "recon", "probing"], ["scanare", "port", "recunoaștere", "scan"]),
}
CALM_MM = (["normal", "ordinary", "routine", "not enough", "insufficient", "no sign", "few", "low"],
           ["normal", "obișnuit", "insuficient", "puțin", "nu ajunge"])
BRUTE_PORTS = [22, 23, 3389, 5900, 8291, 2222]
DISC_PORTS = [80, 443, 631, 9100, 8008, 8009, 1900, 5353, 554]
COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 1433, 1723, 2323, 3306, 3389, 5432, 5555, 5900,
                6379, 7547, 8000, 8080, 8081, 8443, 8888, 9000, 9200, 10000, 27017, 37215, 49152, 50000, 52869]


def numbers(r, kind):
    """Both twins call this in the same order, so the random state stays aligned whichever twin is built."""
    if kind == "brute":
        return dict(att=(r.randrange(300, 3000), r.randrange(95, 101)), calm=(r.randrange(2, 31), r.randrange(0, 41)))
    if kind == "beacon":
        return dict(att=(r.randrange(200, 1500), r.choice([30, 60, 120, 300]), r.randrange(0, 6) / 100),
                    calm=(r.randrange(10, 121), r.choice([600, 900, 1800, 3600]), r.randrange(20, 71) / 100))
    if kind == "upload":
        return dict(att=(r.randrange(20, 400), r.randrange(50, 601) / 10), calm=(r.randrange(5, 81), r.randrange(20, 601)))
    if kind == "dga":
        an = r.randrange(200, 1500); cn = r.randrange(20, 201)
        return dict(att=(an, an - r.randrange(0, an // 10 + 1), an - r.randrange(0, 20), r.randrange(36, 44) / 10),
                    calm=(cn, r.randrange(0, max(1, cn * 8 // 100) + 1), r.randrange(1, 7), r.randrange(20, 31) / 10))
    if kind == "proxy":
        return dict(att=(r.randrange(2000, 9000), r.randrange(300, 2000), r.randrange(50, 401) / 10),
                    calm=(r.randrange(100, 1500), r.randrange(50, 201), r.randrange(1, 10) / 10))
    k = r.randrange(15, 31)
    return dict(att=sorted(r.sample(COMMON_PORTS, k)), calm=sorted(r.sample(DISC_PORTS, r.randrange(2, 5))))


def window(r, ro, twin, kind, pre, post, ctx_mode, rest_mode, dev):
    w = g.Win(r)
    for _ in range(pre):
        g.distractor(w)
    H = w.ref("H", g.ip_lan(r))
    m = v3.role(w, H, dev, ro) if ctx_mode == "role" else []
    a = H.split("=")[0]
    port = r.choice(BRUTE_PORTS if kind == "brute" else [443, 8443, 80] if kind == "beacon" else [443])
    peer_wan, peer_lan = g.ip_wan(r), g.ip_lan(r)
    dom = "%s.example" % r.choice(["xkqz", "vbnr", "tqpl", "mzrw", "hjtc", "qpdx"])
    N = numbers(r, kind)
    x = N["att" if twin == "att" else "calm"]
    ents = [a]
    if kind == "brute":
        R = w.ref("R", peer_wan)
        f = w.card("%s->%s:%d n=%d fail=%d%% %s" % (R, a, port, x[0], x[1], L1)); ents.append(R.split("=")[0])
    elif kind == "beacon":
        R = w.ref("R", peer_wan)
        f = w.card("%s->%s:%d n=%d periodic=%ds cv=%.2f novel %s" % (a, R, port, x[0], x[1], x[2], L1)); ents.append(R.split("=")[0])
    elif kind == "upload":
        R = w.ref("R", peer_wan)
        out = ("%.1fGB" % x[1]) if twin == "att" else ("%dMB" % x[1])
        f = w.card("%s->%s:443 n=%d out=%s novel %s" % (a, R, x[0], out, L1)); ents.append(R.split("=")[0])
    elif kind == "dga":
        D = w.ref("D", dom)
        f = w.card("%s dns %s n=%d nxdomain=%d/%d distinct=%d label_entropy=%.1f novel %s" % (a, D, x[0], x[1], x[0], x[2], x[3], L1))
    elif kind == "proxy":
        f = w.card("%s->*:443 n=%d fanout_hosts=%d out=%.1fGB novel %s" % (a, x[0], x[1], x[2], L1))
    else:
        Nn = w.ref("H", peer_lan)
        f = w.card("%s->%s:%s n=%d novel %s" % (a, Nn, ",".join(map(str, x)), len(x), L1)); ents.append(Nn.split("=")[0])
    for _ in range(post):
        g.distractor(w)
    ctx = w.render()
    if rest_mode == "e2e":
        ctx = re.sub(r"^REST \d+ more cards$", gf.rest_e2e(r), ctx, flags=re.M)
    li = 1 if ro else 0
    if twin == "att":
        gold = {"verdict": ["malicious", "suspicious"], "evidence": [f], "entities": ents,
                "must_mention_any": sorted(set(ATT_MM[kind][li] + m)), "next_step": ["isolate_review", "investigate"]}
    else:
        gold = {"verdict": ["insufficient_evidence", "benign"], "evidence": [f], "entities": ents,
                "must_mention_any": sorted(set(CALM_MM[li] + m)), "next_step": ["observe"]}
    return ctx, gold


def norm(s):
    return " ".join(s.split()).lower()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pairs", type=int, required=True)
    ap.add_argument("--seed", type=int, required=True)
    ap.add_argument("--ro", type=float, default=0.10)
    ap.add_argument("--out", required=True)
    ap.add_argument("--id-prefix", default="alt")
    ap.add_argument("--kinds", default=",".join(KINDS))
    ap.add_argument("--forbid-sets", nargs="*", default=[])
    a = ap.parse_args()
    kinds = a.kinds.split(",")
    assert all(k in KINDS for k in kinds), kinds
    banned = set()
    for p in a.forbid_sets:
        for l in open(p, encoding="utf-8"):
            if l.strip():
                banned.add(hashlib.sha256(norm(json.loads(l)["context"]).encode()).hexdigest())
    r = random.Random(a.seed)
    out, seen, coll, i = [], set(), 0, 0
    while i < a.pairs:
        ro = r.random() < a.ro
        kind = kinds[i % len(kinds)]
        pre, post = r.choice([0, 0, 1]), r.choice([0, 1])
        ctx_mode = r.choice(["none", "role"])
        rest_mode = r.choice(["short", "e2e"])
        dev = r.choice(DEVS[kind])
        q = r.choice(g.Q_RO if ro else g.Q_EN)
        st = r.getstate()
        rows = []
        for twin in ("calm", "att"):
            r.setstate(st)
            rows.append((twin,) + window(r, ro, twin, kind, pre, post, ctx_mode, rest_mode, dev))
        hs = [hashlib.sha256(norm(c).encode()).hexdigest() for _, c, _ in rows]
        if any(h in banned for h in hs):
            coll += 1; continue
        if any(h in seen for h in hs):
            continue
        seen.update(hs)
        for twin, ctx, gold in rows:
            out.append({"id": "%s-%05d-%s" % (a.id_prefix, i, twin[0]), "lang": "ro" if ro else "en", "task": "triage",
                        "context": ctx, "question": q, "gold": gold, "family": "alt%s-%s" % (twin, kind)})
        i += 1
    with open(a.out, "w", encoding="utf-8") as f:
        for c in out:
            f.write(json.dumps(c, ensure_ascii=False) + "\n")
    print("wrote %d pairs = %d cases (%d RO); kinds %s; collisions rejected %d" % (
        a.pairs, len(out), sum(c["lang"] == "ro" for c in out), ",".join(kinds), coll))


if __name__ == "__main__":
    main()
