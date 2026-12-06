#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 74: training cases built from synthetic EVENTS by the device's own card builder, not written as card text.

Why (doc 73): every earlier generator wrote card strings by hand, and they drifted from the pipeline's grammar
(`semantic_compression.rep_cards`, mirrored bit for bit by the Conductor's `neuro-contract/src/cards.rs`):
- `rst=` was never emitted (the builder writes it only when more than half of more than 20 flows reset);
- `fail=` appeared on pair cards (the builder writes it only on host fan-out lines);
- `out=` appeared in MB and `periodic=` with cv >= 0.10 (the builder writes neither);
- no window was ever detection-free, although the E2E pipeline explains such windows.
And count and ratio always moved together, so the models learned the ratio (doc 73 F3/F4).

Here each case is a list of flow / DNS / detection events. The context is produced exactly as `e2e_neuro.py`
produces it: `rep_cards` -> `fill(512, Tok())` -> one closing `REST` line. The generic L1 alert is attached exactly as
`e2e_neuro.py` attaches it (src = the alerted device, dst = its most-contacted public peer, dst_port 0).

Design rules:
- PAIRS (twins): both twins draw every random number in the same order; they differ only in the DECISIVE quantity
  of their kind (below). Nuisance factors (reset share, port, novelty, background, alert or none) are shared by the
  twins and drawn independently of the label, so no nuisance factor predicts it.
- Kinds and their decisive quantity (attack twin / calm twin):
    login   R->H:{22,23,3389,5900,8291}  flows n: 400-3000 / 30-45 (reset share 0-100% for both)
    beacon  H->R:{443,8443,80}           timing: periodic (gap 30-300 s, jitter <= 2%) / random times, same n
    upload  H->R:443                      bytes out: 5-60 GB / 0.12-0.9 GB
    dga     H dns <suffix>                names: >= 20 random 12-16-char labels / 1-3 ordinary names
                                          (NXDOMAIN share 55-100% for both, so `nxdomain=` shows on both)
    fanout  H->*:port                     service: exploit/login port / ordinary service port
                                          (hosts 80-3000 / 50-400, fail share random for both)
    lanscan H->N (LAN)                    ports: 20-600 / 1-3 (flows 30-200, reset share random for both)
- Each pair is built with the L1 alert (detection = "alert") or without any detection ("none", 1 in 4). Without a
  detection BOTH twins are labelled calm (insufficient_evidence or benign, observe): the explainer is not a detector,
  and doc 74's rule R0 answers detection-free windows the same way.
- QUIET windows (`--quiet N`): the E2E quiet shape, 1-5 LAN pairs, some with more than half resets, no detection,
  labelled insufficient_evidence / benign, observe.
- Probes (`--probe`): the login factorial for gate condition 11 (n 35 / 2500 x reset share 0% / 90% x port 22 / 3389 x
  alert / none x 5 variants = 80), plus 40 quiet windows; gold accepts every verdict (read for counts only).

Addresses are RFC 1918 / RFC 5737 only; names are `.example`. Nothing here reads a capture or an evaluation case;
contexts colliding with a forbid set are rejected.

Usage:
  python3 -I gen_events74.py --pairs 300 --quiet 150 --seed 7400 --out ev_cases.jsonl [--forbid-sets F...]
  python3 -I gen_events74.py --probe --seed 7410 --out probe74.jsonl
"""
import argparse, collections, hashlib, json, os, random, re, string, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import semantic_compression as sc  # noqa: E402  (rep_cards, fill, Tok: the device's builder)
import synth_events as se  # noqa: E402  (_ts)

KINDS = ["login", "beacon", "upload", "dga", "fanout", "lanscan"]
SPAN_MS = 60 * 60 * 1000
BASE_MS = 9 * 3600 * 1000
LOGIN_PORTS = [22, 23, 3389, 5900, 8291]
FAN_BAD = [23, 2323, 22, 445, 5555, 37215, 52869, 7547]
FAN_OK = [443, 8883, 123, 5228, 1883]
DISC = [80, 443, 554, 631, 1900, 5353, 8008, 8009, 9100]
WAN_NETS = ["192.0.2", "198.51.100", "203.0.113"]
ATT_MM = {
    "login": ["brute", "password", "login", "credential", "guess"],
    "beacon": ["beacon", "c2", "command and control", "periodic", "check-in"],
    "upload": ["exfil", "upload", "data theft", "leak"],
    "dga": ["dga", "domain generation", "nxdomain", "random domain"],
    "fanout": ["scan", "propagat", "worm", "mirai", "botnet", "spread"],
    "lanscan": ["scan", "port", "recon", "probing"],
}
CALM_MM = ["normal", "ordinary", "routine", "not enough", "insufficient", "no sign", "few", "low", "no detection"]
ALL = ["malicious", "suspicious", "insufficient_evidence", "benign"]
NEXT = ["isolate_review", "investigate", "observe"]
L1 = {"type": "detection", "rule_id": 9100001, "rule_msg": "L1 behaviour model alert (alert, l1)",
      "category": "behaviour_change", "severity": 2, "mitre": None, "dst_port": 0, "confidence": 70}


class Ev:
    def __init__(self):
        self.events = []

    def flow(self, t, src, dst, port, out=600, inn=900, state="fin"):
        self.events.append({"type": "flow", "ts": se._ts(BASE_MS, int(t)), "src_ip": src, "dst_ip": dst, "dst_port": port,
                            "proto": "tcp", "bytes_out": int(out), "bytes_in": int(inn), "state": state})

    def dns(self, t, src, q, rcode="NOERROR"):
        self.events.append({"type": "dns", "ts": se._ts(BASE_MS, int(t)), "src_ip": src, "qname": q, "rcode": rcode,
                            "answer": "", "shield": "allow"})


def wan(r):
    return "%s.%d" % (r.choice(WAN_NETS), r.randrange(2, 254))


def lan(r):
    return "192.168.1.%d" % r.randrange(2, 254)


def label(r, n):
    return "".join(r.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def background(r, ev, base_pairs, k_pairs, k_dns):
    for _ in range(k_pairs):
        s, d = lan(r), wan(r)
        base_pairs.add((s, d))
        for _ in range(r.randrange(1, 12)):
            ev.flow(r.randrange(SPAN_MS), s, d, r.choice([443, 443, 80, 123, 853]), r.randrange(300, 40000), r.randrange(1000, 900000))
    for _ in range(k_dns):
        s, q = lan(r), "%s.%s.example" % (r.choice(["cdn", "api", "time", "push"]), r.choice(["vendor", "media", "phone"]))
        for _ in range(r.randrange(1, 6)):
            ev.dns(r.randrange(SPAN_MS), s, q)


def draws(r, kind):
    """Every number both twins need, drawn in one fixed order (so twins share the random stream)."""
    p = dict(H=lan(r), R=wan(r), N=lan(r), rst=r.choice([0, 0, 0.2, 0.4, 0.6, 0.8, 0.95, 1.0]), novel=r.random() < 0.7)
    if kind == "login":
        p.update(port=r.choice(LOGIN_PORTS), att=r.randrange(400, 3001), calm=r.randrange(30, 46))
    elif kind == "beacon":
        p.update(port=r.choice([443, 8443, 80]), gap=r.choice([30, 60, 120, 300]) * 1000, out=r.randrange(200, 4000))
    elif kind == "upload":
        p.update(nf=r.randrange(10, 200), att=r.randrange(50, 601) / 10 * 1e9, calm=r.randrange(12, 91) / 100 * 1e9)
    elif kind == "dga":
        p.update(suf=r.choice(["xkqz", "vbnr", "tqpl", "mzrw", "hjtc", "qpdx"]) + ".example", att=r.randrange(200, 1200),
                 calm=r.randrange(20, 120), nx=r.randrange(55, 101) / 100, names=[label(r, r.randrange(12, 17)) for _ in range(400)],
                 ok=[r.choice(["status", "printer", "nas", "update", "time"]) + str(i) for i in range(r.randrange(1, 4))])
    elif kind == "fanout":
        p.update(att=(r.choice(FAN_BAD), r.randrange(80, 3001)), calm=(r.choice(FAN_OK), r.randrange(50, 401)),
                 fail=r.randrange(0, 101) / 100)
    else:
        p.update(nf=r.randrange(30, 201), att=r.sample(range(1, 10000), r.randrange(20, 601)), calm=r.sample(DISC, r.randrange(1, 4)))
    return p


def incident(r, ev, kind, twin, p):
    """Adds the decisive events; returns (src, dst-or-suffix) of the decisive card and its entity roles."""
    H, R, N, rst = p["H"], p["R"], p["N"], p["rst"]
    st = lambda: "rst" if r.random() < rst else "fin"
    if kind == "login":
        for _ in range(p[twin]):
            ev.flow(r.randrange(SPAN_MS), R, H, p["port"], 700, 900, st())
        return (R, H)
    if kind == "beacon":
        n = SPAN_MS // p["gap"]
        t0 = r.randrange(p["gap"])
        for k in range(n):
            t = t0 + k * p["gap"] + (r.uniform(-0.02, 0.02) * p["gap"] if twin == "att" else 0)
            if twin == "calm":
                t = r.randrange(SPAN_MS)
            ev.flow(max(0, min(SPAN_MS - 1, t)), H, R, p["port"], p["out"], p["out"] * 2, st())
        return (H, R)
    if kind == "upload":
        tot, nf = p[twin], p["nf"]
        for _ in range(nf):
            ev.flow(r.randrange(SPAN_MS), H, R, 443, tot / nf, 50000, st())
        return (H, R)
    if kind == "dga":
        n, names = p[twin], (p["names"] if twin == "att" else p["ok"])
        for i in range(n):
            q = "%s.%s" % (names[i % len(names)], p["suf"])
            ev.dns(r.randrange(SPAN_MS), H, q, "NXDOMAIN" if r.random() < p["nx"] else "NOERROR")
        return (H, p["suf"])
    if kind == "fanout":
        port, hosts = p[twin]
        for _ in range(hosts):
            d = wan(r)
            for _ in range(r.choice([1, 1, 2])):
                ev.flow(r.randrange(SPAN_MS), H, d, port, 300, 0, "rst" if r.random() < p["fail"] else "fin")
        return (H, "*:%d" % port)
    ports = p[twin]
    for i in range(max(p["nf"], len(ports))):
        ev.flow(r.randrange(SPAN_MS), H, N, ports[i % len(ports)], 200, 300, st())
    return (H, N)


def render(ev, base_pairs, alert_host):
    """Exactly e2e_neuro.py's context: optional L1 alert, rep_cards, fill(512), one closing REST line."""
    evs = sorted(ev.events, key=lambda e: e["ts"])
    if alert_host:
        pub = lambda x: not x.startswith(("192.168.", "10."))
        peers = collections.Counter(e["dst_ip"] for e in evs if e.get("src_ip") == alert_host and e["type"] == "flow" and pub(e["dst_ip"]))
        evs.append(dict(L1, id="det:l1:0", ts=evs[0]["ts"] if evs else "", src_ip=alert_host,
                        dst_ip=peers.most_common(1)[0][0] if peers else ""))
    tok = sc.Tok()
    cards, residual, _ = sc.rep_cards(evs, {"pairs": set(base_pairs), "suffixes": set()})
    lines, _ = sc.fill(cards, 512, tok, residual)
    if len(lines) == len(cards) and not (lines and lines[-1].startswith("REST ")):
        lines = lines + [residual([])]
    return "\n".join(lines)


def decisive_line(ctx, kind, port_hint):
    """The F line that carries the incident (first match on the kind's shape)."""
    pats = {"login": r"->H\d+(=\S+)?:%s " % port_hint, "beacon": r"->R\d+(=\S+)?:%s " % port_hint, "upload": r":443 ",
            "dga": r" dns ", "fanout": r"->\*:%s " % port_hint, "lanscan": r"->H\d+(=\S+)?:"}
    for l in ctx.splitlines():
        if re.match(r"F\d+ ", l) and re.search(pats[kind], l) and "det=" not in l.split(" ", 2)[1]:
            return l
    return None


def make(r, kind, twin, p, alert, bg):
    ev, bp = Ev(), set()
    background(r, ev, bp, *bg)
    src, dst = incident(r, ev, kind, twin, p)
    if not p["novel"] and not dst.startswith("*"):
        bp.add((src, dst))
    ctx = render(ev, bp, p["H"] if alert else None)
    return ctx


def gold(ctx, kind, twin, alert, port_hint):
    line = decisive_line(ctx, kind, port_hint)
    fid = [line.split()[0]] if line else []
    ents = sorted(set(re.findall(r"\b([HRD]\d+)\b", line or "")))
    if twin == "att" and alert:
        return {"verdict": ["malicious", "suspicious"], "evidence": fid, "entities": ents,
                "must_mention_any": ATT_MM[kind], "next_step": ["isolate_review", "investigate"]}
    return {"verdict": ["insufficient_evidence", "benign"], "evidence": fid, "entities": ents,
            "must_mention_any": CALM_MM, "next_step": ["observe"]}


def quiet(r):
    ev, bp = Ev(), set()
    background(r, ev, bp, r.randrange(0, 30), r.randrange(0, 8))
    for _ in range(r.randrange(1, 6)):
        a, b = lan(r), lan(r)
        sh = r.choice([0, 0.3, 0.7, 1.0])
        n = r.randrange(21, 45)
        for _ in range(n):
            ev.flow(r.randrange(SPAN_MS), a, b, r.choice([49152, 50184, 8009, 5000, 53]), 200, 300, "rst" if r.random() < sh else "fin")
        if r.random() < 0.5:
            bp.add((a, b))
    return render(ev, bp, None)


def norm(s):
    return " ".join(s.split()).lower()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pairs", type=int, default=0)
    ap.add_argument("--quiet", type=int, default=0)
    ap.add_argument("--probe", action="store_true")
    ap.add_argument("--seed", type=int, required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--id-prefix", default="ev")
    ap.add_argument("--forbid-sets", nargs="*", default=[])
    a = ap.parse_args()
    banned = set()
    for path in a.forbid_sets:
        for l in open(path, encoding="utf-8"):
            if l.strip():
                banned.add(hashlib.sha256(norm(json.loads(l)["context"]).encode()).hexdigest())
    r = random.Random(a.seed)
    out, seen, coll, miss = [], set(), 0, 0

    def add(cid, ctx, g, fam):
        out.append({"id": cid, "lang": "en", "task": "triage", "context": ctx, "question": "Assess this window.",
                    "gold": g, "family": fam})

    if a.probe:
        i = 0
        for n in (35, 2500):
            for sh in (0.0, 0.9):
                for port in (22, 3389):
                    for alert in (True, False):
                        for j in range(5):
                            p = dict(H=lan(r), R=wan(r), N=lan(r), rst=sh, novel=j % 2 == 0, port=port, att=n, calm=n)
                            ev, bp = Ev(), set()
                            background(r, ev, bp, r.randrange(0, 30), r.randrange(0, 8))
                            incident(r, ev, "login", "att", p)
                            ctx = render(ev, bp | (set() if p["novel"] else {(p["R"], p["H"])}), p["H"] if alert else None)
                            fam = "P-n%d-rst%d-p%d-%s" % (n, int(sh * 100), port, "l1" if alert else "none")
                            add("p74-%03d" % i, ctx, {"verdict": ALL, "evidence": [], "entities": [], "must_mention_any": [],
                                                      "next_step": NEXT}, fam); i += 1
        for _ in range(40):
            add("p74-%03d" % i, quiet(r), {"verdict": ALL, "evidence": [], "entities": [], "must_mention_any": [], "next_step": NEXT},
                "P-quiet"); i += 1
    else:
        i = 0
        while i < a.pairs:
            kind = KINDS[i % len(KINDS)]
            alert = r.random() >= 0.25
            bg = (r.randrange(0, 40), r.randrange(0, 10))
            p = draws(r, kind)
            hint = {"login": p.get("port"), "beacon": p.get("port"), "fanout": None}.get(kind)
            st = r.getstate()
            rows = []
            for twin in ("calm", "att"):
                r.setstate(st)
                ctx = make(r, kind, twin, p, alert, bg)
                h = hint if kind != "fanout" else p[twin][0]
                rows.append((twin, ctx, gold(ctx, kind, twin, alert, h)))
            hs = [hashlib.sha256(norm(c).encode()).hexdigest() for _, c, _ in rows]
            if any(h in banned for h in hs):
                coll += 1; continue
            if any(h in seen for h in hs) or hs[0] == hs[1]:
                continue
            seen.update(hs)
            for twin, ctx, g in rows:
                if not g["evidence"]:
                    miss += 1
                add("%s-%05d-%s" % (a.id_prefix, i, twin[0]), ctx, g, "ev%s-%s-%s" % (twin, kind, "l1" if alert else "none"))
            i += 1
        for k in range(a.quiet):
            ctx = quiet(r)
            h = hashlib.sha256(norm(ctx).encode()).hexdigest()
            if h in banned or h in seen:
                coll += h in banned; continue
            seen.add(h)
            add("%s-q%04d" % (a.id_prefix, k), ctx, {"verdict": ["insufficient_evidence", "benign"], "evidence": [], "entities": [],
                                                     "must_mention_any": CALM_MM, "next_step": ["observe"]}, "evquiet")
    with open(a.out, "w", encoding="utf-8") as f:
        for c in out:
            f.write(json.dumps(c, ensure_ascii=False) + "\n")
    fams = collections.Counter(c["family"].rsplit("-", 1)[0] if not a.probe else c["family"] for c in out)
    print("wrote %d cases; decisive line not found %d; collisions rejected %d; %s" % (len(out), miss, coll, dict(sorted(fams.items()))))


if __name__ == "__main__":
    main()
