#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 61 §10 (D1-fix): the DNS name rules redesigned after D1's no-go (§9), from the §10 diagnosis.

Changes against d1_run.py (everything else is reused unchanged: extraction rules, scorer, thresholds, protocol):
  - events carry the query type (7th column), so a rule can see MX lookups;
  - R2 (distinct registered domains) is REPLACED by R2-MX: distinct names looked up with qtype MX in the host-hour.
    Spam bots resolve mail servers for thousands of domains; desktops, phones and IoT devices almost never do.
  - R3 counts a DGA-looking registered domain only if it has a public suffix (>= 2 labels: Chrome's single-label
    random probes are not names) AND at least one lookup of it failed (DGA names mostly do not exist).
  - thresholds: each rule's T = max(benign 99.9th percentile, a floor): R2-MX floor 20, R3 floor 3, R1 as before.
    The floors stop a rule from firing on "1 more than benign ever did" when benign is all zeros.
Subcommands:
  extract-unsw <pcap dir> <cut.tsv> <out.tsv> [--half first|second] [--workers 6]
      first = days before the cut (dev); second = days from the cut on (spent UNSW half, evaluation only)
  extract-ctu <dns.log> <binetflow> <scenario> <out.tsv>
  run <events.tsv ...> --umudga <dir> --out <dir> [--eval-only SRC,...]
      --eval-only: sources whose benign hours are scored but never set a threshold (confirmation sets)
Event TSV columns: source  host  role  ts  qname  rcode  qtype
"""
import collections, json, math, os, struct, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE); sys.path.insert(0, os.path.dirname(HERE))
import d1_run as D  # noqa: E402

QTYPE = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS"}
FLOOR = {"fail": -1.0, "n_mx": 20, "n_dga": 3}


def qtype_of(p):
    i = 12
    while i < len(p):
        ln = p[i]
        if ln == 0:
            break
        if ln & 0xC0:
            return "?"
        i += 1 + ln
    if i + 3 > len(p):
        return "?"
    t = struct.unpack(">H", p[i + 1:i + 3])[0]
    return QTYPE.get(t, "T%d" % t)


def _unsw_one(args):
    import unsw_to_d1 as u
    path, cut, half = args
    name = os.path.basename(path).split(".")[0]
    mac = bytes.fromhex(name.rsplit("_", 1)[1])
    pend, out = {}, []

    def flush(older_than):
        for k in [k for k, v in pend.items() if v[0] < older_than]:
            t0, qn, qt = pend.pop(k)
            out.append((t0, qn, "-", qt))

    keep = (lambda d: d < cut) if half == "first" else (lambda d: d >= cut)
    with open(path, "rb") as f:
        last_flush = 0.0
        for ts, fr, lt in u.packets(f):
            if not keep(ts // 86400):
                continue
            p = u.parse(fr, lt)
            if p is None:
                continue
            smac, dmac, ver, src, dst, proto, sp, dp, flags, payload, ip_len = p
            if proto not in (6, 17) or 53 not in (sp, dp):
                continue
            if proto == 6:
                payload = payload[2:]
            q = u.dns_question(payload)
            if q is None:
                continue
            txid, rc, is_resp, qname = q
            k = (txid, qname.lower())
            if not is_resp and smac == mac and dp == 53:
                if k not in pend:
                    pend[k] = (ts, qname.lower(), qtype_of(payload))
            elif is_resp and dmac == mac and sp == 53 and k in pend and ts - pend[k][0] <= 5.0:
                t0, qn, qt = pend.pop(k)
                out.append((t0, qn, D.RCODE.get(rc, "RCODE%d" % rc), qt))
            if ts - last_flush > 10:
                flush(ts - 5.0); last_flush = ts
    flush(float("inf"))
    out.sort()
    return name, out


def extract_unsw(pdir, cut_tsv, out_path, half="first", workers=6):
    from multiprocessing import Pool
    cuts = {}
    with open(cut_tsv) as f:
        f.readline()
        for line in f:
            d, c = line.split("\t")[:2]
            cuts[d] = int(c)
    files = sorted((os.path.join(pdir, f) for f in os.listdir(pdir) if ".pcap" in f), key=os.path.getsize, reverse=True)
    jobs = [(f, cuts[os.path.basename(f).split(".")[0]], half) for f in files]
    src = "unsw" if half == "first" else "unsw2"
    with Pool(workers) as p, open(out_path + ".tmp", "w") as o:
        for name, rows in p.imap_unordered(_unsw_one, jobs):
            for ts, qn, rc, qt in rows:
                o.write("%s\t%s\tbenign\t%.6f\t%s\t%s\t%s\n" % (src, name, ts, qn, rc, qt))
            print("  %s: %d lookups (%s half)" % (name, len(rows), half), flush=True)
    os.replace(out_path + ".tmp", out_path)


def extract_ctu(dns_log, binetflow, scen, out_path):
    bot, norm = set(), set()
    with open(binetflow, errors="replace") as f:
        f.readline()
        for line in f:
            r = line.rstrip("\n").split(",")
            if len(r) < 15:
                continue
            if "From-Botnet" in r[-1]:
                bot.add(r[3])
            elif "From-Normal" in r[-1]:
                norm.add(r[3])
    idx, n = {}, collections.Counter()
    with open(dns_log, errors="replace") as f, open(out_path + ".tmp", "w") as o:
        for line in f:
            if line.startswith("#"):
                continue
            r = line.rstrip("\n").split("\t")
            role = "bot" if r[2] in bot else "normal" if r[2] in norm else None
            if role is None or r[8] in ("-", ""):
                continue
            hid = idx.setdefault(r[2], "%s%d" % (role, sum(1 for v in idx.values() if v.startswith(role))))
            o.write("ctu%s\t%s\t%s\t%s\t%s\t%s\t%s\n" % (scen, hid, role, r[0], r[8].lower(), r[14], r[12]))
            n[role] += 1
    os.replace(out_path + ".tmp", out_path)
    print(json.dumps({"scenario": scen, "lookups": dict(n), "hosts": dict(collections.Counter(v.rstrip("0123456789") for v in idx.values()))}))


def hour_rows(paths, scorer):
    import unsw_to_d1 as u
    acc = collections.defaultdict(lambda: [0, 0, set(), set(), set()])
    for p in paths:
        with open(p) as f:
            for line in f:
                src, host, role, ts, qn, rc, qt = line.rstrip("\n").split("\t")
                a = acc[(src, host, role, int(float(ts) // 3600))]
                reg = u.registered_domain(qn)
                a[0] += 1; a[1] += rc != "NOERROR"; a[2].add(reg)
                if qt == "MX":
                    a[3].add(qn)
                if rc != "NOERROR":
                    a[4].add(reg)
    regs = sorted({r for a in acc.values() for r in a[4]})
    ok = [r for r in regs if "." in r and not r.endswith(".arpa") and len(D.first_label(r)) >= 3]
    probs = dict(zip(ok, scorer.prob([D.name_stats(D.first_label(r)) for r in ok]))) if ok else {}
    return [dict(src=src, host=host, role=role, hour=hr, n=n, fail=fail / n, n_mx=len(mx),
                 n_dga=sum(1 for r in failed if probs.get(r, 0) >= 0.9))
            for (src, host, role, hr), (n, fail, rs, mx, failed) in acc.items()]


def thresholds(benign):
    t = {}
    for kind in ("unsw", "ctu"):
        b = [r for r in benign if r["src"].startswith(kind)]
        for k, vals in (("fail", [r["fail"] for r in b if r["n"] >= 10]), ("n_mx", [r["n_mx"] for r in b]),
                        ("n_dga", [r["n_dga"] for r in b])):
            q = D.q999(vals) if vals else -float("inf")
            t[k] = max(t.get(k, -float("inf")), q, FLOOR[k])
    return t


def fires(r, t):
    return {"R1": r["n"] >= 10 and r["fail"] > t["fail"], "R2mx": r["n_mx"] > t["n_mx"], "R3": r["n_dga"] > t["n_dga"]}


def evaluate(rows, eval_only=()):
    """Dev protocol of §8.3 (LODO for homes, LOSO for CTU). Sources in eval_only are scored with thresholds from
    ALL dev benign hours and never contribute to a threshold."""
    dev = [r for r in rows if r["src"] not in eval_only]
    ben = [r for r in dev if r["role"] in ("benign", "normal")]
    res = {}
    homes = collections.Counter(); per_rule = collections.Counter()
    for h in sorted({r["host"] for r in dev if r["src"] == "unsw"}):
        t = thresholds([r for r in ben if not (r["src"] == "unsw" and r["host"] == h)])
        days = collections.defaultdict(bool)
        for r in dev:
            if r["src"] == "unsw" and r["host"] == h:
                f = fires(r, t); hit = any(f.values()); days[r["hour"] // 24] |= hit
                homes["hours"] += 1; homes["alert_hours"] += hit; per_rule.update(k for k, v in f.items() if v)
        homes["device_days"] += len(days); homes["alert_device_days"] += sum(days.values())
    res["homes_dev"] = dict(homes, per_rule=dict(per_rule),
                            false_alerts_per_device_day=round(homes["alert_device_days"] / max(1, homes["device_days"]), 4))
    ctu = {}
    for s in sorted({r["src"] for r in dev if r["src"].startswith("ctu")}):
        t = thresholds([r for r in ben if r["src"] != s])
        ctu[s] = score(dev, s, t)
    res["ctu_dev"] = ctu
    t_all = thresholds(ben)
    res["thresholds_all_dev_benign"] = {k: round(v, 4) for k, v in t_all.items()}
    for s in eval_only:
        if s.startswith("unsw"):
            e = collections.Counter(); days = collections.defaultdict(bool); pr = collections.Counter()
            for r in rows:
                if r["src"] == s:
                    f = fires(r, t_all); hit = any(f.values()); days[(r["host"], r["hour"] // 24)] |= hit
                    e["hours"] += 1; e["alert_hours"] += hit; pr.update(k for k, v in f.items() if v)
            e["device_days"] = len(days); e["alert_device_days"] = sum(days.values())
            res[s] = dict(e, per_rule=dict(pr), false_alerts_per_device_day=round(e["alert_device_days"] / max(1, e["device_days"]), 4))
        else:
            res[s] = score(rows, s, t_all)
    return res


def score(rows, s, t):
    e = collections.Counter()
    for r in rows:
        if r["src"] != s:
            continue
        f = fires(r, t); hit = any(f.values())
        e[r["role"] + "_hours"] += 1; e[r["role"] + "_alert_hours"] += hit
        if r["n"] >= 10:
            e[r["role"] + "_hours_n10"] += 1; e[r["role"] + "_alert_hours_n10"] += hit
        for k, v in f.items():
            e["%s_%s" % (r["role"], k)] += v
    return dict(e, thresholds={k: round(v, 4) for k, v in t.items()})


def main():
    a = sys.argv[1:]
    if a[0] == "extract-unsw":
        w, half = 6, "first"
        if "--workers" in a:
            i = a.index("--workers"); w = int(a[i + 1]); del a[i:i + 2]
        if "--half" in a:
            i = a.index("--half"); half = a[i + 1]; del a[i:i + 2]
        extract_unsw(a[1], a[2], a[3], half, w)
    elif a[0] == "extract-ctu":
        extract_ctu(*a[1:5])
    elif a[0] == "run":
        a = a[1:]
        opts = {}
        for k in ("--umudga", "--out", "--eval-only"):
            if k in a:
                i = a.index(k); opts[k] = a[i + 1]; del a[i:i + 2]
        scorer, sinfo = D.build_scorer(opts["--umudga"])
        rows = hour_rows(a, scorer)
        ev = tuple(x for x in opts.get("--eval-only", "").split(",") if x)
        res = dict(scorer=sinfo, **evaluate(rows, ev))
        os.makedirs(opts["--out"], exist_ok=True)
        with open(os.path.join(opts["--out"], "d1fix_result.json"), "w") as o:
            json.dump(res, o, indent=1, default=str)
        print(json.dumps(res, indent=1, default=str))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
