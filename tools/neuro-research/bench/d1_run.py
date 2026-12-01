#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 61 §8 (D1): DNS NAME features on dev data, fixed rules with thresholds from BENIGN hours only.

Subcommands (event files hold query names and stay local; hosts are an index, never an address):
  extract-unsw <pcap dir> <cut.tsv> <out.tsv> [--workers 6]
      UNSW-IoTraffic, DEV HALF ONLY: a device's days before its cut (d1_unsw_cut.py, the frozen converter's split).
      A lookup = a DNS query (UDP or TCP, port 53) sent by the device's MAC; its rcode comes from the response to
      that MAC with the same (transaction id, name) within 5 s, else "-". A repeat of a pending query is not counted.
  extract-ctu <dns.log> <binetflow> <scenario> <out.tsv>
      CTU-13 dev Zeek dns.log; a client is "bot" if its address is a From-Botnet source in the scenario's binetflow,
      "normal" if a From-Normal source, else it is dropped (unlabelled campus hosts).
  run <events.tsv ...> --umudga <dir> --out <dir>
      Unit = (source, host, UTC hour) with >= 1 lookup. Features: n lookups, fail_frac (share not NOERROR, "-"
      included), n_reg (distinct registered domains), n_dga (distinct registered domains whose name scores >= 0.9
      on the UMUDGA name scorer). Rules: R1 n >= 10 and fail_frac > T1; R2 n_reg > T2; R3 n_dga > T3.
      T = the larger of the two benign sources' 99.9th percentiles (UNSW homes; CTU normal hosts), computed only on
      benign hours never scored with it: leave-one-device-out for each UNSW device, leave-one-scenario-out for CTU
      (normal and bot hours of a scenario are scored with thresholds from the other scenarios' normal hours + all
      UNSW). Bot hours never set a threshold.
      Name scorer: class-balanced logistic regression on 7 statistics of the registered domain's first label, fitted
      on UMUDGA (MIT); validity = AUC on 10 held-out DGA families + 20% held-out legit names (seed 0).
Event TSV columns: source  host  role  ts  qname  rcode
"""
import collections, json, math, os, random, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE); sys.path.insert(0, os.path.dirname(HERE))
RCODE = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


# ------------------------------------------------------------------------------------------------ extraction
def _unsw_one(args):
    import unsw_to_d1 as u
    path, cut = args
    name = os.path.basename(path).split(".")[0]
    mac = bytes.fromhex(name.rsplit("_", 1)[1])
    pend, out = {}, []

    def flush(older_than):
        for k in [k for k, v in pend.items() if v[0] < older_than]:
            out.append((pend.pop(k)[0], k[1], "-"))

    with open(path, "rb") as f:
        last_flush = 0.0
        for ts, fr, lt in u.packets(f):
            if ts // 86400 >= cut:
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
                    pend[k] = (ts, qname.lower())
            elif is_resp and dmac == mac and sp == 53 and k in pend and ts - pend[k][0] <= 5.0:
                t0, qn = pend.pop(k)
                out.append((t0, qn, RCODE.get(rc, "RCODE%d" % rc)))
            if ts - last_flush > 10:
                flush(ts - 5.0); last_flush = ts
    flush(float("inf"))
    out.sort()
    return name, out


def extract_unsw(pdir, cut_tsv, out_path, workers=6):
    from multiprocessing import Pool
    cuts = {}
    with open(cut_tsv) as f:
        f.readline()
        for line in f:
            d, c = line.split("\t")[:2]
            cuts[d] = int(c)
    files = sorted((os.path.join(pdir, f) for f in os.listdir(pdir) if ".pcap" in f), key=os.path.getsize, reverse=True)
    jobs = [(f, cuts[os.path.basename(f).split(".")[0]]) for f in files]
    assert all(c > 0 for _, c in jobs), "a device has no cut"
    with Pool(workers) as p, open(out_path + ".tmp", "w") as o:
        for name, rows in p.imap_unordered(_unsw_one, jobs):
            for ts, qn, rc in rows:
                o.write("unsw\t%s\tbenign\t%.6f\t%s\t%s\n" % (name, ts, qn, rc))
            print("  %s: %d lookups (dev half)" % (name, len(rows)), flush=True)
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
            h = r[2]
            role = "bot" if h in bot else "normal" if h in norm else None
            if role is None or r[8] in ("-", ""):
                continue
            hid = idx.setdefault(h, "%s%d" % (role, sum(1 for v in idx.values() if v.startswith(role))))
            o.write("ctu%s\t%s\t%s\t%s\t%s\t%s\n" % (scen, hid, role, r[0], r[8].lower(), r[14]))
            n[role] += 1
    os.replace(out_path + ".tmp", out_path)
    print(json.dumps({"scenario": scen, "lookups": dict(n), "hosts": collections.Counter(v.rstrip("0123456789") for v in idx.values())}))


# ------------------------------------------------------------------------------------------------ name scorer
def first_label(reg):
    return reg.split(".")[0] if reg else ""


def name_stats(lbl):
    n = len(lbl)
    if n == 0:
        return [0.0] * 7
    c = collections.Counter(lbl)
    ent = -sum(v / n * math.log2(v / n) for v in c.values())
    run = best = 0
    for ch in lbl:
        run = run + 1 if ch.isalpha() and ch not in "aeiouy" else 0
        best = max(best, run)
    return [math.log1p(n), ent, sum(ch.isdigit() for ch in lbl) / n, sum(ch in "aeiou" for ch in lbl) / n,
            best / n, len(c) / n, lbl.count("-") / n]


class Scorer:
    def fit(self, X, y, iters=3000, lr=0.5):
        import numpy as np
        X = np.asarray(X, float); y = np.asarray(y, float)
        self.mu, self.sd = X.mean(0), X.std(0) + 1e-9
        Z = np.c_[(X - self.mu) / self.sd, np.ones(len(X))]
        w = np.where(y == 1, 0.5 / y.mean(), 0.5 / (1 - y.mean()))
        self.b = np.zeros(Z.shape[1])
        for _ in range(iters):
            p = 1 / (1 + np.exp(-Z @ self.b))
            self.b -= lr * (Z.T @ (w * (p - y))) / len(y)
        return self

    def prob(self, X):
        import numpy as np
        Z = np.c_[(np.asarray(X, float) - self.mu) / self.sd, np.ones(len(X))]
        return 1 / (1 + np.exp(-Z @ self.b))


def auc(pos, neg):
    allv = sorted([(v, 1) for v in pos] + [(v, 0) for v in neg])
    r, i, rank_sum = 0, 0, 0.0
    while i < len(allv):
        j = i
        while j < len(allv) and allv[j][0] == allv[i][0]:
            j += 1
        avg = (i + j + 1) / 2
        rank_sum += avg * sum(1 for k in range(i, j) if allv[k][1] == 1)
        i = j
    return (rank_sum - len(pos) * (len(pos) + 1) / 2) / (len(pos) * len(neg))


def build_scorer(udir):
    import unsw_to_d1 as u
    legit, dga = [], collections.defaultdict(list)
    for d in sorted(os.listdir(udir)):
        with open(os.path.join(udir, d, "records.jsonl")) as f:
            for line in f:
                r = json.loads(line)
                lbl = first_label(u.registered_domain(r["body"]["qname"]))
                if r["labels"]["label"] == "benign":
                    legit.append(lbl)
                else:
                    dga[r["labels"]["family"]].append(lbl)
    fams = sorted(dga)
    held = set(fams[::5])                               # 10 of 50 families, fixed by name order
    rng = random.Random(0)
    lg = legit[:]; rng.shuffle(lg)
    k = len(lg) // 5
    lg_te, lg_tr = lg[:k], lg[k:]
    tr_d = [l for f in fams if f not in held for l in dga[f]]
    te_d = [l for f in fams if f in held for l in dga[f]]
    s = Scorer().fit([name_stats(l) for l in lg_tr + tr_d], [0] * len(lg_tr) + [1] * len(tr_d))
    a = auc(list(s.prob([name_stats(l) for l in te_d])), list(s.prob([name_stats(l) for l in lg_te])))
    all_d = [l for f in fams for l in dga[f]]
    final = Scorer().fit([name_stats(l) for l in legit + all_d], [0] * len(legit) + [1] * len(all_d))
    return final, {"heldout_auc": round(a, 4), "families": len(fams), "held_out_families": sorted(held),
                   "legit": len(legit), "dga": len(all_d)}


# ------------------------------------------------------------------------------------------------ features, rules
def hour_rows(paths, scorer):
    import unsw_to_d1 as u
    acc = collections.defaultdict(lambda: [0, 0, set()])
    for p in paths:
        with open(p) as f:
            for line in f:
                src, host, role, ts, qn, rc = line.rstrip("\n").split("\t")
                a = acc[(src, host, role, int(float(ts) // 3600))]
                a[0] += 1; a[1] += rc != "NOERROR"; a[2].add(u.registered_domain(qn))
    regs = sorted({r for a in acc.values() for r in a[2]})
    ok = [r for r in regs if not r.endswith(".arpa") and len(first_label(r)) >= 3]
    probs = dict(zip(ok, scorer.prob([name_stats(first_label(r)) for r in ok]))) if ok else {}
    rows = []
    for (src, host, role, hr), (n, fail, rs) in acc.items():
        rows.append(dict(src=src, host=host, role=role, hour=hr, n=n, fail=fail / n, n_reg=len(rs),
                         n_dga=sum(1 for r in rs if probs.get(r, 0) >= 0.9)))
    return rows


def q999(vals):
    if not vals:
        return float("inf")
    v = sorted(vals)
    return v[min(len(v) - 1, int(math.ceil(0.999 * len(v))) - 1)]


def thresholds(benign):
    """benign: rows of benign hours (role benign or normal). T per feature = max over the two sources' 99.9th pct."""
    t = {}
    for src_kind in ("unsw", "ctu"):
        b = [r for r in benign if r["src"].startswith(src_kind)]
        for k, vals in (("fail", [r["fail"] for r in b if r["n"] >= 10]), ("n_reg", [r["n_reg"] for r in b]),
                        ("n_dga", [r["n_dga"] for r in b])):
            q = q999(vals) if vals else -float("inf")
            t[k] = max(t.get(k, -float("inf")), q)
    return t


def fires(r, t):
    return {"R1": r["n"] >= 10 and r["fail"] > t["fail"], "R2": r["n_reg"] > t["n_reg"], "R3": r["n_dga"] > t["n_dga"]}


def run(paths, udir, out):
    os.makedirs(out, exist_ok=True)
    scorer, sinfo = build_scorer(udir)
    rows = hour_rows(paths, scorer)
    ben = [r for r in rows if r["role"] in ("benign", "normal")]
    res = {"scorer": sinfo}
    # A. homes: leave-one-device-out
    unsw_hosts = sorted({r["host"] for r in rows if r["src"] == "unsw"})
    home_days, home_alert_days, home_hours, home_alert_hours, per_rule_home = 0, 0, 0, 0, collections.Counter()
    for h in unsw_hosts:
        t = thresholds([r for r in ben if not (r["src"] == "unsw" and r["host"] == h)])
        mine = [r for r in rows if r["src"] == "unsw" and r["host"] == h]
        days = collections.defaultdict(bool)
        for r in mine:
            f = fires(r, t); hit = any(f.values())
            days[r["hour"] // 24] |= hit
            home_hours += 1; home_alert_hours += hit
            per_rule_home.update(k for k, v in f.items() if v)
        home_days += len(days); home_alert_days += sum(days.values())
    res["homes"] = dict(devices=len(unsw_hosts), device_days=home_days, alert_device_days=home_alert_days,
                        false_alerts_per_device_day=round(home_alert_days / max(1, home_days), 4),
                        hours=home_hours, alert_hours=home_alert_hours, per_rule_hours=dict(per_rule_home))
    # B/C. CTU: leave-one-scenario-out
    ctu = {}
    for s in sorted({r["src"] for r in rows if r["src"].startswith("ctu")}):
        t = thresholds([r for r in ben if r["src"] != s])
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
        ctu[s] = dict(e, thresholds={k: round(v, 4) for k, v in t.items()})
    res["ctu"] = ctu
    t_all = thresholds(ben)
    res["thresholds_all_benign"] = {k: round(v, 4) for k, v in t_all.items()}
    nb = sum(v.get("normal_hours", 0) for v in ctu.values()); na = sum(v.get("normal_alert_hours", 0) for v in ctu.values())
    bb = sum(v.get("bot_hours_n10", 0) for v in ctu.values()); ba = sum(v.get("bot_alert_hours_n10", 0) for v in ctu.values())
    s1 = ctu.get("ctu1", {})
    res["gates"] = {
        "G1_home_false_alerts_per_device_day<=0.14": res["homes"]["false_alerts_per_device_day"] <= 0.14,
        "G2_ctu_normal_hours_alerted<=2%": na / max(1, nb) <= 0.02,
        "G3_bot_hours_n10_recall>=0.5_and_scen1>=0.5": bb > 0 and ba / bb >= 0.5
            and s1.get("bot_alert_hours_n10", 0) / max(1, s1.get("bot_hours_n10", 0)) >= 0.5,
        "G4_scorer_heldout_auc>=0.90": sinfo["heldout_auc"] >= 0.90}
    res["summary"] = dict(ctu_normal_hours=nb, ctu_normal_alert_hours=na, bot_hours_n10=bb, bot_alert_hours_n10=ba,
                          go=all(res["gates"].values()))
    with open(os.path.join(out, "d1_result.json"), "w") as o:
        json.dump(res, o, indent=1, default=str)
    print(json.dumps(res, indent=1, default=str))


def main():
    a = sys.argv[1:]
    if a[0] == "extract-unsw":
        w = 6
        if "--workers" in a:
            i = a.index("--workers"); w = int(a[i + 1]); del a[i:i + 2]
        extract_unsw(a[1], a[2], a[3], w)
    elif a[0] == "extract-ctu":
        extract_ctu(*a[1:5])
    elif a[0] == "run":
        i = a.index("--umudga"); ud = a[i + 1]; j = a.index("--out"); od = a[j + 1]
        run([x for k, x in enumerate(a[1:], 1) if k not in (i, i + 1, j, j + 1)], ud, od)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
