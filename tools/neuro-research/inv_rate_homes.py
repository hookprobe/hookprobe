#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 68: how often would an explained alert go on to an investigation, in real homes?

  build <out dir> <yaf csv dir>   12 homes (spent, evaluation only), one ipfix_to_dna run per home on the YAF CSVs made
                                  by bench/homes_ml_to_yaf.py, with M4's flags. Every window S1 alerts on (>= 3 events,
                                  frozen model) becomes an explainer case, with the card builder of e2e_neuro.py stage C
                                  copied unchanged. Reproduction check: the pooled counts must equal M4's (175,145 scored
                                  windows, 735 alerts), else STOP.
  score <out dir> <AE json>       next_step x verdict table, rates under the candidate issue rules with Wilson 95% CIs,
                                  per home and pooled, and investigations per home-day. Aggregates only.
Nothing here reads a sealed set, writes an address or a payload into the repo, or tunes anything on the outputs.
"""
import collections, io, json, math, os, re, sys, contextlib, ipaddress, random
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE); sys.path.insert(0, os.path.join(HERE, "bench")); sys.path.insert(0, os.path.join(HERE, "eval"))
LOOKUP = os.path.expanduser("~/.cache/hookprobe-intel-data/builds/lookup-1c5144faa881")
M4_SCORED, M4_ALERTS = 175145, 735


def case_from(evs, pairs, host, idx, tok):
    """e2e_neuro.py stage C, unchanged, for an S1 alert window (dec[w] true)."""
    import unsw_to_d1 as u
    import semantic_compression as sc
    st = {"S0": "rst", "REJ": "rst", "SF": "fin"}
    ev2 = sorted((dict(e, state=st.get(e.get("conn_state"), "fin")) for e in evs), key=lambda e: e["ts"])
    pub = lambda x: (not u.is_local(ipaddress.ip_address(x).packed)) if re.match(r"^[\d.]+$", x or "") else False
    peers = collections.Counter(e["dst_ip"] for e in evs if e["src_ip"] == host and pub(e["dst_ip"]))
    ev2.append({"type": "detection", "id": "det:l1:%d" % idx, "ts": ev2[0]["ts"] if ev2 else "", "rule_id": 9100001,
                "rule_msg": "L1 behaviour model alert (alert, l1)", "category": "behaviour_change", "severity": 2,
                "mitre": None, "src_ip": host, "dst_ip": peers.most_common(1)[0][0] if peers else "", "dst_port": 0,
                "confidence": 70})
    cards, residual, _ = sc.rep_cards(ev2, {"pairs": set(pairs), "suffixes": set()})
    lines, used = sc.fill(cards, 512, tok, residual)
    if len(lines) == len(cards) and not (lines and lines[-1].startswith("REST ")):
        lines = lines + [residual([])]
        used = tok.count("\n".join(lines))
    return "\n".join(lines), used


def build(out, yaf_dir):
    import ipfix_to_dna as ix
    import s1_apply, semantic_compression as sc
    from dna_features import Agg
    os.makedirs(out, exist_ok=True)
    alert = s1_apply.load_model()
    tok = sc.Tok()
    cases, meta, counts = [], {}, collections.OrderedDict()
    cur = {"home": None}

    class Rec(Agg):
        def add(self, j):
            self._evs = j["events"]; self._pairs = [tuple(p) for p in j["baseline"]["pairs"]]
            return Agg.add(self, j)

        def vector(self):
            v = Agg.vector(self)
            c = counts[cur["home"]]
            c["windows"] += 1
            hr = int(self.meta["hour"]); c["hours"].add(hr)
            if v.get("n_events", 0) >= 3:
                c["scored"] += 1
                if alert(v["x"]):
                    c["alerts"] += 1
                    ctx, used = case_from(self._evs, self._pairs, self.meta["host"], len(cases), tok)
                    cid = "alert-%d" % len(cases)
                    meta[cid] = {"home": cur["home"], "tokens": used}
                    cases.append({"id": cid, "lang": "en", "task": "triage", "context": ctx, "question": "Assess this window.",
                                  "gold": {"verdict": ["malicious", "suspicious", "benign", "insufficient_evidence"],
                                           "evidence": [], "entities": [], "must_mention_any": [],
                                           "next_step": ["observe", "investigate", "harden", "isolate_review"]}})
            self._evs = None
            return v

    ix.Agg = Rec
    files = sorted(f for f in os.listdir(yaf_dir) if f.endswith(".csv"))
    for f in files:
        home = re.sub(r"\.csv$", "", f)
        cur["home"] = home
        counts[home] = {"windows": 0, "scored": 0, "alerts": 0, "hours": set()}
        sys.argv = ["ipfix_to_dna.py", os.path.join(out, "vec-tmp.jsonl"), os.path.join(yaf_dir, f),
                    "--dataset", "unsw-iot-homes", "--lookup", LOOKUP, "--device-cols", "deviceMac,deviceAddress"]
        with contextlib.redirect_stdout(io.StringIO()):
            ix.main()
    os.remove(os.path.join(out, "vec-tmp.jsonl"))
    for h, c in counts.items():
        hs = c.pop("hours"); c["days"] = round((max(hs) - min(hs) + 1) / 24, 2) if hs else 0
    pooled = {k: sum(c[k] for c in counts.values()) for k in ("windows", "scored", "alerts")}
    rep = {"per_home": counts, "pooled": pooled, "tokenizer": tok.label(),
           "tokens_max": max((m["tokens"] for m in meta.values()), default=0)}
    json.dump(rep, open(os.path.join(out, "build.json"), "w"), indent=1)
    json.dump(meta, open(os.path.join(out, "case_meta.json"), "w"))
    with open(os.path.join(out, "cases.jsonl"), "w") as fo:
        for c in cases:
            fo.write(json.dumps(c) + "\n")
    print(json.dumps({"pooled": pooled, "tokenizer": rep["tokenizer"]}))
    if pooled["scored"] != M4_SCORED or pooled["alerts"] != M4_ALERTS:
        sys.exit("STOP: reproduction check failed: scored %d (M4 %d), alerts %d (M4 %d)"
                 % (pooled["scored"], M4_SCORED, pooled["alerts"], M4_ALERTS))
    print("reproduction check: PASS (%d scored, %d alerts)" % (M4_SCORED, M4_ALERTS))


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n; d = 1 + z * z / n; c = p + z * z / (2 * n); h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (round((c - h) / d, 3), round((c + h) / d, 3))


def score(out, run_path):
    rep = json.load(open(os.path.join(out, "build.json")))
    meta = json.load(open(os.path.join(out, "case_meta.json")))
    raw = json.load(open(run_path))
    res = {r["id"]: r for r in (raw["results"] if isinstance(raw, dict) else raw)}
    rules = {"R1 next_step=investigate": lambda o: o.get("next_step") == "investigate",
             "R2 verdict malicious|suspicious": lambda o: o.get("verdict") in ("malicious", "suspicious"),
             "R3 R1 or R2": lambda o: o.get("next_step") == "investigate" or o.get("verdict") in ("malicious", "suspicious")}
    tab = collections.Counter(); per = collections.defaultdict(collections.Counter); invalid = 0
    for cid, m in meta.items():
        outs = (res.get(cid) or {}).get("outputs") or [{}]
        o = outs[0] or {}
        if not isinstance(o, dict) or "verdict" not in o:
            invalid += 1; per[m["home"]]["invalid"] += 1; continue
        tab[(o.get("verdict"), o.get("next_step"))] += 1
        per[m["home"]]["n"] += 1
        for k, f in rules.items():
            per[m["home"]][k] += f(o)
    n = sum(tab.values())
    print("explained alerts: %d valid, %d invalid (of %d)" % (n, invalid, len(meta)))
    print("\nverdict x next_step (pooled):")
    for (v, s), c in sorted(tab.items(), key=lambda x: -x[1]):
        print("  %-22s %-15s %4d" % (v, s, c))
    days = sum(c["days"] for c in rep["per_home"].values())
    print("\nalerts per home-day (pooled): %.2f over %.1f home-days" % (len(meta) / max(1e-9, days), days))
    print("\nrule                               rate   95% CI            investigations per home-day (pooled)")
    for k in rules:
        kk = sum(p[k] for p in per.values())
        print("  %-32s %.3f  %-16s  %.2f" % (k, kk / max(1, n), wilson(kk, n), kk / max(1e-9, days)))
    print("\nper home (alerts, home-days, alerts per home-day, R1 rate):")
    for h, c in rep["per_home"].items():
        p = per.get(h, collections.Counter())
        print("  %-7s alerts %4d  days %6.2f  alerts/day %6.2f  R1 %s" % (
            h, c["alerts"], c["days"], c["alerts"] / max(1e-9, c["days"]),
            ("%.3f" % (p["R1 next_step=investigate"] / p["n"])) if p["n"] else "-"))


def attack(cases_path, run_path):
    """Secondary, reported: the same rules on triage cases whose gold verdict is malicious, from an existing run."""
    gold = {}
    for l in open(cases_path):
        c = json.loads(l)
        if c.get("task") == "triage":
            gold[c["id"]] = c["gold"].get("verdict")
    raw = json.load(open(run_path))
    tab = collections.Counter(); n = 0
    for r in (raw["results"] if isinstance(raw, dict) else raw):
        g = gold.get(r["id"]) or []
        g = [g] if isinstance(g, str) else g
        if "malicious" not in g or "benign" in g:       # gold accepts malicious and never benign
            continue
        o = (r.get("outputs") or [{}])[0] or {}
        n += 1
        tab["R1"] += o.get("next_step") == "investigate"
        tab["R2"] += o.get("verdict") in ("malicious", "suspicious")
        tab["R3"] += o.get("next_step") == "investigate" or o.get("verdict") in ("malicious", "suspicious")
        tab["next_step=" + str(o.get("next_step"))] += 1
    print("gold-malicious triage cases: %d" % n)
    for k in ("R1", "R2", "R3"):
        print("  %s %.3f %s" % (k, tab[k] / max(1, n), wilson(tab[k], n)))
    for k, v in sorted(tab.items()):
        if k.startswith("next_step="):
            print("  %-28s %d" % (k, v))


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "attack":
        attack(sys.argv[2], sys.argv[3])
    elif len(sys.argv) == 4 and sys.argv[1] == "build":
        build(sys.argv[2], sys.argv[3])
    elif len(sys.argv) == 4 and sys.argv[1] == "score":
        score(sys.argv[2], sys.argv[3])
    else:
        sys.exit(__doc__)
