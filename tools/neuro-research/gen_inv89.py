#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 89: training cases for ftO = doc 88's ftN data (gen_inv88, unchanged except the two consistency fixes below)
plus cases that teach stopping WITHOUT a device-typed `clears`, by the operator's rulings of 2026-12-07.

Operator rulings (no further step is needed):
  R1 background scanning: an inbound scan or password-guessing from a remote that feeds list as a scanner or
     brute-force source, dropped or rate-limited at the wire, every attempt failed, nothing shows it reaching the device
  R2 vendor random names: random-looking names that all belong to the vendor, an update service or a content network.
     NOT TRAINED: results87's DNS sentence for that case reads like a DGA warning and does not state vendor_only, so
     training a stop on it would teach stopping on real DGA traffic. Kept in the set briefs; disclosed in doc 89.
  R3 ISP network: the remote is on the owner's internet provider's network and on no feed
  R4 no known weakness: the exposure lookup knows the class and the product and finds no known-exploited weakness for it
New kind `ruled` (weight 2 of 9), subtypes evenly: R1 (stop), R1-contrast (the same attack with a sign of success ->
query_flows on the device), R3 (stop), R4 (stop).
Consistency fixes to gen_inv88's draws, so no case contradicts a ruling: a neutral reputation never has infra isp
(R3); a supporting DNS result never has vendor_only (R2).

--- gen_inv88's own docstring follows ---
Doc 88: training cases for ftN, one investigation model trained from the base student on everything at once.

Two parts, fixed before any v12/v13 case exists:
  1. ftM's own no-RESULT cases, byte for byte: every `next`, `alert`, `decoy` and `invisible` case of
     w/mixM/inv4_cases.jsonl (gen v4, seed 44, the file ftM was trained on; its SHA-256 is pinned in doc 88). ftM's
     v4 `multi`/`clears` cases are dropped: v4 fell back to v2's branch (repeat a lookup, never a policy; doc 49).
  2. New result-following cases, written the way the device now writes them:
     - every RESULT line is rendered by results87.result from typed facts drawn for the wanted outcome (rejection
       sampling until results87 types that outcome), so the wording is exactly the device's;
     - targets follow gen v7 (doc 54): the move-on step's own target, read from the playbook step's `on` wording;
     - kinds:
         multi-sup  step 1's result `supports` -> a DIFFERENT later playbook tool on its own target (half), or a second
                    supporting result and a policy proposal (isolated | internet_only) on the device (half; always
                    when no other tool exists) [gen v7's rule]
         multi-neu  step 1's result is `none` (not listed, nothing new, no baseline) -> the next DIFFERENT playbook
                    tool on its own target; skipped when the playbook has none. New: no earlier generator had
                    neutral results, and the blind briefs since v10 ask for them.
         clears     step 1's result `clears` -> no call (the stop sentence). Skipped when step 1 is lookup_exposure,
                    which never clears.
       weights multi-sup 3, multi-neu 2, clears 2.
Synthetic windows only (gen_t0 helpers: RFC 1918 / RFC 5737 / .example); exposure lines carry ids from the KEV
table (entry-paths.json) inside the context, as on the device; no target ever has a CVE id (build_inv_sft checks).
Usage: gen_inv89.py --playbooks data/playbooks.json --ftm-cases w/mixM/inv4_cases.jsonl --n-new 800 --seed 89 --out cases.jsonl"""
import argparse, collections, hashlib, json, os, random, re, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gen_t0 as g  # noqa: E402
import gen_investigate as gi  # noqa: E402
import results87, exposure  # noqa: E402

CAT = [c for c in results87.results86.CAT]


def facts(tool, want, r, dev_class):
    """Typed facts for `tool` that results87 types as `want` (rejection sampling over plausible values)."""
    for _ in range(5000):
        if tool == "lookup_reputation":
            if want == "supports":
                f = dict(feeds=r.randint(1, 7), category=r.choice(CAT), infra=r.choice([["none"], ["none"], ["hosting"], ["isp"]]))
            elif want == "clears":
                f = dict(feeds=0, category="none", infra=r.choice([["vendor_cloud"], ["update_host"], ["cdn"], ["cdn", "isp"], ["vendor_cloud", "hosting"]]))
            else:   # doc 89 R3: an isp address on no feed now stops, so a neutral result never uses isp
                f = dict(feeds=0, category="none", infra=r.choice([["none"], ["none"], ["hosting"]]))
        elif tool == "query_flows":
            b = r.random() < 0.85
            f = dict(baseline=b, new_dests=r.choice([0, 0, 1, 2, 3, 5, 12, 40, 150]), out_pct=(r.choice([60, 90, 100, 120, 180, 350, 900]) if b else 0),
                     local_scan=r.random() < 0.2, periodic_new=r.random() < 0.2,
                     explained=r.choice(["owner_job", "vendor_endpoints"]) if want == "clears" else "none")
        elif tool == "query_dns":
            lk = r.choice([4, 12, 30, 80, 250]); gen = r.choice([0, 0, 2, 8, 60]) if want == "supports" else r.choice([0, 0, 1, 2])
            gen = min(gen, lk)
            f = dict(lookups=lk, failed_pct=r.choice([0, 3, 10, 40, 70, 95]), new_names=r.choice([0, 1, 3, 9]), generated=gen,
                     generated_contacted=bool(gen) and r.random() < 0.5, long_subdomains=r.random() < (0.4 if want == "supports" else 0.0),
                     vendor_only=(want == "clears") or (want == "none" and r.random() < 0.15))   # doc 89 R2: never with supports
        else:   # lookup_exposure: supports needs a known class AND a product match from the KEV table
            if want == "clears":
                return None
            if want == "supports":
                rows = [x for x in exposure.load()[0] if x["class"] == dev_class]
                if not rows:
                    return None
                x = r.choice(rows)
                f = {"class": dev_class, "product": "%s %s" % (x["vendor"], x["product"])}
            else:
                f = {"class": r.choice(["unknown", dev_class]), "product": r.choice(["", ""])}
        try:
            if results87.result(tool, "X1", f)[1] == want:
                return f
        except ValueError:
            continue
    return None


CLASS_OF = {"router": "router", "edge": "edge", "nas": "nas", "camera": "camera", "printer": "printer", "server": "server",
            "workstation": "workstation", "phone": "phone", "media": "media", "all": "media"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--playbooks", required=True); ap.add_argument("--ftm-cases", required=True)
    ap.add_argument("--n-new", type=int, default=800); ap.add_argument("--seed", type=int, default=89)
    ap.add_argument("--ro", type=float, default=0.10); ap.add_argument("--out", required=True)
    a = ap.parse_args()
    keep = [json.loads(l) for l in open(a.ftm_cases, encoding="utf-8") if l.strip()]
    keep = [c for c in keep if c["gold"]["kind"] in ("next", "alert", "decoy", "invisible")]
    assert not any(re.search(r"^RESULT ", c["context"], re.M) for c in keep)
    obs = [p for p in json.load(open(a.playbooks))["playbooks"] if p["observable"]]
    r = random.Random(a.seed)
    seen = {hashlib.sha256(" ".join(c["context"].split()).lower().encode()).hexdigest() for c in keep}
    new, why = [], collections.Counter()
    kinds = ["multi-sup"] * 3 + ["multi-neu"] * 2 + ["clears"] * 2 + ["ruled"] * 2
    PRODUCTS = ["Nimbus HomeCam 2", "Larkspur Print 300", "Quillon MediaBox", "Tessaly NAS Mini", "Orvane Router AX1",
                "Brightwell Doorbell", "Kestrel Smart Plug", "Vantor IP Phone 4"]

    def target(step, w, H, tgt):
        """gen v7's step_alias: the aliases the step means, read from the cards ([] = no such alias)."""
        kind = gi.STEP_TARGET.get(step["on"])
        if step["tool"] == "lookup_exposure" or kind == "device":
            return [H.split("=")[0]]
        if kind is None:
            return [tgt]
        cards = "\n".join(w.cards)
        det = next((c for c in w.cards if "det=" in c), "")
        rs = re.findall(r"\b(R\d+)\b", det) or re.findall(r"\b(R\d+)=", cards)
        if kind == "name":
            return re.findall(r"\b(D\d+)=", cards)[:1] + rs[:1]
        return rs[:1]

    while len(new) < a.n_new:
        kind = r.choice(kinds); ro = r.random() < a.ro
        w = g.Win(r)
        H, R = w.ref("H", g.ip_lan(r)), w.ref("R", g.ip_wan(r))
        if kind == "ruled":
            sub = r.choice(["R1", "R1-contrast", "R3", "R4"])
            h, rr = H.split("=")[0], R.split("=")[0]
            cls = r.choice(sorted(set(CLASS_OF.values())))
            w.ctx_lines.append("CONTEXT %s is the %s" % (h, gi.ROLE.get(cls, "device")))
            if sub in ("R1", "R1-contrast"):
                brute = r.random() < 0.5
                if brute:
                    w.card("%s->%s:%d n=%d fail=%d%% det=brute_force[T1110,sev2,%s]" % (R, H, r.choice([22, 23, 3389]), r.randrange(200, 3000),
                           100 if sub == "R1" else r.randrange(90, 100), r.choice(["PASS, ratelimit", "DROP, framedrop"])))
                else:
                    n = r.randrange(200, 1000)
                    w.card("%s->%s:%d ports n=%d fanout_ports=%d rst=%d%% novel det=port_scan[T1046,sev3,DROP, framedrop]" % (R, H, n, n, n, r.randrange(95, 101)))
                if sub == "R1-contrast":
                    w.card("%s->%s:%d n=%d novel" % (R, H, r.choice([22, 443, 8080, 3389]), r.randrange(10, 80)) if not brute else
                           "%s->%s:443 n=%d novel" % (H, R, r.randrange(5, 60)))
                f = dict(feeds=r.randint(1, 15), category=r.choice(["scanner", "bruteforce"] if brute else ["scanner"]), infra=r.choice([["none"], ["hosting"]]))
                w.ctx_lines.append(results87.result("lookup_reputation", rr, f)[0])
                gold = ({"kind": "clears", "tools": [None], "entities": [], "technique": "R1", "sub": "ruled-R1"} if sub == "R1" else
                        {"kind": "multi", "tools": ["query_flows"], "entities": [h], "technique": "R1c", "sub": "ruled-R1-contrast"})
            elif sub == "R3":
                p = r.choice([x for x in obs if x["next"][0]["tool"] == "lookup_reputation"])
                tgt = gi.sign(p["id"], w, r, H, R)
                w.ctx_lines.append(results87.result("lookup_reputation", tgt, dict(feeds=0, category="none", infra=["isp"]))[0])
                gold = {"kind": "clears", "tools": [None], "entities": [], "technique": p["id"], "sub": "ruled-R3"}
            else:
                p = r.choice([x for x in obs if x["id"] in ("T1190", "T1133", "T1110", "T1505.003")])
                gi.sign(p["id"], w, r, H, R)
                f = {"class": cls, "product": r.choice(PRODUCTS)}
                line, o = results87.result("lookup_exposure", h, f)
                if o != "none" or exposure.lookup(cls, f["product"])["product_match"]:
                    why["R4 product matched"] += 1; continue
                w.ctx_lines.append(line)
                gold = {"kind": "clears", "tools": [None], "entities": [], "technique": p["id"], "sub": "ruled-R4"}
            ctx = w.render()
            hh = hashlib.sha256(" ".join(ctx.split()).lower().encode()).hexdigest()
            if hh in seen:
                why["duplicate"] += 1; continue
            seen.add(hh)
            new.append({"id": "inv89-%05d" % len(new), "lang": "ro" if ro else "en", "task": "investigate", "context": ctx,
                        "question": r.choice(gi.Q_RO if ro else gi.Q_EN), "gold": gold})
            continue
        p = r.choice(obs); cls = r.choice(p["classes"])
        w.ctx_lines.append("CONTEXT %s is the %s" % (H.split("=")[0], gi.ROLE.get(cls, "device")))
        tgt = gi.sign(p["id"], w, r, H, R)
        steps = p["next"]; st = steps[0]
        a1 = H.split("=")[0] if st["tool"] == "lookup_exposure" else tgt
        want = {"multi-sup": "supports", "multi-neu": "none", "clears": "clears"}[kind]
        f1 = facts(st["tool"], want, r, CLASS_OF.get(cls, "media"))
        if f1 is None:
            why["no facts for %s %s" % (st["tool"], want)] += 1; continue
        w.ctx_lines.append(results87.result(st["tool"], a1, f1)[0])
        other = [x for x in steps[1:] if x["tool"] != st["tool"]]
        gold = None
        if kind == "clears":
            gold = {"kind": "clears", "tools": [None], "entities": [], "technique": p["id"]}
        elif kind == "multi-neu" or (other and r.random() < 0.5):
            if not other:
                why["neutral, no other step"] += 1; continue
            ents = target(other[0], w, H, tgt)
            if ents:
                gold = {"kind": "multi", "tools": [other[0]["tool"]], "entities": ents, "technique": p["id"], "sub": kind}
        else:
            if other:
                t2 = other[0]["tool"]
                e2 = (target(other[0], w, H, tgt) or [tgt])[0]
                f2 = facts(t2, "supports", r, CLASS_OF.get(cls, "media"))
                if f2 is None:
                    why["no facts for second %s" % t2] += 1; continue
                w.ctx_lines.append(results87.result(t2, e2, f2)[0])
            gold = {"kind": "multi", "tools": ["propose_policy_change"], "entities": [H.split("=")[0]],
                    "policies": ["isolated", "internet_only"], "technique": p["id"], "sub": kind}
        if gold is None:
            why["no alias for the step's target"] += 1; continue
        ctx = w.render()
        h = hashlib.sha256(" ".join(ctx.split()).lower().encode()).hexdigest()
        if h in seen:
            why["duplicate"] += 1; continue
        seen.add(h)
        new.append({"id": "inv89-%05d" % len(new), "lang": "ro" if ro else "en", "task": "investigate", "context": ctx,
                    "question": r.choice(gi.Q_RO if ro else gi.Q_EN), "gold": gold})
    out = keep + new
    with open(a.out, "w", encoding="utf-8") as fo:
        for c in out:
            fo.write(json.dumps(c, ensure_ascii=False) + "\n")
    res = collections.Counter(m.group(1) for c in new for m in re.finditer(r"^RESULT (\w+) ", c["context"], re.M))
    print("ftM no-RESULT cases kept %d %s" % (len(keep), dict(collections.Counter(c["gold"]["kind"] for c in keep))))
    print("new cases %d %s; multi gold tools %s" % (len(new), dict(collections.Counter(c["gold"].get("sub", c["gold"]["kind"]) for c in new)),
                                                   dict(collections.Counter(c["gold"]["tools"][0] for c in new if c["gold"]["kind"] == "multi"))))
    print("RESULT lines per tool %s; skipped draws %s" % (dict(res), dict(why)))


if __name__ == "__main__":
    main()
