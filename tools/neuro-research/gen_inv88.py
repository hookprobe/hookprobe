#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 88: training cases for ftN, one investigation model trained from the base student on everything at once.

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
Usage: gen_inv88.py --playbooks data/playbooks.json --ftm-cases w/mixM/inv4_cases.jsonl --n-new 600 --seed 88 --out cases.jsonl"""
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
            else:
                f = dict(feeds=0, category="none", infra=r.choice([["none"], ["none"], ["hosting"], ["isp"]]))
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
                     vendor_only=(want == "clears") or r.random() < 0.15)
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
    ap.add_argument("--n-new", type=int, default=600); ap.add_argument("--seed", type=int, default=88)
    ap.add_argument("--ro", type=float, default=0.10); ap.add_argument("--out", required=True)
    a = ap.parse_args()
    keep = [json.loads(l) for l in open(a.ftm_cases, encoding="utf-8") if l.strip()]
    keep = [c for c in keep if c["gold"]["kind"] in ("next", "alert", "decoy", "invisible")]
    assert not any(re.search(r"^RESULT ", c["context"], re.M) for c in keep)
    obs = [p for p in json.load(open(a.playbooks))["playbooks"] if p["observable"]]
    r = random.Random(a.seed)
    seen = {hashlib.sha256(" ".join(c["context"].split()).lower().encode()).hexdigest() for c in keep}
    new, why = [], collections.Counter()
    kinds = ["multi-sup"] * 3 + ["multi-neu"] * 2 + ["clears"] * 2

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
        new.append({"id": "inv88-%05d" % len(new), "lang": "ro" if ro else "en", "task": "investigate", "context": ctx,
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
