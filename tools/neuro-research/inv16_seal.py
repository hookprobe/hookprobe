#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 90 seal checks for the typed investigation set inv-blind v16 (multi 60, clears 60). Prints ONLY counts,
pass/fail and the SHA-256. Renders the AUTH form and runs inv_seal's checks on it (mix overridden), plus the typed
checks: every RESULT fact set valid under results88 (reputation carries the three card facts), aliases defined, 1-2 results per case, every tool used in at
least 15 RESULT lines, sentences English (no Romanian diacritics), no quotes, no CVE, no RESULT line in the cards.
Usage: python3 -I inv16_seal.py check  <typed cases> <work dir> <other case files...>
       python3 -I inv16_seal.py sample <typed cases> <work dir> <annotator dir>     (30 cases, AUTH form, no gold)
       python3 -I inv16_seal.py agree  <typed cases> <work dir> <annotator dir>"""
import collections, hashlib, json, os, re, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import inv_seal  # noqa: E402
import results88  # noqa: E402
inv_seal.MIX = {"multi": 60, "clears": 60}
inv_seal.PER = {"multi": 15, "clears": 15}
mode, TY, WD = sys.argv[1:4]
subprocess.run([sys.executable, "-I", os.path.join(HERE, "render88.py"), TY, WD], check=True, stdout=subprocess.DEVNULL)
AU = os.path.join(WD, "auth.jsonl")
if mode == "check":
    cs = [json.loads(l) for l in open(TY, encoding="utf-8") if l.strip()]
    fail, tools, nres, ro = [], collections.Counter(), collections.Counter(), 0
    for c in cs:
        if set(c) != {"id", "lang", "task", "context", "question", "gold", "results"}: fail.append("keys")
        ro += c["lang"] == "ro"
        if re.search(r"^RESULT ", c["context"], re.M): fail.append("RESULT line inside cards")
        rs = c.get("results") or []
        nres[len(rs)] += 1
        if not 1 <= len(rs) <= 2: fail.append("results per case")
        for r in rs:
            if set(r) != {"tool", "alias", "facts", "text"}: fail.append("result keys"); continue
            tools[r["tool"]] += 1
            try:
                results88.validate(r["tool"], r["facts"])
            except (KeyError, ValueError) as e:
                fail.append("facts invalid (%s)" % r["tool"])
            if not re.search(r"\b%s=" % re.escape(r["alias"]), c["context"]): fail.append("result alias not defined")
            t = r["text"]
            if '"' in t or re.search(r"CVE-\d", t, re.I) or re.search(r"[ăâîșşțţĂÂÎȘŞȚŢ]", t) or "\n" in t or not t.strip(): fail.append("sentence rule")
    if any(tools[t] < 15 for t in results88.results86.SPEC): fail.append("tool coverage %s" % dict(tools))
    if not 12 <= ro <= 16: fail.append("romanian %d" % ro)
    print("typed: cases %d, results per case %s, RESULT lines per tool %s, romanian %d" % (len(cs), dict(nres), dict(tools), ro))
    print("typed checks: %s" % ("PASS" if not fail else "FAIL " + str(collections.Counter(fail))))
    inv_seal.check(AU, sys.argv[4:])
    print("sha256 (typed file, the sealed one) %s" % hashlib.sha256(open(TY, "rb").read()).hexdigest())
elif mode == "sample":
    A = sys.argv[4]; os.makedirs(A, exist_ok=True)
    with open(os.path.join(A, "sample.jsonl"), "w", encoding="utf-8") as f:
        for c in inv_seal.pick(inv_seal.load(AU)):
            f.write(json.dumps({k: c[k] for k in ("id", "lang", "task", "context", "question")}, ensure_ascii=False) + "\n")
    print("sample: %d cases %s" % (sum(inv_seal.PER.values()), inv_seal.PER))
else:
    A = sys.argv[4]
    from inv_eval import score
    lab = {json.loads(l)["id"]: json.loads(l) for l in open(os.path.join(A, "labels.jsonl"), encoding="utf-8") if l.strip()}
    sample = inv_seal.pick(inv_seal.load(AU)); ok, dis = 0, []
    for c in sample:
        Lb = lab.get(c["id"], {})
        s = score(c, {"tool": Lb.get("tool"), "args": Lb.get("args") or {}})
        ok += s["step_ok"]
        if not s["step_ok"]: dis.append({"id": c["id"], "annotator": Lb})
    print("agreement: %d/%d = %.3f" % (ok, len(sample), ok / len(sample)))
    json.dump({"agreement": ok / len(sample), "disagreements": dis}, open(os.path.join(A, "agreement.json"), "w"), indent=1)
    print("disagreements: %d" % len(dis))
