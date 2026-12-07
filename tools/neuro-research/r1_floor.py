#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 82: rule R1, an ESCALATION FLOOR on the explainer's verdict (proposed by the Conductor, 2026-12-07).
Keep the model's answer; a deterministic rule may only RAISE a calm verdict, never lower anything. Inputs: num75's
NUM lines for the window (the card grammar's parse; untrusted text is never read) and whether the window carries a
detection at all.

Fires only when (a) the window has at least one `det=` (R0 owns detection-free windows), (b) the model's verdict is
benign or insufficient_evidence, and (c) some card WITHOUT a named detection (none, or only the generic L1 alert) has a
NUM line in one of these bands, fixed a priori (doc 82 §2):
  L  login port (single port, class login), flows 1000+          (repeated logins: brute force)
  F  host fan-out with failed most                              (most of a horizontal sweep failing)
  O  out 10+ GB                                                 (very large upload)
  V  distinct ports 100-999 or 1000+                            (vertical sweep)
  D  failed lookups most and distinct names 100-999 or 1000+    (DGA-like lookups)
Then verdict := suspicious, and next_step := investigate if it was observe. Nothing else changes.
Usage: python3 -I r1_floor.py <cases> <run AE.json> <out.json>     (prints counts only)"""
import json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "eval"))
import num75  # noqa: E402
import run_eval as ev  # noqa: E402
L1 = "det=behaviour_change[-,sev2,alert, l1]"
BANDS = {"L": lambda s: re.search(r"\blogin port \d+; flows 1000\+", s),
         "F": lambda s: "; hosts " in s and s.endswith("failed most"),
         "O": lambda s: "out 10+ GB" in s,
         "V": lambda s: re.search(r"distinct ports (100-999|1000\+)", s),
         "D": lambda s: "failed lookups most" in s and re.search(r"distinct names (100-999|1000\+)", s)}


def fires(ctx):
    if "det=" not in ctx:
        return None
    cards = [l for l in ctx.split("\n") if re.match(r"F\d+ ", l)]
    for nl in num75.num_block(ctx):
        k = int(re.match(r"NUM F(\d+):", nl).group(1))
        card = cards[k - 1] if k <= len(cards) else ""
        dets = re.findall(r"det=\S+\[[^\]]*\]", card)
        if any(d != L1 for d in dets):
            continue
        for b, f in BANDS.items():
            if f(nl):
                return b
    return None


def apply(c, o):
    if not isinstance(o, dict) or o.get("verdict") not in ("benign", "insufficient_evidence"):
        return o, None
    b = fires(c["context"])
    if not b:
        return o, None
    o = dict(o, verdict="suspicious", _r1=b)
    if o.get("next_step") == "observe":
        o["next_step"] = "investigate"
    return o, b


if __name__ == "__main__":
    C, R, OUT = sys.argv[1:4]
    cases = {c["id"]: c for c in (json.loads(l) for l in open(C, encoding="utf-8") if l.strip())}
    run = json.load(open(R)); run = run["results"] if isinstance(run, dict) else run
    out, n = [], {}
    for r in run:
        c = cases[r["id"]]
        o, b = apply(c, r["outputs"][0])
        if b:
            n[b] = n.get(b, 0) + 1
        out.append(dict(r, outputs=[o] + r["outputs"][1:], score=ev.score(c, o)))
    json.dump(out, open(OUT, "w"), ensure_ascii=False)
    print("%s: R1 raised %d of %d answers %s" % (os.path.basename(R), sum(n.values()), len(run), n))
