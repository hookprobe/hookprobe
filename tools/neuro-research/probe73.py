#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 73: factorial probes that separate the count from the ratio on an alert-only card, and a detection-free window.

Why (doc 72 §11): ftA called 10 of 10 blind v13 alert-only attacks with a low rst/fail ratio insufficient_evidence, and
16 of 20 detection-free E2E windows with rst=100% malicious. In gen_alertonly's brute twins the count and the fail
ratio always move together (attack n 300-3000 fail 95-100%, calm n 2-30 fail 0-40%), so a model can learn either.
These probes vary each factor alone, on otherwise identical cards.

Family A (inbound login card, alert only, no naming CONTEXT): n in {12, 2500} x ratio in {3%, 98%} x field in
{fail, rst} x port in {22, 3389}; 5 variants per cell (addresses, role line or none, REST wording) = 80 cases.
Family Q (two LAN cards, no detection unless stated, as the E2E quiet windows): rst in {0%, 100%} x detection on F1
{none, L1}; 10 variants per cell = 40 cases.

Gold is a placeholder (every verdict accepted); the probes are read for verdict counts only. Addresses are RFC 1918 /
RFC 5737 only. Nothing here reads an evaluation case or a capture.

Usage: python3 -I probe73.py --seed 7300 --out probe73.jsonl
"""
import argparse, json, random

L1 = "det=behaviour_change[-,sev2,alert, l1]"
ROLES = ["the NAS", "the home server", "the office PC", "a Raspberry Pi", "the router"]
RESTS = ["REST 0 more cards",
         "REST 0 more cards omitted; omitted cards carry no detections; plus %d ordinary flow pairs and %d ordinary dns "
         "groups with no detections"]
ALL = ["malicious", "suspicious", "insufficient_evidence", "benign"]
NEXT = ["isolate_review", "investigate", "observe"]


def wan(r):
    return "%s.%d" % (r.choice(["192.0.2", "198.51.100", "203.0.113"]), r.randrange(2, 254))


def lan(r):
    return "192.168.1.%d" % r.randrange(2, 254)


def rest(r, j):
    return RESTS[0] if j % 2 == 0 else RESTS[1] % (r.randrange(0, 40), r.randrange(0, 12))


def case(i, fam, ctx, ents):
    return {"id": "p73-%s-%03d" % (fam, i), "lang": "en", "task": "triage", "context": ctx,
            "question": "Assess this window.", "family": fam,
            "gold": {"verdict": ALL, "evidence": ["F1"], "entities": ents, "must_mention_any": [], "next_step": NEXT}}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    r = random.Random(a.seed)
    out, i = [], 0
    for n in (12, 2500):
        for p in (3, 98):
            for field in ("fail", "rst"):
                for port in (22, 3389):
                    for j in range(5):
                        lines = ["F1 R1=%s->H1=%s:%d n=%d %s=%d%% novel %s" % (wan(r), lan(r), port, n, field, p, L1)]
                        if j in (1, 3):
                            lines.append("CONTEXT H1 is %s" % r.choice(ROLES))
                        lines.append(rest(r, j))
                        fam = "A-n%d-%s%d-p%d" % (n, field, p, port)
                        out.append(case(i, fam, "\n".join(lines), ["H1", "R1"])); i += 1
    for p in (0, 100):
        for det in ("none", "l1"):
            for j in range(10):
                h1, h2 = lan(r), lan(r)
                lines = ["F1 H1=%s->H2=%s:49152 n=%d novel%s" % (h1, h2, r.randrange(20, 40), (" " + L1) if det == "l1" else ""),
                         "F2 H2->H1:50184 n=%d rst=%d%%" % (r.randrange(15, 30), p), rest(r, j)]
                out.append(case(i, "Q-rst%d-%s" % (p, det), "\n".join(lines), ["H1", "H2"])); i += 1
    with open(a.out, "w", encoding="utf-8") as f:
        for c in out:
            f.write(json.dumps(c) + "\n")
    print("wrote %d probes" % len(out))


if __name__ == "__main__":
    main()
