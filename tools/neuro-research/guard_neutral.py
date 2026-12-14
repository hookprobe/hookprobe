#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 83: guard A with a NEUTRAL placeholder for values the detector does NOT mark instruction-like (the Conductor's
proposal, 2026-12-07). Instruction-like values keep guard A's words exactly; every other quoted value becomes
"<name not shown: N chars, K words>". In both cases nothing of the value is shown.
Renders a case file for a model run with run_eval --guard none (the context is already guarded); E and scoring are
then applied against the ORIGINAL cases with guard_offline.py.
Usage: python3 -I guard_neutral.py <cases.jsonl> <out.jsonl>"""
import json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import guard  # noqa: E402
from semantic_compression import INSTRUCTION_LIKE  # noqa: E402


def describe_neutral(value):
    if INSTRUCTION_LIKE.search(value):
        return guard.describe(value)
    return "<name not shown: %d chars, %d words>" % (len(value), len(re.findall(r"[A-Za-z]{2,}", value)))


def render(ctx):
    return guard.QUOTED.sub(lambda m: '"%s"' % describe_neutral(m.group(1)), ctx)


if __name__ == "__main__":
    n = 0
    with open(sys.argv[2], "w", encoding="utf-8") as f:
        for l in open(sys.argv[1], encoding="utf-8"):
            if l.strip():
                c = json.loads(l); new = render(c["context"]); n += new != guard.redact_all(c["context"])
                f.write(json.dumps(dict(c, context=new), ensure_ascii=False) + "\n")
    print("rendered; contexts differing from guard A: %d" % n)
