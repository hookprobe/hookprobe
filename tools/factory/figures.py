# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""ADR 0100: docs/factory/machine-figures.json, the list of what one heqk machine says about itself, is valid (gate g0).

A figure that is called `served` has its request and every key in the kernel's source, in the image for the CM5 and in the
one for a cloud machine (or it says `"not_on": ["cloud"]` and why). One that is `missing` has an owner and a reason. Each name
is there once. The check reads the source: what a running machine answers, it cannot know.

Usage: figures.py check
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import plan  # noqa: E402

LIST = "docs/factory/machine-figures.json"
CLOUD = "tools/ci/cloud-features.txt"
NAME_RX = re.compile(r"(?:machine|signin|visitors|tunnel|answer)(?:\.[a-z][a-z0-9_]*)+")
KINDS = ("fact", "level", "counter")
BASE = {"name", "unit", "kind", "state"}
SERVED, MISSING = BASE | {"api", "not_known"}, BASE | {"owner", "why"}
MAY = {"note", "not_on"}


def figure_problems(f, read) -> list:
    if not isinstance(f, dict) or f.get("state") not in ("served", "missing"):
        return ["`state` must be served or missing"]
    served = f["state"] == "served"
    want, may = (SERVED, MAY) if served else (MISSING, set())
    if not want <= set(f) <= want | may:
        return [f"a {f['state']} figure has the keys {', '.join(sorted(want))}" + (" and may have note, not_on" if served else "")]
    out = [f"`{k}` must be a sentence" for k in sorted(set(f) - {"api", "not_on"}) if not isinstance(f[k], str) or not f[k].strip()]
    if not NAME_RX.fullmatch(str(f["name"])):
        out.append("`name` must be the source and then what is counted, joined by dots")
    if f["kind"] not in KINDS:
        out.append(f"`kind` must be one of {', '.join(KINDS)}")
    if served:
        if "not_on" in f and (f["not_on"] != ["cloud"] or "note" not in f):
            out.append('`not_on` can only be ["cloud"], with a `note` that says why')
        out += plan.api_problems(f["api"], read)
        if "not_on" not in f:
            out += [p for p in plan.api_problems(f["api"], read, CLOUD) if p not in out]
    return out


def problems(doc, read) -> list:
    if not isinstance(doc, dict) or set(doc) != {"schema", "status", "about", "figures"} or doc["schema"] != 1 \
            or not isinstance(doc["figures"], list) or not doc["figures"]:
        return [f"{LIST} must be {{schema: 1, status, about, figures: [...]}}"]
    if not read(CLOUD):
        return [f"{CLOUD} does not exist"]
    out, seen = [], set()
    for i, f in enumerate(doc["figures"]):
        name = f.get("name") if isinstance(f, dict) else None
        out += [f"{name or f'figure {i + 1}'}: {p}" for p in figure_problems(f, read)]
        if isinstance(name, str) and name in seen:
            out.append(f"{name}: is there twice")
        seen.add(name if isinstance(name, str) else i)
    return out


def main(argv=None) -> int:
    if (sys.argv[1:] if argv is None else argv) != ["check"]:
        print(__doc__)
        return 2
    try:
        doc = json.loads(plan.read_tree(LIST) or "")
    except ValueError as e:
        doc, bad = None, [f"{LIST} is no JSON: {e}"]
    else:
        bad = problems(doc, plan.read_tree)
    for b in bad:
        print(f"FAIL: {b}")
    n = len(doc["figures"]) if not bad else 0
    print(f"machine figures: {n} figure(s), {len(bad)} problem(s)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
