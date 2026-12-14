# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Refresh the source and licence register (docs/research/neuro/data/licence-register.md) from the registry.

The register mixes hand-written prose (Neuro's notes on what was chosen and why) with tables that are pure
registry output. `refresh` keeps every prose line as it is and rebuilds every table row from the registry:

- the header's "Generated read-only ..." line gets the new commit, date and source count;
- each row before section 3 is regenerated for the same source id (a source that left the registry is an
  error, so a stale hand list is noticed rather than silently kept);
- section 3 is rebuilt as every source in the registry, sorted by id.

A row's cells: licence = SPDX id or name; training / evaluation / live_intel = licensing.decide() for
commercial_training / evaluation / live_intel; redistribution = the effective licence field; status = class,
plus "requires_agreement" and "eval-only caveat" flags; sealed sources show their scope next to the id.
"""
import json
import re

from . import licensing

PURPOSES = ("commercial_training", "evaluation", "live_intel")
HEADER_RE = re.compile(r"^Generated read-only from `tools/intel-data/registry/` at origin/main \S+, on \S+\. \d+ sources\.")
SECTION3_RE = re.compile(r"^## 3\. Every source in the registry \(\d+\)$")


def sealed_scopes(path):
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    out = {}
    for e in doc["sealed"]:
        scope = e["scope"]
        if isinstance(scope, list):
            scope = ", ".join(scope)
        out[e["source_id"]] = scope if e["source_id"] not in out else out[e["source_id"]] + "; " + scope
    return out


def row(reg, sealed, sid):
    s = reg.source(sid)
    lic = reg.license_of(sid)
    dec = {p: licensing.decide(lic, p) for p in PURPOSES}
    flags = []
    if "requires_agreement" in (lic["commercial_use"], lic["training_use"], lic["redistribution"]):
        flags.append("requires_agreement")
    if dec["evaluation"][0] and dec["evaluation"][1] == licensing.EVALUATION_UNCLEAR:
        flags.append("eval-only caveat")
    idcell = f"`{sid}`" if sid not in sealed else f"`{sid} (sealed: {sealed[sid]})`"
    yn = {p: "yes" if dec[p][0] else "no" for p in PURPOSES}
    cells = [idcell, s["name"], lic["spdx"] or lic["name"], yn["commercial_training"], yn["evaluation"],
             yn["live_intel"], lic["redistribution"], " / ".join([lic["class"]] + flags), lic["verified_on"],
             lic["url"] or "—"]
    return "| " + " | ".join(cells) + " |"


def _row_id(line):
    return line.split("|")[1].strip().strip("`").split(" ")[0]


def refresh(text, reg, sealed, commit, date):
    lines = text.split("\n")
    out, in3, done3, header = [], False, False, 0
    for ln in lines:
        if HEADER_RE.match(ln):
            ln = HEADER_RE.sub(f"Generated read-only from `tools/intel-data/registry/` at origin/main {commit}, "
                               f"on {date}. {len(reg.sources)} sources.", ln)
            header += 1
        if SECTION3_RE.match(ln):
            in3 = True
            out.append(f"## 3. Every source in the registry ({len(reg.sources)})")
            continue
        if ln.startswith("| `"):
            if in3:
                if not done3:
                    out.extend(row(reg, sealed, sid) for sid in sorted(reg.sources))
                    done3 = True
                continue
            out.append(row(reg, sealed, _row_id(ln)))
            continue
        out.append(ln)
    if header != 1 or not done3:
        raise ValueError("not a licence register: header line or section 3 table not found")
    return "\n".join(out)
