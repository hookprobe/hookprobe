# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""notice.py: the attribution NOTICE that must travel with a lookup build shipped in a device image.

It reads a finished build's manifest.json; it never rebuilds or changes the build. It refuses a build that may not be
shipped:
- purpose evaluation or research;
- licence caveats recorded in the manifest;
- any source whose licence (tightened by the source entry) does not say redistribution = yes;
- any source whose licence is share-alike.
Every source is listed, with its licence and attribution text from the registry as it stands now. The manifest's
license_id must still match the registry, so a licence changed since the build is caught rather than papered over.
"""
import json
import os

SHIPPABLE = ("live_intel", "commercial_training")


class NotShippable(Exception):
    pass


def render(manifest_path, registry):
    with open(manifest_path, encoding="utf-8") as f:
        man = json.load(f)
    problems = []
    if man.get("purpose") not in SHIPPABLE:
        problems.append(f"purpose {man.get('purpose')!r} is not one of {SHIPPABLE}")
    if man.get("licence_caveats"):
        problems.append("the manifest records licence caveats (evaluation only)")
    sources = man.get("sources") or {}
    if not sources:
        problems.append("the manifest lists no sources")
    rows = []
    for sid in sorted(sources):
        entry = sources[sid]
        src = registry.source(sid)
        lic = registry.license_of(sid)
        if entry.get("license_id") != src["license_id"]:
            problems.append(f"{sid}: built under {entry.get('license_id')!r}, registry now says {src['license_id']!r}")
        if lic["redistribution"] != "yes":
            problems.append(f"{sid}: redistribution is {lic['redistribution']!r}")
        if lic.get("share_alike"):
            problems.append(f"{sid}: licence {lic['id']!r} is share-alike")
        rows.append((sid, src, lic, entry))
    if problems:
        raise NotShippable("; ".join(problems))
    notes = man.get("licence_source") or {}
    out = [f"Third-party data in lookup build {man['version']}",
           f"(built by heqk intel-data {man.get('tool_version', '?')}, purpose {man['purpose']})",
           "",
           "These tables contain facts taken from the sources below. Each is redistributed under its own licence.", ""]
    for sid, src, lic, entry in rows:
        out.append(f"== {src['name']} ({sid})")
        out.append(f"   Publisher: {src['organisation']}")
        out.append(f"   Source: {src['source_url']}")
        spdx = f" [{lic['spdx']}]" if lic.get("spdx") else ""
        out.append(f"   Licence: {lic['name']}{spdx}" + (f" <{lic['url']}>" if lic.get("url") else ""))
        if src.get("attribution"):
            out.append(f"   Attribution: {src['attribution']}")
        if sid in notes:
            out.append(f"   Licence evidence: {notes[sid]}")
        out.append(f"   Snapshot: fetched {entry.get('fetched_at')}, acquisition {entry.get('acquisition_id')}")
        out.append("")
    return "\n".join(out)


def write(manifest_path, registry, out_path):
    text = render(manifest_path, registry)
    tmp = out_path + ".partial"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, out_path)
    return out_path
