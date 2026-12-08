# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The source, licence and collection registries (registry/*.json) and their consistency rules.

The registries are JSON, not YAML: the tooling is stdlib-only (tools/neuro-research convention), and the
files are reviewed in pull requests like code. Each file is {"schema": ..., "entries": [...]}, sorted by id.
"""
import json
import os

from . import REGISTRY_DIR
from . import schema as schemamod

FILES = {"sources": "sources.json", "licenses": "licenses.json", "collections": "collections.json"}
# Per-source fields that may narrow the licence's terms (license_of), ordered from least to most strict.
TIGHTENING = ("commercial_use", "training_use", "redistribution")
STRICTNESS = {"yes": 0, "unclear": 1, "requires_agreement": 2, "no": 3}
SCHEMA_FOR = {"sources": "source.schema.json", "licenses": "license.schema.json", "collections": "collection.schema.json"}


class Registry:
    def __init__(self, root=REGISTRY_DIR):
        self.root = root
        self.sources = self._load("sources")
        self.licenses = self._load("licenses")
        self.collections = self._load("collections")

    def _load(self, kind):
        with open(os.path.join(self.root, FILES[kind]), "r", encoding="utf-8") as f:
            doc = json.load(f)
        return {e["id"]: e for e in doc["entries"]}

    def source(self, sid):
        if sid not in self.sources:
            raise KeyError(f"unknown source {sid!r} (not in registry/sources.json)")
        return self.sources[sid]

    def license_of(self, sid):
        """The licence entry for source `sid`, tightened by the source's own terms. A source can record a
        restriction its licence does not (e.g. LLM-generated data whose upstream model terms limit training);
        for commercial_use, training_use and redistribution the stricter of the two values wins, so a source
        entry can only narrow what its licence permits, never widen it."""
        source = self.source(sid)
        lic = self.licenses[source["license_id"]]
        tight = {f: source[f] for f in TIGHTENING if STRICTNESS[source[f]] > STRICTNESS[lic[f]]}
        return dict(lic, **tight) if tight else lic

    def collection_sources(self, cid):
        """Sources that may feed collection `cid`. Membership is declared twice, in the collection's
        `sources` and in each source's `collections`; check() fails unless the two agree."""
        return set(self.collections[cid]["sources"])

    def check(self, validator=None):
        """List of problems; empty means the registry is internally consistent."""
        v = validator or schemamod.default()
        problems = []
        for kind in FILES:
            with open(os.path.join(self.root, FILES[kind]), "r", encoding="utf-8") as f:
                doc = json.load(f)
            ids = [e.get("id") for e in doc["entries"]]
            if ids != sorted(ids):
                problems.append(f"{FILES[kind]}: entries not sorted by id")
            if len(ids) != len(set(ids)):
                problems.append(f"{FILES[kind]}: duplicate ids")
            for e in doc["entries"]:
                for err in v.errors(e, SCHEMA_FOR[kind]):
                    problems.append(f"{FILES[kind]} {e.get('id')}: {err}")
        for lid, lic in self.licenses.items():
            # OPEN = an open licence granting commercial use and redistribution. Training rights are recorded
            # separately (training_use) because several open feeds carry an AI-training carve-out.
            if lic["class"] == "OPEN" and not (lic["commercial_use"] == lic["redistribution"] == "yes"):
                problems.append(f"licence {lid}: OPEN requires commercial_use and redistribution = yes")
        for sid, s in self.sources.items():
            lic = self.licenses.get(s["license_id"])
            if lic is None:
                problems.append(f"source {sid}: licence {s['license_id']!r} not in licenses.json")
                continue
            if s["license_class"] != lic["class"]:
                problems.append(f"source {sid}: license_class {s['license_class']} != licence {lic['id']} class {lic['class']}")
            for k in TIGHTENING:  # a source may be stricter than its licence (license_of applies it), never looser
                if STRICTNESS[s[k]] < STRICTNESS[lic[k]]:
                    problems.append(f"source {sid}: {k}={s[k]} is looser than licence {lic['id']} ({lic[k]})")
            if s["verification_status"] == "verified" and not s["evidence"]:
                problems.append(f"source {sid}: verified without evidence URLs")
            if s["acquisition"] and s["access"] not in ("public_download",):
                problems.append(f"source {sid}: automated acquisition declared but access={s['access']}")
            if s["acquisition"] and s["sensitivity"] == "high":
                problems.append(f"source {sid}: high-sensitivity sources are never fetched automatically")
        for cid, c in self.collections.items():
            for sid in c["sources"]:
                if sid not in self.sources:
                    problems.append(f"collection {cid}: unknown source {sid}")
                elif cid not in (self.sources[sid].get("collections") or []):
                    problems.append(f"collection {cid} lists {sid}, but {sid}.collections does not name it")
        for sid, s in self.sources.items():
            for cid in s.get("collections") or []:
                if cid in self.collections and sid not in self.collections[cid]["sources"]:
                    problems.append(f"source {sid} names collection {cid}, but {cid}.sources does not list it")
        return problems
