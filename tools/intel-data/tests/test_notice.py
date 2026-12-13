# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""notice.py: the attribution NOTICE for shipping a lookup build. Inputs are the SYNTHETIC vulnlookup fixtures."""
import json
import os
import shutil
import unittest

from helpers import FIX, Sandbox
from heqkdata import lookup, normalize, notice, registry
from heqkdata.store import Store


class Notice(unittest.TestCase):
    def setUp(self):
        self.sb = Sandbox()
        self.addCleanup(self.sb.close)
        self.reg = registry.Registry(self.sb.reg)
        st = Store(self.sb.data)
        for sid, path, adapter in (("f-kev", os.path.join(FIX, "vulnlookup", "cvelistv5.ndjson"), "cve_record_v5"),
                                   ("f-attack", os.path.join(FIX, "stix_bundle.json"), "mitre_attack_stix")):
            d = os.path.join(self.sb.dir, "in", sid)
            os.makedirs(d, exist_ok=True)
            p = os.path.join(d, os.path.basename(path))
            shutil.copyfile(path, p)
            normalize.normalize(st, self.reg, st.register(self.reg, sid, p, "commercial_training"), adapter_name=adapter)
        self.dir, self.man = lookup.build(st, self.reg, "commercial_training", out_root=os.path.join(self.sb.dir, "lk"),
                                          cve_sources=("f-kev",), attack_sources={"f-attack": "enterprise"},
                                          kev_source="none", weakness_sources=(), context_sources=())
        self.mp = os.path.join(self.dir, "manifest.json")

    def _variant(self, **change):
        m = json.loads(json.dumps(self.man))
        for k, v in change.items():
            if callable(v):
                v(m)
            else:
                m[k] = v
        self.n = getattr(self, "n", 0) + 1
        p = os.path.join(self.sb.dir, f"variant-{self.n}-manifest.json")
        with open(p, "w", encoding="utf-8") as f:
            json.dump(m, f)
        return p

    def test_lists_every_source_with_licence_and_snapshot(self):
        text = notice.render(self.mp, self.reg)
        for sid in self.man["sources"]:
            src, lic = self.reg.source(sid), self.reg.license_of(sid)
            self.assertIn(f"({sid})", text)
            self.assertIn(lic["name"], text)
            self.assertIn(self.man["sources"][sid]["acquisition_id"], text)
            if src.get("attribution"):
                self.assertIn(src["attribution"], text)
        self.assertIn(self.man["version"], text)
        out = os.path.join(self.sb.dir, "NOTICE.txt")
        notice.write(self.mp, self.reg, out)
        with open(out, encoding="utf-8") as f:
            self.assertEqual(f.read(), text)
        with open(self.mp, encoding="utf-8") as f:  # the build is read, never changed
            self.assertEqual(json.load(f), self.man)

    def test_refuses_unshippable_builds(self):
        sid = sorted(self.man["sources"])[0]
        cases = {
            "purpose": self._variant(purpose="evaluation"),
            "caveats": self._variant(licence_caveats={sid: "evaluation only"}),
            "registry now says": self._variant(sources=lambda m: m["sources"][sid].update(license_id="something-else")),
            "no sources": self._variant(sources={}),
        }
        for needle, path in cases.items():
            with self.subTest(needle):
                with self.assertRaises(notice.NotShippable) as cm:
                    notice.render(path, self.reg)
                self.assertIn(needle, str(cm.exception))

    def test_refuses_non_redistributable_or_share_alike_source(self):
        sid = sorted(self.man["sources"])[0]
        lic_id = self.reg.source(sid)["license_id"]
        for field, value, needle in (("redistribution", "unclear", "redistribution"), ("share_alike", True, "share-alike")):
            with self.subTest(field):
                saved = dict(self.reg.licenses[lic_id])
                self.reg.licenses[lic_id][field] = value
                try:
                    with self.assertRaises(notice.NotShippable) as cm:
                        notice.render(self.mp, self.reg)
                    self.assertIn(needle, str(cm.exception))
                finally:
                    self.reg.licenses[lic_id] = saved


if __name__ == "__main__":
    unittest.main()
