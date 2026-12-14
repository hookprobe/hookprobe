# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
import os
import unittest

from helpers import Sandbox
from heqkdata import licreg, registry

TEMPLATE = """# register

Generated read-only from `tools/intel-data/registry/` at origin/main 00000000, on 2026-01-01. 1 sources. No downloads, no builds.

## 1. Sources asked about by name

| source id | name | licence | training | evaluation | live_intel | redistribution | status | verified | URL |
|---|---|---|---|---|---|---|---|---|---|
| `f-cic` | stale name | stale | yes | yes | yes | yes | OPEN | 2000-01-01 | — |

A hand-written note that must survive.

## 3. Every source in the registry (1)

| source id | name | licence | training | evaluation | live_intel | redistribution | status | verified | URL |
|---|---|---|---|---|---|---|---|---|---|
| `gone-source` | x | x | no | no | no | no | UNKNOWN | — | — |
"""


class LicenceRegister(unittest.TestCase):
    def setUp(self):
        self.sb = Sandbox()
        self.addCleanup(self.sb.close)
        self.reg = registry.Registry(self.sb.reg)
        with open(os.path.join(self.sb.reg, "sealed.json"), "w", encoding="utf-8") as f:
            f.write('{"sealed": [{"source_id": "f-iot23", "scope": ["a", "b"]}]}')
        self.sealed = licreg.sealed_scopes(os.path.join(self.sb.reg, "sealed.json"))

    def test_refresh(self):
        out = licreg.refresh(TEMPLATE, self.reg, self.sealed, "abcdef12", "2026-12-14")
        n = len(self.reg.sources)
        self.assertIn(f"at origin/main abcdef12, on 2026-12-14. {n} sources. No downloads", out)
        self.assertIn("A hand-written note that must survive.", out)
        self.assertIn(f"## 3. Every source in the registry ({n})", out)
        self.assertNotIn("stale name", out)
        self.assertNotIn("gone-source", out)
        self.assertIn("| " + "`f-cic`", out)
        self.assertIn("`f-iot23 (sealed: a, b)`", out)
        sec3 = out.split("## 3.")[1]
        ids = [ln.split("|")[1].strip().strip("`").split(" ")[0] for ln in sec3.split("\n") if ln.startswith("| `")]
        self.assertEqual(ids, sorted(self.reg.sources))
        # research-only licence: no training, no shipping
        cic = next(ln for ln in out.split("\n") if ln.startswith("| `f-cic`"))
        self.assertIn("| no |", cic)

    def test_idempotent(self):
        once = licreg.refresh(TEMPLATE, self.reg, self.sealed, "abcdef12", "2026-12-14")
        self.assertEqual(licreg.refresh(once, self.reg, self.sealed, "abcdef12", "2026-12-14"), once)

    def test_unknown_named_source_fails(self):
        with self.assertRaises(KeyError):
            licreg.refresh(TEMPLATE.replace("`f-cic`", "`no-such-source`"), self.reg, self.sealed, "x", "y")

    def test_not_a_register(self):
        with self.assertRaises(ValueError):
            licreg.refresh("# something else\n", self.reg, self.sealed, "x", "y")


if __name__ == "__main__":
    unittest.main()
