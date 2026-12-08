# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""pack.py and the gitlab_advisory adapter (doc 92). Inputs are synthetic trees written by the test."""
import json
import os
import shutil
import tempfile
import unittest

from helpers import TOOL  # noqa: F401  (sets sys.path)
from heqkdata import pack
from heqkdata.adapters import Ctx, Reject, gitlab_advisory

GOOD = """identifier: "CVE-2099-0101"
identifiers:
- "CVE-2099-0101"
- "GHSA-aaaa-bbbb-cccc"
package_slug: "maven/org.example/lib"
title: "Synthetic"
description: "Synthetic advisory text."
pubdate: "2099-02-03"
cvss_v3: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
cwe_ids:
- "CWE-269"
- "CWE-937"
- "CWE-1035"
"""
NO_CVE = 'identifier: "GHSA-zzzz-zzzz-zzzz"\npackage_slug: "npm/x"\n'
BAD = "identifier: &anchor CVE-2099-0102\n"


class PackAndGitlab(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="heqk-pack-test-")
        self.addCleanup(shutil.rmtree, self.dir)
        tree = os.path.join(self.dir, "tree")
        for rel, text in (("maven/org.example/lib/CVE-2099-0101.yml", GOOD), ("npm/x/GHSA-z.yml", NO_CVE),
                          ("npm/y/CVE-2099-0102.yml", BAD), (".git/ignored.yml", GOOD), ("README.md", "x")):
            p = os.path.join(tree, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as f:
                f.write(text)
        self.tree = tree

    def test_pack_is_deterministic_and_counts_rejects(self):
        a, b = os.path.join(self.dir, "a.ndjson"), os.path.join(self.dir, "b.ndjson")
        ra, rb = pack.pack("gitlab-yaml-tree", self.tree, a), pack.pack("gitlab-yaml-tree", self.tree, b)
        self.assertEqual((ra["files"], ra["packed"], ra["rejected"]), (3, 2, 1))  # .git skipped
        self.assertTrue(ra["over_limit"])  # 1/3 > 5%: the source would be dropped
        self.assertEqual(ra["sha256"], rb["sha256"])

    def test_gitlab_adapter(self):
        out = os.path.join(self.dir, "p.ndjson")
        pack.pack("gitlab-yaml-tree", self.tree, out)
        ctx = Ctx({"id": "gitlab-advisories-community"}, {"acquisition_id": "a" * 64, "fetched_at": "2026-12-08T00:00:00.000Z",
                  "license_id": "mit", "bytes": os.path.getsize(out)}, "gitlab_advisory", gitlab_advisory.VERSION, b"k" * 32)
        got = list(gitlab_advisory.parse(out, ctx))
        recs = [r for r in got if not isinstance(r, Reject)]
        self.assertEqual(len(recs), 1)
        self.assertEqual(sum(isinstance(r, Reject) for r in got), 1)  # the GHSA-only advisory
        b = recs[0]["body"]
        self.assertEqual((b["cve_id"], b["vendor"], b["product"]), ("CVE-2099-0101", "maven", "org.example/lib"))
        self.assertEqual(b["cwe_ids"], ["CWE-269"])  # generic OWASP categories dropped
        self.assertEqual((b["cvss"]["version"], b["cvss"]["base_score"]), ("3.1", 6.5))
        self.assertIsNone(b["description"])  # no advisory text kept
        self.assertEqual(b["published"], "2099-02-03")


if __name__ == "__main__":
    unittest.main()
