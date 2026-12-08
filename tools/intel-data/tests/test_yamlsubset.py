# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""yamlsubset: the strict YAML subset reader for PyPA / GitLab advisories (doc 92). Inputs are synthetic."""
import unittest

from helpers import TOOL  # noqa: F401  (sets sys.path)
from heqkdata import yamlsubset as y

PYPA_LIKE = """id: PYSEC-2099-1
published: 2099-01-03T09:15:00Z
aliases:
- CVE-2099-0001
- GHSA-aaaa-bbbb-cccc
details: |+
  line one
  line two


affected:
- package:
    ecosystem: PyPI
    name: examplepkg
  ranges:
  - type: ECOSYSTEM
    events:
    - introduced: "0"
    - fixed: 2.6.0
  versions: []
severity:
- type: CVSS_V3
  score: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
references:
- type: FIX
  url:
    https://example.invalid/advisory/one.md
"""

GITLAB_LIKE = """---
identifier: "CVE-2099-0002"
identifiers:
- "CVE-2099-0002"
- "GHSA-dddd-eeee-ffff"
package_slug: "pypi/example"
description: "first line folded
  onto one line.\\n\\nSecond paragraph with \\"quotes\\"."
title: 'it''s single quoted'
cvss_v3: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
cwe_ids:
- "CWE-269"
- "CWE-937"
# a comment line
fixed_versions: []
"""


class YamlSubset(unittest.TestCase):
    def test_pypa_shape(self):
        d = y.loads(PYPA_LIKE)
        self.assertEqual(d["aliases"], ["CVE-2099-0001", "GHSA-aaaa-bbbb-cccc"])
        self.assertEqual(d["details"], "line one\nline two\n\n\n")  # |+ keeps the trailing blank lines
        pkg = d["affected"][0]["package"]
        self.assertEqual((pkg["ecosystem"], pkg["name"]), ("PyPI", "examplepkg"))
        self.assertEqual(d["affected"][0]["ranges"][0]["events"], [{"introduced": "0"}, {"fixed": "2.6.0"}])
        self.assertEqual(d["affected"][0]["versions"], [])
        self.assertEqual(d["severity"][0]["score"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertEqual(d["references"][0]["url"], "https://example.invalid/advisory/one.md")
        self.assertEqual(d["published"], "2099-01-03T09:15:00Z")  # scalars stay strings

    def test_gitlab_shape(self):
        d = y.loads(GITLAB_LIKE)
        self.assertEqual(d["identifier"], "CVE-2099-0002")
        self.assertEqual(d["description"], 'first line folded onto one line.\n\nSecond paragraph with "quotes".')
        self.assertEqual(d["title"], "it's single quoted")
        self.assertEqual(d["cwe_ids"], ["CWE-269", "CWE-937"])
        self.assertEqual(d["fixed_versions"], [])

    def test_block_chomping(self):
        self.assertEqual(y.loads("a: |\n  x\n  y\n\nb: 1\n"), {"a": "x\ny\n", "b": "1"})
        self.assertEqual(y.loads("a: |-\n  x\n\nb: 1\n"), {"a": "x", "b": "1"})
        self.assertEqual(y.loads("a: |+\n  x\n\nb: 1\n"), {"a": "x\n\n", "b": "1"})

    def test_plain_scalar_continuation(self):
        self.assertEqual(y.loads("- a\n  - b\n"), ["a - b"])  # YAML: one plain scalar over two lines

    def test_empty_value_is_none_and_nested_mapping(self):
        self.assertEqual(y.loads("a:\nb:\n  c: d\n"), {"a": None, "b": {"c": "d"}})

    def test_refuses_what_it_does_not_read(self):
        for bad in ("a: &x 1\n", "a: *x\n", "a: !tag 1\n", "a: {b: 1}\n", "a: [1, 2]\n", "a: >\n  x\n",
                    "a: |2\n  x\n", "a: 1\na: 2\n", "a: b: c\n", "a: x # comment\n", 'a: "bad \\q"\n',
                    "a: 1\n---\nb: 2\n", "a:\n\t- x\n", 'a: "unterminated\n', "- - a\n"):
            with self.subTest(bad=bad), self.assertRaises(y.YamlSubsetError):
                y.loads(bad)


if __name__ == "__main__":
    unittest.main()
