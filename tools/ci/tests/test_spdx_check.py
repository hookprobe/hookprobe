"""Self-tests of the g0 SPDX check (tools/ci/spdx_check.py, ADR 0067 D11)."""
import os
import tempfile
import unittest

import spdx_check as sc


def write(root, rel, text):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        f.write(text)
    return p


class Spdx(unittest.TestCase):
    def test_identifier_is_read_from_the_first_three_lines_only(self):
        self.assertEqual(sc.identifier("// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0\nfn main() {}\n"), "LicenseRef-HookProbe-HRL-1.0")
        self.assertEqual(sc.identifier("//! doc\n//\n// SPDX-License-Identifier: MIT\n"), "MIT")
        self.assertIsNone(sc.identifier("a\nb\nc\n// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0\n"))

    def test_classify_separates_missing_from_foreign(self):
        with tempfile.TemporaryDirectory() as d:
            ok = write(d, "k/a.rs", sc.HEADER + "fn a() {}\n")
            none = write(d, "k/b.s", "// boot\n")
            gpl = write(d, "k/c.rs", "// SPDX-License-Identifier: GPL-2.0-only\n")
            self.assertEqual(sc.classify([ok, none, gpl]), ([none], [(gpl, "GPL-2.0-only")]))

    def test_source_files_skips_build_output_and_other_types(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "kernel/src/main.rs", "")
            write(d, "arch/boot.s", "")
            write(d, "target/debug/gen.rs", "")
            write(d, "kernel/notes.md", "")
            got = [os.path.relpath(p, d) for p in sc.source_files(d)]
            self.assertEqual(got, ["arch/boot.s", "kernel/src/main.rs"])

    def test_foreign_catches_any_other_header_or_manifest_field_outside_vendored_code(self):
        with tempfile.TemporaryDirectory() as d:
            ok = write(d, "tools/x/a.py", "# SPDX-License-Identifier: " + sc.WANT + "\n")
            other = write(d, "tools/x/b.py", "#!/usr/bin/env python3\n# SPDX-License-Identifier: LicenseRef-Other\n")
            cargo = write(d, "c/Cargo.toml", '[package]\nname = "c"\nlicense = "LicenseRef-Other"\n')
            npm = write(d, "n/package.json", '{\n  "name": "n",\n  "license": "LicenseRef-Other"\n}\n')
            py = write(d, "p/pyproject.toml", '[project]\nlicense = {text = "LicenseRef-Other"}\n')
            good = write(d, "g/Cargo.toml", '[package]\nname = "g"\nlicense = "' + sc.WANT + '"\n')
            vendored = write(d, "os/drivers/firmware/x.dts", "/* SPDX-License-Identifier: LicenseRef-Other */\n")
            prose = write(d, "docs/a.md", "x\ny\nz\nno header here\n")
            got = sorted((os.path.relpath(p, d), w) for p, w in sc.foreign(d, [ok, other, cargo, npm, py, good, vendored, prose]))
            self.assertEqual(got, [("c/Cargo.toml", "licence field LicenseRef-Other"),
                                   ("n/package.json", "licence field LicenseRef-Other"),
                                   ("p/pyproject.toml", "licence field LicenseRef-Other"),
                                   ("tools/x/b.py", "SPDX header LicenseRef-Other")])

if __name__ == "__main__":
    unittest.main()
