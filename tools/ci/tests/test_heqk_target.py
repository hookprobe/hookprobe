# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
import os
import re
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import heqk_target as h  # noqa: E402


class HeqkTarget(unittest.TestCase):
    def test_which_libraries_are_meant(self):
        for line in ["#![no_std]", "#![cfg_attr(not(test), no_std)]", '#![cfg_attr(not(feature = "std"), no_std)]', '#![cfg_attr(not(any(test, feature = "sim")), no_std)]']:
            self.assertTrue(h.NO_STD.search("//! text\n" + line + "\n"), line)
        for line in ["", "// #![no_std]", "//! says #![no_std] in a text", "#![forbid(unsafe_code)]"]:
            self.assertFalse(h.NO_STD.search(line), line)

    def test_only_libraries_of_the_workspace(self):
        with tempfile.TemporaryDirectory() as d:
            def package(name, text, kind="lib"):
                path = os.path.join(d, name + ".rs")
                with open(path, "w", encoding="utf-8") as f:
                    f.write(text)
                return {"id": name, "name": name, "targets": [{"kind": [kind], "src_path": path}]}
            packages = [package("b", "#![no_std]\n"), package("a", "#![no_std]\n"), package("host", "use std::fs;\n"),
                        package("program", "#![no_std]\n", "bin"), package("outside", "#![no_std]\n")]
            self.assertEqual(h.bare({"packages": packages, "workspace_members": ["a", "b", "host", "program"]}), ["a", "b"])

    def test_no_library_escapes_by_its_spelling(self):
        """Every library of the two workspaces that says no_std in any form is one that is checked."""
        for workspace in ("os/rf", "os/apps", "os/conductor"):
            for name in sorted(os.listdir(os.path.join(h.ROOT, workspace))):
                path = os.path.join(h.ROOT, workspace, name, "src/lib.rs")
                if os.path.exists(path):
                    with open(path, encoding="utf-8") as f:
                        text = f.read()
                    self.assertEqual(bool(re.search(r"^#!\[.*\bno_std\b", text, re.M)), bool(h.NO_STD.search(text)), path)

    def test_the_gate_runs_it_with_the_kernels_compiler(self):
        self.assertRegex(h.pinned(), r"^nightly-\d{4}-\d\d-\d\d$")
        with open(os.path.join(h.ROOT, "tools/ci/gates.sh"), encoding="utf-8") as f:
            gates = f.read()
        for workspace in ("os/rf", "os/apps", "os/conductor"):
            self.assertRegex(gates, rf"heqk_target\.py' {workspace}\b")
        with open(os.path.join(h.ROOT, ".github/workflows/ci.yml"), encoding="utf-8") as f:
            self.assertIn(h.pinned(), f.read())


if __name__ == "__main__":
    unittest.main()
