# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The boot loader's pins: one for each boot root, and a broken or missing one is refused."""
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("hboot_identity", ROOT / "tools/ci/hboot_identity.py")
hi = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hi)
A, B = "a" * 64, "b" * 64


class Pins(unittest.TestCase):
    def test_the_file_has_one_pin_for_each_root_and_they_differ(self):
        p = hi.pins((ROOT / "tools/ci/hboot_pin.txt").read_text())
        self.assertEqual(set(p), {"development", "production"})
        self.assertNotEqual(p["development"][0], p["production"][0])

    def test_a_line_without_a_name_is_the_development_root(self):
        self.assertEqual(hi.pins(f"# text\n{A} 1\n{B} 2 production\n"), {"development": (A, 1), "production": (B, 2)})

    def test_a_missing_second_or_broken_pin_is_refused(self):
        for text in ("", f"{A} 1", f"{B} 2 production", f"{A} 1\n{B} 2", f"{A} 1\n{B} 2 production\n{A} 3 production",
                     f"{A} 1\n{B} 2 other", f"{A[:-1]} 1\n{B} 2 production", f"{A} 1\n{B} 2 production more"):
            with self.assertRaises(ValueError, msg=text):
                hi.pins(text)

    def test_the_release_builds_the_root_that_is_pinned(self):
        wf = (ROOT / ".github/workflows/release.yml").read_text()
        self.assertIn("cargo build -p hboot --release " + " ".join(hi.ROOTS["production"]), wf)


if __name__ == "__main__":
    unittest.main()
