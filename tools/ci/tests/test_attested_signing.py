# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The checks os/build/make-cm5-heqk-image.sh makes before it signs attested payloads. No key is read, nothing is signed:
a run that passes them stops at the boot-key gate or, once a production root is in, at the stand-in tools."""
import hashlib
import os
import pathlib
import stat
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
HEAD = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
KEY = subprocess.run(["python3", "-I", str(ROOT / "os/build/heqk_boot_root.py"), "policy-pubkey"], capture_output=True, text=True).stdout.strip()


class AttestedSigning(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = pathlib.Path(t.name)
        for sub in ("bin", "keys", "tmp"):
            (self.d / sub).mkdir()
        for tool in ("llvm-objcopy", "signer"):  # neither runs in these tests
            p = self.d / "bin" / tool
            p.write_text("#!/bin/sh\nexit 9\n")
            p.chmod(p.stat().st_mode | stat.S_IXUSR)

    def run_script(self, info, listed=True, **env):
        files = {"h.elf": b"hboot", "k.elf": b"kernel", "b.txt": info.encode()}
        for n, b in files.items():
            (self.d / n).write_bytes(b)
        (self.d / "SUMS").write_text("".join(f"{hashlib.sha256(b if listed else b'x').hexdigest()}  {n}\n" for n, b in files.items()))
        base = {k: v for k, v in os.environ.items() if not k.startswith(("HEQK_", "HOOKPROBE_", "HBOOT_")) and k not in ("SVN", "FEATURES")}
        r = subprocess.run(["bash", str(ROOT / "os/build/make-cm5-heqk-image.sh")], capture_output=True, text=True, env={
            **base, "PATH": f"{self.d / 'bin'}:{os.environ['PATH']}", "TMPDIR": str(self.d / "tmp"), "OUT": str(self.d / "out/x"),
            "HEQK_KEYDIR": str(self.d / "keys"), "HEQK_SIGNER": str(self.d / "bin/signer"), "HEQK_ATTESTED_SUMS": str(self.d / "SUMS"),
            "HEQK_ATTESTED_HBOOT": str(self.d / "h.elf"), "HEQK_ATTESTED_KERNEL": str(self.d / "k.elf"),
            "HEQK_ATTESTED_INFO": str(self.d / "b.txt"), **env})
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(list((self.d / "tmp").iterdir()), [], "the copies are removed")
        return r.stdout + r.stderr

    INFO = f"features=prod\npolicy_pubkey={KEY}\npolicy_gen_floor=0\nsvn=2\ngit={HEAD}\n"

    def test_the_security_version_is_named_and_the_attested_one(self):
        self.assertIn("SVN is not set", self.run_script(self.INFO))
        self.assertIn("SVN=1 but the attested build is security version 2", self.run_script(self.INFO, SVN="1"))
        self.assertIn("SVN=3 but", self.run_script(self.INFO, SVN="3"))
        for bad in ("", "svn=\n", "svn=0\n", "svn=two\n"):
            self.assertIn("names no security version", self.run_script(self.INFO.replace("svn=2\n", bad), SVN="2"), bad)

    def test_the_right_one_goes_on_to_the_boot_key_gate(self):
        out = self.run_script(self.INFO, SVN="2")
        self.assertNotRegex(out, "FATAL.*(attested|SVN)")  # it stops there: no key is on the list of production keys

    def test_the_settings_key_is_the_one_of_this_source_or_the_named_one(self):
        other, another = self.INFO.replace(KEY, "ab" * 32), "carries another operator policy key"
        self.assertEqual(len(KEY), 64)
        self.assertIn(another, self.run_script(other, SVN="2"))
        self.assertIn(another, self.run_script(self.INFO.replace(KEY, ""), SVN="2"), "a kernel without a key is never signed as a release")
        self.assertNotIn(another, self.run_script(other, SVN="2", HEQK_POLICY_PUBKEY="ab" * 32))
        self.assertIn(another, self.run_script(self.INFO, SVN="2", HEQK_POLICY_PUBKEY="ab" * 32))

    def test_the_other_checks(self):
        self.assertIn("not in the attested digest list", self.run_script(self.INFO, listed=False, SVN="2"))
        self.assertIn("FEATURES=shipping-x but", self.run_script(self.INFO, SVN="2", FEATURES="shipping-x"))
        self.assertIn("policy generation floor", self.run_script(self.INFO, SVN="2", HEQK_POLICY_GEN_FLOOR="4"))
        self.assertIn("not the commit", self.run_script(self.INFO.replace(HEAD, "0" * 40), SVN="2"))

    def test_the_release_workflow_attests_the_number_in_the_tree(self):
        n = [l for l in (ROOT / "os/build/heqk-release-svn.txt").read_text().splitlines() if l and not l.startswith("#")]
        self.assertEqual(len(n), 1)
        self.assertGreaterEqual(int(n[0]), 2)
        self.assertIn("os/build/heqk-release-svn.txt", (ROOT / ".github/workflows/release.yml").read_text())


if __name__ == "__main__":
    unittest.main()
