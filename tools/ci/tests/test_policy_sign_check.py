# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""A disk made with the PUBLIC policy key only: `policy-sign.py check` and os/build/sign-staged.sh."""
import importlib.util
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
TOOL = ROOT / "os/kernel/tools/policy-sign.py"
try:
    import cryptography  # noqa: F401
    HAVE = True
except ImportError:
    HAVE = False


def tool(*a):
    return subprocess.run([sys.executable, str(TOOL), *map(str, a)], capture_output=True, text=True)


@unittest.skipUnless(HAVE, "python3 has no cryptography")
class PublicKeyOnly(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = pathlib.Path(t.name)
        self.pub = {n: tool("keygen", self.d / n).stdout.strip() for n in ("a.pem", "b.pem")}
        for n in ("stage", "sigs"):
            (self.d / n).mkdir()
        (self.d / "stage/WAN.TXT").write_bytes(b"HQWAN1\nmode=dhcp\n".ljust(512, b"\n"))
        (self.d / "stage/POLICY.TXT").write_bytes(b"HQPOL1\n".ljust(4096, b"\n"))

    def run_staged(self, key="", pub=""):
        script = ('set -euo pipefail; . "$1/os/build/sign-staged.sh"; sign_staged sign-wan WAN.TXT; sign_staged sign POLICY.TXT; '
                  'sign_staged_done; echo finished')
        env = dict(os.environ, TOOL=str(TOOL), STAGE=str(self.d / "stage"), POLICY_GEN="3", POLICY_KEY=key, POLICY_PUB=pub, POLICY_SIGS=str(self.d / "sigs"))
        return subprocess.run(["bash", "-c", script, "-", str(ROOT)], env=env, capture_output=True, text=True)

    def test_every_kind_is_checked_and_every_change_is_refused(self):
        spec = importlib.util.spec_from_file_location("policy_sign", TOOL)
        ps = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ps)
        a, b = (bytes.fromhex(self.pub[n]) for n in ("a.pem", "b.pem"))
        key = ps.load(self.d / "a.pem")
        for sub in ("sign", *ps.KINDS):
            body = b"HQPOL1\n".ljust(4096, b"\n") if sub == "sign" else b"abc"
            head, msg = ps.parts(sub, body, 7)
            good = (head + key.sign(msg)).ljust(512, b"\0")
            self.assertIsNone(ps.check(sub, a, body, 7, good), sub)
            self.assertIn("another key", ps.check(sub, b, body, 7, good))
            self.assertIn("generation 7", ps.check(sub, a, body, 8, good))
            self.assertIn("other contents", ps.check(sub, a, body[:-1] + b"x", 7, good))
            if sub != "sign":
                self.assertIn("of this kind", ps.check("sign-wan" if sub == "sign-wifi" else "sign-wifi", a, body, 7, good))
            for at in range(512):  # magic, number, length, hash, signature, padding
                self.assertIsNotNone(ps.check(sub, a, body, 7, good[:at] + bytes([good[at] ^ 1]) + good[at + 1:]), (sub, at))
            self.assertIsNotNone(ps.check(sub, a, body, 7, good[:-1]))

    def test_two_runs_with_the_signing_in_between(self):
        pub = self.pub["a.pem"]
        first = self.run_staged(pub=pub)
        self.assertEqual(first.returncode, 3)
        self.assertNotIn("finished", first.stdout)
        todo = [l.split() for l in first.stdout.splitlines() if l.startswith("  policy-sign.py")]
        self.assertEqual([t[1] for t in todo], ["sign-wan", "sign"])
        for _, sub, _, f, gen, sig in todo:  # the printed command, where the private key is
            self.assertEqual(tool(sub, self.d / "a.pem", self.d / "sigs" / f, gen, self.d / "sigs" / sig).returncode, 0)
        second = self.run_staged(pub=pub)
        self.assertEqual((second.returncode, second.stdout), (0, "finished\n"), second.stderr)
        here = self.d / "stage/WAN.SIG"
        elsewhere = here.read_bytes()
        here.unlink()
        self.assertEqual(self.run_staged(key=str(self.d / "a.pem")).returncode, 0)
        self.assertEqual(here.read_bytes(), elsewhere)  # the same bytes as with the private key on this host

    def test_a_signature_that_does_not_fit_stops_it(self):
        self.assertEqual(tool("sign-wan", self.d / "b.pem", self.d / "stage/WAN.TXT", 3, self.d / "sigs/WAN.SIG").returncode, 0)
        r = self.run_staged(pub=self.pub["a.pem"])
        self.assertEqual(r.returncode, 1)
        self.assertIn("does not fit WAN.TXT", r.stdout)
        self.assertFalse((self.d / "stage/WAN.SIG").exists())

    def test_without_any_key_nothing_is_signed(self):
        self.assertEqual(self.run_staged().stdout, "finished\n")
        self.assertEqual(sorted(p.name for p in (self.d / "stage").iterdir()), ["POLICY.TXT", "WAN.TXT"])


if __name__ == "__main__":
    unittest.main()
