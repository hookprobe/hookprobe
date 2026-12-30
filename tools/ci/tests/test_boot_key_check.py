"""os/build/heqk-boot-key-check.sh fails closed. Synthetic keys only, in a scratch copy of the layout."""
import hashlib
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
GATE = "os/build/heqk-boot-key-check.sh"
RELEASE = "os/kernel/boot-abi/src/release_root.rs"
VERIFY = "os/kernel/boot-abi/src/verify.rs"
ATTEST = "os/kernel/hboot/src/attest_keys.rs"


def const(name, data, kind="pub const"):
    return f"{kind} {name}: [u8; {len(data)}] = [\n    " + " ".join(f"0x{b:02x}," for b in data) + "\n];\n"


def slot(name, data):
    return f"pub const {name}: Option<[u8; {len(data)}]> = Some([" + ", ".join(f"0x{b:02x}" for b in data) + "]);\n"


class BootKeyCheck(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        for rel in ("os/build", "os/kernel/boot-abi/src", "os/kernel/hboot/src"):
            os.makedirs(os.path.join(self.dir, rel))
        for f in (GATE, "os/build/heqk_boot_root.py"):
            shutil.copy(os.path.join(ROOT, f), os.path.join(self.dir, f))
        self.ed, self.slh, self.ak_pk = os.urandom(32), os.urandom(32), os.urandom(32)
        self.write("os/build/heqk-dev-key-fingerprints.txt", "")
        self.allow(self.ed, self.slh)
        self.root()

    def write(self, rel, text):
        with open(os.path.join(self.dir, rel), "w") as f:
            f.write(text)

    def allow(self, *keys):
        self.write("os/build/heqk-prod-key-fingerprints.txt",
                   "".join(hashlib.sha256(k).hexdigest() + "  # synthetic\n" for k in keys))

    def root(self, more=""):
        self.write(RELEASE, slot("RELEASE_ED25519_PUBKEY", self.ed) + slot("RELEASE_SLHDSA_PUBKEY", self.slh) + more)

    def run_gate(self, mode="release"):
        env = {k: v for k, v in os.environ.items() if k not in ("HEQK_BOOT_ROOT", "HOOKPROBE_DEBUG_ACCESS")}
        return subprocess.run(["bash", os.path.join(self.dir, GATE), "--mode", mode], env=env, capture_output=True, text=True)

    def assert_refused(self, why, mode="release"):
        p = self.run_gate(mode)
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn(why, p.stdout + p.stderr)

    def test_listed_keys_pass(self):
        p = self.run_gate()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def test_unlisted_keys_are_refused(self):
        self.allow()
        self.assert_refused("the list is empty")
        os.remove(os.path.join(self.dir, "os/build/heqk-prod-key-fingerprints.txt"))
        self.assert_refused("the list is empty")
        self.allow(self.ed)
        self.assert_refused("NOT a production key: RELEASE_SLHDSA_PUBKEY")

    def test_any_private_key_is_refused(self):
        self.root(const("AK_ED25519_SK", os.urandom(64), "pub static mut"))
        self.assert_refused("PRIVATE key compiled in: AK_ED25519_SK")

    def test_dev_key_is_refused_even_when_listed(self):
        self.write("os/build/heqk-dev-key-fingerprints.txt", hashlib.sha256(self.ed).hexdigest() + "  # dev\n")
        self.assert_refused("DEV-KEY MATCH")

    def test_nothing_to_parse_is_refused(self):
        self.write(RELEASE, "// no keys\n")
        self.assert_refused("RELEASE_ED25519_PUBKEY not found")
        self.write(RELEASE, slot("RELEASE_ED25519_PUBKEY", bytes(31)) + slot("RELEASE_SLHDSA_PUBKEY", self.slh))
        self.assert_refused("cannot read")

    def test_a_zero_key_is_not_a_production_key(self):
        self.ed = bytes(32)
        self.root()
        self.assert_refused("NOT a production key: RELEASE_ED25519_PUBKEY")

    def test_a_debug_build_takes_the_development_root(self):
        self.write(VERIFY, const("TRUSTED_ED25519_PUBKEY", self.ed) + const("TRUSTED_SLHDSA_PUBKEY", self.slh))
        self.write(ATTEST, const("AK_ED25519_SK", os.urandom(64), "pub static mut") + const("AK_SLHDSA_SK", bytes(64), "pub static mut")
                   + const("AK_SLHDSA_PK", self.ak_pk))
        p = self.run_gate("debug")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("PRIVATE key compiled in: AK_ED25519_SK", p.stdout)
        self.write(VERIFY, "pub const TRUSTED_ED25519_PUBKEY: [u8; 32] = [include_key!()];\n")
        self.assert_refused("cannot read", "debug")


if __name__ == "__main__":
    unittest.main()
