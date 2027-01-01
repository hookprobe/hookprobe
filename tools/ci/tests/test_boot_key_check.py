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
PACKAGES = "os/kernel/kernel/src/trustkeys.rs"


def const(name, data, kind="pub const"):
    return f"{kind} {name}: [u8; {len(data)}] = [\n    " + " ".join(f"0x{b:02x}," for b in data) + "\n];\n"


def slot(name, data):
    return f"pub const {name}: Option<[u8; {len(data)}]> = Some([" + ", ".join(f"0x{b:02x}" for b in data) + "]);\n"


def pair(name, ed, slh):
    half = lambda b: "[" + ", ".join(f"0x{x:02x}" for x in b) + "]"
    return f"pub const {name}: Option<Pair> = Some(Pair {{ ed: {half(ed)},\n    slh: {half(slh)} }});\n"


class BootKeyCheck(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        for rel in ("os/build", "os/kernel/boot-abi/src", "os/kernel/hboot/src", "os/kernel/kernel/src"):
            os.makedirs(os.path.join(self.dir, rel))
        for f in (GATE, "os/build/heqk_boot_root.py"):
            shutil.copy(os.path.join(ROOT, f), os.path.join(self.dir, f))
        self.ed, self.slh, self.ak_pk = os.urandom(32), os.urandom(32), os.urandom(32)
        self.write("os/build/heqk-dev-key-fingerprints.txt", "")
        self.parts = [os.urandom(32) for _ in range(4)]
        self.packages(pair("WORKLOAD", *self.parts[:2]) + pair("MODEL", *self.parts[2:]))
        self.allow(self.ed, self.slh)
        self.root()

    def packages(self, text):
        self.write(PACKAGES, "// `pub const WORKLOAD: Option<Pair> = None;` in a comment does not count\n" + text)

    def write(self, rel, text):
        with open(os.path.join(self.dir, rel), "w") as f:
            f.write(text)

    def allow(self, *keys):
        self.write("os/build/heqk-prod-key-fingerprints.txt",
                   "".join(hashlib.sha256(k).hexdigest() + "  # synthetic\n" for k in [*keys, *self.parts]))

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
        self.assert_refused("NOT a production key: RELEASE_ED25519_PUBKEY")
        self.write("os/build/heqk-prod-key-fingerprints.txt", "")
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

    def test_the_keys_of_signed_packages(self):
        w, m = pair("WORKLOAD", *self.parts[:2]), pair("MODEL", *self.parts[2:])
        # one changed key, either half of either use
        for i, name in enumerate(("WORKLOAD.ed", "WORKLOAD.slh", "MODEL.ed", "MODEL.slh")):
            other = list(self.parts)
            other[i] = os.urandom(32)
            self.packages(pair("WORKLOAD", *other[:2]) + pair("MODEL", *other[2:]))
            self.assert_refused(f"NOT a production key: {name}")
        # an empty slot falls back to the boot root: fine for a bench image, not for a release
        self.packages(w + "pub const MODEL: Option<Pair> = None;\n")
        self.assert_refused("NO KEY: MODEL")
        # one key for two uses
        self.packages(w + pair("MODEL", *self.parts[:2]))
        self.assert_refused("ONE KEY FOR TWO USES: MODEL.ed is also WORKLOAD.ed")
        self.packages(w + pair("MODEL", self.ed, self.slh))
        self.assert_refused("ONE KEY FOR TWO USES: MODEL.ed is also RELEASE_ED25519_PUBKEY")
        # what the check cannot read stops every build: missing, twice, a short key, another form
        for text in (w, w + m + m, w + pair("MODEL", self.parts[2][:31], self.parts[3]), w + "pub const MODEL: Option<Pair> = Some(OTHER);\n"):
            self.packages(text)
            self.assert_refused("cannot read (write them as a list of bytes): MODEL")
        os.remove(os.path.join(self.dir, PACKAGES))
        self.assert_refused("WORKLOAD (trustkeys.rs)")


if __name__ == "__main__":
    unittest.main()
