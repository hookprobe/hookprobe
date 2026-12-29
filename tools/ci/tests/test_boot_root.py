# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The boot trust root a build takes (os/build/heqk_boot_root.py, heqk-boot-key-check.sh). The key bytes here are
made up; no key pair is created or read."""
import hashlib
import importlib.util
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("heqk_boot_root", ROOT / "os/build/heqk_boot_root.py")
BR = importlib.util.module_from_spec(spec)
spec.loader.exec_module(BR)

RELEASE_RS = "os/kernel/boot-abi/src/release_root.rs"
FILES = (RELEASE_RS, "os/kernel/boot-abi/src/verify.rs", "os/kernel/hboot/src/attest_keys.rs", "os/build/heqk_boot_root.py",
         "os/build/heqk-boot-key-check.sh", "os/build/heqk-dev-key-fingerprints.txt")
PAIR = (bytes(range(32)), bytes(range(100, 132)))


def put_in(tree, pair):
    p = tree / RELEASE_RS
    txt = p.read_text()
    for name, k in zip(("ED25519", "SLHDSA"), pair):
        body = "Some([\n    " + " ".join(f"{b:#x}," for b in k) + "\n])"
        txt, n = re.subn(r"(pub const RELEASE_%s_PUBKEY: Option<\[u8; 32\]> = )None;" % name, lambda m: m.group(1) + body + ";", txt)
        assert n == 1, name
    p.write_text(txt)


class BootRoot(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.tree = pathlib.Path(t.name)
        for f in FILES:
            (self.tree / f).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / f, self.tree / f)
        # the tests put a pair in themselves, also once the tree carries a real one
        p = self.tree / RELEASE_RS
        p.write_text(re.sub(r"(pub const RELEASE_\w+: Option<\[u8; 32\]> = )Some\(.*?\]\);", r"\1None;", p.read_text(), flags=re.S))
        self.dev = BR.keys("dev", self.tree)

    def gate(self, **env):
        e = {k: v for k, v in os.environ.items() if k not in ("HEQK_BOOT_ROOT", "HOOKPROBE_DEBUG_ACCESS")}
        r = subprocess.run(["bash", str(self.tree / "os/build/heqk-boot-key-check.sh")], env={**e, **env}, capture_output=True, text=True)
        return r.returncode, r.stdout + r.stderr

    def image(self, hboot_keys, payload_keys=()):
        h = b"code" + b"".join(hboot_keys)
        return h.ljust(BR.PAYLOAD_OFFSET, b"\0") + b"header" + b"".join(payload_keys)

    def test_select(self):
        self.assertEqual(BR.select({}), "release")
        self.assertEqual(BR.select({"HOOKPROBE_DEBUG_ACCESS": "1"}), "dev")
        self.assertEqual(BR.select({"HOOKPROBE_DEBUG_ACCESS": "1", "HEQK_BOOT_ROOT": "release"}), "release")
        for env in ({"HEQK_BOOT_ROOT": "dev"}, {"HEQK_BOOT_ROOT": "prod"}):
            with self.assertRaises(BR.Refused):
                BR.select(env)

    def test_the_gate_while_no_pair_is_put_in(self):
        rc, out = self.gate()
        self.assertEqual(rc, 1)
        self.assertIn("the production boot root is empty", out)
        rc, out = self.gate(HOOKPROBE_DEBUG_ACCESS="1", HEQK_BOOT_ROOT="release")
        self.assertEqual(rc, 1, "an empty root is refused in a debug build too")
        rc, _ = self.gate(HOOKPROBE_DEBUG_ACCESS="1")
        self.assertEqual(rc, 0)
        rc, _ = self.gate(HEQK_BOOT_ROOT="dev")
        self.assertEqual(rc, 1)

    def test_the_gate_with_a_pair(self):
        put_in(self.tree, PAIR)
        self.assertEqual(BR.keys("release", self.tree), list(PAIR))
        rc, out = self.gate()
        self.assertNotIn("PUBKEY", out, "neither root key is a listed development key")
        self.assertNotIn("is empty", out)
        self.assertEqual(rc, 0, "a production build does not compile the shared attestation key: " + out)

    def test_a_development_key_in_the_production_slot_is_refused(self):
        put_in(self.tree, self.dev)
        rc, out = self.gate()
        self.assertEqual(rc, 1)
        self.assertIn("DEV-KEY MATCH: RELEASE_ED25519_PUBKEY", out)
        self.assertIn("DEV-KEY MATCH: RELEASE_SLHDSA_PUBKEY", out)
        with self.assertRaisesRegex(BR.Refused, "share a key"):
            BR.check_image("release", self.image(self.dev), tree=self.tree)

    def test_a_key_the_check_cannot_read_is_refused(self):
        p, slot = self.tree / RELEASE_RS, r"(RELEASE_SLHDSA_PUBKEY: Option<\[u8; 32\]> = )None;"
        empty = p.read_text()
        for form in ('*b"%s"' % ("k" * 32), "[7; 32]", "[0x07, 0x08]"):
            p.write_text(re.sub(slot, lambda m: m.group(1) + f"Some({form});", empty))
            put_in(self.tree, PAIR[:1])
            rc, out = self.gate()
            self.assertEqual(rc, 1)
            self.assertRegex(out, "cannot read.*RELEASE_SLHDSA_PUBKEY", form)
            with self.assertRaises(BR.Refused):
                BR.keys("release", self.tree)
            p.write_text(empty)

    def test_a_development_key_is_found_however_its_bytes_are_written(self):
        for w in ("{:#04x}", "{:#x}", "{}", "0x{:02X}u8"):
            p = self.tree / RELEASE_RS
            empty = p.read_text()
            p.write_text(re.sub(r"(RELEASE_ED25519_PUBKEY: Option<\[u8; 32\]> = )None;",
                                lambda m: m.group(1) + "Some([" + ", ".join(w.format(b) for b in self.dev[0]) + "]);", empty))
            self.assertIn("DEV-KEY MATCH: RELEASE_ED25519_PUBKEY", self.gate()[1], w)
            p.write_text(empty)

    def test_the_image_holds_the_chosen_root_and_no_other(self):
        check = lambda root, img: BR.check_image(root, img, tree=self.tree)
        check("dev", self.image(self.dev, self.dev))
        with self.assertRaisesRegex(BR.Refused, "no production"):
            check("release", self.image(PAIR))
        put_in(self.tree, PAIR)
        self.assertIn("fingerprint=" + hashlib.sha256(PAIR[0] + PAIR[1]).hexdigest(), check("release", self.image(PAIR, PAIR)))
        check("release", self.image(PAIR))  # a payload that verifies no image holds no root
        for root, img in (
            ("release", self.image(self.dev, self.dev)),
            ("release", self.image(PAIR, self.dev[1:])),   # HBoot right, kernel built for the other root
            ("release", self.image(PAIR[:1], PAIR)),       # half a root in HBoot
            ("dev", self.image(PAIR, PAIR)),
            ("dev", self.image(self.dev, PAIR)),
        ):
            with self.assertRaises(BR.Refused):
                check(root, img)

    def test_a_production_image_holds_no_part_of_the_shared_attestation_key(self):
        put_in(self.tree, PAIR)
        parts = BR.shared_key_parts(self.tree)
        self.assertEqual(len(parts), 5)
        for name, part in parts:
            with self.assertRaisesRegex(BR.Refused, rf"shared attestation key \([^)]*{name}") as cm:
                BR.check_image("release", self.image(PAIR + (part,)), tree=self.tree)
            self.assertNotIn(part.hex(), str(cm.exception))
        BR.check_image("dev", self.image(self.dev + [p for _, p in parts]), tree=self.tree)

    def test_the_signing_pair_is_the_one_hboot_trusts(self):
        kd = self.tree / "kd"
        kd.mkdir()
        img = self.image(self.dev)
        with self.assertRaisesRegex(BR.Refused, "missing"):
            BR.check_image("dev", img, kd, self.tree)
        for f, k in zip(("ed25519.pk", "slhdsa.pk"), self.dev):
            (kd / f).write_bytes(k)
        self.assertIn("signed by that pair", BR.check_image("dev", img, kd, self.tree))
        (kd / "slhdsa.pk").write_bytes(PAIR[1])
        with self.assertRaisesRegex(BR.Refused, "HBoot would refuse"):
            BR.check_image("dev", img, kd, self.tree)


if __name__ == "__main__":
    unittest.main()
