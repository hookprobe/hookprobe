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
         "os/build/heqk-boot-key-check.sh", "os/build/heqk-dev-key-fingerprints.txt",
         "os/kernel/kernel/src/trustkeys.rs", "os/kernel/kernel/src/sitepages.rs", BR.POLICY)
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

    def list_as_production(self, keys):
        with open(self.tree / BR.ALLOW, "a") as f:
            f.write("".join(hashlib.sha256(k).hexdigest() + "  # synthetic\n" for k in keys))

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
        rc, out = self.gate(HOOKPROBE_DEBUG_ACCESS="1")
        self.assertEqual(rc, 0)
        self.assertIn("DEV-KEY MATCH: TRUSTED_ED25519_PUBKEY", out, "the keys of the tree itself are found")
        self.assertIn("DEV-KEY MATCH: TRUSTED_SLHDSA_PUBKEY", out)
        self.assertNotIn("not found", out)
        rc, _ = self.gate(HEQK_BOOT_ROOT="dev")
        self.assertEqual(rc, 1)

    def test_the_gate_with_a_pair(self):
        put_in(self.tree, PAIR)
        self.assertEqual(BR.keys("release", self.tree), list(PAIR))
        rc, out = self.gate()
        self.assertEqual(rc, 1, "a pair that is not on the list of production keys is refused")
        self.assertIn("NOT a production key: RELEASE_ED25519_PUBKEY", out)
        self.list_as_production(PAIR)
        # the keys of signed packages, as they are in the source: read, and refused until they are on the list as well
        rc, out = self.gate()
        self.assertEqual(rc, 1)
        slots = re.findall(r"Option<Pair> = Some\(Pair \{ ed: \[(.*?)\], slh: \[(.*?)\]", (self.tree / "os/kernel/kernel/src/trustkeys.rs").read_text(), re.S)
        self.assertEqual(len(slots), 2)
        slots += re.findall(r"KEY: Option<Pair> = Some\(Pair \{\s*ed: \[(.*?)\],\s*slh: \[(.*?)\]", (self.tree / "os/kernel/kernel/src/sitepages.rs").read_text(), re.S)
        for name in ("WORKLOAD.ed", "WORKLOAD.slh", "MODEL.ed", "MODEL.slh", *("PAGES.ed", "PAGES.slh")[:2 * len(slots) - 4]):
            self.assertIn("NOT a production key: " + name, out)
        self.list_as_production(bytes(int(x, 16) for x in re.findall(r"0x\w+", half)) for pair in slots for half in pair)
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
        self.list_as_production(PAIR)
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

    def test_a_release_image_holds_listed_keys_only(self):
        put_in(self.tree, PAIR)  # as if the pair had reached the source after the boot-key gate ran
        img = self.image(PAIR)
        with self.assertRaisesRegex(BR.Refused, "ED25519 and SLHDSA key is not on the list of production keys"):
            BR.check_image("release", img, tree=self.tree)
        BR.check_image("release", img, tree=self.tree, debug=True)  # a unit may be tried under the pair before it is listed
        self.list_as_production(PAIR[:1])
        with self.assertRaisesRegex(BR.Refused, "image's SLHDSA key is not on the list"):
            BR.check_image("release", img, tree=self.tree)
        self.list_as_production(PAIR[1:])
        BR.check_image("release", img, tree=self.tree)

    def test_a_key_under_another_name_or_from_a_file_is_refused(self):
        p = self.tree / "os/kernel/hboot/src/attest_keys.rs"
        kept = p.read_text()
        for line in ('pub const SPARE: [u8; 32] = *include_bytes!("spare.bin");', 'static SEED_BYTES: &[u8] = b"0123";',
                     'const AK_EXTRA: &[u8; 64] = include_bytes!("extra.bin");'):
            p.write_text(kept + line + "\n")
            rc, out = self.gate(HOOKPROBE_DEBUG_ACCESS="1")
            self.assertEqual(rc, 1, line)
            self.assertRegex(out, "cannot read.*" + re.search(r"(\w+)\s*:", line)[1])
        p.write_text(kept)
        self.assertEqual(self.gate(HOOKPROBE_DEBUG_ACCESS="1")[0], 0)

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

    def test_the_settings_key_of_a_release(self):
        p, mine = self.tree / BR.POLICY, "ab" * 32
        put_in(self.tree, PAIR)
        p.write_text("# a comment with " + "cd" * 32 + "\n\n" + mine + "\n")
        self.assertEqual(BR.policy_pubkey(self.tree), mine)
        for bad in ("", "# only a comment\n", mine[:-2], mine.upper(), "00" * 32, mine + "\n" + "cd" * 32, "x" * 64):
            p.write_text(bad)
            with self.assertRaisesRegex(BR.Refused, "one public key of 64 hex digits", msg=bad):
                BR.policy_pubkey(self.tree)
        for k in (*PAIR, *self.dev):
            p.write_text(k.hex() + "\n")
            with self.assertRaisesRegex(BR.Refused, "a boot key as well"):
                BR.policy_pubkey(self.tree)

    def test_the_keys_in_the_source(self):
        pair = BR.keys("release")
        self.assertNotIn(None, pair)
        self.assertEqual(len({*pair, *BR.keys("dev"), bytes.fromhex(BR.policy_pubkey())}), 5, "five keys, each with one use")

    def test_a_release_takes_the_settings_key_from_the_source_and_a_bench_image_does_not(self):
        text = (ROOT / "os/build/make-cm5-heqk-image.sh").read_text()
        block = re.search(r"^# A release carries HookProbe's own.*?^fi$", text, re.S | re.M)[0]
        self.assertLess(text.index(block), text.index("$(info policy_pubkey)"), "before the attested kernel is compared with it")
        for env, want in (({}, BR.policy_pubkey()), ({"HEQK_POLICY_PUBKEY": "ab" * 32}, "ab" * 32), ({"HOOKPROBE_DEBUG_ACCESS": "1"}, "")):
            e = {k: v for k, v in os.environ.items() if k not in ("HEQK_POLICY_PUBKEY", "HOOKPROBE_DEBUG_ACCESS")}
            r = subprocess.run(["bash", "-euc", block + '\nprintf %s "${HEQK_POLICY_PUBKEY:-}"'], env={**e, "ROOT": str(ROOT), **env}, capture_output=True, text=True)
            self.assertEqual((r.returncode, r.stdout), (0, want), r.stderr)


if __name__ == "__main__":
    unittest.main()
