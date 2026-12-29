# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Gate-heal and the kernel (ADR 0084 D5, operator decision 2026-12-13): kernel source may be patched as a draft PR;
the trust root, signing, keys and release identity may not."""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(HERE, "..", "heal"))
import autofix_guard  # noqa: E402

PROTECTED = autofix_guard.load_protected()

NEVER = (
    "os/kernel/boot-abi/src/verify.rs",        # TRUSTED_ED25519_PUBKEY / TRUSTED_SLHDSA_PUBKEY
    "os/kernel/boot-abi/src/release_root.rs",  # the production boot root
    "os/build/heqk_boot_root.py",               # picks the root and checks the image for it
    "os/kernel/hboot/src/attest_keys.rs",
    "os/kernel/flashstub/src/release.rs",       # release/debug flag derived from the trust root
    "os/kernel/hal/src/release.rs",             # release identity
    "os/build/heqk-sign/src/main.rs",
    "os/build/heqk-dev-key-fingerprints.txt",
    "os/build/heqk-boot-key-check.sh",
    "os/build/gen-heqk-dev-keys.sh",
    "os/kernel/kernel/build.rs",                # build-time code that embeds keys
    "os/kernel/validate.sh",
)
PATCHABLE = (
    "os/kernel/tlsprov/src/lib.rs",             # the heal drill's seeded defect
    "os/kernel/kernel/src/net.rs",
    "os/kernel/boot-abi/src/sha256.rs",
)


class KernelScope(unittest.TestCase):
    def test_trust_root_signing_keys_and_release_identity_are_protected(self):
        for p in NEVER:
            self.assertTrue(autofix_guard.is_protected(p, PROTECTED), p)

    def test_ordinary_kernel_source_stays_patchable(self):
        for p in PATCHABLE:
            self.assertFalse(autofix_guard.is_protected(p, PROTECTED), p)

    def test_the_protected_files_exist(self):
        # A rename would silently drop the protection: the listed exact paths must be real files.
        for p in NEVER:
            if p.startswith("os/build/heqk-sign/"):
                continue
            self.assertTrue(os.path.exists(os.path.join(ROOT, p)), p)


if __name__ == "__main__":
    unittest.main()
