// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Small-order Ed25519 public keys (G46 review 2026-12-16, finding F1). In `hal`, not `boot-abi`: HBoot links
//! boot-abi and its bytes are pinned (tools/ci/hboot_pin.txt); only the kernel needs this check.
//!
//! A public key of small order (its point times 8 is the identity) is not a key: with the pinned
//! `ed25519-compact` 2.3.1, the signature R = identity, S = 0 verifies under it, so ANYONE can sign for it. Such a
//! key must never be pinned as an owner key (`anchor::check_enroll` / `check_rotate`). The 8 small-order points
//! have 5 encodings once the sign bit (bit 255) is ignored, plus 2 non-canonical ones (y = p and y = p + 1, i.e. 0
//! and 1). Comparison ignores the sign bit, so "negative zero" encodings are caught too. No dependency, no alloc.

const BAD: [[u8; 32]; 7] = [
    // y = 0 (order 4)
    [0; 32],
    // y = 1, the identity (order 1)
    [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    // order 8
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0, 0xd5, 0xdf,
        0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05,
    ],
    // order 8
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f, 0x2a, 0x20,
        0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a,
    ],
    // y = p - 1 (order 2)
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
    ],
    // y = p (non-canonical 0)
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
    ],
    // y = p + 1 (non-canonical 1)
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
    ],
];

/// True when `pk` encodes a point of small order (with either sign bit): never accept it as a signing key.
pub fn is_small_order(pk: &[u8; 32]) -> bool {
    BAD.iter().any(|b| b[..31] == pk[..31] && b[31] == pk[31] & 0x7f)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use ed25519_compact::{KeyPair, PublicKey, Seed, Signature};

    /// Every listed key the crate accepts is forgeable: R = identity, S = 0 verifies for some message. This is the
    /// proof that the list is right (and that the check is needed with the pinned crate).
    #[test]
    fn the_listed_keys_are_forgeable() {
        let mut forged = [0u8; 64];
        forged[0] = 1;
        let sig = Signature::from_slice(&forged).unwrap();
        let mut accepted = 0;
        for b in BAD.iter() {
            for sign in [0u8, 0x80] {
                let mut k = *b;
                k[31] |= sign;
                assert!(is_small_order(&k));
                let Ok(p) = PublicKey::from_slice(&k) else { continue };
                let n = (0u8..32).filter(|i| p.verify([b'm', *i], &sig).is_ok()).count();
                std::println!("{:02x}..{:02x}: accepted as a key, forged signature verifies for {}/32 messages", k[0], k[31], n);
                if n > 0 {
                    accepted += 1;
                }
            }
        }
        assert!(accepted > 0, "no listed key was forgeable: the list or the test is wrong");
        std::println!("forgeable listed encodings: {}", accepted);
    }

    #[test]
    fn real_keys_pass() {
        for s in 1u8..64 {
            let kp = KeyPair::from_seed(Seed::new([s; 32]));
            assert!(!is_small_order(&kp.pk));
        }
    }
}
