// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Made-up images signed with TEST keys, and heqk's hybrid signature check on them: the libraries, the message and the
//! context are those of `boot_abi::verify`, which cannot be called here because it knows heqk's own keys only. This settles
//! nothing about the key a unit's firmware is signed with.
//!
//! `bench-signed.bin` is written by `unit-node sign`, which draws the keys and forgets their private halves. It holds the
//! Ed25519 and the SLH-DSA-SHA2-128s public key, then for each image both signatures.
use boot_abi::{sha256, signed_message_input, ED25519_SIG_LEN, SIG_CTX, SLHDSA_SIG_LEN};
use ed25519_compact::{PublicKey, Signature};
use fips205::slh_dsa_sha2_128s;
use fips205::traits::{SerDes, Verifier};

pub const IMAGES: usize = 4;
pub const EACH: usize = ED25519_SIG_LEN + SLHDSA_SIG_LEN;
pub const LEN: usize = 64 + IMAGES * EACH;
pub static SIGNED: &[u8; LEN] = include_bytes!("../../bench-signed.bin");

/// What both signatures of image `i` cover: its version counter and its hash. The image is a few made-up bytes.
pub fn message(i: usize) -> [u8; 32] {
    sha256::digest(&signed_message_input(i as u64, &sha256::digest(&[i as u8; 100])))
}

pub fn ed25519(signed: &[u8; LEN], i: usize, message: &[u8; 32]) -> bool {
    let sig = &signed[64 + i * EACH..][..ED25519_SIG_LEN];
    let (Ok(key), Ok(sig)) = (PublicKey::from_slice(&signed[..32]), Signature::from_slice(sig)) else { return false };
    key.verify(message, &sig).is_ok()
}

pub fn slhdsa(signed: &[u8; LEN], i: usize, message: &[u8; 32]) -> bool {
    let Some(key) = signed[32..].first_chunk().and_then(|k| slh_dsa_sha2_128s::PublicKey::try_from_bytes(k).ok()) else { return false };
    signed[64 + i * EACH + ED25519_SIG_LEN..].first_chunk().is_some_and(|sig| key.verify(message, sig, SIG_CTX))
}
