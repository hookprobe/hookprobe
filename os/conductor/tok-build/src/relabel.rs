// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Give a bench model file another licence label without packing it again.
//!
//! The licence is in the signed header, so the label cannot be edited in place: the header's digest changes,
//! and with it the signature and the model's name in a job. The payload does not change. [`relabel`] writes a
//! new prefix (header, segment table, signature) for the same payload, signed with the same test key.
//!
//! Only files of the test channel (Ed25519 over `test/hnx` ‖ digest). A release file is signed at a ceremony
//! and is packed again for it.

use neuro_hnx::policy::TEST_TAG;
use neuro_hnx::{build_prefix, scheme, Header, HEADER_LEN, LEAF_LEN, MAX_SIG};

pub struct Relabelled {
    /// The new prefix. The payload follows it unchanged.
    pub prefix: Vec<u8>,
    /// Where the payload starts in the file that was given.
    pub payload_at: usize,
    /// The header digest (the model's name in a job) before and after.
    pub was: [u8; 32],
    pub is: [u8; 32],
    /// The label the file carried.
    pub licence_was: String,
}

/// A new prefix for `file` with `licence` in its header, signed with `seed`.
///
/// Refused unless the file is whole and this key's: its signature must verify under `seed`'s public key, and
/// its segment table must be the one its payload gives. So nothing is signed here that was not signed before
/// by the same key, apart from the label.
pub fn relabel(file: &[u8], seed: &[u8; 32], licence: &str) -> Result<Relabelled, String> {
    if licence.is_empty() || licence.len() > 32 || !licence.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("the licence: 1 to 32 printable ASCII bytes".into());
    }
    let head = file.get(..HEADER_LEN).ok_or("the file is shorter than a header")?;
    let mut h = Header::decode(head).map_err(|e| format!("header refused: {e:?}"))?;
    if h.scheme != scheme::ED25519 {
        return Err("not a test-channel file: a release file is packed again for its ceremony".into());
    }
    let table = usize::try_from(h.n_segments).ok().and_then(|n| n.checked_mul(LEAF_LEN)).ok_or("the segment count")?;
    let sig_at = HEADER_LEN.checked_add(table).ok_or("the segment table")?;
    let len = file.get(sig_at..sig_at + 2).map(|l| usize::from(u16::from_le_bytes([l[0], l[1]]))).ok_or("no signature field")?;
    let sig: &[u8; 64] = file.get(sig_at + 2..sig_at + 2 + len).and_then(|s| s.try_into().ok()).ok_or("the signature is not Ed25519's size")?;
    let payload_at = sig_at + 2 + len;
    let payload = file.get(payload_at..).ok_or("no payload")?;
    let was = h.signed_digest();
    let pk = *ed25519_compact::KeyPair::from_seed(ed25519_compact::Seed::new(*seed)).pk;
    if !conductor_core::crypto::verify(&pk, TEST_TAG, &was, sig) {
        return Err("the file's signature does not verify under this key: nothing is signed".into());
    }
    let old_table = file.get(HEADER_LEN..sig_at).ok_or("the segment table")?.to_vec();
    let (root, segments, bytes) = (h.merkle_root, h.n_segments, h.manifest.payload_bytes);
    let licence_was = String::from_utf8_lossy(h.licence.split(|b| *b == 0).next().unwrap_or(&[])).into_owned();
    h.licence = [0; 32];
    h.licence.get_mut(..licence.len()).ok_or("the licence")?.copy_from_slice(licence.as_bytes());
    let mut prefix = vec![0u8; payload_at];
    let mut is = [0u8; 32];
    let n = build_prefix(&mut h, payload, &mut prefix, |d| {
        is = *d;
        let mut out = [0u8; MAX_SIG];
        out.get_mut(..64)?.copy_from_slice(&conductor_core::crypto::sign(seed, TEST_TAG, d)?);
        Some((out, 64))
    })
    .ok_or("could not build the prefix")?;
    // The payload is what the old header signed: the same table, root, count and length.
    if n != payload_at || prefix.get(HEADER_LEN..sig_at) != Some(&old_table[..]) || (h.merkle_root, h.n_segments, h.manifest.payload_bytes) != (root, segments, bytes) {
        return Err("the payload is not the one the file's header signed (damaged or cut short): nothing written".into());
    }
    Ok(Relabelled { prefix, payload_at, was, is, licence_was })
}
