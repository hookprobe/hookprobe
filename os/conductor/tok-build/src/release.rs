// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Release signing of a model, on the build host.
//!
//! A device in the field opens a model under `neuro_hnx::policy::ModelPolicy` with `Channel::Release`: the
//! signature must be the hybrid one (Ed25519 and SLH-DSA-SHA2-128s, both), over `RELEASE_TAG ‖ header digest`,
//! and the model's id must be one the device holds a rollback floor for. This module makes such signatures
//! and checks them, and names the model lines.
//!
//! **A model line** is what a rollback floor is kept for: "the explainer", "the investigation model". Its id is
//! fixed; a new fine-tune of the line is the same id at a higher version (`model_svn`). (`hnx-lm pack` without
//! `--line` takes the id from the source file's hash, which changes with every fine-tune: fine for a bench,
//! useless for a floor.)
//!
//! The key directory has the file names `heqk-sign keygen` writes (`ed25519.sk`, `ed25519.pk`, `slhdsa.sk`,
//! `slhdsa.pk`), so one ceremony tool can make both kinds of key. They must not be the same keys: a model
//! signer cannot sign an image, and an image signer cannot sign a model.
use fips205::slh_dsa_sha2_128s;
use fips205::traits::{SerDes, Signer, Verifier};
use neuro_hnx::policy::{Signed, ED25519_SIG, RELEASE_SLHDSA_CTX, RELEASE_TAG, SLHDSA128S_SIG};
use neuro_hnx::MAX_SIG;
use sha2::{Digest, Sha256};
use std::path::Path;

/// Domain separation of a line's id.
pub const LINE_TAG: &[u8] = b"hookprobe/model-line/v1\0";
/// The lines a HookProbe device runs.
pub const LINES: [&str; 2] = ["explainer", "investigation"];

/// The id of the model line `name`: the first 16 bytes of SHA-256([`LINE_TAG`] ‖ name).
pub fn line_id(name: &str) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(LINE_TAG);
    h.update(name.as_bytes());
    let d: [u8; 32] = h.finalize().into();
    let mut id = [0u8; 16];
    id.copy_from_slice(&d[..16]);
    id
}

/// What a release signature covers: [`RELEASE_TAG`] ‖ the header's signed digest.
pub fn message(digest: &[u8; 32]) -> Vec<u8> {
    [RELEASE_TAG, digest.as_slice()].concat()
}

fn read<const N: usize>(dir: &Path, name: &str) -> Result<[u8; N], String> {
    let b = std::fs::read(dir.join(name)).map_err(|e| format!("{}: {e}", dir.join(name).display()))?;
    b.try_into().map_err(|b: Vec<u8>| format!("{name}: {} bytes, {N} expected", b.len()))
}

/// A new hybrid key pair in `dir` (created if missing): a model-signing key, not a boot key.
pub fn keygen(dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    if dir.join("ed25519.sk").exists() || dir.join("slhdsa.sk").exists() {
        return Err(format!("{} already holds a key: not overwritten", dir.display()));
    }
    let ed = ed25519_compact::KeyPair::generate();
    let (pq_pk, pq_sk) = slh_dsa_sha2_128s::try_keygen().map_err(|e| e.to_string())?;
    for (name, bytes) in [("ed25519.sk", ed.sk.as_ref().to_vec()), ("ed25519.pk", ed.pk.as_ref().to_vec()), ("slhdsa.sk", pq_sk.into_bytes().to_vec()), ("slhdsa.pk", pq_pk.into_bytes().to_vec())] {
        std::fs::write(dir.join(name), bytes).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// The two legs over [`message`]`(digest)` with the secret keys in `dir`, as `build_prefix` wants them:
/// 64 bytes of Ed25519, then 7,856 of SLH-DSA.
pub fn sign(dir: &Path, digest: &[u8; 32]) -> Result<([u8; MAX_SIG], usize), String> {
    let msg = message(digest);
    let ed_sk = ed25519_compact::SecretKey::from_slice(&read::<64>(dir, "ed25519.sk")?).map_err(|e| e.to_string())?;
    let ed = ed_sk.sign(&msg, None);
    let pq_sk = slh_dsa_sha2_128s::PrivateKey::try_from_bytes(&read::<{ slh_dsa_sha2_128s::SK_LEN }>(dir, "slhdsa.sk")?).map_err(|e| e.to_string())?;
    let pq = pq_sk.try_sign(&msg, RELEASE_SLHDSA_CTX, true).map_err(|e| e.to_string())?;
    join(ed.as_ref(), &pq)
}

/// Two detached legs as one signature field.
pub fn join(ed25519: &[u8], slhdsa: &[u8]) -> Result<([u8; MAX_SIG], usize), String> {
    if ed25519.len() != ED25519_SIG || slhdsa.len() != SLHDSA128S_SIG {
        return Err(format!("signature legs of {} and {} bytes; {ED25519_SIG} and {SLHDSA128S_SIG} expected", ed25519.len(), slhdsa.len()));
    }
    let mut out = [0u8; MAX_SIG];
    out[..ED25519_SIG].copy_from_slice(ed25519);
    out[ED25519_SIG..ED25519_SIG + SLHDSA128S_SIG].copy_from_slice(slhdsa);
    Ok((out, ED25519_SIG + SLHDSA128S_SIG))
}

/// The public keys of `dir`, as the verifier a `ModelPolicy` is given: true only if **both** legs verify.
/// A signature without the SLH-DSA leg is not a release signature.
pub fn verifier(dir: &Path) -> Result<impl Fn(&Signed<'_>) -> bool, String> {
    let ed_pk = ed25519_compact::PublicKey::new(read::<32>(dir, "ed25519.pk")?);
    let pq_pk = slh_dsa_sha2_128s::PublicKey::try_from_bytes(&read::<{ slh_dsa_sha2_128s::PK_LEN }>(dir, "slhdsa.pk")?).map_err(|e| e.to_string())?;
    Ok(move |s: &Signed<'_>| {
        let Ok(ed) = ed25519_compact::Signature::from_slice(s.ed25519) else { return false };
        let Some(Ok(pq)) = s.slhdsa.map(<[u8; slh_dsa_sha2_128s::SIG_LEN]>::try_from) else { return false };
        ed_pk.verify(s.message, &ed).is_ok() && pq_pk.verify(s.message, &pq, RELEASE_SLHDSA_CTX)
    })
}
