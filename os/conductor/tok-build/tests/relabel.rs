// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! `tok_build::relabel`: a bench file gets another licence label, a new signature and a new name, and keeps
//! its payload; nothing is signed for a file that is not this key's or not whole.
use neuro_hnx::policy::{Channel, ModelPolicy, Signed, HRL, TEST_TAG};
use neuro_hnx::{build_prefix, kind, scheme, target, Header, Loader, Manifest, Refusal, HEADER_LEN, LEAF_LEN, MAX_SIG};
use tok_build::relabel::relabel;

const SEED: [u8; 32] = [0x21; 32];
const OLD: &str = "Earlier-Label-1.0";

fn pk(seed: &[u8; 32]) -> [u8; 32] {
    *ed25519_compact::KeyPair::from_seed(ed25519_compact::Seed::new(*seed)).pk
}

fn file(label: &str, sig_scheme: u8, seed: &[u8; 32]) -> Vec<u8> {
    let payload: Vec<u8> = (0..10_000u32).map(|i| (i * 7 + 3) as u8).collect();
    let mut licence = [0u8; 32];
    licence[..label.len()].copy_from_slice(label.as_bytes());
    let mut h = Header {
        target: target::CM5_A76,
        scheme: sig_scheme,
        engine_abi: 1,
        segment_log2: 12,
        n_segments: 0,
        model_id: [7; 16],
        model_svn: 3,
        manifest: Manifest { max_sessions: 1, max_context: 4096, ..Default::default() },
        licence,
        source_sha256: [1; 32],
        eval_sha256: [2; 32],
        merkle_root: [0; 32],
        payload_kind: kind::LM_BUNDLE,
    };
    let mut out = vec![0u8; HEADER_LEN + payload.len().div_ceil(1 << 12) * LEAF_LEN + 2 + MAX_SIG];
    let n = build_prefix(&mut h, &payload, &mut out, |d| {
        let mut s = [0u8; MAX_SIG];
        s[..64].copy_from_slice(&conductor_core::crypto::sign(seed, TEST_TAG, d)?);
        Some((s, 64))
    })
    .unwrap();
    out.truncate(n);
    out.extend(payload);
    out
}

/// Open as a bench device does: the test channel, this key, and only `licences`.
fn open(prefix: &[u8], licences: &[&[u8]]) -> Result<[u8; 32], Refusal> {
    let key = pk(&SEED);
    let verify = |s: &Signed<'_>| s.slhdsa.is_none() && s.ed25519.try_into().is_ok_and(|sig: &[u8; 64]| ed25519_compact::PublicKey::new(key).verify(s.message, &ed25519_compact::Signature::new(*sig)).is_ok());
    let policy = ModelPolicy { channel: Channel::Test, target: target::CM5_A76, features: 0, engine_abi: 1, licences, floors: &[], verify };
    Loader::open(prefix, &policy).map(|l| l.model_digest())
}

#[test]
fn a_bench_file_is_relabelled_with_its_payload_untouched() {
    let old = file(OLD, scheme::ED25519, &SEED);
    let hrl = std::str::from_utf8(HRL).unwrap();
    // As it is, a device that takes only the HRL refuses it.
    let r = relabel(&old, &SEED, hrl).unwrap();
    let old_prefix = &old[..r.payload_at];
    assert_eq!(open(old_prefix, &[HRL]), Err(Refusal::Licence));
    assert_eq!((r.licence_was.as_str(), r.prefix.len(), r.payload_at), (OLD, r.payload_at, old.len() - 10_000));
    // The new prefix opens under the HRL alone, with a new name; the old label no longer opens it.
    assert_eq!(open(&r.prefix, &[HRL]), Ok(r.is));
    assert_eq!(open(&r.prefix, &[OLD.as_bytes()]), Err(Refusal::Licence));
    assert_ne!(r.was, r.is);
    assert_eq!(open(old_prefix, &[OLD.as_bytes()]), Ok(r.was));
    // Only the label, the digest's consequences and the signature differ: the header's other fields and the
    // segment table are the same bytes.
    let (a, b) = (Header::decode(&old[..HEADER_LEN]).unwrap(), Header::decode(&r.prefix[..HEADER_LEN]).unwrap());
    assert_eq!((a.merkle_root, a.n_segments, a.model_id, a.model_svn, a.source_sha256, a.eval_sha256, a.manifest.payload_bytes), (b.merkle_root, b.n_segments, b.model_id, b.model_svn, b.source_sha256, b.eval_sha256, b.manifest.payload_bytes));
    let table = HEADER_LEN..HEADER_LEN + 3 * LEAF_LEN;
    assert_eq!(old[table.clone()], r.prefix[table]);
    // Relabelling again to the same label gives the same bytes (Ed25519 is deterministic).
    let mut again = r.prefix.clone();
    again.extend(&old[r.payload_at..]);
    assert_eq!(relabel(&again, &SEED, hrl).unwrap().prefix, r.prefix);
}

#[test]
fn nothing_is_signed_for_a_file_that_is_not_this_keys_or_not_whole() {
    let hrl = std::str::from_utf8(HRL).unwrap();
    let old = file(OLD, scheme::ED25519, &SEED);
    // Another key's file.
    assert!(relabel(&file(OLD, scheme::ED25519, &[9; 32]), &SEED, hrl).is_err());
    // One payload byte changed, or the payload cut short.
    let mut bad = old.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert!(relabel(&bad, &SEED, hrl).is_err());
    assert!(relabel(&old[..old.len() - 1], &SEED, hrl).is_err());
    // One header byte changed: the signature no longer verifies.
    let mut bad = old.clone();
    bad[40] ^= 1;
    assert!(relabel(&bad, &SEED, hrl).is_err());
    // A release-scheme file, a label that does not fit, and less than a header.
    assert!(relabel(&file(OLD, scheme::HYBRID_ED25519_SLHDSA128S, &SEED), &SEED, hrl).is_err());
    assert!(relabel(&old, &SEED, &"x".repeat(33)).is_err() && relabel(&old, &SEED, "").is_err() && relabel(&old, &SEED, "two words").is_err());
    assert!(relabel(&old[..100], &SEED, hrl).is_err());
}
