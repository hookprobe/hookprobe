// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Release signing of a model with real keys (`tok_build::release`): a file signed with both legs opens under
//! the device's release policy for the line and the turn it states, and under nothing else.
use neuro_hnx::policy::{Channel, Floor, ModelPolicy, Signed, ED25519_SIG, OPEN_WEIGHT_LICENCES, RELEASE_TAG, SLHDSA128S_SIG};
use neuro_hnx::{build_prefix, feature, kind, scheme, target, Header, Loader, Manifest, Refusal, HEADER_LEN, LEAF_LEN, MAX_SIG};
use std::path::{Path, PathBuf};
use tok_build::release;

fn keydir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hnx-release-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    release::keygen(&dir).unwrap();
    dir
}

fn header(line: &str, turn: u32, svn: u32) -> Header {
    let mut licence = [0u8; 32];
    licence[..13].copy_from_slice(b"LicenseRef-HookProbe-HRL-1.0");
    Header {
        target: target::CM5_A76,
        scheme: scheme::HYBRID_ED25519_SLHDSA128S,
        engine_abi: 1,
        segment_log2: 12,
        n_segments: 0,
        model_id: release::line_id(line),
        model_svn: svn,
        manifest: Manifest { max_sessions: 1, max_context: 4096, required_features: turn, ..Default::default() },
        licence,
        source_sha256: [1; 32],
        eval_sha256: [2; 32],
        merkle_root: [0; 32],
        payload_kind: kind::LM_BUNDLE,
    }
}

const PAYLOAD: [u8; 10_000] = [0x5a; 10_000];

/// A prefix for `h`, signed by `sign`.
fn prefix(mut h: Header, sign: impl FnOnce(&[u8; 32]) -> Option<([u8; MAX_SIG], usize)>) -> Vec<u8> {
    let mut out = vec![0u8; HEADER_LEN + PAYLOAD.len().div_ceil(1 << 12) * LEAF_LEN + 2 + MAX_SIG];
    let n = build_prefix(&mut h, &PAYLOAD, &mut out, sign).unwrap();
    out.truncate(n);
    out
}

/// Open as a device in the field does: the release channel, the model-signing public keys in `keys`, the
/// turn this window runs, and a floor for each of the two lines.
fn open(prefix: &[u8], keys: &Path, turn: u32, min_svn: u32) -> Result<[u8; 32], Refusal> {
    let floors = release::LINES.map(|l| Floor { model_id: release::line_id(l), min_svn });
    let policy = ModelPolicy { channel: Channel::Release, target: target::CM5_A76, features: feature::FPSIMD | feature::DOTPROD | turn, engine_abi: 1, licences: OPEN_WEIGHT_LICENCES, floors: &floors, verify: release::verifier(keys).unwrap() };
    Loader::open(prefix, &policy).map(|l| l.model_digest())
}

#[test]
fn the_line_ids_are_fixed() {
    // A device's rollback floors are kept under these ids: they must never change.
    let hex = |b: [u8; 16]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    assert_eq!(hex(release::line_id("explainer")), "08c0c54a4bdadb56f70c456c3cf676f0");
    assert_eq!(hex(release::line_id("investigation")), "873574a76aef6fc205568986076132e2");
    assert_eq!(release::LINES, ["explainer", "investigation"]);
}

#[test]
fn a_release_signed_model_opens_for_its_line_and_turn_and_nothing_else() {
    let (keys, other) = (keydir("a"), keydir("b"));
    let sign = |dir: &Path| {
        let dir = dir.to_path_buf();
        move |d: &[u8; 32]| release::sign(&dir, d).ok()
    };
    let explainer = prefix(header("explainer", feature::TURN_EXPLAIN, 2), sign(&keys));
    let investigator = prefix(header("investigation", feature::TURN_INVESTIGATE, 2), sign(&keys));

    // Each opens in its own window, and they have different names.
    let a = open(&explainer, &keys, feature::TURN_EXPLAIN, 1).unwrap();
    let b = open(&investigator, &keys, feature::TURN_INVESTIGATE, 1).unwrap();
    assert_ne!(a, b);
    // The other turn's window, a floor above the version, another signer's keys.
    assert_eq!(open(&explainer, &keys, feature::TURN_INVESTIGATE, 1), Err(Refusal::Features));
    assert_eq!(open(&investigator, &keys, feature::TURN_EXPLAIN, 1), Err(Refusal::Features));
    assert_eq!(open(&explainer, &keys, feature::TURN_EXPLAIN, 3), Err(Refusal::Rollback));
    assert_eq!(open(&explainer, &other, feature::TURN_EXPLAIN, 1), Err(Refusal::Signature));
    // A model that is not a version of a line this device runs (an id from a file's hash, as a bench file has).
    let stray = prefix(Header { model_id: [9; 16], ..header("explainer", feature::TURN_EXPLAIN, 2) }, sign(&keys));
    assert_eq!(open(&stray, &keys, feature::TURN_EXPLAIN, 1), Err(Refusal::Rollback));
    // The next version of the line opens and has another name; the floor then moves only after it has answered.
    let v3 = prefix(header("explainer", feature::TURN_EXPLAIN, 3), sign(&keys));
    assert_ne!(open(&v3, &keys, feature::TURN_EXPLAIN, 2).unwrap(), a);

    for d in [keys, other] {
        let _ = std::fs::remove_dir_all(d);
    }
}

#[test]
fn both_legs_must_be_this_models_under_the_model_keys_and_the_model_context() {
    use fips205::slh_dsa_sha2_128s;
    use fips205::traits::{SerDes, Signer};
    let keys = keydir("c");
    let h = header("explainer", feature::TURN_EXPLAIN, 2);
    let good = prefix(h, |d| release::sign(&keys, d).ok());
    assert!(open(&good, &keys, feature::TURN_EXPLAIN, 1).is_ok());
    let read = |name: &str| std::fs::read(keys.join(name)).unwrap();
    let ed_sk = ed25519_compact::SecretKey::from_slice(&read("ed25519.sk")).unwrap();
    let pq_sk = slh_dsa_sha2_128s::PrivateKey::try_from_bytes(&<[u8; slh_dsa_sha2_128s::SK_LEN]>::try_from(read("slhdsa.sk")).unwrap()).unwrap();
    // A signature made by the same keys but as something else: the test tag, the boot chain's SLH-DSA context,
    // the bare digest. And the two legs of the detached form put together again, which is good.
    let legs = |msg: &[u8], ctx: &[u8]| release::join(ed_sk.sign(msg, None).as_ref(), &pq_sk.try_sign(msg, ctx, true).unwrap()).ok();
    let release_msg = |d: &[u8; 32]| release::message(d);
    assert_eq!(&release_msg(&[3; 32])[..RELEASE_TAG.len()], RELEASE_TAG);
    // What was signed, how, and whether a release device may open it.
    type Case<'c> = (&'c str, Box<dyn Fn(&[u8; 32]) -> Option<([u8; MAX_SIG], usize)> + 'c>, bool);
    let cases: [Case; 5] = [
        ("the detached legs joined", Box::new(|d| legs(&release_msg(d), neuro_hnx::policy::RELEASE_SLHDSA_CTX)), true),
        ("the test tag", Box::new(|d| legs(&[neuro_hnx::policy::TEST_TAG, d.as_slice()].concat(), neuro_hnx::policy::RELEASE_SLHDSA_CTX)), false),
        ("the boot chain's SLH-DSA context", Box::new(|d| legs(&release_msg(d), b"HEQK-BOOT-v1")), false),
        ("the bare digest", Box::new(|d| legs(d, neuro_hnx::policy::RELEASE_SLHDSA_CTX)), false),
        ("an empty signature (a detached file before the ceremony)", Box::new(|_| Some(([0u8; MAX_SIG], ED25519_SIG + SLHDSA128S_SIG))), false),
    ];
    for (what, sign, ok) in cases {
        let p = prefix(h, |d| sign(d));
        assert_eq!(open(&p, &keys, feature::TURN_EXPLAIN, 1).is_ok(), ok, "{what}");
        if !ok {
            assert_eq!(open(&p, &keys, feature::TURN_EXPLAIN, 1), Err(Refusal::Signature), "{what}");
        }
    }
    // One good leg is not enough: each leg of another signer's signature in turn.
    let other = keydir("d");
    let verify = release::verifier(&keys).unwrap();
    let d = [7u8; 32];
    let (mine, n) = release::sign(&keys, &d).unwrap();
    let (theirs, _) = release::sign(&other, &d).unwrap();
    let msg = release::message(&d);
    let check = |ed: &[u8], pq: Option<&[u8]>| verify(&Signed { message: &msg, ed25519: ed, slhdsa: pq });
    let (m_ed, m_pq) = mine[..n].split_at(ED25519_SIG);
    let (t_ed, t_pq) = theirs[..n].split_at(ED25519_SIG);
    assert!(check(m_ed, Some(m_pq)));
    assert!(!check(t_ed, Some(m_pq)) && !check(m_ed, Some(t_pq)) && !check(m_ed, None), "one leg, or the other signer's leg");
    for d in [keys, other] {
        let _ = std::fs::remove_dir_all(d);
    }
}
