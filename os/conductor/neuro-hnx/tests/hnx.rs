// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Step 3 gate: build a signed HNX1 container, stream it in, admit it, run it; and refuse everything doc 06
//! says must be refused, at the step it names.
use neuro_engine::{kernel, pack, Model};
use neuro_hnx::*;

const DEV_SEED: [u8; 32] = [0x42; 32];

struct Dev {
    target: u8,
    features: u32,
    min_svn: u32,
    pk: [u8; 32],
}

impl Platform for Dev {
    fn target(&self) -> u8 {
        self.target
    }
    fn features(&self) -> u32 {
        self.features
    }
    fn engine_abi(&self) -> u16 {
        1
    }
    fn verify(&self, scheme: u8, digest: &[u8; 32], sig: &[u8]) -> bool {
        // Tests use the Ed25519 leg; heqk verifies the hybrid scheme with boot-abi.
        scheme == scheme::ED25519
            && sig.len() == 64
            && ed25519_compact::PublicKey::new(self.pk).verify(digest, &ed25519_compact::Signature::from_slice(sig).unwrap()).is_ok()
    }
    fn licence_allowed(&self, spdx: &[u8]) -> bool {
        matches!(spdx, b"Apache-2.0" | b"MIT" | b"LicenseRef-HookProbe-HRL-1.0")
    }
    fn min_svn(&self, _: &[u8; 16]) -> u32 {
        self.min_svn
    }
}

fn dev() -> Dev {
    Dev { target: target::CM5_A76, features: feature::ALL, min_svn: 3, pk: *ed25519_compact::KeyPair::from_seed(ed25519_compact::Seed::new(DEV_SEED)).pk }
}

fn sign_with(seed: [u8; 32]) -> impl FnOnce(&[u8; 32]) -> Option<([u8; MAX_SIG], usize)> {
    move |d| {
        let kp = ed25519_compact::KeyPair::from_seed(ed25519_compact::Seed::new(seed));
        let mut s = [0u8; MAX_SIG];
        s[..64].copy_from_slice(&*kp.sk.sign(d, None));
        Some((s, 64))
    }
}

/// A 4-bit layer of `rows × cols` as an engine package (the payload).
fn q4_payload(rows: usize, cols: usize, seed: u64) -> Vec<u8> {
    let mut x = seed;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let mut w: Vec<u8> = (0..rows * cols / 2).map(|_| next() as u8).collect();
    let b_off = w.len() as u32;
    for _ in 0..rows {
        w.extend_from_slice(&((next() as i32) >> 12).to_le_bytes());
    }
    for _ in 0..rows {
        w.extend_from_slice(&(1 + (next() % 2048) as i32).to_le_bytes());
    }
    let steps = [pack::StepDef { kernel: kernel::GEMV_Q4_I8, shift: 12, input: 0, output: 1, rows: rows as u16, cols: cols as u16, w_off: 0, b_off, mult: 0, zero: 0 }];
    let mut out = vec![0u8; w.len() + 4096];
    let n = pack::package(&mut out, &[(0, cols as u32), (cols as u32, rows as u32)], &steps, &w, (cols + rows) as u32, 0, 1).unwrap();
    out.truncate(n);
    out
}

fn header_for(payload: &[u8], segment_log2: u8) -> Header {
    let m = Model::admit(payload).unwrap();
    let mut licence = [0u8; 32];
    licence[..10].copy_from_slice(b"Apache-2.0");
    Header {
        target: target::CM5_A76,
        scheme: scheme::ED25519,
        engine_abi: 1,
        segment_log2,
        n_segments: 0,
        model_id: [7; 16],
        model_svn: 3,
        manifest: Manifest {
            payload_bytes: 0,
            arena_bytes: m.arena_bytes() as u32,
            state_bytes_per_session: 0,
            max_sessions: 1,
            max_context: 0,
            bytes_per_token: 0,
            macs_per_run: m.macs(),
            required_features: feature::FPSIMD | feature::DOTPROD,
        },
        licence,
        source_sha256: [1; 32],
        eval_sha256: [2; 32],
        merkle_root: [0; 32],
        payload_kind: kind::ENGINE,
    }
}

fn build(payload: &[u8], mut h: Header, seed: [u8; 32]) -> (Vec<u8>, Header) {
    let mut prefix = vec![0u8; HEADER_LEN + MAX_SEGMENTS * LEAF_LEN + 2 + MAX_SIG];
    let n = build_prefix(&mut h, payload, &mut prefix, sign_with(seed)).unwrap();
    prefix.truncate(n);
    (prefix, h)
}

/// Load the whole thing in the given segment order; return the region.
fn load(prefix: &[u8], payload: &[u8], order: &[u32]) -> Result<Vec<u8>, Refusal> {
    let d = dev();
    let mut l = Loader::open(prefix, &d)?;
    let man = *l.manifest();
    let mut region = vec![0u8; man.payload_bytes as usize];
    let size = l.header().segment_size();
    for &i in order {
        let s = i as usize * size;
        let e = (s + size).min(payload.len());
        if let Err(r) = l.feed(i, &payload[s..e], &mut region) {
            l.abort(&mut region);
            assert!(region.iter().all(|&b| b == 0), "aborted region must be wiped");
            return Err(r);
        }
    }
    l.finish(&region)?;
    Ok(region)
}

#[test]
fn rfc6962_vectors() {
    // Empty-free trees: one leaf = its leaf hash; two leaves = H(1‖l0‖l1); three = H(1‖H(1‖l0‖l1)‖l2).
    let l: Vec<[u8; 32]> = [b"a".as_slice(), b"b", b"c"].iter().map(|d| leaf_hash(d)).collect();
    use sha2::{Digest, Sha256};
    let node = |a: &[u8; 32], b: &[u8; 32]| -> [u8; 32] { Sha256::new().chain_update([1u8]).chain_update(a).chain_update(b).finalize().into() };
    assert_eq!(merkle_root(l[..1].iter().copied()), Some(l[0]));
    assert_eq!(merkle_root(l[..2].iter().copied()), Some(node(&l[0], &l[1])));
    assert_eq!(merkle_root(l.iter().copied()), Some(node(&node(&l[0], &l[1]), &l[2])));
    // Five leaves: split at 4 (largest power of two below 5).
    let l5: Vec<[u8; 32]> = (0..5u8).map(|i| leaf_hash(&[i])).collect();
    let left = node(&node(&l5[0], &l5[1]), &node(&l5[2], &l5[3]));
    assert_eq!(merkle_root(l5.iter().copied()), Some(node(&left, &l5[4])));
    assert_eq!(merkle_root(core::iter::empty()), None);
}

#[test]
fn stream_admit_and_run_a_multi_segment_model() {
    // 512 × 2048 Q4 layer ≈ 524 KiB of weights → 129 segments of 4 KiB.
    let payload = q4_payload(512, 2048, 11);
    let (prefix, h) = build(&payload, header_for(&payload, 12), DEV_SEED);
    let n = h.n_segments;
    println!("payload {} bytes, {} segments of {} bytes, prefix {} bytes", payload.len(), n, h.segment_size(), prefix.len());
    assert!(n > 100);
    // In order, and in a scrambled order (partial loading later needs any order).
    let fwd: Vec<u32> = (0..n).collect();
    let mut scr: Vec<u32> = (0..n).collect();
    scr.reverse();
    scr.swap(3, 40);
    let t = std::time::Instant::now();
    let r1 = load(&prefix, &payload, &fwd).unwrap();
    println!("host load + verify + admit: {:.1} ms (x86, not CM5)", t.elapsed().as_secs_f64() * 1e3);
    let r2 = load(&prefix, &payload, &scr).unwrap();
    assert_eq!(r1, payload);
    assert_eq!(r2, payload);
    // The loaded model runs and equals the payload admitted directly.
    let m = Model::admit(&r1).unwrap();
    let direct = Model::admit(&payload).unwrap();
    let x: Vec<u8> = (0..2048).map(|i| (i * 37) as u8).collect();
    let (mut a1, mut a2) = (vec![0u8; m.arena_bytes()], vec![0u8; m.arena_bytes()]);
    let (mut o1, mut o2) = (vec![0u8; 512], vec![0u8; 512]);
    m.run(&mut a1, &x, &mut o1).unwrap();
    direct.run(&mut a2, &x, &mut o2).unwrap();
    assert_eq!(o1, o2);
    assert_eq!(m.root(), direct.root());
}

#[test]
fn every_refusal_at_its_step() {
    let payload = q4_payload(64, 256, 5);
    let base = header_for(&payload, 12);
    let (prefix, h) = build(&payload, base, DEV_SEED);
    let all: Vec<u32> = (0..h.n_segments).collect();
    assert!(load(&prefix, &payload, &all).is_ok());
    let d = dev();
    let open = |p: &[u8], d: &Dev| Loader::open(p, d).err();

    // Step 1: header policy.
    let with = |f: &dyn Fn(&mut Header)| {
        let mut hh = base;
        f(&mut hh);
        build(&payload, hh, DEV_SEED).0
    };
    assert_eq!(open(&with(&|h| h.target = target::AARCH64_NEON), &d), Some(Refusal::Target));
    assert_eq!(open(&with(&|h| h.target = target::GENERIC_INT), &d), None, "generic packages run anywhere");
    assert_eq!(open(&prefix, &Dev { features: feature::DOTPROD, ..dev() }), Some(Refusal::Features), "no FP/SIMD grant (KR-1), no SIMD package");
    assert_eq!(open(&with(&|h| h.engine_abi = 2), &d), Some(Refusal::EngineAbi));
    assert_eq!(open(&with(&|h| h.licence = { let mut l = [0; 32]; l[..14].copy_from_slice(b"CC-BY-NC-4.0\0\0"); l }), &d), Some(Refusal::Licence));
    assert_eq!(open(&with(&|h| h.eval_sha256 = [0; 32]), &d), Some(Refusal::NoEvalReport));
    assert_eq!(open(&with(&|h| h.model_svn = 2), &d), Some(Refusal::Rollback));
    // Step 1: structure. Every header byte matters: flipping any one is refused (by its field check, the
    // reserved-bytes check, the Merkle root or the signature).
    for i in 0..HEADER_LEN {
        let mut p = prefix.clone();
        p[i] ^= 0x01;
        assert!(Loader::open(&p, &d).is_err(), "header byte {i} change was accepted");
    }
    // Table: a changed leaf no longer hashes to the root.
    let mut p = prefix.clone();
    p[HEADER_LEN + 5] ^= 1;
    assert_eq!(open(&p, &d), Some(Refusal::MerkleRoot));
    // Step 2: signature by another key, and a truncated signature.
    assert_eq!(open(&build(&payload, base, [0x43; 32]).0, &d), Some(Refusal::Signature));
    let mut p = prefix.clone();
    p.truncate(p.len() - 1);
    assert!(open(&p, &d).is_some());
    let mut p = prefix.clone();
    p.push(0);
    assert_eq!(open(&p, &d), Some(Refusal::Length));

    // Step 4: streaming.
    let mut l = Loader::open(&prefix, &d).unwrap();
    let mut region = vec![0u8; l.manifest().payload_bytes as usize];
    let size = l.header().segment_size();
    let seg = |i: usize| &payload[i * size..(i * size + size).min(payload.len())];
    assert_eq!(l.feed(0, &payload[..size], &mut vec![0u8; 10]), Err(Refusal::Region));
    l.feed(0, &payload[..size], &mut region).unwrap();
    assert_eq!(l.feed(0, &payload[..size], &mut region), Err(Refusal::Duplicate));
    assert_eq!(l.feed(9999, &payload[..size], &mut region), Err(Refusal::BadIndex));
    assert_eq!(l.finish(&region).err(), Some(Refusal::Incomplete));
    let mut bad = seg(1).to_vec();
    bad[100] ^= 1;
    assert_eq!(l.feed(1, &bad, &mut region), Err(Refusal::SegmentHash(1)));
    assert_eq!(l.feed(2, seg(2), &mut region), Err(Refusal::Failed), "a failed load stays failed");
    // A short segment where a full one belongs is a hash failure, not a partial write.
    let mut l2 = Loader::open(&prefix, &d).unwrap();
    assert_eq!(l2.feed(0, &payload[..size - 1], &mut region), Err(Refusal::SegmentHash(0)));
    assert_eq!(l.finish(&region).err(), Some(Refusal::Failed));
    let mut all_but_tamper: Vec<u32> = (0..h.n_segments).collect();
    all_but_tamper.rotate_left(1);
    let mut tampered = payload.clone();
    tampered[size * 2 + 7] ^= 0x80;
    assert_eq!(load(&prefix, &tampered, &all_but_tamper), Err(Refusal::SegmentHash(2)));

    // Step 5: the manifest must tell the truth. A package that under-declares its arena or its work to
    // admission is refused, even though it is correctly signed and every segment verifies.
    for lie in [
        |h: &mut Header| h.manifest.arena_bytes -= 1,
        |h: &mut Header| h.manifest.macs_per_run /= 2,
    ] {
        let mut hh = base;
        lie(&mut hh);
        let (p, _) = build(&payload, hh, DEV_SEED);
        assert_eq!(load(&p, &payload, &all), Err(Refusal::ManifestMismatch));
    }
    // A signed, verified payload that is not an admissible engine package.
    let mut junk = payload.clone();
    junk[0] = b'X';
    let (p, _) = build(&junk, base, DEV_SEED);
    assert!(matches!(load(&p, &junk, &all), Err(Refusal::Engine(_))));
}

#[test]
fn fuzzed_prefixes_and_segments_never_panic() {
    let payload = q4_payload(32, 128, 9);
    let (prefix, h) = build(&payload, header_for(&payload, 12), DEV_SEED);
    let d = dev();
    let mut x: u64 = 0xdead_beef;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let iters: usize = std::env::var("FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(100_000);
    let mut opened = 0;
    for _ in 0..iters {
        let mut p = prefix.clone();
        for _ in 0..=next() % 3 {
            let i = (next() as usize) % p.len();
            p[i] ^= 1 << (next() % 8);
        }
        if next() % 4 == 0 {
            p.truncate((next() as usize) % p.len());
        }
        let _ = Header::decode(&p);
        if let Ok(mut l) = Loader::open(&p, &d) {
            assert_eq!(p, prefix, "a prefix that differs in any byte must never open");
            opened += 1;
            let mut region = vec![0u8; l.manifest().payload_bytes as usize];
            for i in 0..h.n_segments + 2 {
                let mut seg = payload.get(i as usize * 4096..((i as usize + 1) * 4096).min(payload.len())).unwrap_or(&[]).to_vec();
                if next() % 2 == 0 && !seg.is_empty() {
                    let j = (next() as usize) % seg.len();
                    seg[j] ^= 1;
                }
                let _ = l.feed(i, &seg, &mut region);
            }
            let _ = l.finish(&region);
        }
    }
    println!("fuzz: {iters} mutation attempts; every changed prefix refused; {opened} were byte-identical after mutation (a bit flipped twice) and opened");
}

#[test]
fn which_single_bit_flips_still_open() {
    let payload = q4_payload(32, 128, 9);
    let (prefix, _) = build(&payload, header_for(&payload, 12), DEV_SEED);
    let d = dev();
    let mut hits = vec![];
    for i in 0..prefix.len() {
        for bit in 0..8 {
            let mut p = prefix.clone();
            p[i] ^= 1 << bit;
            if Loader::open(&p, &d).is_ok() {
                hits.push((i, bit));
            }
        }
    }
    println!("prefix {} bytes, {} single-bit flips tried, {} opened", prefix.len(), prefix.len() * 8, hits.len());
    assert!(hits.is_empty(), "{hits:?}");
}

#[test]
fn segments_read_straight_into_the_region_are_verified_in_place() {
    // The storage driver reads each segment into its place (DMA); the loader hashes it there. No staging copy.
    let payload = q4_payload(64, 512, 11);
    let (prefix, h) = build(&payload, header_for(&payload, 12), DEV_SEED);
    let size = h.segment_size();
    let n = h.n_segments;
    assert!(n >= 4, "a multi-segment payload");
    let d = dev();

    // Any order, each once; the result runs exactly as a copied load does.
    let mut region = vec![0u8; payload.len()];
    let mut l = Loader::open(&prefix, &d).unwrap();
    for i in (0..n).rev() {
        let (s, e) = (i as usize * size, ((i as usize + 1) * size).min(payload.len()));
        region[s..e].copy_from_slice(&payload[s..e]); // the driver's read
        assert!(!l.complete());
        l.accept_in_place(i, &region).unwrap();
    }
    assert!(l.complete());
    assert_eq!(region, payload);
    assert!(l.finish(&region).is_ok());

    // Refusals are those of `feed`: wrong region size, duplicate, unknown index.
    let mut l = Loader::open(&prefix, &d).unwrap();
    assert_eq!(l.accept_in_place(0, &region[..10]), Err(Refusal::Region));
    l.accept_in_place(0, &region).unwrap();
    assert_eq!(l.accept_in_place(0, &region), Err(Refusal::Duplicate));
    assert_eq!(l.accept_in_place(9999, &region), Err(Refusal::BadIndex));

    // One flipped bit in a segment, or a segment not read yet (zeros): the load fails, stays failed, and the
    // caller's abort leaves nothing of it behind.
    for corrupt in [true, false] {
        let mut region = if corrupt { payload.clone() } else { vec![0u8; payload.len()] };
        if corrupt {
            region[size + 5] ^= 0x10;
        }
        let mut l = Loader::open(&prefix, &d).unwrap();
        assert_eq!(l.accept_in_place(1, &region), Err(Refusal::SegmentHash(1)));
        assert_eq!(l.accept_in_place(0, &region), Err(Refusal::Failed));
        assert!(!l.complete() && l.finish(&region).is_err());
        l.abort(&mut region);
        assert!(region.iter().all(|b| *b == 0));
    }

    // Mixed with `feed` in one load.
    let mut region = vec![0u8; payload.len()];
    let mut l = Loader::open(&prefix, &d).unwrap();
    l.feed(0, &payload[..size], &mut region).unwrap();
    for i in 1..n {
        let (s, e) = (i as usize * size, ((i as usize + 1) * size).min(payload.len()));
        region[s..e].copy_from_slice(&payload[s..e]);
        l.accept_in_place(i, &region).unwrap();
    }
    assert!(l.finish(&region).is_ok());
}

#[test]
fn segments_hashed_by_the_caller_are_checked_against_the_signed_table() {
    // A kernel with SHA-256 instructions hashes each segment itself and hands over the leaf hash.
    let payload = q4_payload(64, 512, 13);
    let (prefix, h) = build(&payload, header_for(&payload, 12), DEV_SEED);
    let size = h.segment_size();
    let n = h.n_segments;
    assert!(n >= 4, "a multi-segment payload");
    let d = dev();
    let seg = |i: u32| &payload[i as usize * size..((i as usize + 1) * size).min(payload.len())];

    // Every segment by its own leaf hash, any order: the load completes and the model is the copied load's.
    let mut l = Loader::open(&prefix, &d).unwrap();
    for i in (0..n).rev() {
        assert!(!l.complete());
        l.accept_hashed(i, payload.len(), &neuro_hnx::leaf_hash(seg(i))).unwrap();
    }
    assert!(l.complete());
    assert!(l.finish(&payload).is_ok());

    // The refusals of `accept_in_place`.
    let mut l = Loader::open(&prefix, &d).unwrap();
    let leaf0 = neuro_hnx::leaf_hash(seg(0));
    assert_eq!(l.accept_hashed(0, 10, &leaf0), Err(Refusal::Region));
    l.accept_hashed(0, payload.len(), &leaf0).unwrap();
    assert_eq!(l.accept_hashed(0, payload.len(), &leaf0), Err(Refusal::Duplicate));
    assert_eq!(l.accept_hashed(9999, payload.len(), &leaf0), Err(Refusal::BadIndex));

    // A digest that is not this segment's leaf hash fails the load for good: another segment's leaf, the
    // digest of changed bytes, plain SHA-256 without the leaf prefix, zeros.
    let mut changed = seg(1).to_vec();
    changed[5] ^= 0x10;
    let plain: [u8; 32] = {
        use sha2::Digest;
        sha2::Sha256::digest(seg(1)).into()
    };
    for (what, bad) in [("another segment's leaf", neuro_hnx::leaf_hash(seg(2))), ("changed bytes", neuro_hnx::leaf_hash(&changed)), ("no leaf prefix", plain), ("zeros", [0u8; 32])] {
        let mut l = Loader::open(&prefix, &d).unwrap();
        assert_eq!(l.accept_hashed(1, payload.len(), &bad), Err(Refusal::SegmentHash(1)), "{what}");
        assert_eq!(l.accept_hashed(1, payload.len(), &neuro_hnx::leaf_hash(seg(1))), Err(Refusal::Failed), "{what}: the load stays failed");
        assert!(!l.complete() && l.finish(&payload).is_err(), "{what}");
    }

    // Mixed with the other two ways in one load; a segment left out leaves the load incomplete.
    let mut region = vec![0u8; payload.len()];
    let mut l = Loader::open(&prefix, &d).unwrap();
    l.feed(0, seg(0), &mut region).unwrap();
    region[size..2 * size].copy_from_slice(seg(1));
    l.accept_in_place(1, &region).unwrap();
    for i in 2..n - 1 {
        let (s, e) = (i as usize * size, ((i as usize + 1) * size).min(payload.len()));
        region[s..e].copy_from_slice(seg(i));
        l.accept_hashed(i, region.len(), &neuro_hnx::leaf_hash(&region[s..e])).unwrap();
    }
    assert!(!l.complete() && l.finish(&region).is_err(), "one segment is missing");
    let last = n - 1;
    region[last as usize * size..].copy_from_slice(seg(last));
    l.accept_hashed(last, region.len(), &neuro_hnx::leaf_hash(seg(last))).unwrap();
    assert!(l.finish(&region).is_ok());
}

#[test]
fn a_model_signed_for_one_turn_loads_only_where_that_turn_runs() {
    use neuro_hnx::feature::{self, TURN_EXPLAIN, TURN_INVESTIGATE};
    let payload = q4_payload(64, 512, 17);
    let with = |turns: u32| {
        let mut h = header_for(&payload, 12);
        h.manifest.required_features |= turns;
        build(&payload, h, DEV_SEED).0
    };
    // A platform that loads for one turn (or for none), with every CPU feature.
    let opens = |prefix: &[u8], slot: u32| Loader::open(prefix, &Dev { features: (feature::ALL & !feature::TURNS) | slot, ..dev() }).map(|_| ());
    let (explainer, investigator, plain, both) = (with(TURN_EXPLAIN), with(TURN_INVESTIGATE), with(0), with(feature::TURNS));

    assert_eq!(opens(&explainer, TURN_EXPLAIN), Ok(()));
    assert_eq!(opens(&investigator, TURN_INVESTIGATE), Ok(()));
    // The other turn's window, and a host that runs no turn at all, refuse it at the open.
    assert_eq!(opens(&explainer, TURN_INVESTIGATE), Err(Refusal::Features));
    assert_eq!(opens(&investigator, TURN_EXPLAIN), Err(Refusal::Features));
    assert_eq!(opens(&explainer, 0), Err(Refusal::Features));
    // A model that states no role is refused nowhere for it; one that claims both fits no single turn.
    for slot in [0, TURN_EXPLAIN, TURN_INVESTIGATE] {
        assert_eq!(opens(&plain, slot), Ok(()));
        assert_eq!(opens(&both, slot), Err(Refusal::Features));
    }
    assert_eq!((feature::turn(TURN_EXPLAIN | feature::DOTPROD), feature::turn(TURN_INVESTIGATE), feature::turn(feature::FPSIMD), feature::turn(feature::TURNS)), (Some(TURN_EXPLAIN), Some(TURN_INVESTIGATE), None, None));

    // The role is under the signature: turning the explainer's header into an investigator's breaks it.
    // (The investigator's header with the explainer's table and signature: the two headers differ in that
    // word only, since the payload is the same.)
    let mut forged = explainer.clone();
    forged[..neuro_hnx::HEADER_LEN].copy_from_slice(&investigator[..neuro_hnx::HEADER_LEN]);
    assert_eq!(explainer.iter().zip(&forged).filter(|(a, b)| a != b).count(), 1, "one byte of the header differs");
    assert_eq!(opens(&forged, TURN_INVESTIGATE), Err(Refusal::Signature));
    // A role bit this build does not know is refused, whatever the platform offers.
    let mut h = header_for(&payload, 12);
    h.manifest.required_features |= 1 << 11;
    assert_eq!(opens(&build(&payload, h, DEV_SEED).0, feature::TURNS), Err(Refusal::Features));
}

/// The matrix product a model's answers were made with is in its signed header. A platform whose engine has
/// the cheaper product offers the bit; one that does not (an older image, which does not know the bit at all,
/// offers the same word without it) refuses the file. It never opens it to run under the other product.
#[test]
fn a_model_signed_for_the_cheaper_product_loads_only_where_the_engine_has_it() {
    use neuro_hnx::feature::{self, PRODUCT_KQF, TURN_EXPLAIN};
    let payload = q4_payload(64, 512, 17);
    let with = |bits: u32| {
        let mut h = header_for(&payload, 12);
        h.manifest.required_features |= bits;
        build(&payload, h, DEV_SEED).0
    };
    let cpu = feature::FPSIMD | feature::DOTPROD;
    let opens = |prefix: &[u8], offered: u32| Loader::open(prefix, &Dev { features: offered, ..dev() }).map(|l| l.header().manifest.required_features & PRODUCT_KQF);
    let (exact, cheaper) = (with(TURN_EXPLAIN), with(TURN_EXPLAIN | PRODUCT_KQF));
    // An engine with the product: both files open, and the header says which product each is for.
    assert_eq!(opens(&exact, cpu | TURN_EXPLAIN | PRODUCT_KQF), Ok(0));
    assert_eq!(opens(&cheaper, cpu | TURN_EXPLAIN | PRODUCT_KQF), Ok(PRODUCT_KQF));
    // An engine without it: the exact file opens as before, the other is refused.
    assert_eq!(opens(&exact, cpu | TURN_EXPLAIN), Ok(0));
    assert_eq!(opens(&cheaper, cpu | TURN_EXPLAIN), Err(Refusal::Features));
    // The bit is under the signature: the exact file's header made to claim the product does not verify.
    let mut forged = exact.clone();
    forged[..neuro_hnx::HEADER_LEN].copy_from_slice(&cheaper[..neuro_hnx::HEADER_LEN]);
    assert_eq!(exact.iter().zip(&forged).filter(|(a, b)| a != b).count(), 1, "one byte of the header differs");
    assert_eq!(opens(&forged, cpu | TURN_EXPLAIN | PRODUCT_KQF), Err(Refusal::Signature));
    // And the two files have different names in a job and a capability.
    let name = |p: &[u8]| Loader::open(p, &Dev { features: feature::ALL & !feature::TURN_INVESTIGATE, ..dev() }).map(|l| l.model_digest());
    assert_ne!(name(&exact), name(&cheaper));
}

#[test]
fn a_models_name_is_its_signed_header_digest() {
    // `Loader::model_digest` is what a job and a capability carry as `model_digest`: the same for the same
    // signed file, different for anything else that could be loaded in its place.
    let payload = q4_payload(64, 512, 19);
    let other_payload = q4_payload(64, 512, 20);
    let name = |payload: &[u8], edit: &dyn Fn(&mut Header)| {
        let mut h = header_for(payload, 12);
        edit(&mut h);
        let (prefix, built) = build(payload, h, DEV_SEED);
        let l = Loader::open(&prefix, &dev()).unwrap();
        assert_eq!(l.model_digest(), built.signed_digest(), "the digest the signature was made over");
        l.model_digest()
    };
    let base = name(&payload, &|_| {});
    assert_eq!(base, name(&payload, &|_| {}), "the same signed model has the same name");
    let others = [
        ("other weights", name(&other_payload, &|_| {})),
        ("a later version", name(&payload, &|h| h.model_svn += 1)),
        ("another model id", name(&payload, &|h| h.model_id[0] ^= 1)),
        ("signed for the explainer's turn", name(&payload, &|h| h.manifest.required_features |= neuro_hnx::feature::TURN_EXPLAIN)),
        ("signed for the investigation turn", name(&payload, &|h| h.manifest.required_features |= neuro_hnx::feature::TURN_INVESTIGATE)),
        ("another evaluation report", name(&payload, &|h| h.eval_sha256[0] ^= 1)),
    ];
    for (i, (what, d)) in others.iter().enumerate() {
        assert_ne!(*d, base, "{what}");
        for (other_what, e) in &others[..i] {
            assert_ne!(d, e, "{what} against {other_what}");
        }
    }
}

// ------------------------------------------------------------------ the one trust policy (`policy`)

mod model_policy {
    use super::*;
    use neuro_hnx::policy::{raise, Channel, Floor, ModelPolicy, Signed, ED25519_SIG, OPEN_WEIGHT_LICENCES, RELEASE_TAG, SLHDSA128S_SIG, TEST_TAG};

    const PQ_SEED: [u8; 32] = [0x51; 32];

    fn kp(seed: [u8; 32]) -> ed25519_compact::KeyPair {
        ed25519_compact::KeyPair::from_seed(ed25519_compact::Seed::new(seed))
    }

    fn ed_ok(seed: [u8; 32], msg: &[u8], sig: &[u8]) -> bool {
        ed25519_compact::Signature::from_slice(sig).is_ok_and(|s| kp(seed).pk.verify(msg, &s).is_ok())
    }

    /// The device's verifier. The post-quantum leg is stood in for by a second Ed25519 key over the same
    /// message, at the head of a field of SLH-DSA's length: the policy cuts and routes the legs, the real
    /// SLH-DSA check is the kernel's (boot-abi). Every leg given must verify.
    fn verifier(s: &Signed<'_>) -> bool {
        ed_ok(DEV_SEED, s.message, s.ed25519) && s.slhdsa.is_none_or(|pq| pq.len() == SLHDSA128S_SIG && ed_ok(PQ_SEED, s.message, &pq[..64]))
    }

    fn policy<'a>(channel: Channel, floors: &'a [Floor]) -> ModelPolicy<'a, fn(&Signed<'_>) -> bool> {
        ModelPolicy { channel, target: target::CM5_A76, features: feature::ALL, engine_abi: 1, licences: OPEN_WEIGHT_LICENCES, floors, verify: verifier }
    }

    /// Sign as a signer of `sig_scheme` would under `tag`, with these keys.
    fn signer(sig_scheme: u8, tag: &'static [u8], ed: [u8; 32], pq: [u8; 32]) -> impl FnOnce(&[u8; 32]) -> Option<([u8; MAX_SIG], usize)> {
        move |d| {
            let msg = [tag, &d[..]].concat();
            let mut s = [0u8; MAX_SIG];
            s[..64].copy_from_slice(&*kp(ed).sk.sign(&msg, None));
            if sig_scheme == scheme::ED25519 {
                return Some((s, ED25519_SIG));
            }
            s[64..128].copy_from_slice(&*kp(pq).sk.sign(&msg, None));
            Some((s, ED25519_SIG + SLHDSA128S_SIG))
        }
    }

    fn container(sig_scheme: u8, tag: &'static [u8], ed: [u8; 32], pq: [u8; 32], edit: impl FnOnce(&mut Header)) -> Vec<u8> {
        let payload = q4_payload(8, 64, 5);
        let mut h = Header { scheme: sig_scheme, ..header_for(&payload, 12) };
        edit(&mut h);
        let mut prefix = vec![0u8; HEADER_LEN + MAX_SEGMENTS * LEAF_LEN + 2 + MAX_SIG];
        let n = build_prefix(&mut h, &payload, &mut prefix, signer(sig_scheme, tag, ed, pq)).unwrap();
        prefix.truncate(n);
        prefix
    }

    fn open(prefix: &[u8], channel: Channel, floors: &[Floor]) -> Result<(), Refusal> {
        Loader::open(prefix, &policy(channel, floors)).map(|_| ())
    }

    const HYBRID: u8 = scheme::HYBRID_ED25519_SLHDSA128S;
    const KNOWN: [Floor; 1] = [Floor { model_id: [7; 16], min_svn: 3 }];

    #[test]
    fn a_release_device_opens_only_a_hybrid_release_signature_for_a_model_it_knows() {
        let good = container(HYBRID, RELEASE_TAG, DEV_SEED, PQ_SEED, |_| {});
        assert_eq!(open(&good, Channel::Release, &KNOWN), Ok(()));

        // Ed25519 alone, however valid, is not a release signature.
        let ed_only = container(scheme::ED25519, RELEASE_TAG, DEV_SEED, PQ_SEED, |_| {});
        assert_eq!(open(&ed_only, Channel::Release, &KNOWN), Err(Refusal::Signature));
        // Either leg from another key.
        for (ed, pq) in [([9; 32], PQ_SEED), (DEV_SEED, [9; 32])] {
            assert_eq!(open(&container(HYBRID, RELEASE_TAG, ed, pq, |_| {}), Channel::Release, &KNOWN), Err(Refusal::Signature));
        }
        // A test-signed model, even by the right keys: the tag is part of what was signed.
        let test_signed = container(HYBRID, TEST_TAG, DEV_SEED, PQ_SEED, |_| {});
        assert_eq!(open(&test_signed, Channel::Release, &KNOWN), Err(Refusal::Signature));
        // A model this device was given no floor for.
        assert_eq!(open(&good, Channel::Release, &[]), Err(Refusal::Rollback));
        assert_eq!(open(&good, Channel::Release, &[Floor { model_id: [8; 16], min_svn: 0 }]), Err(Refusal::Rollback));
        // An older model than the floor.
        assert_eq!(open(&good, Channel::Release, &[Floor { model_id: [7; 16], min_svn: 4 }]), Err(Refusal::Rollback));
        // HookProbe's own licence (ADR 0086) opens. The one its weights carried before does not.
        let labelled = |l: &'static [u8]| {
            container(HYBRID, RELEASE_TAG, DEV_SEED, PQ_SEED, move |h| {
                h.licence = [0; 32];
                h.licence[..l.len()].copy_from_slice(l);
            })
        };
        assert!(open(&labelled(neuro_hnx::policy::HRL), Channel::Release, &KNOWN).is_ok());
        assert_eq!(open(&labelled(b"LicenseRef-HookProbe-HRL-1.0"), Channel::Release, &KNOWN), Err(Refusal::Licence));
        // A licence outside the list, signed and all.
        let nc = container(HYBRID, RELEASE_TAG, DEV_SEED, PQ_SEED, |h| {
            h.licence = [0; 32];
            h.licence[..12].copy_from_slice(b"CC-BY-NC-4.0");
        });
        assert_eq!(open(&nc, Channel::Release, &KNOWN), Err(Refusal::Licence));
        // Another target.
        let other = container(HYBRID, RELEASE_TAG, DEV_SEED, PQ_SEED, |h| h.target = target::QEMU_VIRT);
        assert_eq!(open(&other, Channel::Release, &KNOWN), Err(Refusal::Target));
    }

    #[test]
    fn a_signature_of_the_wrong_length_is_never_handed_to_the_verifier() {
        use std::cell::Cell;
        let calls = Cell::new(0u32);
        let p = ModelPolicy { channel: Channel::Release, target: 0, features: 0, engine_abi: 1, licences: OPEN_WEIGHT_LICENCES, floors: &[], verify: |_: &Signed<'_>| {
            calls.set(calls.get() + 1);
            true
        } };
        let d = [3u8; 32];
        for len in [0, 1, ED25519_SIG, ED25519_SIG + 1, ED25519_SIG + SLHDSA128S_SIG - 1, ED25519_SIG + SLHDSA128S_SIG + 1] {
            assert!(!p.verify(HYBRID, &d, &vec![0u8; len]), "hybrid, {len} bytes");
        }
        assert!(!p.verify(scheme::ED25519, &d, &[0u8; ED25519_SIG]) && !p.verify(0, &d, &[0u8; ED25519_SIG]) && !p.verify(9, &d, &[]));
        assert_eq!(calls.get(), 0);
        // The right length: the verifier gets the two legs and the release message.
        let p = ModelPolicy {
            channel: Channel::Release,
            target: 0,
            features: 0,
            engine_abi: 1,
            licences: OPEN_WEIGHT_LICENCES,
            floors: &[],
            verify: |s: &Signed<'_>| s.message == [RELEASE_TAG, &d[..]].concat() && s.ed25519.len() == ED25519_SIG && s.slhdsa.is_some_and(|q| q.len() == SLHDSA128S_SIG),
        };
        assert!(p.verify(HYBRID, &d, &vec![0u8; ED25519_SIG + SLHDSA128S_SIG]));
    }

    #[test]
    fn the_test_channel_is_what_the_gates_use_today() {
        // Ed25519 over `test/hnx` ‖ digest, any model id from SVN 0: the kernel's and the worker's gate policy.
        let gate = container(scheme::ED25519, TEST_TAG, DEV_SEED, PQ_SEED, |_| {});
        assert_eq!(open(&gate, Channel::Test, &[]), Ok(()));
        // A floor in the table holds on the test channel too.
        assert_eq!(open(&gate, Channel::Test, &[Floor { model_id: [7; 16], min_svn: 4 }]), Err(Refusal::Rollback));
        // A release-signed model does not open on the test channel: the tags differ.
        let release = container(HYBRID, RELEASE_TAG, DEV_SEED, PQ_SEED, |_| {});
        assert_eq!(open(&release, Channel::Test, &[]), Err(Refusal::Signature));
    }

    #[test]
    fn the_floor_only_rises_and_only_for_a_model_the_device_holds() {
        let mut floors = [Floor { model_id: [7; 16], min_svn: 3 }, Floor { model_id: [8; 16], min_svn: 10 }];
        assert!(!raise(&mut floors, &[7; 16], 3) && !raise(&mut floors, &[7; 16], 2), "not down, not sideways");
        assert!(!raise(&mut floors, &[9; 16], 50), "not for a model the table does not hold");
        assert!(raise(&mut floors, &[7; 16], 5));
        assert_eq!(floors, [Floor { model_id: [7; 16], min_svn: 5 }, Floor { model_id: [8; 16], min_svn: 10 }]);
        // The update path: SVN 4 is refused once 5 has answered a job; the sealed form round-trips.
        let old = container(HYBRID, RELEASE_TAG, DEV_SEED, PQ_SEED, |h| h.model_svn = 4);
        assert_eq!(open(&old, Channel::Release, &floors), Err(Refusal::Rollback));
        let new = container(HYBRID, RELEASE_TAG, DEV_SEED, PQ_SEED, |h| h.model_svn = 5);
        assert_eq!(open(&new, Channel::Release, &floors), Ok(()));
        for f in floors {
            assert_eq!(Floor::decode(&f.encode()), f);
        }
        assert_eq!(Floor::LEN, 20);
    }
}

