// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The tiny K-quant model (`tok_build::tiny_qwen3_gguf_kq_seeded`, packed with `tok_build::packed_bundle`):
//! signed, loaded and admitted as the kernel's gate tool does it, it answers through the engine entry under the
//! exact matrix product and under the cheaper one. The plain tiny model has no cheaper product; this one is
//! what a gate uses to compare an answer under the product a model's header names.
use conductor_core::crypto::{public_key, sign, verify};
use conductor_engine_entry::{arena_need, op, run_bench, Job, Limits, HEADER, PRODUCT_FEATURES};
use conductor_p0::core_job::{status, Link};
use neuro_gguf::hnx::{admit, manifest_for_bundle};
use neuro_hnx::{build_prefix, feature, kind, scheme, target, Header, Loader, Platform, HEADER_LEN, LEAF_LEN, MAX_SIG};
use neuro_kernels::Simd;
use std::sync::atomic::{AtomicBool, AtomicU32};

const CTX: usize = 4096;
const MAX_ANSWER: usize = 1600;
const SIGN_SEED: [u8; 32] = [0x77; 32];
const TAG: &[u8] = b"test/hnx";

struct Node;
impl Platform for Node {
    fn target(&self) -> u8 {
        target::QEMU_VIRT
    }
    fn features(&self) -> u32 {
        feature::TURNS | PRODUCT_FEATURES
    }
    fn engine_abi(&self) -> u16 {
        1
    }
    fn verify(&self, s: u8, digest: &[u8; 32], sig: &[u8]) -> bool {
        s == scheme::ED25519 && sig.try_into().is_ok_and(|sig: &[u8; 64]| verify(&public_key(&SIGN_SEED), TAG, digest, sig))
    }
    fn licence_allowed(&self, spdx: &[u8]) -> bool {
        // As the kernel's gate since ADR 0086 (#2421): HookProbe's licence, and the one before it.
        matches!(spdx, b"LicenseRef-HookProbe-HRL-1.0" | b"LicenseRef-HookProbe-HRL-1.0")
    }
    fn min_svn(&self, _: &[u8; 16]) -> u32 {
        1
    }
}

/// The tiny K-quant model as a signed, loaded and admitted region. The tokens are the kernel gate tool's.
fn region(seed: u64) -> Vec<u8> {
    region_of(seed, false)
}

/// `grouped`: the model in Qwen3-0.6B's proportions (`tiny_qwen3_gguf_kq_grouped_seeded`).
fn region_of(seed: u64, grouped: bool) -> Vec<u8> {
    let mut gguf_tokens: Vec<Vec<u8>> = (0..=255u8).map(|b| char::from(b).to_string().into_bytes()).collect();
    gguf_tokens.push(b"<|im_end|>".to_vec());
    let mut tokens: Vec<Vec<u8>> = (0..=255u8).map(|b| vec![b]).collect();
    tokens.push(b"<|im_end|>".to_vec());
    let file = if grouped { tok_build::tiny_qwen3_gguf_kq_grouped_seeded(&gguf_tokens, CTX as u32, seed) } else { tok_build::tiny_qwen3_gguf_kq_seeded(&gguf_tokens, CTX as u32, seed) };
    let tok = tok_build::blob(&tok_build::Source { tokens, merges: vec![], added: vec![256] }, &tok_build::unicode_ranges(), &tok_build::nfc_tables()).unwrap();
    let rope: Vec<u8> = (0..CTX * 16).flat_map(|i| if i % 3 == 0 { [0i32.to_le_bytes(), (1i32 << 30).to_le_bytes()].concat() } else { [(1i32 << 30).to_le_bytes(), 0i32.to_le_bytes()].concat() }).collect();
    let bundle = tok_build::packed_bundle(&file, &tok, &rope, CTX).unwrap();
    let mut licence = [0u8; 32];
    licence[..13].copy_from_slice(b"LicenseRef-HookProbe-HRL-1.0");
    let mut h = Header {
        target: target::QEMU_VIRT,
        scheme: scheme::ED25519,
        engine_abi: 1,
        segment_log2: 16,
        n_segments: 0,
        model_id: [13; 16],
        model_svn: 1,
        manifest: manifest_for_bundle(&bundle, CTX).unwrap(),
        licence,
        source_sha256: [1; 32],
        eval_sha256: [2; 32],
        merkle_root: [0; 32],
        payload_kind: kind::LM_BUNDLE,
    };
    h.manifest.required_features |= feature::TURN_EXPLAIN | feature::PRODUCT_KQF;
    let mut prefix = vec![0u8; HEADER_LEN + bundle.len().div_ceil(1 << 16) * LEAF_LEN + 2 + 64];
    let n = build_prefix(&mut h, &bundle, &mut prefix, |d| {
        let mut o = [0u8; MAX_SIG];
        o[..64].copy_from_slice(&sign(&SIGN_SEED, TAG, d)?);
        Some((o, 64))
    })
    .unwrap();
    prefix.truncate(n);
    let mut l = Loader::open(&prefix, &Node).unwrap();
    let mut region = vec![0u8; bundle.len()];
    for i in 0..bundle.len().div_ceil(1 << 16) {
        let (s, e) = (i * 65536, ((i + 1) * 65536).min(bundle.len()));
        region[s..e].copy_from_slice(&bundle[s..e]);
        l.accept_in_place(i as u32, &region).unwrap();
    }
    admit(&l, &region).unwrap();
    println!("tiny K-quant model: bundle {} bytes, prefix {} bytes", bundle.len(), prefix.len());
    region
}

fn answer(region: &[u8], coarse: bool) -> Vec<u8> {
    let limits = Limits { max_ctx: CTX as u32, max_answer: MAX_ANSWER as u32 };
    let mut arena = vec![0u8; arena_need(region, limits).unwrap() as usize];
    let prompt = format!("{}F1 H1->R1:443 n=3 bytes=1200\nF2 H2->R1:22 n=1 bytes=90{}Assess this window.", neuro_contract::USER_HEAD, neuro_contract::USER_MID);
    let (progress, cancel) = (AtomicU32::new(0), AtomicBool::new(false));
    let mut result = vec![0u8; HEADER + MAX_ANSWER * 4];
    let job = Job { model: region, arena: &mut arena, limits, simd: Simd::SCALAR, op: op::ENGINE_INFER, a: 0, b: prompt.len() as u64, link: Link { window: prompt.as_bytes(), progress: &progress, cancel: &cancel }, result: &mut result };
    let (st, value) = run_bench(job, None, None, coarse, 0);
    assert_eq!(st, status::OK, "coarse {coarse}: {st:#x}");
    result[HEADER..HEADER + value as usize].to_vec()
}

#[test]
fn the_tiny_k_quant_model_answers_under_both_products() {
    let r = region(7);
    let (exact, cheaper) = (answer(&r, false), answer(&r, true));
    assert!(!exact.is_empty() && !cheaper.is_empty());
    // Each product gives the same bytes every time.
    assert_eq!(answer(&r, false), exact);
    assert_eq!(answer(&r, true), cheaper);
    // Other weights, another answer: the answer depends on the arithmetic.
    assert_ne!(answer(&region(11), true), cheaper);
    println!("exact {} bytes, cheaper {} bytes, the same bytes: {}", exact.len(), cheaper.len(), exact == cheaper);
    println!("exact:   {}", String::from_utf8_lossy(&exact));
    println!("cheaper: {}", String::from_utf8_lossy(&cheaper));
}

/// Qwen3-0.6B's proportions: a query projection twice the width, two query heads to a key head, a feed-forward
/// of three times the width. The engine binds it, admits it and answers under both products, the same bytes
/// every time, and not the bytes of the model with eight heads.
#[test]
fn a_model_in_the_proportions_of_qwen3_0_6b_answers_under_both_products() {
    let r = region_of(7, true);
    let (exact, cheaper) = (answer(&r, false), answer(&r, true));
    assert!(!exact.is_empty() && !cheaper.is_empty());
    assert_eq!(answer(&r, false), exact);
    assert_eq!(answer(&r, true), cheaper);
    assert_ne!(answer(&region_of(11, true), false), exact);
    assert_ne!(answer(&region(7), false), exact);
    println!("grouped: exact {} bytes, cheaper {} bytes, the same bytes: {}", exact.len(), cheaper.len(), exact == cheaper);
}
