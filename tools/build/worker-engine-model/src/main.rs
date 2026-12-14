// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0060 S2b build-host tool: the signed tiny model, the prompt and the host's answer for `[P-smp-engine]`.
//! Usage: `worker-engine-model <out_dir>`. Writes `model.prefix`, `model.bundle`, `model.pk`, `prompt.bin`,
//! `golden.bin` and `sizes.txt`. Mirrors `os/conductor/conductor-mock/tests/p0_worker.rs` (`admitted`,
//! `the_engine_op_for_a_worker_core`), with a smaller context so it fits a QEMU worker; the answer goes through
//! `conductor_engine_entry::run` (#1666), the safe form of the C entry the worker core calls.
use conductor_core::crypto::{public_key, sign, verify};
use conductor_engine_entry::{arena_need, op, run, Job, Limits, CANCELLED, HEADER};
use conductor_p0::core_job::{status, Link};
use neuro_gguf::hnx::{admit, manifest_for_bundle};
use neuro_hnx::{build_prefix, feature, kind, scheme, target, Header, Loader, Platform, HEADER_LEN, LEAF_LEN, MAX_SIG};
use neuro_kernels::Simd;
use std::sync::atomic::{AtomicBool, AtomicU32};

/// Context of the gate's model: prompt (bytes are tokens) plus answer must fit.
pub const CTX: usize = 4096;
pub const MAX_ANSWER: usize = 1600;
pub const SEED: u64 = 7;
/// KR-6 gate: the second model (other weights, another signed `model_id`), for `[P-model-two]`.
pub const SEED2: u64 = 11;
/// Test signing seed: QEMU gate only, never a release key.
const SIGN_SEED: [u8; 32] = [0x77; 32];
pub const TAG: &[u8] = b"test/hnx";

/// The HNX target the gate model is built for: `WEM_TARGET=cm5` (the kernel's build.rs, CM5 bench `smpengine`) gives
/// the A76 target, anything else the QEMU one. The answer bytes do not depend on it; the worker's admission does.
fn model_target() -> u8 {
    if std::env::var("WEM_TARGET").as_deref() == Ok("cm5") {
        target::CM5_A76
    } else {
        target::QEMU_VIRT
    }
}

struct Node;
impl Platform for Node {
    fn target(&self) -> u8 {
        model_target()
    }
    fn features(&self) -> u32 {
        feature::TURNS | feature::PRODUCT_KQF // this host builds models for both turns and both products
    }
    fn engine_abi(&self) -> u16 {
        1
    }
    fn verify(&self, s: u8, digest: &[u8; 32], sig: &[u8]) -> bool {
        s == scheme::ED25519 && sig.try_into().is_ok_and(|sig: &[u8; 64]| verify(&public_key(&SIGN_SEED), TAG, digest, sig))
    }
    fn licence_allowed(&self, spdx: &[u8]) -> bool {
        // ADR 0086: HookProbe weights are LicenseRef-HookProbe-HRL-1.0; bundles signed before it say HRL-1.0.
        matches!(spdx, b"LicenseRef-HookProbe-HRL-1.0" | b"LicenseRef-HookProbe-HRL-1.0")
    }
    fn min_svn(&self, _: &[u8; 16]) -> u32 {
        1
    }
}

fn tokens() -> Vec<Vec<u8>> {
    let mut t: Vec<Vec<u8>> = (0..=255u8).map(|b| vec![b]).collect();
    t.push(b"<|im_end|>".to_vec());
    t
}

fn gguf_tokens() -> Vec<Vec<u8>> {
    let mut t: Vec<Vec<u8>> = (0..=255u8).map(|b| char::from(b).to_string().into_bytes()).collect();
    t.push(b"<|im_end|>".to_vec());
    t
}

/// One signed gate model: the Conductor's tiny seeded model as an HNX bundle with the given weights seed and signed
/// `model_id`, loaded and admitted on this host the way the worker engine will. `role` is the signed role bit
/// (`feature::TURN_EXPLAIN` / `TURN_INVESTIGATE`), or 0 for a model that states none. Returns (prefix, bundle, region).
fn signed_model(seed: u64, id: [u8; 16], role: u32) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    signed_model_of(seed, id, role, false)
}

/// As [`signed_model`]; with `kq` the Conductor's tiny K-quant model (`Q4_K` / `Q6_K` matrices, width 256) in the
/// packed layout, which both matrix products read (conductor note 2026-12-06 15:40).
fn signed_model_of(seed: u64, id: [u8; 16], role: u32, kq: bool) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    // The signed bundle, exactly as the Conductor's test builds it (seeded weights: the answer depends on arithmetic).
    let file = if kq { tok_build::tiny_qwen3_gguf_kq_seeded(&gguf_tokens(), CTX as u32, seed) } else { tok_build::tiny_qwen3_gguf_seeded(&gguf_tokens(), CTX as u32, seed) };
    let tok = tok_build::blob(&tok_build::Source { tokens: tokens(), merges: vec![], added: vec![256] }, &tok_build::unicode_ranges(), &tok_build::nfc_tables()).unwrap();
    let rope: Vec<u8> = (0..CTX * 16)
        .flat_map(|i| if i % 3 == 0 { [0i32.to_le_bytes(), (1i32 << 30).to_le_bytes()].concat() } else { [(1i32 << 30).to_le_bytes(), 0i32.to_le_bytes()].concat() })
        .collect();
    let bundle: Vec<u8> = if kq { tok_build::packed_bundle(&file, &tok, &rope, CTX).unwrap() } else { tok_build::bundle([&file, &tok, &rope, &[]]).unwrap() };
    let mut licence = [0u8; 32];
    licence[..13].copy_from_slice(b"LicenseRef-HookProbe-HRL-1.0");
    let mut h = Header {
        target: model_target(),
        scheme: scheme::ED25519,
        engine_abi: 1,
        segment_log2: 16,
        n_segments: 0,
        model_id: id,
        model_svn: 1,
        manifest: manifest_for_bundle(&bundle, CTX).unwrap(),
        licence,
        source_sha256: [1; 32],
        eval_sha256: [2; 32],
        merkle_root: [0; 32],
        payload_kind: kind::LM_BUNDLE,
    };
    h.manifest.required_features |= role;
    let mut prefix = vec![0u8; HEADER_LEN + bundle.len().div_ceil(1 << 16) * LEAF_LEN + 2 + 64];
    let n = build_prefix(&mut h, &bundle, &mut prefix, |d| {
        let mut o = [0u8; MAX_SIG];
        o[..64].copy_from_slice(&sign(&SIGN_SEED, TAG, d)?);
        Some((o, 64))
    })
    .unwrap();
    prefix.truncate(n);

    // Load and admit it on this host, the way the worker engine will.
    let mut l = Loader::open(&prefix, &Node).unwrap();
    let mut region = vec![0u8; bundle.len()];
    for i in 0..bundle.len().div_ceil(1 << 16) {
        let (s, e) = (i * 65536, ((i + 1) * 65536).min(bundle.len()));
        region[s..e].copy_from_slice(&bundle[s..e]);
        l.accept_in_place(i as u32, &mut region).unwrap();
    }
    admit(&l, &region).unwrap();

    (prefix, bundle, region)
}

fn main() {
    let out = std::env::args().nth(1).expect("usage: worker-engine-model <out_dir>");
    let out = std::path::Path::new(&out);

    let (prefix, bundle, region) = signed_model(SEED, [9; 16], 0);

    // Answer through the Conductor's own entry (conductor_engine_entry::run, the safe form of the C entry the
    // worker calls), with scalar kernels on this host: the same code path the worker core runs.
    let limits = Limits { max_ctx: CTX as u32, max_answer: MAX_ANSWER as u32 };
    let need = arena_need(&region, limits).unwrap();
    let mut arena = vec![0u8; need as usize];
    let prompt = format!("{}F1 H1->R1:443 n=3 bytes=1200\nF2 H2->R1:22 n=1 bytes=90{}Assess this window.", neuro_contract::USER_HEAD, neuro_contract::USER_MID);
    let (progress, cancel) = (AtomicU32::new(0), AtomicBool::new(false));
    let mut result = vec![0u8; HEADER + MAX_ANSWER * 4];
    let (st, value) = run(Job {
        model: &region,
        arena: &mut arena,
        limits,
        simd: Simd::SCALAR,
        op: op::ENGINE_INFER,
        a: 0,
        b: prompt.len() as u64,
        link: Link { window: prompt.as_bytes(), progress: &progress, cancel: &cancel },
        result: &mut result,
    });
    assert_eq!(st, status::OK, "the host could not answer: {st:#x}");
    let golden = result[HEADER..HEADER + value as usize].to_vec();
    let golden = &golden[..];
    let tokens = u32::from_le_bytes(result[0..4].try_into().unwrap());

    // The investigation turn (ENGINE_INVESTIGATE): Neuro's request over the same cards, answered by the same engine
    // entry with the op naming the turn.
    let mut ibuf = vec![0u8; 16384];
    let mut out_w = neuro_contract::Out::new(&mut ibuf);
    neuro_contract::inv::write_prompt(neuro_contract::Lang::En, b"F1 H1->R1:443 n=3 bytes=1200\nF2 H2->R1:22 n=1 bytes=90", b"What should be checked next?", &mut out_w).unwrap();
    let n = out_w.n;
    ibuf.truncate(n);
    let inv_prompt = ibuf;
    let (iprogress, icancel) = (AtomicU32::new(0), AtomicBool::new(false));
    let mut iresult = vec![0u8; HEADER + MAX_ANSWER * 4];
    let (st, ivalue) = run(Job {
        model: &region,
        arena: &mut arena,
        limits,
        simd: Simd::SCALAR,
        op: op::ENGINE_INVESTIGATE,
        a: 0,
        b: inv_prompt.len() as u64,
        link: Link { window: &inv_prompt, progress: &iprogress, cancel: &icancel },
        result: &mut iresult,
    });
    assert_eq!(st, status::OK, "the host could not answer the investigation: {st:#x}");
    std::fs::write(out.join("inv_prompt.bin"), &inv_prompt).unwrap();
    std::fs::write(out.join("inv_golden.bin"), &iresult[HEADER..HEADER + ivalue as usize]).unwrap();

    // KR-6 (`[P-model-two]`): a second model with other weights and another signed id. The gate loads it in the second
    // slot and requires ENGINE_INVESTIGATE to give THIS model's answer and ENGINE_INFER the first model's.
    // It is signed for the investigation turn. `model3.prefix` is the FIRST model's bundle under another signed header
    // (id [11; 16], the explainer's turn): the gate needs one model of each role to see both refusals.
    let (prefix2, bundle2, region2) = signed_model(SEED2, [10; 16], feature::TURN_INVESTIGATE);
    let (prefix3, bundle3, _) = signed_model(SEED, [11; 16], feature::TURN_EXPLAIN);
    assert_eq!(bundle3, bundle, "the third header must cover the first model's bundle");
    std::fs::write(out.join("model3.prefix"), &prefix3).unwrap();
    // KR-10 (`[P-model-product]`): the Conductor's tiny K-quant model, which both matrix products read, under two
    // signed headers over ONE bundle: id [13; 16] without the product bit, id [14; 16] with `feature::PRODUCT_KQF`.
    // The two products give different answers on it, so the gate compares bytes: the header without the bit must
    // give `golden_kq_exact.bin`, the header with it `golden_kq_cheap.bin`, with nothing in the job naming a product.
    let (prefix5, bundle5, region5) = signed_model_of(SEED, [13; 16], feature::TURN_EXPLAIN, true);
    let (prefix6, bundle6, _) = signed_model_of(SEED, [14; 16], feature::TURN_EXPLAIN | feature::PRODUCT_KQF, true);
    assert_eq!(bundle5, bundle6, "the two headers must cover one bundle");
    // A short answer bound for this model (the gate's `KQ_MAX_ANSWER`): it is 256 wide, and the gate runs it eight
    // times under an emulator.
    let limits_kq = Limits { max_ctx: CTX as u32, max_answer: 96 };
    let need_kq = arena_need(&region5, limits_kq).unwrap();
    {
        let mut arena_kq = vec![0u8; need_kq as usize];
        let mut answer = |coarse: bool| {
            let (kprogress, kcancel) = (AtomicU32::new(0), AtomicBool::new(false));
            let mut kresult = vec![0u8; HEADER + MAX_ANSWER * 4];
            let (st, kvalue) = conductor_engine_entry::run_bench(
                Job {
                    model: &region5,
                    arena: &mut arena_kq,
                    limits: limits_kq,
                    simd: Simd::SCALAR,
                    op: op::ENGINE_INFER,
                    a: 0,
                    b: prompt.len() as u64,
                    link: Link { window: prompt.as_bytes(), progress: &kprogress, cancel: &kcancel },
                    result: &mut kresult,
                },
                None,
                None,
                coarse,
                0,
            );
            assert_eq!(st, status::OK, "the host could not answer on the K-quant gate model (cheaper product: {coarse}): {st:#x}");
            kresult[HEADER..HEADER + kvalue as usize].to_vec()
        };
        let (exact, cheap) = (answer(false), answer(true));
        assert_ne!(exact, cheap, "the two products answer alike on the K-quant gate model: the gate could not tell them apart");
        eprintln!("worker-engine-model: K-quant gate model {} B, arena_need {} B (first gate model {} B); answers {} B exact, {} B cheaper", bundle5.len(), need_kq, need, exact.len(), cheap.len());
        std::fs::write(out.join("golden_kq_exact.bin"), &exact).unwrap();
        std::fs::write(out.join("golden_kq_cheap.bin"), &cheap).unwrap();
    }
    std::fs::write(out.join("model5.prefix"), &prefix5).unwrap();
    std::fs::write(out.join("model6.prefix"), &prefix6).unwrap();
    std::fs::write(out.join("model_kq.bundle"), &bundle5).unwrap();
    std::fs::write(out.join("kq_need.bin"), need_kq.to_le_bytes()).unwrap();
    assert!(arena_need(&region2, limits).unwrap() <= need, "the second gate model needs a larger arena than the first");
    let (iprogress2, icancel2) = (AtomicU32::new(0), AtomicBool::new(false));
    let mut iresult2 = vec![0u8; HEADER + MAX_ANSWER * 4];
    let (st, ivalue2) = run(Job {
        model: &region2,
        arena: &mut arena,
        limits,
        simd: Simd::SCALAR,
        op: op::ENGINE_INVESTIGATE,
        a: 0,
        b: inv_prompt.len() as u64,
        link: Link { window: &inv_prompt, progress: &iprogress2, cancel: &icancel2 },
        result: &mut iresult2,
    });
    assert_eq!(st, status::OK, "the host could not answer the investigation on the second model: {st:#x}");
    let inv2 = &iresult2[HEADER..HEADER + ivalue2 as usize];
    assert_ne!(inv2, &iresult[HEADER..HEADER + ivalue as usize], "the two gate models answer alike: the gate could not tell them apart");
    std::fs::write(out.join("model2.prefix"), &prefix2).unwrap();
    std::fs::write(out.join("model2.bundle"), &bundle2).unwrap();
    std::fs::write(out.join("inv2_golden.bin"), inv2).unwrap();

    std::fs::write(out.join("model.prefix"), &prefix).unwrap();
    std::fs::write(out.join("model.bundle"), &bundle).unwrap();
    // ADR 0061 M1 gate: the same signed model as one container a loader places in RAM above 4 GiB:
    // header (64 B: "HQMODEL1", prefix off/len, bundle off/len, total), prefix at 4 KiB, bundle page-aligned.
    let page_up = |n: usize| (n + 4095) & !4095;
    let (p_off, b_off) = (4096usize, page_up(4096 + prefix.len()));
    let total = b_off + bundle.len();
    let mut c = vec![0u8; total];
    c[..8].copy_from_slice(b"HQMODEL1");
    for (i, v) in [p_off, prefix.len(), b_off, bundle.len(), total].iter().enumerate() {
        c[8 + i * 8..16 + i * 8].copy_from_slice(&(*v as u64).to_le_bytes());
    }
    c[p_off..p_off + prefix.len()].copy_from_slice(&prefix);
    c[b_off..].copy_from_slice(&bundle);
    std::fs::write(out.join("model.container"), &c).unwrap();
    std::fs::write(out.join("model.pk"), public_key(&SIGN_SEED)).unwrap();
    std::fs::write(out.join("prompt.bin"), prompt.as_bytes()).unwrap();
    std::fs::write(out.join("golden.bin"), golden).unwrap();
    std::fs::write(out.join("status_cancelled.bin"), CANCELLED.to_le_bytes()).unwrap();

    // P5 step 2 ([P-smp-node]): what the device's harness sends a P0 node, recorded on the build host through the
    // Conductor's own path (mock device = harness + signer; node = an unchanged `Worker` around a recording executor),
    // for one explainer job and one investigation job. The kernel feeds the same bytes to its own `Worker` (with a
    // RingExecutor that runs the call on a worker core) and must stream the answer the engine gives here.
    // One device issues both (its capability counter goes 1, 2), as a device would.
    let mut device = node::device();
    for (name, investigate) in [("node_infer", false), ("node_inv", true)] {
        let rec = node::record(&mut device, investigate);
        let mut ans = vec![0u8; HEADER + MAX_ANSWER * 4];
        let (p2, c2) = (AtomicU32::new(0), AtomicBool::new(false));
        let eop = if rec.op == conductor_core::cap::op::INVESTIGATE { op::ENGINE_INVESTIGATE } else { op::ENGINE_INFER };
        let (st, v) = run(Job {
            model: &region,
            arena: &mut arena,
            limits,
            simd: Simd::SCALAR,
            op: eop,
            a: 0,
            b: rec.prompt.len() as u64,
            link: Link { window: &rec.prompt, progress: &p2, cancel: &c2 },
            result: &mut ans,
        });
        assert_eq!(st, status::OK, "{name}: the host could not answer the recorded request: {st:#x}");
        // tx file: u64 now_ms | 32 session | 32 device pk | 32 model digest | 1 op | tx bytes
        let mut f = Vec::new();
        f.extend_from_slice(&rec.now_ms.to_le_bytes());
        f.extend_from_slice(&rec.session);
        f.extend_from_slice(&rec.device_pk);
        f.extend_from_slice(&rec.model);
        f.push(rec.op);
        f.extend_from_slice(&rec.tx);
        std::fs::write(out.join(format!("{name}_tx.bin")), &f).unwrap();
        std::fs::write(out.join(format!("{name}_answer.bin")), &ans[HEADER..HEADER + v as usize]).unwrap();
    }
    std::fs::write(out.join("node_worker_seed.bin"), conductor_mock::WORKER_SEED).unwrap();
    // [P-fleet-exact] (local form): the device issues a second capability for the SAME request to a second worker key
    // (only worker_public_key and the capability id differ; re-signed with the device key, as its signer would).
    {
        use conductor_core::cap::{HpExec, BODY_LEN, SIGNED_LEN};
        let f = std::fs::read(out.join("node_infer_tx.bin")).unwrap();
        let (head, tx) = f.split_at(105);
        let mut c = HpExec::decode(&tx[..BODY_LEN]).expect("the genuine capability decodes");
        c.req.worker_public_key = conductor_core::crypto::public_key(&conductor_mock::OTHER_SEED);
        c.capability_id[15] ^= 1;
        let mut body = [0u8; BODY_LEN];
        c.encode(&mut body).unwrap();
        let sig = conductor_core::crypto::sign(&conductor_mock::DEVICE_SEED, conductor_core::crypto::TAG_HP_EXEC, &body).unwrap();
        let mut g = head.to_vec();
        g.extend_from_slice(&body);
        g.extend_from_slice(&sig);
        g.extend_from_slice(&tx[SIGNED_LEN..]);
        std::fs::write(out.join("node_quorum_tx.bin"), &g).unwrap();
        std::fs::write(out.join("node_other_seed.bin"), conductor_mock::OTHER_SEED).unwrap();
    }
    std::fs::write(out.join("sizes.txt"), format!("bundle {} prefix {} arena_need {} answer {} tokens {}\n", bundle.len(), prefix.len(), need, value, tokens)).unwrap();
}

/// The recording P0 node for [P-smp-node].
mod node {
    use conductor_core::class::{DataClass, Tier};
    use conductor_core::crypto::{public_key, sign};
    use conductor_core::harness::Harness;
    use conductor_core::job::Verdict;
    use conductor_mock::disk::{Disk, Platter};
    use conductor_mock::*;
    use conductor_worker::{Executor, Layout, ResultKey, Run, Worker};
    use std::cell::RefCell;
    use std::rc::Rc;

    pub struct Recorded {
        pub tx: Vec<u8>,
        pub session: [u8; 32],
        pub now_ms: u64,
        pub device_pk: [u8; 32],
        pub model: [u8; 32],
        pub op: u8,
        pub prompt: Vec<u8>,
    }

    struct Key([u8; 32]);
    impl ResultKey for Key {
        fn public_key(&self) -> [u8; 32] {
            public_key(&self.0)
        }
        fn sign(&self, tag: &[u8], msg: &[u8]) -> Option<[u8; 64]> {
            sign(&self.0, tag, msg)
        }
    }

    type Seen = Rc<RefCell<Option<(u8, [u8; 32], Vec<u8>)>>>;
    struct RecExec(Seen);
    impl Executor for RecExec {
        fn run(&mut self, op: u8, model: &[u8; 32], prompt: &[u8], out: &mut [u8]) -> Result<Run, u16> {
            self.0.borrow_mut().get_or_insert((op, *model, prompt.to_vec()));
            let t = b"recorded";
            let n = t.len().min(out.len());
            out[..n].copy_from_slice(&t[..n]);
            Ok(Run { len: n, compute_ms: 1, ttft_ms: 1 })
        }
        fn quote(&self, _q: &conductor_core::frame::QuoteRequest) -> (bool, u32, u32, u8) {
            (true, 1, 1, 0)
        }
    }

    struct Node {
        w: Worker<Disk, Key, RecExec>,
        first: Option<(Vec<u8>, [u8; 32], u64)>,
    }
    impl Remote for Node {
        fn tier(&self) -> Tier {
            Tier::P0
        }
        fn receive(&mut self, tx: &[u8], session: &[u8; 32], now_ms: u64) -> Vec<Vec<u8>> {
            if !tx.starts_with(&conductor_core::frame::QREQ_MAGIC) && self.first.is_none() {
                self.first = Some((tx.to_vec(), *session, now_ms));
            }
            let mut v = vec![];
            self.w.handle(tx, session, now_ms, &mut |f| v.push(f.to_vec()));
            v
        }
    }

    pub fn device() -> Kernel {
        // KR-11: the device's own worker core is provider P0. Remote execution stays off (the default owner policy),
        // no pairing record exists, and the kernel states the node's result key.
        Kernel::new(conductor_core::class::OwnerPolicy::default(), Tier::P0)
    }

    pub fn record(k: &mut Kernel, investigate: bool) -> Recorded {
        let seen: Seen = Rc::new(RefCell::new(None));
        let w = Worker::boot(Disk::new(&Platter::default()), Layout { high_water_lo: 64, epoch_lo: 66 }, Key(WORKER_SEED), RecExec(seen.clone()), public_key(&DEVICE_SEED), Tier::P0).expect("store");
        let mut node = Node { w, first: None };
        let mut h = Box::new(Harness::new());
        let job = if investigate {
            let evidence = vec![Ev { id: 1, class: DataClass::Public, required: true, text: "H1=192.168.50.220->R1=198.51.100.17:443 n=1925 periodic=300s cv=0.03 novel det=beaconing[T1071,sev3,PASS, observe]".into() }];
            JobBuilder { tools: conductor_core::tools::bit::INV_ALL, intent: "What should be checked next?".into(), out_total: 4096, compute_total: 600_000, per_call: 120_000, evidence, ..Default::default() }
        } else {
            let evidence = vec![Ev { id: 1, class: DataClass::Public, required: false, text: "42 connections to 203.0.113.9:443 in 10 min".into() }];
            JobBuilder { tools: 0, l0: Verdict::Benign as u8, out_total: 4096, compute_total: 600_000, per_call: 120_000, evidence, ..Default::default() }
        };
        let _ = k.run(&mut h, &job.encode(), env_with(conductor_core::class::OwnerPolicy::default(), public_key(&WORKER_SEED), Tier::P0), &mut node);
        let (tx, session, now_ms) = node.first.expect("the harness sent no capability");
        let (op, model, prompt) = seen.borrow_mut().take().expect("the node never ran the call");
        Recorded { tx, session, now_ms, device_pk: public_key(&DEVICE_SEED), model, op, prompt }
    }
}
