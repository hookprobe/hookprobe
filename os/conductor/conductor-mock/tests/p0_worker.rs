// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A worker whose compute is the native engine: the device's harness, the capability protocol, the worker
//! (`conductor-worker`), the engine session (`neuro_gguf::p0`) bound by `conductor-p0`, and back through the
//! verifier. No scripted answer anywhere: what comes back is what the integer engine decodes under Neuro's
//! contract from a signed bundle.
//!
//! The model is `tok_build::tiny_qwen3_gguf`: one block, every weight the same. Its answers mean nothing; they
//! are whatever the contract forces when every token scores the same (the lowest allowed token each time), which
//! makes the contract the only thing that shapes them. The last test uses seeded weights instead, so that the
//! answer depends on the arithmetic, and checks that nodes agree bit for bit.
use conductor_core::class::{DataClass, Tier};
use conductor_core::crypto::{public_key, sign, verify};
use conductor_core::harness::{Harness, Outcome as HOutcome};
use conductor_core::job::Verdict;
use conductor_core::verify::Status;
use conductor_mock::disk::{Disk, Platter};
use conductor_mock::*;
use conductor_p0::{code, shown_context, P0Executor};
use conductor_worker::{Executor, Layout, ResultKey, Run, Worker};
use neuro_gguf::hnx::{admit, manifest_for_bundle, Admitted};
use neuro_gguf::p0::{self, Mem, Session};
use neuro_hnx::{build_prefix, kind, scheme, target, Header, Loader, Platform, HEADER_LEN, LEAF_LEN, MAX_SIG};
use neuro_kernels::Simd;
use neuro_lm::qwen3::Layer;

const LAYOUT: Layout = Layout { high_water_lo: 64, epoch_lo: 66 };
const CTX: usize = 8192;
/// The tiny model's tokens are bytes, so its answers are several times longer in tokens than the explainer's.
const MAX_ANSWER: usize = 1600;
const SIGN_SEED: [u8; 32] = [0x77; 32];
const TAG: &[u8] = b"test/hnx";

struct SeedKey([u8; 32]);
impl ResultKey for SeedKey {
    fn public_key(&self) -> [u8; 32] {
        public_key(&self.0)
    }
    fn sign(&self, tag: &[u8], msg: &[u8]) -> Option<[u8; 64]> {
        sign(&self.0, tag, msg)
    }
}

struct Node;
impl Platform for Node {
    fn target(&self) -> u8 {
        target::QEMU_VIRT
    }
    fn features(&self) -> u32 {
        0
    }
    fn engine_abi(&self) -> u16 {
        1
    }
    fn verify(&self, s: u8, digest: &[u8; 32], sig: &[u8]) -> bool {
        s == scheme::ED25519 && sig.try_into().is_ok_and(|sig: &[u8; 64]| verify(&public_key(&SIGN_SEED), TAG, digest, sig))
    }
    fn licence_allowed(&self, spdx: &[u8]) -> bool {
        // HookProbe's licence (ADR 0086).
        spdx == b"LicenseRef-HookProbe-HRL-1.0"
    }
    fn min_svn(&self, _: &[u8; 16]) -> u32 {
        1
    }
}

/// Every byte is a token, plus the end-of-turn token the chat template uses.
fn tokens() -> Vec<Vec<u8>> {
    let mut t: Vec<Vec<u8>> = (0..=255u8).map(|b| vec![b]).collect();
    t.push(b"<|im_end|>".to_vec());
    t
}

/// The same vocabulary as a GGUF spells it: a token there is a UTF-8 string, so a byte above 127 is written as
/// the character with that number (as byte-level vocabularies do). The engine reads only how many there are;
/// the bytes of each token come from the tokenizer section.
fn gguf_tokens() -> Vec<Vec<u8>> {
    let mut t: Vec<Vec<u8>> = (0..=255u8).map(|b| char::from(b).to_string().into_bytes()).collect();
    t.push(b"<|im_end|>".to_vec());
    t
}

fn admitted(seed: Option<u64>) -> Admitted<'static> {
    admitted_bundle(bundle_bytes(seed))
}

/// The tiny model as a bundle payload: model file, tokenizer tables, RoPE pairs, no packed section.
fn bundle_bytes(seed: Option<u64>) -> &'static [u8] {
    let toks = tokens();
    let file = match seed {
        None => tok_build::tiny_qwen3_gguf(&gguf_tokens(), CTX as u32),
        Some(s) => tok_build::tiny_qwen3_gguf_seeded(&gguf_tokens(), CTX as u32, s),
    };
    let tok = tok_build::blob(&tok_build::Source { tokens: toks, merges: vec![], added: vec![256] }, &tok_build::unicode_ranges(), &tok_build::nfc_tables()).unwrap();
    let rope: Vec<u8> = (0..CTX * 16).flat_map(|i| if i % 3 == 0 { [0i32.to_le_bytes(), (1i32 << 30).to_le_bytes()].concat() } else { [(1i32 << 30).to_le_bytes(), 0i32.to_le_bytes()].concat() }).collect();
    tok_build::bundle([&file, &tok, &rope, &[]]).unwrap().leak()
}

/// Build, sign, load in place and admit the tiny model as a bundle: the node's start-up.
fn admitted_bundle(bundle: &'static [u8]) -> Admitted<'static> {
    let mut licence = [0u8; 32];
    licence[..28].copy_from_slice(b"LicenseRef-HookProbe-HRL-1.0");
    let mut h = Header {
        target: target::GENERIC_INT,
        scheme: scheme::ED25519,
        engine_abi: 1,
        segment_log2: 16,
        n_segments: 0,
        model_id: [9; 16],
        model_svn: 1,
        manifest: manifest_for_bundle(bundle, CTX).unwrap(),
        licence,
        source_sha256: [1; 32],
        eval_sha256: [2; 32],
        merkle_root: [0; 32],
        payload_kind: kind::LM_BUNDLE,
    };
    let mut prefix = vec![0u8; HEADER_LEN + bundle.len().div_ceil(1 << 16) * LEAF_LEN + 2 + 64];
    let n = build_prefix(&mut h, bundle, &mut prefix, |d| {
        let mut out = [0u8; MAX_SIG];
        out[..64].copy_from_slice(&sign(&SIGN_SEED, TAG, d)?);
        Some((out, 64))
    })
    .unwrap();
    prefix.truncate(n);
    let prefix: &'static [u8] = prefix.leak();
    // The shared policy on its test channel opens what the gates sign today (Ed25519 over `test/hnx` ‖ digest);
    // on its release channel the same container is refused.
    {
        use neuro_hnx::policy::{Channel, ModelPolicy, Signed, OPEN_WEIGHT_LICENCES};
        let check = |s: &Signed<'_>| s.slhdsa.is_none() && s.ed25519.try_into().is_ok_and(|sig: &[u8; 64]| verify(&public_key(&SIGN_SEED), b"", s.message, sig));
        let policy = |channel| ModelPolicy { channel, target: target::QEMU_VIRT, features: 0, engine_abi: 1, licences: OPEN_WEIGHT_LICENCES, floors: &[], verify: check };
        assert!(Loader::open(prefix, &policy(Channel::Test)).is_ok());
        assert!(Loader::open(prefix, &policy(Channel::Release)).is_err());
    }
    let mut l = Loader::open(prefix, &Node).unwrap();
    let region: &'static mut [u8] = vec![0u8; bundle.len()].leak();
    for i in 0..l.header().n_segments {
        let (s, e) = (i as usize * 65536, ((i as usize + 1) * 65536).min(bundle.len()));
        region[s..e].copy_from_slice(&bundle[s..e]);
        l.accept_in_place(i, region).unwrap();
    }
    admit(&l, region).unwrap()
}

type Exec = P0Executor<'static, Box<dyn FnMut() -> u64>>;

/// The node's compute: one session on the admitted model, serving `model`.
fn executor(model: [u8; 32]) -> Exec {
    executor_on(model, Simd::SCALAR, None)
}

/// The fastest kernels this host has (NEON with dot product on an Apple or A76-class core, AVX2 on x86).
fn fastest() -> Simd {
    #[cfg(target_arch = "aarch64")]
    if std::arch::is_aarch64_feature_detected!("dotprod") {
        // SAFETY: the feature was detected on this CPU just above.
        return unsafe { Simd::neon_dot() };
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if std::arch::is_x86_feature_detected!("avx2") {
        // SAFETY: the host has AVX2, and its OS enables the registers (the macro checks both).
        return unsafe { Simd::avx2() };
    }
    Simd::SCALAR
}

fn executor_on(model: [u8; 32], simd: Simd, seed: Option<u64>) -> Exec {
    let ad: &'static Admitted<'static> = Box::leak(Box::new(admitted(seed)));
    let z = p0::sizes(&ad.hparams, 16);
    let mem = Mem {
        layers: vec![Layer::EMPTY; z.layers].leak(),
        rope: vec![(0, 0); z.rope].leak(),
        kv_vals: vec![0; z.kv_vals].leak(),
        kv_shifts: vec![0; z.kv_shifts].leak(),
        work_i64: vec![0; z.work_i64].leak(),
        work_i8: vec![0; z.work_i8].leak(),
        work_pairs: vec![(0, 0); z.work_pairs].leak(),
        work_i32: vec![0; z.work_i32].leak(),
        ids: vec![0; z.ids].leak(),
        prev: vec![0; z.prev].leak(),
        list: vec![0; 512].leak(),
        out: vec![0; MAX_ANSWER].leak(),
    };
    let session = Session::open(ad, simd, 16, mem).unwrap();
    let mut t = 0u64;
    let clock: Box<dyn FnMut() -> u64> = Box::new(move || {
        t += 3;
        t
    });
    P0Executor::new(session, model, vec![0u32; 1 << 15].leak(), vec![0u8; 1 << 15].leak(), clock).with_max_answer(MAX_ANSWER)
}

struct Real(Worker<Disk, SeedKey, Exec>, Tier);
impl Remote for Real {
    fn tier(&self) -> Tier {
        self.1
    }
    fn receive(&mut self, tx: &[u8], session: &[u8; 32], now_ms: u64) -> Vec<Vec<u8>> {
        let mut v = vec![];
        self.0.handle(tx, session, now_ms, &mut |f| v.push(f.to_vec()));
        v
    }
}

fn node(model: [u8; 32]) -> Real {
    node_as(model, Tier::P1)
}

fn node_as(model: [u8; 32], tier: Tier) -> Real {
    Real(Worker::boot(Disk::new(&Platter::default()), LAYOUT, SeedKey(WORKER_SEED), executor(model), public_key(&DEVICE_SEED), tier).expect("store readable"), tier)
}

/// One device (its capability counter goes on from job to job) and one node.
fn device() -> Kernel {
    Kernel::new(policy_p1(), Tier::P1)
}

fn run(k: &mut Kernel, w: &mut Real, job: &JobBuilder) -> (Report, String) {
    let mut h = Box::new(Harness::new());
    let r = k.run(&mut h, &job.encode(), env_with(policy_p1(), public_key(&WORKER_SEED), Tier::P1), w);
    let summary = String::from_utf8_lossy(h.summary()).into_owned();
    (r, summary)
}

#[test]
fn a_job_runs_on_the_native_engine_through_the_whole_protocol() {
    let (mut k, mut w) = (device(), node(MODEL));
    // With every token scoring the same, the contract alone shapes the answer: "benign", nothing cited. So the
    // job here requires no citation; the next test shows the verifier holding back the same answer when it does.
    let evidence = vec![Ev { id: 1, class: DataClass::Public, required: false, text: "42 connections to 203.0.113.9:443 in 10 min".into() }];
    let job = JobBuilder { tools: 0, l0: Verdict::Benign as u8, out_total: 4096, compute_total: 600_000, per_call: 120_000, evidence, ..Default::default() };
    let (r, summary) = run(&mut k, &mut w, &job);
    let Some(HOutcome::Verified(v)) = r.outcome else { panic!("expected a verified answer, got {:?}", r.outcome) };
    assert_eq!((v.status, v.model_verdict, v.l0_decided), (Status::Valid, Some(Verdict::Benign), true));
    assert!(!summary.is_empty());
    assert_eq!(r.leases_started, r.leases_ended);
    // The engine really ran: prompt passes, answer passes, an answer that ended by itself within its bound.
    let st = w.0.executor().last_stats();
    assert!(st.prefill_passes > 50 && st.passes > 100, "{st:?}");
    assert!((st.tokens as usize) < MAX_ANSWER, "the answer closed under the contract before the bound: {st:?}");

    // A second job on the same node: a new capability, a new counter, and the prompt's identical start is not
    // fed again.
    let (r2, _) = run(&mut k, &mut w, &JobBuilder { job_id: [8; 16], ..job.clone() });
    assert!(matches!(r2.outcome, Some(HOutcome::Verified(v)) if v.status == Status::Valid), "{:?}", r2.outcome);
    assert!(w.0.executor().last_reused() > 100, "reused {}", w.0.executor().last_reused());
    assert!(w.0.executor().last_stats().prefill_passes < st.prefill_passes);
    assert_eq!(w.0.high_water(), 2);
}

/// KR-11: the same job on the device's own worker core (P0) under the default owner policy, remote execution
/// off. The engine, the capability, the worker's gate, the signed result and the verifier are the ones of the
/// test above; what differs is that nothing is leased and nobody was paired. The answer is the LAN node's, byte
/// for byte, because the provider's number is not part of the prompt.
#[test]
fn the_same_job_runs_on_the_devices_own_worker_with_remote_execution_off() {
    let evidence = vec![Ev { id: 1, class: DataClass::Public, required: false, text: "42 connections to 203.0.113.9:443 in 10 min".into() }];
    let job = JobBuilder { tools: 0, l0: Verdict::Benign as u8, out_total: 4096, compute_total: 600_000, per_call: 120_000, evidence, ..Default::default() };
    // Through the owner's LAN node, for comparison.
    let (r_lan, lan_summary) = run(&mut device(), &mut node(MODEL), &job);
    assert!(matches!(r_lan.outcome, Some(HOutcome::Verified(v)) if v.status == Status::Valid));
    // On the device itself.
    let policy = conductor_core::class::OwnerPolicy::default();
    assert!(!policy.remote_enabled);
    let mut k = Kernel::new(policy, Tier::P0);
    let mut w = node_as(MODEL, Tier::P0);
    let mut h = Box::new(Harness::new());
    let r = k.run(&mut h, &job.encode(), env_with(policy, public_key(&WORKER_SEED), Tier::P0), &mut w);
    let Some(HOutcome::Verified(v)) = r.outcome else { panic!("expected a verified answer, got {:?}", r.outcome) };
    assert_eq!((v.status, v.model_verdict, v.l0_decided), (Status::Valid, Some(Verdict::Benign), true));
    assert_eq!(String::from_utf8_lossy(h.summary()), lan_summary, "the device's own worker gives the LAN node's answer");
    assert_eq!((r.leases_started, r.leases_ended, r.sessions_opened.as_slice()), (0, 0, &[Tier::P0][..]));
    assert_eq!(r.sign_requests[0].tier, Tier::P0 as u8);
    assert_eq!(w.0.high_water(), 1, "the worker's replay mark moved: its gate accepted the capability");
    assert!(w.0.executor().last_stats().passes > 100, "the engine ran");
    // What the host is handed at the end renders as the owner's view, naming the model.
    let fin = r.fin.expect("the host saw the job end");
    let shown = conductor_core::abi::decode_shown(&r.fin_payload).expect("the shown answer");
    let mut out = vec![0u8; conductor_core::view::RENDER_MAX];
    let n = conductor_core::view::render(&fin, Some(&shown), None, &MODEL, &mut out).expect("renders");
    let json = String::from_utf8_lossy(&out[..n]).into_owned();
    assert!(json.contains("\"verdict\":\"benign\"") && json.contains("\"decided_by\":\"rule\"") && json.contains("heqk-engine::"), "{json}");
    // A LAN-tier worker with the same key does not serve the device's capability.
    let mut wrong = node(MODEL);
    wrong.1 = Tier::P0; // the mock routes by this; the worker's own gate still serves P1
    let mut h = Box::new(Harness::new());
    let r = k.run(&mut h, &JobBuilder { job_id: [9; 16], ..job.clone() }.encode(), env_with(policy, public_key(&WORKER_SEED), Tier::P0), &mut wrong);
    assert!(!matches!(r.outcome, Some(HOutcome::Verified(_))), "{:?}", r.outcome);
    assert_eq!(wrong.0.high_water(), 0, "nothing ran on the wrong worker");
}

/// The investigation turn through the whole protocol on the native engine: the device's harness asks the node
/// for `INVESTIGATE`, the node's engine answers under the tool-call rules (not the answer contract), and the
/// device reads the answer itself. The tiny model writes free text, so the device concludes that no
/// check was asked; what a real model answers is shown by `hnx-lm job --investigate`.
#[test]
fn an_investigation_job_runs_on_the_native_engine_through_the_whole_protocol() {
    use conductor_core::cap::op;
    use conductor_core::harness::{Did, Investigation, Then};
    use conductor_core::tools::bit;
    let (mut k, mut w) = (device(), node(MODEL));
    let evidence = vec![Ev { id: 1, class: DataClass::Public, required: true, text: "H1=192.168.50.220->R1=198.51.100.17:443 n=1925 periodic=300s cv=0.03 novel det=beaconing[T1071,sev3,PASS, observe]".into() }];
    let job = JobBuilder { tools: bit::INV_ALL, intent: "What should be checked next?".into(), out_total: 4096, compute_total: 600_000, per_call: 120_000, evidence, ..Default::default() };
    let (r, _) = run(&mut k, &mut w, &job);
    assert_eq!(r.outcome, Some(HOutcome::Investigated(Investigation::NoCheck)), "{:?}", r.outcome);
    assert_eq!(r.sign_requests.iter().map(|q| q.operations).collect::<Vec<_>>(), vec![op::INVESTIGATE]);
    assert_eq!(r.sequence.len(), 1);
    assert_eq!((r.sequence[0].did, r.sequence[0].then), (Did::NoCheck, Then::StopNoCheck), "{}", r.sequence_text);
    assert_eq!(r.leases_started, r.leases_ended);
    // The engine ran the investigation path: one pass per token up to Neuro's bound, no closed answer.
    let st = w.0.executor().last_stats();
    assert!(st.prefill_passes > 50 && st.tokens as usize == neuro_contract::inv::MAX_TOKENS as usize && st.pruned_passes == 0, "{st:?}");

    // The same node still answers the explainer's turn, under the answer contract, and a second investigation
    // job finds the head of its prompt in the cache.
    let explain = JobBuilder { job_id: [8; 16], tools: 0, l0: Verdict::Benign as u8, out_total: 4096, compute_total: 600_000, per_call: 120_000, evidence: vec![Ev { id: 1, class: DataClass::Public, required: false, text: "42 connections to 203.0.113.9:443 in 10 min".into() }], ..Default::default() };
    let (r2, _) = run(&mut k, &mut w, &explain);
    assert!(matches!(r2.outcome, Some(HOutcome::Verified(v)) if v.status == Status::Valid), "{:?}", r2.outcome);
    assert!(r2.sign_requests.iter().all(|q| q.operations == op::INFER));
    let (r3, _) = run(&mut k, &mut w, &JobBuilder { job_id: [9; 16], ..job.clone() });
    assert_eq!(r3.outcome, Some(HOutcome::Investigated(Investigation::NoCheck)));
    assert!(w.0.executor().last_reused() > 20, "reused {}", w.0.executor().last_reused());
}

#[test]
fn the_verifier_holds_back_an_engine_answer_that_cites_nothing_required() {
    // The default job marks a fact as required. The tiny model cites nothing, and no engine output is trusted for
    // being well formed: the device's verifier reports the answer incomplete.
    let (mut k, mut w) = (device(), node(MODEL));
    let job = JobBuilder { tools: 0, l0: Verdict::Benign as u8, out_total: 4096, compute_total: 600_000, per_call: 120_000, ..Default::default() };
    let (r, _) = run(&mut k, &mut w, &job);
    assert!(matches!(r.outcome, Some(HOutcome::Verified(v)) if v.status == Status::Incomplete), "{:?}", r.outcome);
}

#[test]
fn the_node_refuses_what_it_does_not_serve() {
    // Another model digest than the one this node admitted: an ERROR frame, and the device aborts the job.
    let (mut k, mut w) = (device(), node([0x99; 32]));
    let job = JobBuilder { tools: 0, out_total: 4096, compute_total: 600_000, per_call: 120_000, ..Default::default() };
    let (r, _) = run(&mut k, &mut w, &job);
    assert!(matches!(r.outcome, Some(HOutcome::Aborted(_))), "{:?}", r.outcome);
    assert_eq!(w.0.executor().last_stats().tokens, 0, "nothing was decoded");

    // The executor alone: not `infer`; a prompt with no context block; a context with no fact.
    let mut e = executor(MODEL);
    let mut out = [0u8; 256];
    assert_eq!(e.run(conductor_core::cap::op::EMBED, &MODEL, b"x", &mut out).err(), Some(code::UNSUPPORTED));
    assert_eq!(e.run(conductor_core::cap::op::INFER, &MODEL, b"tell me a story", &mut out).err(), Some(code::PROMPT));
    let no_fact = format!("{}REST 0 more cards omitted{}Assess this window.", neuro_contract::USER_HEAD, neuro_contract::USER_MID);
    assert_eq!(e.run(conductor_core::cap::op::INFER, &MODEL, no_fact.as_bytes(), &mut out).err(), Some(code::PROMPT));
    // An answer that does not fit the output the capability allows.
    let ok = format!("{}F1 H1->R1:443 n=3{}Assess this window.", neuro_contract::USER_HEAD, neuro_contract::USER_MID);
    assert_eq!(shown_context(ok.as_bytes()), Some(&b"F1 H1->R1:443 n=3"[..]));
    assert_eq!(e.run(conductor_core::cap::op::INFER, &MODEL, ok.as_bytes(), &mut [0u8; 8]).err(), Some(code::OUTPUT));
    let mut big = vec![0u8; 8192];
    let run = e.run(conductor_core::cap::op::INFER, &MODEL, ok.as_bytes(), &mut big).unwrap();
    let text = std::str::from_utf8(&big[..run.len]).unwrap();
    // Tabs wherever the grammar allows white space (the lowest allowed token), and still one whole answer.
    let dense: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    assert!(dense.starts_with("{\"verdict\":\"benign\"") && dense.ends_with('}'), "{text}");
    assert!(run.compute_ms > 0 && run.ttft_ms > 0 && run.ttft_ms <= run.compute_ms);
}

/// What the fleet's verified redundancy stands on (ADR 0071 amendment A3, `conductor_core::quorum`): honest
/// nodes give the same bytes. Three nodes run the same request on the same model with different kernels and
/// different histories; their signed results agree exactly. A node with other weights is a conflict with
/// evidence. The model's weights are drawn from a seed, so tokens score differently and the answer depends on
/// the arithmetic of every pass.
#[test]
fn engine_nodes_agree_bit_for_bit_and_a_wrong_one_is_caught() {
    use conductor_core::crypto::{sha256, TAG_RESULT};
    use conductor_core::frame::{result_message, Usage};
    use conductor_core::quorum::{Outcome, Quorum, Vote};
    let ask = |ctx: &str| format!("{}{ctx}{}Assess this window.", neuro_contract::USER_HEAD, neuro_contract::USER_MID);
    let request = ask("F1 H1->R1:443 n=3 bytes=1200\nF2 H1->R2:53 n=40 bytes=5200\nF3 H2->R1:22 n=1 bytes=90");
    let other = ask("F1 H3->R4:8443 n=7 bytes=300");
    let request_hash = sha256(&[request.as_bytes()]);
    let answer = |e: &mut Exec, prompt: &str| -> (Vec<u8>, Run) {
        let mut out = vec![0u8; 8192];
        let run = e.run(conductor_core::cap::op::INFER, &MODEL, prompt.as_bytes(), &mut out).unwrap();
        out.truncate(run.len);
        (out, run)
    };
    let vote = |i: u8, out: &[u8], run: &Run| -> Vote {
        let seed = sha256(&[b"p0-exact-node", &[i]]);
        let cap_id = [i; 16];
        let (output_hash, usage) = (sha256(&[out]), Usage { in_units: 0, out_units: out.len() as u32, compute_ms: run.compute_ms + u32::from(i), ttft_ms: run.ttft_ms });
        let sig = sign(&seed, TAG_RESULT, &result_message(&cap_id, &request_hash, &output_hash, 1, &usage)).unwrap();
        Vote { worker_pk: public_key(&seed), cap_id, output_hash, seq: 1, usage, sig }
    };

    // Node 1: scalar kernels, first job. Node 2: this host's fastest kernels. Node 3: scalar, after another job,
    // so its cache holds a prompt start it reuses.
    let mut n1 = executor_on(MODEL, Simd::SCALAR, Some(7));
    let (a1, r1) = answer(&mut n1, &request);
    let mut n2 = executor_on(MODEL, fastest(), Some(7));
    let (a2, r2) = answer(&mut n2, &request);
    let mut n3 = executor_on(MODEL, Simd::SCALAR, Some(7));
    let (b3, _) = answer(&mut n3, &other);
    let (a3, r3) = answer(&mut n3, &request);
    assert!(n3.last_reused() > 20 && n1.last_reused() == 0, "{} {}", n3.last_reused(), n1.last_reused());
    assert_ne!(a1, b3, "another context gives another answer: the model is not constant");
    assert_eq!(a1, a2, "scalar and SIMD kernels");
    assert_eq!(a1, a3, "fresh and reused cache");
    let mut q = Quorum::new(request_hash, 3).unwrap();
    q.offer(vote(1, &a1, &r1)).unwrap();
    q.offer(vote(2, &a2, &r2)).unwrap();
    assert_eq!(q.offer(vote(3, &a3, &r3)), Ok(Outcome::Agreed { output_hash: sha256(&[&a1]) }));

    // A node whose weights differ (a corrupted or substituted model that still claims the digest).
    let mut bad = executor_on(MODEL, Simd::SCALAR, Some(8));
    let (w, rw) = answer(&mut bad, &request);
    assert_ne!(w, a1);
    let mut q = Quorum::new(request_hash, 3).unwrap();
    q.offer(vote(1, &a1, &r1)).unwrap();
    let Ok(Outcome::Conflict(c)) = q.offer(vote(4, &w, &rw)) else { panic!("expected a conflict") };
    assert!(c.is_valid_evidence());
    assert_eq!(q.disagrees_with(&sha256(&[&a1])).map(|v| v.cap_id).collect::<Vec<_>>(), vec![[4u8; 16]]);
    println!("exact agreement: {} answer bytes, {} tokens, scalar = SIMD = reused cache; other weights caught", a1.len(), n1.last_stats().tokens);
}

/// The engine as a worker-core job (`conductor_p0::core_job`, ADR 0060 S2): the prompt lies in the window core 0
/// granted, the answer goes to the result window behind a header of counters, and core 0 follows and stops the
/// job through two shared words. The answer is the one the capability path gives for the same prompt.
#[test]
fn the_engine_op_for_a_worker_core() {
    use conductor_p0::core_job::{self, op, refused_with, status, Link, CANCELLED, HEADER};
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    let prompt = format!("{}F1 H1->R1:443 n=3 bytes=1200\nF2 H2->R1:22 n=1 bytes=90{}Assess this window.", neuro_contract::USER_HEAD, neuro_contract::USER_MID);
    // The granted window: other bytes around the prompt.
    let mut window = vec![0xA5u8; 64];
    let at = window.len() as u64;
    window.extend_from_slice(prompt.as_bytes());
    window.extend_from_slice(&[0x5A; 32]);
    let len = prompt.len() as u64;
    let (progress, cancel) = (AtomicU32::new(7), AtomicBool::new(false));
    let mut core = executor_on(MODEL, fastest(), Some(7));
    let mut result = vec![0u8; 8192];

    let link = Link { window: &window, progress: &progress, cancel: &cancel };
    let (st, value) = core_job::run(&mut core, op::ENGINE_INFER, at, len, link, &mut result);
    assert_eq!(st, status::OK);
    let answer = &result[HEADER..HEADER + value as usize];
    let word = |i: usize| u32::from_le_bytes(result[i * 4..i * 4 + 4].try_into().unwrap());
    let stats = core.last_stats();
    assert_eq!((word(0), word(1), word(2), word(3)), (stats.tokens, stats.prefill_passes, stats.passes, 0));
    assert_eq!(progress.load(Ordering::Acquire), stats.tokens, "core 0 saw the last pass");
    // The same bytes as a node answering the same prompt through the capability path, on other kernels.
    let mut node = executor_on(MODEL, Simd::SCALAR, Some(7));
    let mut out = vec![0u8; 8192];
    let run = node.run(conductor_core::cap::op::INFER, &MODEL, prompt.as_bytes(), &mut out).unwrap();
    assert_eq!(answer, &out[..run.len]);

    // What core 0 may get wrong, and what the engine refuses.
    let mut call = |op: u32, a: u64, b: u64, result: &mut [u8], _: &AtomicBool| core_job::run(&mut core, op, a, b, link, result);
    assert_eq!(call(0x7777, at, len, &mut result, &cancel), (status::UNKNOWN_OP, 0));
    assert_eq!(call(op::ENGINE_INFER, at, window.len() as u64, &mut result, &cancel), (status::OUT_OF_WINDOW, 0), "runs past the window");
    assert_eq!(call(op::ENGINE_INFER, u64::MAX, 2, &mut result, &cancel), (status::OUT_OF_WINDOW, 0), "overflows");
    assert_eq!(call(op::ENGINE_INFER, at, len, &mut [0u8; HEADER - 1], &cancel), (status::OUT_OF_WINDOW, 0), "no room for the header");
    let (st, value) = call(op::ENGINE_INFER, 0, 64, &mut result, &cancel);
    assert!(refused_with(st, code::PROMPT) && value == 0, "bytes that are not a prompt: {st:#x}");
    let (st, value) = call(op::ENGINE_INFER, at, len, &mut [0u8; HEADER + 8], &cancel);
    assert!(refused_with(st, code::OUTPUT) && value == 0, "an answer that does not fit is not cut: {st:#x}");

    // Core 0 stops the job: it ends after the pass in flight and returns nothing of an answer.
    cancel.store(true, Ordering::Release);
    result.fill(0);
    let (st, value) = call(op::ENGINE_INFER, at, len, &mut result, &cancel);
    assert_eq!((st, value), (CANCELLED, 0));
    assert!(result[HEADER..].iter().all(|b| *b == 0), "no partial answer in the result window");
    // And the core serves the next job as if nothing had happened: the same bytes again.
    cancel.store(false, Ordering::Release);
    let (st, value) = call(op::ENGINE_INFER, at, len, &mut result, &cancel);
    assert_eq!(st, status::OK);
    assert_eq!(&result[HEADER..HEADER + value as usize], &out[..run.len]);
}

/// Moves a value that is used by one thread at a time into another thread.
struct Handed<T>(T);
// SAFETY: the value is built on the test thread and then used only by the one thread it is moved into.
unsafe impl<T> Send for Handed<T> {}
impl<T> Handed<T> {
    fn take(self) -> T {
        self.0
    }
}

const PAINT: u64 = 0x5AA5_C33C_0FF0_9669;
/// Stack below the caller that is left alone, so the painting and scanning code cannot overwrite itself.
const PAINT_GAP: usize = 2048;

/// Runs `f` and returns how many bytes of stack below this frame it touched (its high-water mark), by painting
/// `span` bytes of unused stack first. A depth under `PAINT_GAP` is reported as `PAINT_GAP`.
#[inline(never)]
fn stack_used<R>(span: usize, f: impl FnOnce() -> R) -> (R, usize) {
    let here = 0u8;
    let top = (std::hint::black_box(&here) as *const u8 as usize) & !7;
    let (lo, hi) = (top - span, top - PAINT_GAP);
    let mut a = lo;
    while a < hi {
        // SAFETY: [lo, hi) lies inside this thread's own stack (the caller made it larger than `span`), below
        // every live frame: nothing reads these words before the callee writes them.
        unsafe { (a as *mut u64).write_volatile(PAINT) };
        a += 8;
    }
    let r = f();
    let mut a = lo;
    // SAFETY: the same range, read back.
    while a < hi && unsafe { (a as *const u64).read_volatile() } == PAINT {
        a += 8;
    }
    assert!(a > lo, "the callee went deeper than the painted span");
    (r, top - a)
}

#[inline(never)]
fn burn(depth: usize) -> usize {
    let a = std::hint::black_box([depth as u8; 1024]);
    if depth == 0 {
        a[0] as usize
    } else {
        burn(depth - 1) + std::hint::black_box(a[depth % 1024] as usize)
    }
}

/// The engine job on a thread of its own. Returns the status, the answer and the stack the job used.
fn job_with_stack_measured(simd: Simd, job_op: u32) -> (u32, Vec<u8>, usize) {
    use conductor_p0::core_job::{self, Link, HEADER};
    use std::sync::atomic::{AtomicBool, AtomicU32};
    let prompt = format!("{}F1 H1->R1:443 n=3 bytes=1200\nF2 H2->R1:22 n=1 bytes=90{}Assess this window.", neuro_contract::USER_HEAD, neuro_contract::USER_MID);
    let handed = Handed((executor_on(MODEL, simd, Some(7)), vec![0u8; 8192], prompt.into_bytes()));
    std::thread::Builder::new()
        .stack_size(1 << 20)
        .spawn(move || {
            let (mut core, mut result, window) = handed.take();
            let (progress, cancel) = (AtomicU32::new(0), AtomicBool::new(false));
            let link = Link { window: &window, progress: &progress, cancel: &cancel };
            let ((st, value), used) = stack_used(256 * 1024, || core_job::run(&mut core, job_op, 0, window.len() as u64, link, &mut result));
            (st, result[HEADER..HEADER + value as usize].to_vec(), used)
        })
        .unwrap()
        .join()
        .unwrap()
}

/// KR-4 drift gate. `aarch64-unknown-none` defaults to `+strict-align`, under which every 16-byte NEON load in
/// the kernels becomes 16 byte loads: the same answers, 2-3x slower (CM5, 2026-12-03: 494 s against 225 s for the
/// reference job). Nothing functional fails, so the build flag and the register bit are read here.
#[test]
fn the_kernel_builds_the_worker_engine_without_strict_align() {
    let kernel = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../kernel");
    let code = |rel: &str, comment: &str| -> String {
        let text = std::fs::read_to_string(kernel.join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"));
        text.lines().map(|l| l.split(comment).next().unwrap_or("")).collect::<Vec<_>>().join("\n")
    };
    let cfg = code("worker-engine/.cargo/config.toml", "#");
    let flags: Vec<&str> = cfg.lines().filter(|l| l.trim_start().starts_with("rustflags")).collect();
    assert!(flags.iter().any(|l| l.contains("target-feature=-strict-align")), "worker-engine rustflags: {flags:?}");
    assert!(!cfg.contains("+strict-align"), "worker-engine config turns strict-align back on");
    // Unaligned loads are only legal with alignment checking off on the core that runs the engine.
    let smp = code("arch-aarch64/src/smp.rs", "//");
    assert!(smp.contains("& !SCTLR_A"), "smp.rs no longer clears SCTLR_EL1.A for worker cores");
    assert!(smp.contains("SCTLR_A: u64 = 1 << 1"), "SCTLR_A is not bit 1");
}

/// KR-5 drift gate: what the kernel's side of a two-core job relies on in the engine, read from its source.
/// The mate is a zeroed page (so `Mate` must stay valid as all zero: `neuro-kernels/tests/pair.rs`), the lead
/// calls the entry with a mate, the helper calls `engine_help`, and the helper maps the lead's stack.
#[test]
fn the_kernel_pairs_two_workers_as_the_engine_expects() {
    let kernel = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../kernel");
    let code = |rel: &str| -> String {
        let text = std::fs::read_to_string(kernel.join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"));
        text.lines().map(|l| l.split("//").next().unwrap_or("")).collect::<Vec<_>>().join("\n")
    };
    let smp = code("arch-aarch64/src/smp.rs");
    assert!(smp.contains("static mut MATE_PAGE: MatePage = MatePage([0; 512]);"), "the mate page is no longer a zeroed static");
    assert!(smp.contains("addr_of!(CORES[lead])"), "the helper no longer maps the lead's CoreShared (its stack)");
    let engine = code("worker-engine/src/main.rs");
    assert!(engine.contains("engine_infer_kept_mate(&args, kept, env.mate"), "the lead no longer passes the mate");
    assert!(engine.contains("engine_help(env.mate"), "the helper no longer calls engine_help on the mate");
    // The kernel's page is far larger than the slots, and all zero.
    assert_eq!(std::mem::size_of::<neuro_kernels::pair::Mate>(), 32);
}

/// The stack a worker core gets (`os/kernel/arch-aarch64/src/smp.rs`, `STACK_SIZE`), and what of it the engine
/// job may use: the rest is for the worker executive's own frames and an exception entry.
const WORKER_STACK: usize = 16 * 1024;
const ENGINE_STACK_BUDGET: usize = 12 * 1024;

#[test]
fn the_engine_job_fits_a_worker_core_stack() {
    // The measurement measures: nine frames of a little over 1 KiB each.
    let (_, cal) = std::thread::Builder::new().stack_size(1 << 20).spawn(|| stack_used(256 * 1024, || burn(8))).unwrap().join().unwrap();
    assert!(cal >= 9 * 1024, "the stack measurement saw only {cal} bytes of a 9 KiB recursion");
    use conductor_p0::core_job::op;
    let (st, fast, used_fast) = job_with_stack_measured(fastest(), op::ENGINE_INFER);
    let (st2, scalar, used_scalar) = job_with_stack_measured(Simd::SCALAR, op::ENGINE_INFER);
    assert_eq!((st, st2), (0, 0));
    assert_eq!(fast, scalar, "the same answer on both kernel sets");
    println!("engine job stack: {used_fast} bytes (fastest kernels), {used_scalar} bytes (scalar); worker stack {WORKER_STACK}");
    // The investigation turn's job, held to the same budget.
    let (st, inv_fast, inv_used_fast) = job_with_stack_measured(fastest(), op::ENGINE_INVESTIGATE);
    let (st2, inv_scalar, inv_used_scalar) = job_with_stack_measured(Simd::SCALAR, op::ENGINE_INVESTIGATE);
    assert_eq!((st, st2), (0, 0));
    assert_eq!(inv_fast, inv_scalar, "the same investigation answer on both kernel sets");
    println!("investigation job stack: {inv_used_fast} bytes (fastest kernels), {inv_used_scalar} bytes (scalar)");
    let (used_fast, used_scalar) = (used_fast.max(inv_used_fast), used_scalar.max(inv_used_scalar));
    // The bound is checked where it means something: an optimised build for the device's architecture. An
    // unoptimised build uses several times more and is not what a device runs.
    if cfg!(all(target_arch = "aarch64", not(debug_assertions))) {
        assert!(used_fast.max(used_scalar) <= ENGINE_STACK_BUDGET, "the engine job used {used_fast}/{used_scalar} bytes of stack; budget {ENGINE_STACK_BUDGET} of {WORKER_STACK}");
    }
}

// ---------------------------------------------------------------- the entry over raw regions (ADR 0060 S2b)

mod entry {
    use super::*;
    use conductor_engine_entry::{self as ee, arena_need, engine_infer, InferArgs, Limits};
    use conductor_p0::core_job::{op, refused_with, status, Link, CANCELLED, HEADER};
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    const LIMITS: Limits = Limits { max_ctx: CTX as u32, max_answer: MAX_ANSWER as u32 };

    fn prompt() -> Vec<u8> {
        format!("{}F1 H1->R1:443 n=3 bytes=1200\nF2 H2->R1:22 n=1 bytes=90{}Assess this window.", neuro_contract::USER_HEAD, neuro_contract::USER_MID).into_bytes()
    }

    /// The answer the capability path gives for the same model and prompt.
    fn reference() -> Vec<u8> {
        let mut node = executor_on(MODEL, Simd::SCALAR, Some(7));
        let mut out = vec![0u8; 8192];
        let run = node.run(conductor_core::cap::op::INFER, &MODEL, &prompt(), &mut out).unwrap();
        out[..run.len].to_vec()
    }

    struct Call<'a> {
        model: &'a [u8],
        arena: &'a mut [u8],
        window: &'a [u8],
        result: &'a mut [u8],
        cancel: bool,
        limits: Limits,
        op: u32,
        path: u32,
    }

    /// Through the C entry, as an engine image's stub would call it. Returns status, value, progress word.
    fn call(c: Call) -> (u32, u64, u32) {
        call_on(c, None)
    }

    /// The same, through the entry that keeps the cache when `kept` is given.
    fn call_on(c: Call, kept: Option<&mut ee::Kept>) -> (u32, u64, u32) {
        let (progress, cancel) = (AtomicU32::new(9), AtomicBool::new(c.cancel));
        let mut value = u64::MAX;
        let args = InferArgs {
            model: c.model.as_ptr(),
            model_len: c.model.len() as u64,
            arena: c.arena.as_mut_ptr(),
            arena_len: c.arena.len() as u64,
            window: c.window.as_ptr(),
            window_len: c.window.len() as u64,
            result: c.result.as_mut_ptr(),
            result_len: c.result.len() as u64,
            progress: &progress,
            cancel: &cancel,
            value: &mut value,
            a: 0,
            b: c.window.len() as u64,
            limits: c.limits,
            op: c.op,
            path: c.path,
        };
        // SAFETY: the regions are live, distinct slices of the stated lengths; the words are live; SDOT is
        // passed only when the host has it (`sdot()`).
        let st = match kept {
            None => unsafe { engine_infer(&args) },
            // SAFETY: as above; the block is live, and the tests keep the promise about the arena except where
            // they say they break it.
            Some(k) => unsafe { ee::engine_infer_kept(&args, k) },
        };
        (st, value, progress.load(Ordering::Acquire))
    }

    /// Windows of one device: the same framing, another context each.
    fn windows() -> Vec<Vec<u8>> {
        ["F1 H1->R1:443 n=3 bytes=1200\nF2 H2->R1:22 n=1 bytes=90", "F1 H3->R2:53 n=40 bytes=3100", "F1 H1->R1:443 n=3 bytes=1200\nF2 H4->R3:8443 n=2 bytes=640\nF3 H2->R1:22 n=1 bytes=90"]
            .iter()
            .map(|ctx| format!("{}{ctx}{}Assess this window.", neuro_contract::USER_HEAD, neuro_contract::USER_MID).into_bytes())
            .collect()
    }

    /// An investigation request as the device writes it (`neuro_contract::inv::write_prompt`): Neuro's system
    /// prompt with the five tools, then the context and the question.
    fn inv_prompt(context: &str) -> Vec<u8> {
        let mut buf = vec![0u8; 16384];
        let mut out = neuro_contract::Out::new(&mut buf);
        neuro_contract::inv::write_prompt(neuro_contract::Lang::En, context.as_bytes(), b"What should be checked next?", &mut out).unwrap();
        let n = out.n;
        buf.truncate(n);
        buf
    }

    /// The investigation answer of the reference decoder (`neuro_lm::decode::generate_tool`, the function the
    /// fidelity run compares with llama-server) on the same model: its tokens and its text.
    fn inv_reference(prompt: &[u8]) -> (usize, Vec<u8>) {
        use neuro_lm::qwen3::{Kv, Work};
        let ad = admitted(Some(7));
        let tables = ad.bundle.unwrap();
        let z = p0::sizes(&ad.hparams, 16);
        let layers: Vec<Layer> = (0..z.layers).map(|i| neuro_gguf::qwen3::layer(&ad.gguf, &ad.hparams, i).unwrap()).collect();
        let mut rope = vec![(0, 0); z.rope];
        tables.rope_into(&mut rope).unwrap();
        let model = neuro_gguf::qwen3::model(&ad.gguf, &ad.hparams, &layers, &rope).unwrap();
        let tok = neuro_lm::tok::Tokenizer::new(tables.tokenizer).unwrap();
        let (mut vals, mut shifts) = (vec![0; z.kv_vals], vec![0; z.kv_shifts]);
        let mut kv = Kv { vals: &mut vals, shifts: &mut shifts };
        let (mut a, mut b, mut c, mut e) = (vec![0; z.work_i64], vec![0; z.work_i8], vec![(0, 0); z.work_pairs], vec![0; z.work_i32]);
        let mut work = Work::new(&ad.hparams.dims, 16, &mut a, &mut b, &mut c, &mut e).unwrap();
        let mut ids = vec![0u32; CTX];
        let n = tok.encode_nfc(prompt, &mut ids, &mut vec![0u32; 1 << 15], &mut vec![0u8; 1 << 15]).unwrap();
        let eog = [tok.added_id(b"<|im_end|>").unwrap()];
        let max = neuro_contract::inv::MAX_TOKENS as usize;
        let mut out = vec![0u32; max];
        let got = neuro_lm::decode::generate_tool(&model, Simd::SCALAR, &tok, &ids[..n], &eog, &[], &mut kv, &mut work, max, &mut out).unwrap();
        let text_ids = if out[..got].last() == Some(&eog[0]) { &out[..got - 1] } else { &out[..got] };
        let mut text = vec![0u8; 4 * max];
        let len = tok.decode(text_ids, &mut text).unwrap();
        text.truncate(len);
        (got, text)
    }

    /// ADR 0060 S2 for the second turn: the investigation answer (free text or one tool call) as a job on a
    /// worker core, through the same C entry and the same windows as the explainer's.
    #[test]
    fn the_investigation_turn_on_a_worker_core() {
        let model = bundle_bytes(Some(7));
        let need = arena_need(model, LIMITS).unwrap() as usize;
        let cards = "F1 H1->R1:443 n=3 bytes=1200\nF2 H2->R1:22 n=1 bytes=90";
        // The two calls of one investigation: the first check, then the same context with the tool's result.
        let first = inv_prompt(cards);
        let second = inv_prompt(&format!("{cards}\nRESULT lookup_reputation R1: listed on two feeds"));
        let (want_tokens, want_first) = inv_reference(&first);
        let (_, want_second) = inv_reference(&second);
        assert!(want_tokens > 1 && !want_first.is_empty());
        println!("investigation: reference answer {want_tokens} tokens, {} bytes", want_first.len());

        let mut arena = vec![0u8; need];
        let mut result = vec![0u8; 8192];
        let paths = paths();
        let word = |r: &[u8], i: usize| u32::from_le_bytes(r[i * 4..i * 4 + 4].try_into().unwrap());

        // Stateless, on each kernel set: the reference decoder's bytes, and the header says what was done.
        for &path in &paths {
            result.fill(0);
            let (st, value, progress) = call(Call { model, arena: &mut arena, window: &first, result: &mut result, cancel: false, limits: LIMITS, op: op::ENGINE_INVESTIGATE, path });
            assert_eq!(st, status::OK, "path {path}");
            assert_eq!(&result[HEADER..HEADER + value as usize], &want_first[..], "path {path}: the reference decoder's answer");
            assert_eq!(word(&result, 0) as usize, want_tokens, "answer tokens");
            assert!(word(&result, 1) > 0 && word(&result, 2) as usize == want_tokens - 1, "prompt passes, then one pass per further token");
            assert_eq!(word(&result, 3), 0, "nothing kept by the stateless entry");
            assert!((want_tokens - 1..=want_tokens).contains(&(progress as usize)), "core 0 followed the job: {progress} of {want_tokens}");
        }
        // The op is honoured: the explainer's answer to the same bytes is another answer (it is held to the
        // answer contract; this one is free text).
        let (st, value, _) = call(Call { model, arena: &mut arena, window: &first, result: &mut result, cancel: false, limits: LIMITS, op: op::ENGINE_INFER, path: paths[0] });
        assert_eq!(st, status::OK);
        let explained = result[HEADER..HEADER + value as usize].to_vec();
        assert_ne!(explained, want_first);

        // With the cache kept, the second call of an investigation does not feed the system prompt, the tools
        // or the cards again, and answers the same bytes as from an empty cache.
        let mut kept = ee::Kept::EMPTY;
        let mut job = |kept: &mut ee::Kept, window: &[u8], op: u32, path: u32, cancel: bool| {
            result.fill(0);
            let (st, value, _) = call_on(Call { model, arena: &mut arena, window, result: &mut result, cancel, limits: LIMITS, op, path }, Some(kept));
            (st, result[HEADER..HEADER + value as usize].to_vec(), u32::from_le_bytes(result[12..16].try_into().unwrap()) as usize)
        };
        let (st, got, reused) = job(&mut kept, &first, op::ENGINE_INVESTIGATE, paths[0], false);
        assert_eq!((st, &got, reused), (status::OK, &want_first, 0));
        let (st, got, reused) = job(&mut kept, &second, op::ENGINE_INVESTIGATE, paths[1 % paths.len()], false);
        assert_eq!((st, &got), (status::OK, &want_second), "the second call, from the kept cache");
        let head = first.len() - "What should be checked next?".len() - neuro_contract::USER_MID.len() - neuro_contract::CHAT_ASSISTANT.len();
        assert!(reused >= head - 8, "the second call fed its head again: reused {reused} of a shared {head}");
        println!("investigation: prompt {} bytes; second call reused {reused} tokens", second.len());

        // The explainer's job after it, over the same kept cache: its own bytes (the two turns share the chat
        // head only, and the cache says so).
        let (st, got, _) = job(&mut kept, &first, op::ENGINE_INFER, paths[0], false);
        assert_eq!((st, &got), (status::OK, &explained));

        // Core 0 stops an investigation job: nothing of an answer, and the next job is as before.
        let (st, got, _) = job(&mut kept, &second, op::ENGINE_INVESTIGATE, paths[0], true);
        assert_eq!((st, got.len()), (CANCELLED, 0));
        let (st, got, _) = job(&mut kept, &second, op::ENGINE_INVESTIGATE, paths[0], false);
        assert_eq!((st, &got), (status::OK, &want_second), "after a cancelled job");

        // A context with no fact card is not sent to the model in this turn either; bytes that are not a
        // prompt are refused; an answer that does not fit is not cut.
        let (st, _, _) = job(&mut kept, &inv_prompt("REST 3 more flows"), op::ENGINE_INVESTIGATE, paths[0], false);
        assert!(refused_with(st, conductor_p0::code::PROMPT), "{st:#x}");
        let (st, _, _) = job(&mut kept, &[0xA5; 64], op::ENGINE_INVESTIGATE, paths[0], false);
        assert!(refused_with(st, conductor_p0::code::PROMPT), "{st:#x}");
        let mut small = vec![0u8; HEADER + 2];
        let (st, value, _) = call(Call { model, arena: &mut arena, window: &first, result: &mut small, cancel: false, limits: LIMITS, op: op::ENGINE_INVESTIGATE, path: paths[0] });
        assert!(refused_with(st, conductor_p0::code::OUTPUT) && value == 0, "{st:#x}");
        // A number that is neither turn (the kernel's own ENGINE_LOAD is 0x0101) is still unknown here.
        let (st, _, _) = call(Call { model, arena: &mut arena, window: &first, result: &mut result, cancel: false, limits: LIMITS, op: 0x0101, path: paths[0] });
        assert_eq!(st, status::UNKNOWN_OP);
    }

    #[test]
    fn the_cache_is_kept_between_calls() {
        let model = bundle_bytes(Some(7));
        let need = arena_need(model, LIMITS).unwrap() as usize;
        let windows = windows();
        let mut result = vec![0u8; 8192];
        // What each window's answer is from an empty cache.
        let mut scratch = vec![0u8; need];
        let want: Vec<Vec<u8>> = windows
            .iter()
            .map(|w| {
                let (st, value, _) = call(Call { model, arena: &mut scratch, window: w, result: &mut result, cancel: false, limits: LIMITS, op: op::ENGINE_INFER, path: ee::path::SCALAR });
                assert_eq!(st, status::OK);
                result[HEADER..HEADER + value as usize].to_vec()
            })
            .collect();
        assert!(want[0] != want[1] && want[1] != want[2], "the windows have different answers");

        let mut arena = vec![0xEEu8; need + 1];
        let mut kept = ee::Kept::EMPTY;
        let mut other = vec![0u8; 8192];
        let paths = paths();
        // One job: status, the answer, prompt tokens not fed again.
        let mut job = |arena: &mut [u8], kept: &mut ee::Kept, i: usize, path: u32, cancel: bool| {
            result.fill(0);
            let (st, value, _) = call_on(Call { model, arena, window: &windows[i], result: &mut result, cancel, limits: LIMITS, op: op::ENGINE_INFER, path }, Some(kept));
            let reused = u32::from_le_bytes(result[12..16].try_into().unwrap());
            (st, result[HEADER..HEADER + value as usize].to_vec(), reused)
        };

        let (st, got, reused) = job(&mut arena[..need], &mut kept, 0, paths[0], false);
        assert_eq!((st, &got, reused), (status::OK, &want[0], 0), "nothing kept before the first job");
        let after_first = kept.tokens();
        assert!(after_first > 0);
        // The next jobs find the shared start in the cache, whichever kernels wrote it, and answer the same bytes.
        let mut shared = 0;
        for (n, i) in [1usize, 2, 0, 2].into_iter().enumerate() {
            let (st, got, reused) = job(&mut arena[..need], &mut kept, i, paths[(n + 1) % paths.len()], false);
            assert_eq!((st, &got), (status::OK, &want[i]), "job {n} on window {i}");
            assert!(reused > 20, "job {n} fed its whole prompt again (reused {reused})");
            shared = reused;
        }

        // A job core 0 stops and a job that is refused leave a cache the next job can use.
        let (st, got, _) = job(&mut arena[..need], &mut kept, 1, paths[0], true);
        assert_eq!((st, got.len()), (CANCELLED, 0));
        let (st, got, reused) = job(&mut arena[..need], &mut kept, 0, paths[0], false);
        assert_eq!((st, &got), (status::OK, &want[0]), "after a cancelled job");
        assert!(reused > 20, "after a cancelled job: reused {reused}");
        let (st, _, _) = call_on(Call { model, arena: &mut arena[..need], window: &[0xA5; 64], result: &mut other, cancel: false, limits: LIMITS, op: op::ENGINE_INFER, path: paths[0] }, Some(&mut kept));
        assert!(refused_with(st, conductor_p0::code::PROMPT));
        let (st, got, reused) = job(&mut arena[..need], &mut kept, 2, paths[0], false);
        assert_eq!((st, &got), (status::OK, &want[2]), "after a refused job");
        assert!(reused > 20, "after a refused job: reused {reused}");

        // The stateless entry does not look at what is there, and what it leaves is not taken for a kept cache
        // by a caller who clears the block, as the contract says.
        let (st, value, _) = call(Call { model, arena: &mut arena[..need], window: &windows[1], result: &mut other, cancel: false, limits: LIMITS, op: op::ENGINE_INFER, path: paths[0] });
        assert_eq!((st, &other[HEADER..HEADER + value as usize]), (status::OK, &want[1][..]));
        kept = ee::Kept::EMPTY;
        let (st, got, reused) = job(&mut arena[..need], &mut kept, 0, paths[0], false);
        assert_eq!((st, &got, reused), (status::OK, &want[0], 0), "a cleared block: an empty cache");

        // Another model of the same length takes over the arena and the block (two fine-tunes of one base
        // model on a device: same sizes, other weights). Nothing of the first model's cache is used: the
        // answer is that model's own from an empty cache, and afterwards the cache is its own.
        let twin = bundle_bytes(Some(8));
        assert!(twin.len() == model.len() && twin != model, "the twin has the same length and other bytes");
        let twin_job = |arena: &mut [u8], kept: Option<&mut ee::Kept>, i: usize| {
            let mut r = vec![0u8; 8192];
            let (st, value, _) = call_on(Call { model: twin, arena, window: &windows[i], result: &mut r, cancel: false, limits: LIMITS, op: op::ENGINE_INFER, path: paths[0] }, kept);
            (st, r[HEADER..HEADER + value as usize].to_vec(), u32::from_le_bytes(r[12..16].try_into().unwrap()))
        };
        let (st, twin_want, _) = twin_job(&mut scratch, None, 0);
        assert_eq!(st, status::OK);
        assert!(twin_want != want[0], "the twin answers differently");
        assert!(kept.tokens() > 20, "the first model's cache is in the block");
        let (st, got, reused) = twin_job(&mut arena[..need], Some(&mut kept), 0);
        assert_eq!((st, &got, reused), (status::OK, &twin_want, 0), "the twin took nothing from the other model's cache");
        let (st, got, reused) = twin_job(&mut arena[..need], Some(&mut kept), 0);
        assert_eq!((st, &got), (status::OK, &twin_want));
        assert!(reused > 20, "the twin's own cache is kept: {reused}");
        let (st, got, reused) = job(&mut arena[..need], &mut kept, 0, paths[0], false);
        assert_eq!((st, &got, reused), (status::OK, &want[0], 0), "back to the first model: an empty cache again");

        // A block that does not describe the call is not used: the arena somewhere else, another model length.
        let (st, got, reused) = job(&mut arena[1..], &mut kept, 1, paths[0], false);
        assert_eq!((st, &got, reused), (status::OK, &want[1], 0), "the arena moved");
        let (st, got, reused) = job(&mut arena[1..], &mut kept, 2, paths[0], false);
        assert_eq!((st, &got), (status::OK, &want[2]));
        assert!(reused > 20 && shared > 20, "kept again at the new place: {reused}");

        // A caller that breaks the promise (the arena overwritten, the block left) gets an answer or a refusal
        // that may be wrong, and no fault: every kept byte is an integer.
        arena.fill(0x5A);
        let (st, _, _) = job(&mut arena[1..], &mut kept, 0, paths[0], false);
        assert!(st == status::OK || st & status::REFUSED != 0, "{st:#x}");
        // And the block is a required region of this entry.
        let args = std::mem::MaybeUninit::<InferArgs>::zeroed();
        // SAFETY: a null block is refused before the arguments are read.
        assert!(refused_with(unsafe { ee::engine_infer_kept(args.as_ptr(), std::ptr::null_mut()) }, ee::code::NULL));
    }

    /// Every kernel set this host has, the slowest first: on the x86 machines of CI the scalar one and AVX2.
    fn paths() -> Vec<u32> {
        let mut p = vec![ee::path::SCALAR];
        if cfg!(all(target_arch = "aarch64", target_feature = "neon")) {
            p.push(ee::path::NEON);
        }
        if fastest().is_neon() {
            p.push(ee::path::SDOT);
        }
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if std::arch::is_x86_feature_detected!("avx2") {
            p.push(ee::path::AVX2);
        }
        p
    }

    #[test]
    fn raw_regions_in_the_same_bytes_out() {
        let model = bundle_bytes(Some(7));
        let need = arena_need(model, LIMITS).unwrap() as usize;
        let want = reference();
        let window = prompt();
        // What is in the arena before a call does not matter, and neither does where it starts.
        let mut arena = vec![0xEEu8; need + 1];
        let mut result = vec![0u8; 8192];
        for path in paths() {
            for skew in [0usize, 1] {
                result.fill(0);
                let (st, value, progress) = call(Call { model, arena: &mut arena[skew..], window: &window, result: &mut result, cancel: false, limits: LIMITS, op: op::ENGINE_INFER, path });
                assert_eq!(st, status::OK, "path {path} skew {skew}");
                assert_eq!(&result[HEADER..HEADER + value as usize], &want[..], "path {path} skew {skew}: the capability path's bytes");
                let word = |i: usize| u32::from_le_bytes(result[i * 4..i * 4 + 4].try_into().unwrap());
                assert_eq!(progress, word(0), "core 0 saw the last pass");
                assert_eq!(word(3), 0, "a call starts from an empty cache");
            }
        }
        // The safe form, on the same arena as the calls above left it.
        let (progress, cancel) = (AtomicU32::new(0), AtomicBool::new(false));
        result.fill(0);
        let (st, value) = ee::run(ee::Job { model, arena: &mut arena, limits: LIMITS, simd: fastest(), op: op::ENGINE_INFER, a: 0, b: window.len() as u64, link: Link { window: &window, progress: &progress, cancel: &cancel }, result: &mut result });
        assert_eq!((st, &result[HEADER..HEADER + value as usize]), (status::OK, &want[..]));
    }

    #[test]
    fn the_header_alone_bounds_the_memory() {
        // Core 0 reads the 256-byte signed header, then decides; the payload is still on storage.
        let model = bundle_bytes(Some(7));
        let m = manifest_for_bundle(model, CTX).unwrap();
        let declared = ee::Declared { payload_bytes: m.payload_bytes, arena_bytes: m.arena_bytes, state_bytes_per_session: m.state_bytes_per_session, max_context: m.max_context };
        for max_answer in [0, 1, MAX_ANSWER as u32, ee::MAX_ANSWER_LIMIT] {
            let limits = Limits { max_answer, ..LIMITS };
            let r = ee::reserve(declared, limits).unwrap();
            let need = arena_need(model, limits).unwrap();
            assert!(r.arena >= need, "answer bound {max_answer}: reserved {} for a need of {need}", r.arena);
            // Not a loose bound: the spare is the layer table's allowance and the page rounding.
            let spare = (ee::RESERVED_LAYERS * std::mem::size_of::<neuro_lm::qwen3::Layer>()) as u64 + ee::PAGE;
            assert!(r.arena - need < spare, "answer bound {max_answer}: {} over a need of {need}", r.arena - need);
            assert!(r.model >= model.len() as u64 && r.model - (model.len() as u64) < ee::PAGE);
            assert_eq!((r.model % ee::PAGE, r.arena % ee::PAGE, r.total()), (0, 0, r.model + r.arena));
        }
        // A job in an arena of exactly the reserved size runs.
        let r = ee::reserve(declared, LIMITS).unwrap();
        let (window, mut arena, mut result) = (prompt(), vec![0u8; r.arena as usize], vec![0u8; 8192]);
        let (st, value, _) = call(Call { model, arena: &mut arena, window: &window, result: &mut result, cancel: false, limits: LIMITS, op: op::ENGINE_INFER, path: ee::path::SCALAR });
        assert_eq!((st, &result[HEADER..HEADER + value as usize]), (status::OK, &reference()[..]));

        // Two models on one core, one at a time: both regions, one arena.
        let both = r.sharing_arena(ee::Reserve { model: 3 * ee::PAGE, arena: r.arena + ee::PAGE });
        assert_eq!((both.model, both.arena), (r.model + 3 * ee::PAGE, r.arena + ee::PAGE));
        // Limits that are not the header's context, or out of range, reserve nothing.
        for bad in [Limits { max_ctx: CTX as u32 / 2, ..LIMITS }, Limits { max_ctx: 0, ..LIMITS }, Limits { max_answer: ee::MAX_ANSWER_LIMIT + 1, ..LIMITS }] {
            assert!(refused_with(ee::reserve(declared, bad).unwrap_err(), ee::code::LIMITS));
        }
        assert!(refused_with(ee::reserve(ee::Declared { payload_bytes: 0, ..declared }, LIMITS).unwrap_err(), ee::code::LIMITS));
        // A header that declares the largest values does not overflow.
        let huge = ee::reserve(ee::Declared { payload_bytes: u64::MAX, arena_bytes: u32::MAX, state_bytes_per_session: u32::MAX, max_context: u32::MAX }, Limits { max_ctx: u32::MAX, max_answer: 0 }).unwrap();
        assert!(huge.total() >= huge.model);
    }

    #[test]
    fn what_the_entry_refuses() {
        let model = bundle_bytes(Some(7));
        let need = arena_need(model, LIMITS).unwrap() as usize;
        let window = prompt();
        let mut arena = vec![0u8; need];
        let mut result = vec![0u8; 8192];
        macro_rules! refuse {
            ($what:literal, $code:expr, $($field:ident: $v:expr),*) => {{
                result.fill(0);
                let (st, value, _) = call(Call { $($field: $v,)* ..Call { model, arena: &mut arena, window: &window, result: &mut result, cancel: false, limits: LIMITS, op: op::ENGINE_INFER, path: ee::path::SCALAR } });
                assert!(refused_with(st, $code), "{}: {st:#x}", $what);
                assert_eq!(value, 0, "{}", $what);
            }};
        }
        let mut small = vec![0u8; need / 2];
        refuse!("an arena that is too small", ee::code::ARENA, arena: &mut small);
        refuse!("no arena", ee::code::ARENA, arena: &mut []);
        refuse!("a cut model region", ee::code::MODEL, model: &model[..model.len() - 1]);
        let mut bent = model.to_vec();
        bent[..8].fill(0xFF);
        refuse!("a region that is not a bundle", ee::code::MODEL, model: &bent);
        refuse!("another context than the tables were made for", ee::code::MODEL, limits: Limits { max_ctx: CTX as u32 * 2, ..LIMITS });
        refuse!("an answer bound out of range", ee::code::LIMITS, limits: Limits { max_answer: ee::MAX_ANSWER_LIMIT + 1, ..LIMITS });
        refuse!("a kernel set no build has", ee::code::KERNELS, path: 4);
        refuse!("bytes that are not a prompt", conductor_p0::code::PROMPT, window: &[0xA5; 64]);
        assert!(result[HEADER..].iter().all(|b| *b == 0), "a refusal writes no answer");

        let (st, value, _) = call(Call { model, arena: &mut arena, window: &window, result: &mut result, cancel: false, limits: LIMITS, op: 0x7777, path: ee::path::SCALAR });
        assert_eq!((st, value), (status::UNKNOWN_OP, 0));
        let (st, value, _) = call(Call { model, arena: &mut arena, window: &window, result: &mut result, cancel: true, limits: LIMITS, op: op::ENGINE_INFER, path: ee::path::SCALAR });
        assert_eq!((st, value), (CANCELLED, 0), "core 0 had already stopped it");
        // SAFETY: a null argument block is refused before anything is read.
        assert!(refused_with(unsafe { engine_infer(std::ptr::null()) }, ee::code::NULL));
        assert!(refused_with(arena_need(&bent, LIMITS).unwrap_err(), ee::code::MODEL));
    }

    /// The entry with a second core (`engine_infer_kept_mate`, `engine_help`). The tiny model's matrices are
    /// `Q8_0` in the file's own layout, which is not cut by rows, so this is the entry's plumbing: the answer
    /// and the kept cache are those of the one-core entry while a helper serves, and the refusals hold.
    /// That cut matrices give the same numbers is `neuro-lm/tests/qwen3_kq.rs` and `neuro-gguf/tests/gguf.rs`.
    #[test]
    fn the_entry_with_a_second_core_answers_as_the_entry_with_one() {
        let model = bundle_bytes(Some(7));
        let need = arena_need(model, LIMITS).unwrap() as usize;
        let mate = neuro_kernels::pair::Mate::new();
        let stop = AtomicBool::new(false);
        let (mut arena1, mut arena2) = (vec![0u8; need], vec![0u8; need]);
        let (mut kept1, mut kept2) = (ee::Kept::EMPTY, ee::Kept::EMPTY);
        std::thread::scope(|sc| {
            // SAFETY: both point to live values that outlive the scope; a hosted thread shares the address
            // space and has FP/SIMD.
            let helper = sc.spawn(|| unsafe { ee::engine_help(&mate, &stop) });
            for (i, window) in windows().iter().enumerate() {
                let (mut r1, mut r2) = (vec![0u8; 8192], vec![0u8; 8192]);
                let one = call_on(Call { model, arena: &mut arena1, window, result: &mut r1, cancel: false, limits: LIMITS, op: op::ENGINE_INFER, path: ee::path::SCALAR }, Some(&mut kept1));
                let (progress, cancel) = (AtomicU32::new(9), AtomicBool::new(false));
                let mut value = u64::MAX;
                let args = InferArgs {
                    model: model.as_ptr(),
                    model_len: model.len() as u64,
                    arena: arena2.as_mut_ptr(),
                    arena_len: arena2.len() as u64,
                    window: window.as_ptr(),
                    window_len: window.len() as u64,
                    result: r2.as_mut_ptr(),
                    result_len: r2.len() as u64,
                    progress: &progress,
                    cancel: &cancel,
                    value: &mut value,
                    a: 0,
                    b: window.len() as u64,
                    limits: LIMITS,
                    op: op::ENGINE_INFER,
                    path: ee::path::SCALAR,
                };
                // SAFETY: live, distinct regions of the stated lengths; live words; a live block and mate.
                let st = unsafe { ee::engine_infer_kept_mate(&args, &mut kept2, &mate) };
                assert_eq!((st, value, progress.load(Ordering::Acquire)), one, "window {i}");
                assert_eq!(st, status::OK);
                assert_eq!(r1, r2, "window {i}: header and answer");
                assert_eq!(kept1.tokens(), kept2.tokens(), "window {i}: the kept cache");
                // Null pointers are refused before anything is read.
                // SAFETY: as above, with one null each.
                unsafe {
                    assert!(refused_with(ee::engine_infer_kept_mate(&args, &mut kept2, std::ptr::null()), ee::code::NULL));
                    assert!(refused_with(ee::engine_infer_kept_mate(&args, std::ptr::null_mut(), &mate), ee::code::NULL));
                    assert!(refused_with(ee::engine_infer_kept_mate(std::ptr::null(), &mut kept2, &mate), ee::code::NULL));
                }
            }
            stop.store(true, Ordering::Release);
            assert_eq!(helper.join().unwrap(), status::OK, "the helper returns when it is told to stop");
        });
        // SAFETY: null arguments are refused before anything is read.
        unsafe {
            assert!(refused_with(ee::engine_help(std::ptr::null(), &stop), ee::code::NULL));
            assert!(refused_with(ee::engine_help(&mate, std::ptr::null()), ee::code::NULL));
        }
    }

    #[test]
    fn the_whole_entry_fits_a_worker_core_stack() {
        // Unlike `the_engine_job_fits_a_worker_core_stack`, this includes opening the model and the session.
        let model = bundle_bytes(Some(7));
        let need = arena_need(model, LIMITS).unwrap() as usize;
        let handed = Handed((vec![0u8; need], vec![0u8; 8192], prompt(), fastest()));
        let (st, used) = std::thread::Builder::new()
            .stack_size(1 << 20)
            .spawn(move || {
                let (mut arena, mut result, window, simd) = handed.take();
                let (progress, cancel) = (AtomicU32::new(0), AtomicBool::new(false));
                let job = ee::Job { model, arena: &mut arena, limits: LIMITS, simd, op: op::ENGINE_INFER, a: 0, b: window.len() as u64, link: Link { window: &window, progress: &progress, cancel: &cancel }, result: &mut result };
                // The entry that keeps the cache: it does all the stateless one does, and the block besides.
                let mut kept = ee::Kept::EMPTY;
                let ((st, _), used) = stack_used(256 * 1024, || ee::run_kept(job, &mut kept));
                (st, used)
            })
            .unwrap()
            .join()
            .unwrap();
        assert_eq!(st, status::OK);
        println!("engine entry stack: {used} bytes; arena {need} bytes for the test model; worker stack {WORKER_STACK}");
        if cfg!(all(target_arch = "aarch64", not(debug_assertions))) {
            assert!(used <= ENGINE_STACK_BUDGET, "the entry used {used} bytes of stack; budget {ENGINE_STACK_BUDGET} of {WORKER_STACK}");
        }
    }
}

/// The context the kernel's job issuer builds for its sample detection (`jobissue::sample_job_for`: one device,
/// eight flows a minute apart to one peer, one behaviour-change detection), through the same card builder.
fn kernel_sample_context() -> String {
    use neuro_contract::cards::{build_window, Alias, Card, Detection, Fan, Flow, Scratch, Window, BUDGET};
    let (dev, peer) = ("192.168.50.220", "198.51.100.17");
    let mut flows: Vec<Flow> = (0..8u64).rev().map(|i| Flow::new((3_600_000 + 60_000 * i) as u32, dev, peer, 443, 1200 + i, false)).collect();
    let dets = [Detection { id: "1200128", src: dev, dst: peer, port: 443, category: "behaviour_change", mitre: "T1071", severity: 3, rule_msg: "Device behaviour change: a new destination pattern" }];
    let (mut cards, mut fans, mut aliases) = (vec![Card::EMPTY; 4096], vec![Fan::EMPTY; 256], vec![Alias::EMPTY; 8192]);
    let mut scratch = Scratch { cards: &mut cards, fans: &mut fans, aliases: &mut aliases };
    let mut buf = vec![0u8; 1 << 16];
    let mut o = neuro_contract::Out::new(&mut buf);
    let win = Window { flows: &mut flows, dns: &mut [], detections: &dets, behaviour: &[], baseline_pairs: &[], baseline_suffixes: &[] };
    build_window(win, BUDGET, &mut scratch, &mut o).expect("the window builds");
    String::from_utf8(o.buf[..o.n].to_vec()).unwrap()
}

/// The kernel's `[P-join]` job on the build host: the job issuer's sample job, the device's own worker (P0,
/// remote execution off), the gate's seeded tiny model. On 2026-12-07 this job ended REJECTED in the kernel's
/// gate and here alike: the seeded model's tokens are single bytes, the answer automaton took bytes that are
/// not UTF-8 inside the summary, and the harness's reader refused the finished answer. The automaton now writes
/// only what the reader accepts, so the harness reads the answer and judges it. The model means nothing, so the
/// verdict is whatever its weights give; what is pinned is that the job is read, not lost.
#[test]
fn the_kernels_sample_job_with_the_gates_seeded_model_is_read_not_rejected() {
    let ctx = kernel_sample_context();
    assert!(ctx.starts_with("F1 H1=192.168.50.220->R1=198.51.100.17:443 n=8 periodic=60s"), "{ctx}");
    let policy = conductor_core::class::OwnerPolicy::default();
    for seed in [None, Some(7u64), Some(11)] {
        let job = JobBuilder { tools: 0, l0: Verdict::Suspicious as u8, steps: 1, out_total: 4096, compute_total: 900_000, per_call: 900_000, intent: "Assess this window.".into(), evidence: vec![], context: Some((DataClass::Address, ctx.clone())), ..Default::default() };
        let mut k = Kernel::new(policy, Tier::P0);
        let exec = executor_on(MODEL, Simd::SCALAR, seed);
        let mut w = Real(Worker::boot(Disk::new(&Platter::default()), LAYOUT, SeedKey(WORKER_SEED), exec, public_key(&DEVICE_SEED), Tier::P0).expect("store readable"), Tier::P0);
        let mut h = Box::new(Harness::new());
        let r = k.run(&mut h, &job.encode(), env_with(policy, public_key(&WORKER_SEED), Tier::P0), &mut w);
        let st = w.0.executor().last_stats();
        assert!(matches!(r.outcome, Some(HOutcome::Verified(_))), "seed {seed:?}: {:?} after {st:?}", r.outcome);
        assert!((st.tokens as usize) < MAX_ANSWER, "seed {seed:?}: the answer closed before the bound: {st:?}");
        assert!(conductor_core::job::inert_text(h.summary()));
        println!("seed {seed:?}: {:?}; {} tokens", r.outcome, st.tokens);
    }
}
