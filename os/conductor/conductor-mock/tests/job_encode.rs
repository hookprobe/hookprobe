// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The issuer's side of the job layout (`conductor_core::job::{ContextJob, JobSpec::encode}`) against the
//! harness's decoder (`JobSpec::decode_into`) and against the mock's own, separately written builder
//! (`JobBuilder::encode`). The kernel's job issuer writes its job with `ContextJob::encode`, so the layout has
//! one definition; these tests keep that definition and the decoder the same.
use conductor_core::class::{DataClass, Tier};
use conductor_core::crypto::public_key;
use conductor_core::harness::{Abort, Harness, Outcome};
use conductor_core::job::{Budget, ContextJob, JobSpec, Verdict};
use conductor_core::limits::{MAX_CONTEXT, MAX_INTENT};
use conductor_core::tools::bit;
use conductor_mock::*;

const CTX: &str = "F1 H1=192.168.50.220->R1=198.51.100.17:443 n=8 novel det=behaviour_change[T1071,sev3,Device behaviour change: a new destination pattern]\nF2 H1 dns D1=bad.test n=250 novel\nREST 0 more cards omitted";
const ANSWER: &str = r#"{"verdict":"suspicious","severity":"medium","summary":"ok","evidence":["F1"],"entities":[],"next_step":"investigate","confidence":50}"#;

fn window_job(tools: u8) -> JobBuilder {
    JobBuilder { tools, l0: Verdict::Suspicious as u8, steps: 1, intent: "Assess this window.".into(), evidence: vec![], context: Some((DataClass::Address, CTX.into())), ..Default::default() }
}

/// The same job as [`window_job`], as an issuer writes it.
fn issued(tools: u8, deadline_ms: u64) -> ContextJob<'static> {
    ContextJob {
        job_id: [7; 16],
        model_digest: MODEL,
        tools_granted: tools,
        l0: Verdict::Suspicious as u8,
        budget: Budget { max_steps: 1, max_out_units_total: 4096, max_compute_ms_total: 60_000, per_call_compute_ms: 20_000, deadline_ms },
        affinity_id: [0; 16],
        cache_scope: 0,
        offload_hints: 0,
        energy_policy: 0,
        slo_ttft_ms: 0,
        slo_tpot_ms: 0,
        intent: b"Assess this window.",
        context_class: DataClass::Address as u8,
        context: CTX.as_bytes(),
    }
}

fn bytes(j: &ContextJob) -> Vec<u8> {
    let mut b = vec![0u8; 8192];
    let n = j.encode(&mut b).expect("encodes");
    b.truncate(n);
    b
}

#[test]
fn an_issued_context_job_is_the_builders_bytes_and_decodes() {
    for tools in [0, bit::INV_ALL] {
        let b = bytes(&issued(tools, 1_000_000));
        assert_eq!(b, window_job(tools).encode(), "tools {tools:#x}");
        let mut spec = Box::new(JobSpec::EMPTY);
        spec.decode_into(&b).expect("the harness's decoder accepts it");
        assert_eq!(spec.context.as_slice(), CTX.as_bytes());
        assert_eq!((spec.context_class, spec.n_evidence, spec.budget.deadline_ms), (DataClass::Address as u8, 0, 1_000_000));
    }
}

#[test]
fn a_decoded_job_encodes_back_byte_for_byte() {
    let session = JobBuilder { cache_scope: conductor_core::cap::cache_scope::SESSION, affinity: [9; 16], slo_ttft: 800, slo_tpot: 60, ..Default::default() };
    for j in [JobBuilder::default(), session, window_job(0), window_job(bit::INV_ALL), JobBuilder { l0: Verdict::Malicious as u8, steps: 2, ..Default::default() }] {
        let b = j.encode();
        let mut spec = Box::new(JobSpec::EMPTY);
        spec.decode_into(&b).expect("decodes");
        let mut back = vec![0u8; b.len()];
        assert_eq!(spec.encode(&mut back), Some(b.len()));
        assert_eq!(back, b);
        // One byte short: nothing is written past the buffer and the call says so.
        assert_eq!(spec.encode(&mut back[..b.len() - 1]), None);
    }
}

#[test]
fn a_text_longer_than_its_field_or_a_short_buffer_is_refused() {
    let long_ctx = vec![b'F'; MAX_CONTEXT + 1];
    let long_intent = vec![b'a'; MAX_INTENT + 1];
    let mut out = vec![0u8; 16384];
    assert_eq!(ContextJob { context: &long_ctx, ..issued(0, 1) }.encode(&mut out), None);
    assert_eq!(ContextJob { intent: &long_intent, ..issued(0, 1) }.encode(&mut out), None);
    let full = bytes(&issued(0, 1));
    for cut in [0, 1, 47, 48, full.len() - 1] {
        assert_eq!(issued(0, 1).encode(&mut out[..cut]), None, "{cut}");
    }
    assert_eq!(issued(0, 1).encode(&mut out[..full.len()]), Some(full.len()));
}

fn run_at(now: u64, deadline_ms: u64) -> Report {
    // The context names addresses, so the owner must allow those on the tier that answers.
    let policy = conductor_core::class::OwnerPolicy { addresses_p1: true, ..policy_p1() };
    let mut k = Kernel::new(policy, Tier::P1);
    k.now = now;
    let mut w = MockWorker::new(Tier::P1, vec![ANSWER.into()]);
    let mut h = Box::new(Harness::new());
    k.run(&mut h, &bytes(&issued(0, deadline_ms)), env_with(policy, public_key(&WORKER_SEED), Tier::P1), &mut w)
}

/// The deadline is absolute on the device's clock. An issuer that writes a fixed number gets working jobs only
/// until the device has been up that long; one that adds its limit to now gets them at any uptime.
#[test]
fn the_deadline_is_absolute_so_the_issuer_adds_its_limit_to_now() {
    // A fixed 1,000,000 ms, on a device that has been up for 2,000 s: the job dies at its first event after Start.
    let r = run_at(2_000_000, 1_000_000);
    assert_eq!(r.outcome, Some(Outcome::Aborted(Abort::Deadline)));
    assert_eq!(r.sends, 0, "nothing was sent to a model");
    // The same job with deadline = now + 120 s runs to a verified answer at the same uptime.
    let r = run_at(2_000_000, 2_000_000 + 120_000);
    assert!(matches!(r.outcome, Some(Outcome::Verified(_))), "{:?}", r.outcome);
    // And the fixed number does work on a freshly booted device, which is why a boot-time gate passes.
    let r = run_at(1_000, 1_000_000);
    assert!(matches!(r.outcome, Some(Outcome::Verified(_))), "{:?}", r.outcome);
}
