// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! P0: this device's own worker core as a provider (`conductor_core::class::Tier::P0`).
//!
//! A standalone device has remote execution off (the default). Before P0 the harness refused every job
//! there (`RemoteDisabled`) and the signer signed for nobody, so the device's own model could be reached
//! only by pretending its worker core was a paired LAN node with remote execution on. With P0:
//!
//! - a job runs on the device's own worker with remote execution off, through the same capability, the same
//!   worker gate and the same signed result as any other provider, and asks for no network lease;
//! - an address-class window, which never leaves the device without the owner's opt-in, is shown to it;
//! - raw bytes and secrets still reach no model;
//! - the signer signs for P0 only for the key the kernel stated, never under an owner pairing record, and
//!   never with a way out of the device;
//! - a capability for the LAN tier does not open the device's own worker, nor the reverse;
//! - a device with no model of its own is placed and refused exactly as before.
use conductor_core::cap::SignRequest;
use conductor_core::class::{allowed, DataClass, OwnerPolicy, Tier};
use conductor_core::crypto::public_key;
use conductor_core::harness::{Action, Harness, Outcome};
use conductor_core::pairing::PairingRecord;
use conductor_core::place::{place, PlaceRefusal};
use conductor_core::signer::SignRefusal;
use conductor_core::verify::Status;
use conductor_core::worker::Refuse;
use conductor_mock::*;

const ANSWER: &str = r#"{"verdict":"insufficient_evidence","severity":"medium","summary":"One device opened many connections.","evidence":["F1"],"entities":[],"next_step":"investigate","confidence":50}"#;

/// Remote execution off, no tier enabled, no opt-in: the design's default.
fn standalone() -> OwnerPolicy {
    OwnerPolicy::default()
}

fn run_local(job: &JobBuilder, policy: OwnerPolicy) -> (Report, MockWorker) {
    let mut k = Kernel::new(policy, Tier::P0);
    let mut w = MockWorker::new(Tier::P0, vec![if job.l0 == 0 { ANSWER.to_string() } else { ANSWER.replace("insufficient_evidence", "suspicious") }]);
    let mut h = Box::new(Harness::new());
    let r = k.run(&mut h, &job.encode(), env_with(policy, public_key(&WORKER_SEED), Tier::P0), &mut w);
    (r, w)
}

#[test]
fn a_standalone_device_runs_a_job_on_its_own_worker() {
    assert!(!standalone().remote_enabled && standalone().tiers == 0);
    let (r, w) = run_local(&JobBuilder::default(), standalone());
    match r.outcome {
        Some(Outcome::Verified(v)) => assert_eq!(v.status, Status::Valid),
        o => panic!("expected Verified, got {o:?}"),
    }
    assert_eq!(w.calls, 1, "the device's worker computed once");
    assert!(w.refusals.is_empty(), "{:?}", w.refusals);
    // The same authority path: one signed capability, for P0, for this worker's key.
    assert_eq!(r.sign_requests.len(), 1);
    let req = &r.sign_requests[0];
    assert_eq!((req.tier, req.worker_public_key, req.egress_policy_id), (Tier::P0 as u8, public_key(&WORKER_SEED), [0; 16]));
    assert_eq!(r.sessions_opened, vec![Tier::P0]);
    // Nothing leaves the device: no lease is asked for, and none is ended.
    assert_eq!((r.leases_started, r.leases_ended), (0, 0));
    assert!(!r.actions.iter().any(|a| matches!(a, Action::StartLease { .. } | Action::EndLease { .. })));
    // The ledger still has the whole job.
    assert!(r.ledger.len() >= 3, "{} records", r.ledger.len());
    println!("standalone: Verified/Valid on P0, {} ledger records, no lease", r.ledger.len());
}

#[test]
fn an_address_class_window_is_shown_to_the_devices_own_model_and_to_no_other() {
    let ctx = "F1 H1=192.168.50.220->R1=198.51.100.17:443 n=8 novel det=behaviour_change[T1071,sev3,Device behaviour change: a new destination pattern]\nREST 0 more cards omitted";
    let window = JobBuilder { tools: 0, l0: conductor_core::job::Verdict::Suspicious as u8, steps: 1, intent: "Assess this window.".into(), evidence: vec![], context: Some((DataClass::Address, ctx.into())), ..Default::default() };
    // On the device: shown, with no opt-in of any kind.
    let (r, w) = run_local(&window, standalone());
    assert!(matches!(r.outcome, Some(Outcome::Verified(_))), "{:?}", r.outcome);
    assert_ne!(r.sign_requests[0].data_classes & DataClass::Address.bit(), 0);
    assert_eq!(w.prompts.len(), 1);
    // To a LAN node without the owner's opt-in for addresses: refused, nothing sent.
    let p1 = policy_p1();
    let mut k = Kernel::new(p1, Tier::P1);
    let mut lan = MockWorker::new(Tier::P1, vec![ANSWER.to_string()]);
    let mut h = Box::new(Harness::new());
    let r = k.run(&mut h, &window.encode(), env_with(p1, public_key(&WORKER_SEED), Tier::P1), &mut lan);
    assert!(matches!(r.outcome, Some(Outcome::Refused(_))), "{:?}", r.outcome);
    assert_eq!(lan.calls, 0);
}

#[test]
fn the_class_table_for_the_device_itself() {
    for p in [standalone(), policy_p1(), OwnerPolicy { remote_enabled: true, tiers: 0xff, fingerprints_p1: true, addresses_p1: true }] {
        for c in [DataClass::Public, DataClass::AggregateReviewed, DataClass::Aggregate, DataClass::Fingerprint, DataClass::Address] {
            assert!(allowed(c, Tier::P0, &p), "{c:?}");
        }
        for c in [DataClass::Raw, DataClass::Secret] {
            assert!(!allowed(c, Tier::P0, &p), "{c:?} reaches no model, not even the device's own");
        }
    }
    // The owner's switches do not turn the device's own model on or off, and P0 is not one of their bits.
    assert!(standalone().tier_enabled(Tier::P0));
    assert_eq!(Tier::ALL_BITS & Tier::P0.bit(), 0);
    assert_eq!(Tier::P0.slot(), 0);
}

#[test]
fn placement_prefers_the_device_and_is_unchanged_without_a_local_model() {
    let pk = public_key(&WORKER_SEED);
    let public = DataClass::Public.bit();
    // Standalone, no local model: as before P0.
    let mut env = env_with(standalone(), pk, Tier::P1);
    assert_eq!(place(public, 0, &env), Err(PlaceRefusal::RemoteDisabled));
    // Remote on, a LAN node, no local model: as before P0, including the refusal for data P1 may not see.
    env = env_with(policy_p1(), pk, Tier::P1);
    assert_eq!(place(public, 0, &env), Ok(Tier::P1));
    assert_eq!(place(DataClass::Address.bit(), 0, &env), Err(PlaceRefusal::NoTierForData));
    // Both present: the device first; what only the device may see goes to the device.
    env.workers[0] = env_with(standalone(), pk, Tier::P0).workers[0];
    assert_eq!(place(public, 0, &env), Ok(Tier::P0));
    assert_eq!(place(DataClass::Address.bit(), 0, &env), Ok(Tier::P0));
    // The device's worker is busy (not available): public data may go to the LAN node; an address window waits.
    env.workers[0].available = false;
    assert_eq!(place(public, 0, &env), Ok(Tier::P1));
    assert_eq!(place(DataClass::Address.bit(), 0, &env), Err(PlaceRefusal::NoWorkerAvailable));
    // Raw data: no provider at all.
    env.workers[0].available = true;
    assert_eq!(place(DataClass::Raw.bit(), 0, &env), Err(PlaceRefusal::NoTierForData));
    // Standalone with a local model that is busy: the refusal says a worker is missing, not that remote is off.
    let mut alone = env_with(standalone(), pk, Tier::P0);
    alone.workers[0].available = false;
    assert_eq!(place(public, 0, &alone), Err(PlaceRefusal::NoWorkerAvailable));
}

#[test]
fn the_signer_signs_for_the_device_only_for_the_key_the_kernel_stated() {
    let pk = public_key(&WORKER_SEED);
    let (r, _) = run_local(&JobBuilder::default(), standalone());
    let good: SignRequest = r.sign_requests[0];
    let mut ent = |b: &mut [u8]| b.fill(9);
    // Stated key: signed, with remote execution off.
    let mut k = Kernel::new(standalone(), Tier::P0);
    assert!(k.signer.sign(&good, 1_000, &mut ent).is_ok());
    // Another key, or a way out of the device: refused.
    assert_eq!(k.signer.sign(&SignRequest { worker_public_key: [0x55; 32], ..good }, 1_000, &mut ent).err(), Some(SignRefusal::NotPaired));
    assert_eq!(k.signer.sign(&SignRequest { egress_policy_id: [1; 16], ..good }, 1_000, &mut ent).err(), Some(SignRefusal::EgressMismatch));
    // Raw data: refused for the device too.
    assert_eq!(k.signer.sign(&SignRequest { data_classes: DataClass::Raw.bit(), ..good }, 1_000, &mut ent).err(), Some(SignRefusal::Invalid(conductor_core::cap::CapError::Classes)));
    // Withdrawn (no model loaded any more): refused.
    k.signer.set_local(None);
    assert_eq!(k.signer.sign(&good, 1_000, &mut ent).err(), Some(SignRefusal::NotPaired));
    // A signer that was never told of a local worker signs no P0 request, whatever pairings it holds.
    let mut lan = Kernel::new(policy_p1(), Tier::P1);
    assert_eq!(lan.signer.sign(&good, 1_000, &mut ent).err(), Some(SignRefusal::NotPaired));
    // And an owner record cannot pair "the device itself": such a record does not decode.
    let mut rec = [0u8; conductor_core::pairing::RECORD_LEN];
    PairingRecord { tier: Tier::P1, worker_pk: pk, egress_policy_id: [0; 16], valid_until_ms: u64::MAX, revision: 1 }.encode(&mut rec);
    assert!(PairingRecord::decode(&rec).is_some());
    rec[0] = Tier::P0 as u8;
    assert!(PairingRecord::decode(&rec).is_none());
}

#[test]
fn a_capability_for_one_provider_does_not_open_the_other() {
    let request = {
        let mut b = vec![0u8; 256];
        let n = conductor_core::frame::Request { op: conductor_core::cap::op::INFER, model_digest: MODEL, prompt: b"hello" }.encode(&mut b).unwrap();
        b.truncate(n);
        b
    };
    let sess = [1u8; 32];
    let mut ent = |b: &mut [u8]| b.fill(3);
    // A capability the device signed for its own worker (taken from a real local job, bound to this request).
    let (r, _) = run_local(&JobBuilder::default(), standalone());
    let local_req = SignRequest { request_hash: conductor_core::crypto::sha256(&[&request]), session_binding: sess, ..r.sign_requests[0] };
    let mut k = Kernel::new(standalone(), Tier::P0);
    let for_device = k.signer.sign(&local_req, 100, &mut ent).expect("signed for P0");
    // The device's own worker accepts it; a worker serving the LAN tier with the same key does not.
    assert!(MockWorker::new(Tier::P0, vec![]).gate.accept(&for_device, &sess, &request, Some(200)).is_ok());
    assert_eq!(MockWorker::new(Tier::P1, vec![]).gate.accept(&for_device, &sess, &request, Some(200)).unwrap_err(), Refuse::WrongTier);
    // And a capability for the LAN node does not open the device's own worker.
    let p1 = policy_p1();
    let mut lan = Kernel::new(p1, Tier::P1);
    let lan_req = SignRequest { tier: Tier::P1 as u8, egress_policy_id: EGRESS, ..local_req };
    let for_lan = lan.signer.sign(&lan_req, 100, &mut ent).expect("signed for P1");
    assert_eq!(MockWorker::new(Tier::P0, vec![]).gate.accept(&for_lan, &sess, &request, Some(200)).unwrap_err(), Refuse::WrongTier);
}
