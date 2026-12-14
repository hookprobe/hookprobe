// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Neuro's guard G and grounding severities on the device path (Neuro's answers to the Conductor, 2026-11-24):
//! G runs on the decoded summary before the verifier, against the cards and earlier tool results the provider
//! was shown; an edit is a ledger record; what G cannot fix gets Neuro's suggested status.
use conductor_core::class::Tier;
use conductor_core::crypto::public_key;
use conductor_core::harness::{Harness, Outcome};
use conductor_core::job::Verdict;
use conductor_core::ledger::Kind;
use conductor_core::verify::{Finding, Status};
use conductor_mock::*;

fn answer(summary: &str) -> String {
    format!(r#"{{"verdict":"malicious","severity":"medium","summary":"{summary}","evidence":["F1"],"entities":[],"next_step":"investigate","confidence":50}}"#)
}

fn run(summary: &str) -> (Report, Vec<u8>) {
    run_as("malicious", summary)
}

fn run_as(verdict: &str, summary: &str) -> (Report, Vec<u8>) {
    let mut k = Kernel::new(policy_p1(), Tier::P1);
    let reply = answer(summary).replacen("\"malicious\"", &format!("\"{verdict}\""), 1);
    let mut w = MockWorker::new(Tier::P1, vec![reply]);
    let mut h = Box::new(Harness::new());
    let env = env_with(policy_p1(), public_key(&WORKER_SEED), Tier::P1);
    let job = JobBuilder { l0: Verdict::Malicious as u8, ..Default::default() };
    let r = k.run(&mut h, &job.encode(), env, &mut w);
    let s = h.summary().to_vec();
    (r, s)
}

fn verified(r: &Report) -> conductor_core::verify::Verification {
    match r.outcome {
        Some(Outcome::Verified(v)) => v,
        o => panic!("expected Verified, got {o:?}"),
    }
}

fn edits(r: &Report) -> Vec<u16> {
    r.ledger.iter().filter(|e| e.kind == Kind::GroundingEdit).map(|e| e.code).collect()
}

#[test]
fn guard_g_strips_an_invented_technique_and_records_it() {
    let (r, s) = run("Exploit attempt matching CVE-2024-3400 (T9999) over HTTPS.");
    let v = verified(&r);
    assert_eq!((v.status, v.finding), (Status::Valid, Finding::None));
    assert_eq!(String::from_utf8_lossy(&s), "Exploit attempt matching CVE-2024-3400 over HTTPS.");
    assert_eq!(edits(&r), vec![1], "the edit is in the ledger");
}

#[test]
fn guard_g_strips_an_unreturned_cve() {
    let (r, s) = run("Matches CVE-2023-1111 and CVE-2024-3400.");
    assert_eq!(verified(&r).status, Status::Valid);
    assert_eq!(String::from_utf8_lossy(&s), "Matches and CVE-2024-3400.");
    assert_eq!(edits(&r), vec![1]);
}

#[test]
fn an_unreturned_cve_that_survives_neuros_g_is_rejected() {
    // Neuro's G cannot remove a CVE id glued to a letter; the verifier's REJECTED catches it.
    let (r, _) = run("Matches CVE-2021-44228x on the host.");
    let v = verified(&r);
    assert_eq!((v.status, v.finding), (Status::Rejected, Finding::UngroundedCve));
    assert_eq!(v.shown_verdict, None);
}

#[test]
fn a_service_without_its_port_is_unverified_and_l0_still_decides() {
    let (r, _) = run("Brute force over SSH against host 7.");
    let v = verified(&r);
    assert_eq!((v.status, v.finding), (Status::Unverified, Finding::ServiceWithoutPort));
    assert_eq!(v.shown_verdict, Some(Verdict::Malicious), "L0's verdict stands; only the wording is unverified");
    assert!(edits(&r).is_empty());
    // HTTPS is on the cards (:443), so naming it is fine.
    assert_eq!(verified(&run("Beaconing to 203.0.113.9 over HTTPS.").0).status, Status::Valid);
}

/// The case HomePods found on the CM5 (2026-12-08): the model disagreed with the device's rule and named NTP for
/// port 0. The conflict hid the grounding check; now both are reported.
#[test]
fn a_service_without_its_port_is_reported_also_when_the_model_disagrees_with_l0() {
    let (r, _) = run_as("suspicious", "High volume on port 0, which is commonly associated with NTP.");
    let v = verified(&r);
    assert_eq!((v.status, v.finding), (Status::Conflict, Finding::ServiceWithoutPort), "the conflict stays; the wording problem is the finding");
    assert_eq!(v.shown_verdict, Some(Verdict::Malicious), "L0's verdict is the one shown");
    // And the owner object carries both: the disagreement (from the status) and the unverified service.
    let fin = r.fin.expect("ended");
    let mut out = vec![0u8; conductor_core::view::RENDER_MAX];
    let n = conductor_core::view::render(&fin, conductor_core::abi::decode_shown(&r.fin_payload).as_ref(), None, &[0; 32], &mut out).unwrap();
    let json = String::from_utf8_lossy(&out[..n]).to_string();
    assert!(json.contains("names a service whose port is not in the evidence") && json.contains("disagree"), "{json}");
    // Without the service name, the conflict is reported as before.
    assert_eq!(verified(&run_as("suspicious", "High volume on port 0.").0).finding, Finding::ContradictsL0);
}

#[test]
fn real_ids_are_left_alone() {
    let (r, s) = run("Exploit for public-facing application (T1190) per CVE-2024-3400.");
    assert_eq!(verified(&r).status, Status::Valid);
    assert_eq!(String::from_utf8_lossy(&s), "Exploit for public-facing application (T1190) per CVE-2024-3400.");
    assert!(edits(&r).is_empty());
}
