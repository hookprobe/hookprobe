// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The objects Mission Control's explanation panel is built and tested against
//! (`os/mission-control/tests/unit/fixtures/device-answer/*.json`).
//!
//! Each file is what `conductor_core::view::render` writes for one ending of a job, byte for byte. Where a job
//! can be run here it is run through the harness, the capability protocol and a mock worker, so the object is
//! what a device's host would hand to the page; the endings that need no model are rendered from the
//! `Finished` fields alone. This test fails when a file differs from what the harness writes today, so the
//! page's tests never read an object the device cannot send.
//!
//! To write the files again after an intended change: `UPDATE_UI_FIXTURES=1 cargo test -p conductor-mock
//! --test ui_fixtures`, then run the UI's unit tests (`npm run test:unit` in `os/mission-control`).
use conductor_core::abi::{decode_shown, decode_steps};
use conductor_core::class::{DataClass, Tier};
use conductor_core::crypto::public_key;
use conductor_core::harness::{Abort, Harness, Investigation, Outcome};
use conductor_core::job::Verdict;
use conductor_core::place::PlaceRefusal;
use conductor_core::tools::{bit, Finding};
use conductor_core::view::{render, Fin, RENDER_MAX};
use conductor_mock::*;

/// The digest a fixture's model is named by (a real one is the model's signed header digest).
const DIGEST: [u8; 32] = [0x5a; 32];
const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../mission-control/tests/unit/fixtures/device-answer");

fn rendered(fin: &Fin, payload: &[u8]) -> String {
    let mut out = vec![0u8; RENDER_MAX];
    let n = render(fin, decode_shown(payload).as_ref(), decode_steps(payload), &DIGEST, &mut out).expect("renders");
    String::from_utf8(out[..n].to_vec()).expect("UTF-8")
}

fn explainer(l0: u8, verdict: &str, summary: &str, evidence: &str, entities: &str, confidence: u8) -> (Report, String) {
    let reply = format!(r#"{{"verdict":"{verdict}","severity":"medium","summary":"{summary}","evidence":[{evidence}],"entities":[{entities}],"next_step":"investigate","confidence":{confidence}}}"#);
    let (r, _) = run_simple(&JobBuilder { l0, ..Default::default() }, &[&reply], Tamper::None);
    let fin = r.fin.expect("the host saw the job end");
    let json = rendered(&fin, &r.fin_payload);
    (r, json)
}

const CARD_A: &str = "H1=192.168.50.220->R1=198.51.100.17:443 n=1925 periodic=300s cv=0.03 novel det=beaconing[T1071,sev3,PASS, observe]";
const CARD_B: &str = "H1=192.168.50.220->R2=203.0.113.80:443 n=40 out=1.0GB novel det=exfiltration[T1048,sev2,PASS, observe]";

fn investigation(cards: &[&str], results: &[(Finding, &str)], replies: &[&str]) -> (Report, String) {
    let job = JobBuilder {
        tools: bit::INV_ALL,
        intent: "What should be checked next?".into(),
        evidence: cards.iter().enumerate().map(|(i, c)| Ev { id: i as u16 + 1, class: DataClass::Public, required: true, text: (*c).into() }).collect(),
        ..Default::default()
    };
    let mut k = Kernel::new(policy_p1(), Tier::P1);
    for (f, text) in results {
        k.inv_results.push_back((DataClass::Public as u8, (*text).into()));
        k.inv_findings.push_back(*f as u8);
    }
    let mut w = MockWorker::new(Tier::P1, replies.iter().map(|s| s.to_string()).collect());
    let mut h = Box::new(Harness::new());
    let r = k.run(&mut h, &job.encode(), env_with(policy_p1(), public_key(&WORKER_SEED), Tier::P1), &mut w);
    let fin = r.fin.expect("the host saw the job end");
    let json = rendered(&fin, &r.fin_payload);
    (r, json)
}

fn ask(tool: &str, alias: &str) -> String {
    format!("<tool_call>\n{{\"name\": \"{tool}\", \"arguments\": {{\"entity\": \"{alias}\"}}}}\n</tool_call>")
}

#[test]
fn the_ui_fixtures_are_what_the_harness_writes() {
    let mut files: Vec<(&str, String)> = vec![];

    // A verified answer where the device's rule has the same verdict as the model.
    let (r, json) = explainer(Verdict::Suspicious as u8, "suspicious", "One device contacted 40 hosts on port 22 within ten minutes.", r#""F1","F2""#, "", 78);
    assert!(matches!(r.outcome, Some(Outcome::Verified(_))), "{:?}", r.outcome);
    files.push(("verified-rule-agrees", json));

    // The model reads it as benign; the device's rule says suspicious. The rule's verdict is the one shown.
    let (r, json) = explainer(Verdict::Suspicious as u8, "benign", "The connections look like a routine software update.", r#""F1""#, "", 55);
    assert!(matches!(r.outcome, Some(Outcome::Verified(_))), "{:?}", r.outcome);
    files.push(("verified-rule-differs", json));

    // No rule of the device has a verdict for this job: the model's reading is named as the model's.
    let (r, json) = explainer(0, "insufficient_evidence", "There is too little to say what this traffic is.", r#""F1""#, "", 40);
    assert!(matches!(r.outcome, Some(Outcome::Verified(_))), "{:?}", r.outcome);
    files.push(("verified-no-rule", json));

    // A host that is told the verifier's status is `rejected` shows none of the model's text. (The harness's
    // decoder already keeps a model from citing evidence it was not shown, so the status is set here.)
    let reply = r#"{"verdict":"malicious","severity":"high","summary":"MODEL-TEXT-THAT-MUST-NOT-BE-SHOWN","evidence":["F1"],"entities":[],"next_step":"investigate","confidence":99}"#;
    let (r, _) = run_simple(&JobBuilder { l0: Verdict::Suspicious as u8, ..Default::default() }, &[reply], Tamper::None);
    let mut fin = r.fin.expect("the host saw the job end");
    (fin.status, fin.code) = (1, 1);
    let json = rendered(&fin, &r.fin_payload);
    assert!(!json.contains("MODEL-TEXT"), "{json}");
    files.push(("verified-not-shown", json));

    // Endings in which no model answered: the device's own words.
    let fin = |kind: u8, code: u16| Fin { kind, code, status: 0, shown: 0, l0: 0, model: 0 };
    files.push(("refused-no-detection", rendered(&fin(3, PlaceRefusal::NoDetection as u16), &[])));
    files.push(("refused-no-worker", rendered(&fin(3, PlaceRefusal::NoWorkerAvailable as u16), &[])));
    files.push(("aborted-deadline", rendered(&fin(4, Abort::Deadline as u16), &[])));

    // An investigation the stop rule ended: one check explained the only sign.
    let (r, json) = investigation(&[CARD_A], &[(Finding::Clears, "RESULT-TEXT-THAT-MUST-NOT-BE-SHOWN")], &[&ask("lookup_reputation", "R1"), "MODEL-TEXT-THAT-MUST-NOT-BE-SHOWN"]);
    assert_eq!(r.outcome, Some(Outcome::Investigated(Investigation::Cleared)));
    assert!(!json.contains("MUST-NOT"), "{json}");
    files.push(("investigated-cleared", json));

    // Two signs, one explained: the investigation goes on and ends as mixed.
    let (r, json) = investigation(&[CARD_A, CARD_B], &[(Finding::Clears, "RESULT-TEXT-THAT-MUST-NOT-BE-SHOWN")], &[&ask("lookup_reputation", "R1"), "MODEL-TEXT-THAT-MUST-NOT-BE-SHOWN"]);
    assert_eq!(r.outcome, Some(Outcome::Investigated(Investigation::Mixed)));
    assert!(!json.contains("MUST-NOT"), "{json}");
    files.push(("investigated-mixed", json));

    let update = std::env::var_os("UPDATE_UI_FIXTURES").is_some();
    if update {
        std::fs::create_dir_all(DIR).expect("the fixtures directory");
    }
    for (name, json) in &files {
        let path = format!("{DIR}/{name}.json");
        if update {
            std::fs::write(&path, format!("{json}\n")).expect("write");
            continue;
        }
        let have = std::fs::read_to_string(&path).unwrap_or_else(|_| panic!("{path} is missing: run this test with UPDATE_UI_FIXTURES=1"));
        assert_eq!(have.trim_end(), json, "{name}.json is not what the harness writes today: run with UPDATE_UI_FIXTURES=1, then the UI's unit tests");
    }
    // No file the page's tests read that this test does not write.
    let mut on_disk: Vec<String> = std::fs::read_dir(DIR).expect("the fixtures directory").filter_map(|e| e.ok()?.file_name().into_string().ok()).filter(|n| n.ends_with(".json")).collect();
    on_disk.sort();
    let mut want: Vec<String> = files.iter().map(|(n, _)| format!("{n}.json")).collect();
    want.sort();
    assert_eq!(on_disk, want);
}
