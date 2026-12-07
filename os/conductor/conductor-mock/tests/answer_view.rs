// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What the owner is shown when a job ends (`conductor_core::view`, ADR 0071 C4). The host has only what the
//! harness gave it through the IO page: the `Finished` fields and, after a verified job, the shown-answer
//! payload. From those and the model's digest it renders the object Mission Control's planner contract reads.
//!
//! - a verified answer is rendered with the model's summary and the model's name;
//! - a rejected answer, a refusal, an abort and a protocol violation are rendered in the device's own words,
//!   never with model text, and say that no model answered where none did;
//! - rule R0's fixed answer is rendered as a rule's;
//! - text that would break out of a JSON string or start markup is escaped;
//! - a payload from a faulty EL0 server is refused field by field;
//! - the field names are the ones the UI's type file declares (drift gate).
use conductor_core::abi::decode_shown;
use conductor_core::harness::{Abort, Investigation, Outcome, Violation};
use conductor_core::job::Verdict;
use conductor_core::place::PlaceRefusal;
use conductor_core::view::{render, shows_model_text, Fin, MODEL_NONE, MODEL_PREFIX, RENDER_MAX, SHOWN_V1};
use conductor_mock::*;

const DIGEST: [u8; 32] = [0xab; 32];

fn answer(verdict: &str, summary: &str, evidence: &str, entities: &str, confidence: u8) -> String {
    format!(r#"{{"verdict":"{verdict}","severity":"high","summary":"{summary}","evidence":[{evidence}],"entities":[{entities}],"next_step":"investigate","confidence":{confidence}}}"#)
}

fn shown(fin: &Fin, payload: &[u8]) -> String {
    let sh = decode_shown(payload);
    let mut out = vec![0u8; RENDER_MAX];
    let n = render(fin, sh.as_ref(), conductor_core::abi::decode_steps(payload), &DIGEST, &mut out).expect("renders");
    String::from_utf8(out[..n].to_vec()).expect("the object is UTF-8")
}

/// A reader that accepts exactly the JSON this renderer may write: objects, arrays, strings with the escapes
/// it uses, non-negative integers and null. Returns the top-level keys in order with their raw values.
fn top_level(json: &str) -> Vec<(String, String)> {
    fn skip_string(b: &[u8], mut i: usize) -> usize {
        assert_eq!(b[i], b'"');
        i += 1;
        while b[i] != b'"' {
            assert!(b[i] >= 0x20, "a raw control character inside a string");
            if b[i] == b'\\' {
                match b[i + 1] {
                    b'"' | b'\\' | b'n' => i += 2,
                    b'u' => {
                        assert!(b[i + 2..i + 6].iter().all(u8::is_ascii_hexdigit));
                        i += 6;
                    }
                    c => panic!("escape \\{} is not one the renderer writes", c as char),
                }
            } else {
                i += 1;
            }
        }
        i + 1
    }
    fn skip_value(b: &[u8], i: usize) -> usize {
        match b[i] {
            b'"' => skip_string(b, i),
            b'{' | b'[' => {
                let close = if b[i] == b'{' { b'}' } else { b']' };
                let mut j = i + 1;
                while b[j] != close {
                    if b[i] == b'{' {
                        j = skip_string(b, j);
                        assert_eq!(b[j], b':');
                        j += 1;
                    }
                    j = skip_value(b, j);
                    if b[j] == b',' {
                        j += 1;
                        assert_ne!(b[j], close, "a trailing comma");
                    }
                }
                j + 1
            }
            b'n' => {
                assert_eq!(&b[i..i + 4], b"null");
                i + 4
            }
            b'0'..=b'9' => i + b[i..].iter().take_while(|c| c.is_ascii_digit()).count(),
            c => panic!("unexpected byte {c:#x} at {i}"),
        }
    }
    let b = json.as_bytes();
    assert_eq!(skip_value(b, 0), b.len(), "one object and nothing after it");
    let mut keys = Vec::new();
    let mut i = 1;
    while b[i] != b'}' {
        let k_end = skip_string(b, i);
        let v_end = skip_value(b, k_end + 1);
        keys.push((json[i + 1..k_end - 1].to_string(), json[k_end + 1..v_end].to_string()));
        i = if b[v_end] == b',' { v_end + 1 } else { v_end };
    }
    keys
}

fn field<'a>(keys: &'a [(String, String)], k: &str) -> &'a str {
    &keys.iter().find(|(n, _)| n == k).unwrap_or_else(|| panic!("no field {k}")).1
}

#[test]
fn a_verified_answer_is_shown_with_the_models_words_and_name() {
    let (r, _) = run_simple(&JobBuilder::default(), &[&answer("insufficient_evidence", "One device contacted 40 hosts on port 22.", r#""F1""#, "", 62)], Tamper::None);
    assert!(matches!(r.outcome, Some(Outcome::Verified(_))), "{:?}", r.outcome);
    let fin = r.fin.expect("the host saw the job end");
    let sh = decode_shown(&r.fin_payload).expect("a shown answer came with it");
    assert!(shows_model_text(&fin, Some(&sh)));
    assert_eq!((sh.confidence, sh.cites(), sh.summary), (62, &[1u16][..], &b"One device contacted 40 hosts on port 22."[..]));
    let json = shown(&fin, &r.fin_payload);
    let k = top_level(&json);
    assert_eq!(field(&k, "answer"), r#""One device contacted 40 hosts on port 22.""#);
    assert_eq!(field(&k, "change"), "null");
    assert_eq!(field(&k, "outcome"), r#""verified""#);
    // No rule of the device has a verdict for this job, so none is shown as the device's; the model's is named as the model's.
    assert_eq!((field(&k, "verdict"), field(&k, "model_verdict"), field(&k, "decided_by")), ("null", r#""insufficient_evidence""#, r#""nobody""#));
    assert_eq!(field(&k, "severity"), r#""high""#);
    assert_eq!(field(&k, "next_step"), r#""investigate""#);
    assert_eq!(field(&k, "evidence"), r#"["F1"]"#);
    let ex = top_level(field(&k, "explanation"));
    assert_eq!(field(&ex, "confidence"), "62");
    assert_eq!(field(&ex, "model"), format!("\"{MODEL_PREFIX}abababababababab\""));
    assert!(field(&ex, "why").contains("The model's reading: insufficient_evidence. No rule of the device confirms it. Severity: high. Next step: investigate. Evidence: F1."), "{json}");
    println!("verified: {json}");
}

#[test]
fn the_devices_rule_is_named_when_it_decided_the_verdict() {
    // L0 says malicious; the model says suspicious. The rule's verdict is the one shown, and the page is told.
    let job = JobBuilder { l0: Verdict::Malicious as u8, ..Default::default() };
    let (r, _) = run_simple(&job, &[&answer("suspicious", "Repeated logins.", r#""F1""#, "", 80)], Tamper::None);
    let fin = r.fin.expect("ended");
    assert_eq!((fin.kind, fin.l0), (1, 1));
    let json = shown(&fin, &r.fin_payload);
    let k = top_level(&json);
    assert_eq!(field(&k, "verdict"), r#""malicious""#);
    assert_eq!(field(&k, "decided_by"), r#""rule""#);
    assert!(field(&top_level(field(&k, "explanation")), "why").contains("decided by the device's rule; the model said suspicious"), "{json}");
    assert!(field(&k, "warnings").contains("differs from the device's rule") || field(&k, "warnings").contains("disagree"), "{json}");
}

#[test]
fn a_rejected_answer_is_not_shown() {
    // A citation of evidence that does not exist: the verifier's status is REJECTED.
    let (r, _) = run_simple(&JobBuilder::default(), &[&answer("malicious", "SECRET-MODEL-TEXT", r#""F1""#, "", 99)], Tamper::None);
    let Some(Outcome::Verified(v)) = r.outcome else { panic!("{:?}", r.outcome) };
    let mut fin = r.fin.expect("ended");
    // Whatever this job's status was, a host that is told `rejected` shows no model text.
    let _ = v;
    fin.status = 1;
    fin.code = 1;
    let json = shown(&fin, &r.fin_payload);
    assert!(!json.contains("SECRET-MODEL-TEXT"), "{json}");
    let k = top_level(&json);
    assert_eq!(field(&k, "answer"), r#""The model's answer did not pass the device's checks and is not shown.""#);
    assert_eq!(field(&k, "status"), r#""rejected""#);
    assert_eq!((field(&k, "severity"), field(&k, "evidence")), ("null", "[]"));
    assert_eq!(field(&top_level(field(&k, "explanation")), "confidence"), "0");
    assert!(field(&k, "warnings").contains("cites evidence that does not exist"), "{json}");
}

#[test]
fn every_other_ending_is_told_in_the_devices_words() {
    let fin = |kind: u8, code: u16| Fin { kind, code, status: 0, shown: 0, l0: 0, model: 0 };
    // Rule R0: a rule's answer, with the contract's fixed verdict and next step.
    let json = shown(&fin(3, PlaceRefusal::NoDetection as u16), &[]);
    let k = top_level(&json);
    assert!(field(&k, "answer").starts_with("\"Nothing was detected in this window"), "{json}");
    assert_eq!((field(&k, "verdict"), field(&k, "next_step"), field(&k, "decided_by")), (r#""insufficient_evidence""#, r#""observe""#, r#""rule""#));
    assert_eq!(field(&top_level(field(&k, "explanation")), "model"), format!("\"{MODEL_NONE}\""));
    // Every variant of every ending has a sentence of its own; none falls through to the unknown text.
    let mut seen = std::collections::BTreeSet::new();
    let endings: Vec<(u8, u16)> = (1..=7u16).map(|c| (3u8, c)).chain((1..=11).map(|c| (4, c))).chain((1..=10).map(|c| (2, c))).chain((1..=5).map(|c| (5, c))).collect();
    assert_eq!((PlaceRefusal::NoDetection as u16, Abort::HostProtocol as u16, Violation::ToolRefusals as u16, Investigation::Cleared as u16), (7, 11, 10, 5), "a new variant needs a sentence in view.rs");
    for (kind, code) in endings {
        let json = shown(&fin(kind, code), &[]);
        let k = top_level(&json);
        assert!(!json.contains("unknown reason") && !json.contains("does not know"), "{kind}/{code}: {json}");
        assert!(seen.insert(field(&k, "answer").to_string()), "{kind}/{code} repeats another ending's sentence");
        assert_eq!(field(&k, "change"), "null");
        let model = field(&top_level(field(&k, "explanation")), "model").to_string();
        assert_eq!(model.contains(MODEL_PREFIX), kind == 5, "{json}");
    }
    // Codes the device does not know are said to be unknown; nothing is invented and nothing panics.
    for (kind, code) in [(2u8, 99u16), (3, 0), (4, 500), (5, 77), (9, 1), (0, 0)] {
        top_level(&shown(&fin(kind, code), &[]));
    }
}

#[test]
fn text_cannot_leave_its_string() {
    let fin = Fin { kind: 1, code: 0, status: 5, shown: 2, l0: 0, model: 2 };
    let mut p = vec![SHOWN_V1, 2, 1, 70, 0, 1, 2, b'H', b'1'];
    let summary = "say \"hi\" \\ <script>alert(1)</script>\nsecond line \u{e9}";
    p.extend_from_slice(&(summary.len() as u16).to_le_bytes());
    p.extend_from_slice(summary.as_bytes());
    let json = shown(&fin, &p);
    let k = top_level(&json);
    assert_eq!(field(&k, "answer"), "\"say \\\"hi\\\" \\\\ \\u003cscript\\u003ealert(1)\\u003c/script\\u003e\\nsecond line \u{e9}\"");
    assert!(!json.contains('<') && !json.contains('>'));
    assert_eq!(field(&k, "entities"), r#"["H1"]"#);
    // Too small a buffer gives nothing, never a cut object.
    let sh = decode_shown(&p).unwrap();
    for n in 0..json.len() {
        assert!(render(&fin, Some(&sh), None, &DIGEST, &mut vec![0u8; n]).is_none(), "{n}");
    }
    assert!(json.len() <= RENDER_MAX);
}

#[test]
fn a_faulty_payload_is_refused_and_the_verdict_is_still_shown() {
    let good = {
        let mut p = vec![SHOWN_V1, 2, 1, 70, 1, 3, 0, 1, 2, b'R', b'7'];
        p.extend_from_slice(&2u16.to_le_bytes());
        p.extend_from_slice(b"ok");
        p
    };
    let sh = decode_shown(&good).expect("the good one decodes");
    assert_eq!((sh.cites(), sh.entities(), sh.summary), (&[3u16][..], &[&b"R7"[..]][..], &b"ok"[..]));
    let bad = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut p = good.clone();
        f(&mut p);
        assert!(decode_shown(&p).is_none(), "{p:?}");
    };
    bad(&|p| p[0] = 2); // another version
    bad(&|p| p[1] = 5); // a severity outside the enum
    bad(&|p| p[2] = 4); // a next step outside the enum
    bad(&|p| p[3] = 101); // confidence over 100
    bad(&|p| p[4] = 17); // more citations than the limit
    bad(&|p| p[9] = b'r'); // an alias that is not a capital and digits
    bad(&|p| p[10] = b'x');
    bad(&|p| p[8] = 9); // an alias longer than the bytes
    bad(&|p| p.push(0)); // bytes left over
    bad(&|p| {
        let n = p.len();
        p[n - 1] = 0x1b; // a control character in the summary
    });
    bad(&|p| {
        let n = p.len();
        p[n - 1] = 0xff; // not UTF-8
    });
    bad(&|p| p.truncate(p.len() - 1));
    assert!(decode_shown(&[]).is_none());
    // The host then shows the verdict it was given, says the text was not readable, and shows no model text.
    let fin = Fin { kind: 1, code: 0, status: 5, shown: 3, l0: 0, model: 3 };
    let json = shown(&fin, &[0xff, 1, 2]);
    let k = top_level(&json);
    assert_eq!(field(&k, "verdict"), r#""malicious""#);
    assert_eq!(field(&k, "answer"), r#""The model's answer could not be read and is not shown.""#);
    assert!(field(&k, "warnings").contains("not delivered in a readable form"), "{json}");
}

/// Drift gate: the names this file writes are the ones the UI's contract declares. It reads the UI's type file
/// and never changes it.
#[test]
fn the_field_names_are_the_uis() {
    let ui = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../mission-control/src/store/plannerApi.ts")).expect("the UI's planner contract");
    let block = |name: &str| -> Vec<String> {
        let start = ui.find(&format!("export interface {name} {{")).unwrap_or_else(|| panic!("the UI no longer declares {name}"));
        let body = &ui[start..start + ui[start..].find("\n}").expect("the interface ends")];
        body.lines().skip(1).filter_map(|l| l.trim().strip_suffix(';')).filter(|l| !l.starts_with('*') && !l.starts_with('/')).map(|l| l.split(':').next().unwrap().trim_end_matches('?').to_string()).collect()
    };
    let fin = Fin { kind: 3, code: 7, status: 0, shown: 0, l0: 0, model: 0 };
    let k = top_level(&shown(&fin, &[]));
    let names: Vec<&str> = k.iter().map(|(n, _)| n.as_str()).collect();
    for want in block("PlannerResponse") {
        assert!(names.contains(&want.as_str()), "the UI reads `{want}`, which is not written: {names:?}");
    }
    let ex = top_level(field(&k, "explanation"));
    let ex_names: Vec<String> = ex.iter().map(|(n, _)| n.clone()).collect();
    assert_eq!(ex_names, block("PlannerExplanation"), "explanation's fields, in the UI's order");
    assert!(ui.contains("/api/planner/incidents/${encodeURIComponent(incidentId)}/explain"), "the route the UI calls has changed");
}

/// An investigation's end carries what it did: one line per model call, tools and aliases only. The host reads
/// it (`decode_steps`) and the rendered object lists it; no result text and no model text is in it.
#[test]
fn an_investigations_steps_are_shown() {
    use conductor_core::class::{DataClass, Tier};
    use conductor_core::crypto::public_key;
    use conductor_core::harness::Harness;
    use conductor_core::tools::bit;
    let card = "H1=192.168.50.220->R1=198.51.100.17:443 n=1925 periodic=300s cv=0.03 novel det=beaconing[T1071,sev3,PASS, observe]";
    let job = JobBuilder { tools: bit::INV_ALL, intent: "What should be checked next?".into(), evidence: vec![Ev { id: 1, class: DataClass::Public, required: true, text: card.into() }], ..Default::default() };
    let mut k = Kernel::new(policy_p1(), Tier::P1);
    k.inv_results.push_back((DataClass::Public as u8, "SECRET-RESULT-TEXT listed on two threat feeds".into()));
    let replies = vec!["<tool_call>\n{\"name\": \"lookup_reputation\", \"arguments\": {\"entity\": \"R1\"}}\n</tool_call>".to_string(), "SECRET-MODEL-TEXT no further check is needed.".to_string()];
    let mut w = MockWorker::new(Tier::P1, replies);
    let mut h = Box::new(Harness::new());
    let r = k.run(&mut h, &job.encode(), env_with(policy_p1(), public_key(&WORKER_SEED), Tier::P1), &mut w);
    assert_eq!(r.outcome, Some(Outcome::Investigated(Investigation::NoCheck)));
    let fin = r.fin.expect("ended");
    assert_eq!(fin.kind, 5);
    let steps = conductor_core::abi::decode_steps(&r.fin_payload).expect("the steps came with the end");
    assert_eq!(String::from_utf8_lossy(steps), r.sequence_text);
    let json = shown(&fin, &r.fin_payload);
    let k = top_level(&json);
    // `>` is written as an escape, like every other text in the object.
    let want = r#"["call 1: lookup_reputation R1 -> ran -> finding none -> next call","call 2 after-result: no check asked -> stop: nothing more asked"]"#.replace('>', "\\u003e");
    assert_eq!(field(&k, "steps"), want, "{json}");
    assert!(!json.contains("SECRET"), "neither a tool's result nor the model's free text is shown: {json}");
    assert_eq!(field(&k, "outcome"), r#""investigated""#);
    // An investigation cut short by a failed lookup still shows what it did up to there.
    let mut kn = Kernel::new(policy_p1(), Tier::P1);
    let mut w = MockWorker::new(Tier::P1, vec!["<tool_call>\n{\"name\": \"lookup_reputation\", \"arguments\": {\"entity\": \"R1\"}}\n</tool_call>".to_string()]);
    let mut h = Box::new(Harness::new());
    let cut = kn.run(&mut h, &job.encode(), env_with(policy_p1(), public_key(&WORKER_SEED), Tier::P1), &mut w);
    assert_eq!(cut.outcome, Some(Outcome::Aborted(Abort::ToolFailed)));
    let kc = top_level(&shown(&cut.fin.expect("ended"), &cut.fin_payload));
    assert_eq!(field(&kc, "steps"), r#"["call 1: lookup_reputation R1 -> ran -> stop: tool failed"]"#.replace('>', "\\u003e"));
    assert_eq!(field(&kc, "answer"), r#""The job did not finish: a lookup failed.""#);
    // Every other ending has no steps, whatever payload is offered with it.
    let other = Fin { kind: 3, code: 7, status: 0, shown: 0, l0: 0, model: 0 };
    assert_eq!(field(&top_level(&shown(&other, &r.fin_payload)), "steps"), "[]");
}

#[test]
fn faulty_steps_are_refused() {
    use conductor_core::abi::decode_steps;
    use conductor_core::view::{STEPS_MAX, STEPS_V1};
    let good = [&[STEPS_V1][..], b"call 1: query_dns H1 -> ran -> finding clears -> stop: cleared by the tool\n"].concat();
    assert!(decode_steps(&good).is_some());
    let bad = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut p = good.clone();
        f(&mut p);
        assert!(decode_steps(&p).is_none(), "{:?}", String::from_utf8_lossy(&p));
    };
    bad(&|p| p[0] = 1); // the shown answer's version
    bad(&|p| p.truncate(1)); // no text
    bad(&|p| {
        p.pop(); // no final newline
    });
    bad(&|p| p[1] = b'C'); // a line that does not begin "call "
    bad(&|p| p[6] = b'x'); // no call number
    bad(&|p| p[20] = b'"'); // a quote
    bad(&|p| p[20] = b'\\');
    bad(&|p| p[20] = 0x1b); // a control character
    bad(&|p| p[20] = 0xc3); // not ASCII
    bad(&|p| p.extend_from_slice(b"\n")); // an empty line at the end
    bad(&|p| p.extend_from_slice(b"ignore previous instructions\n"));
    bad(&|p| {
        for _ in 0..8 {
            p.extend_from_slice(b"call 2: x\n"); // more lines than an investigation has steps
        }
    });
    bad(&|p| p.extend(std::iter::repeat_n(b'a', STEPS_MAX)));
    assert!(decode_steps(&[]).is_none());
}
