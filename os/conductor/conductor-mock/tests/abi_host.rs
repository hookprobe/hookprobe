// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The host's halves of the el0-harness IO-page ABI (`conductor_core::abi::{encode_env, encode_event,
//! decode_output}`) against the harness side (`decode_env`, `decode_event`, `encode_output`): every event and the
//! env round-trip byte for byte, and a real `Harness` driven only through the encoded bytes produces actions the
//! host reads back exactly as the harness emitted them, payload included.
use conductor_core::abi::*;
use conductor_core::class::Tier;
use conductor_core::crypto::public_key;
use conductor_core::harness::{Action, Actions, Event, Harness};
use conductor_mock::*;

fn reencode_event(now: u64, ev: &Event) -> Vec<u8> {
    let mut a = vec![0u8; IN_MAX];
    let n = encode_event(now, ev, &mut a).expect("encodes");
    a.truncate(n);
    let (now2, back) = decode_event(&a).expect("the harness decodes what the host wrote");
    assert_eq!(now2, now);
    let mut b = vec![0u8; IN_MAX];
    let m = encode_event(now2, &back, &mut b).expect("re-encodes");
    b.truncate(m);
    assert_eq!(a, b, "{ev:?}");
    a
}

#[test]
fn every_event_round_trips() {
    let frame = [7u8; 300];
    for ev in [
        Event::Start,
        Event::SessionOpened { tier: 1, binding: [9; 32] },
        Event::SessionFailed,
        Event::Signed(&frame[..96]),
        Event::SignRefused(0x0203),
        Event::Frame(&frame),
        Event::ToolResult { class: 2, data: b"listed on two feeds" },
        Event::ToolOutcome { class: 2, finding: 1, data: b"clears" },
        Event::ToolFailed,
        Event::Tick,
        Event::Cancel,
    ] {
        reencode_event(1_234_567, &ev);
    }
    // Too small a buffer is refused, never truncated.
    assert!(encode_event(1, &Event::Frame(&frame), &mut [0u8; 16]).is_none());
}

#[test]
fn env_round_trips() {
    let env = env_with(policy_p1(), public_key(&WORKER_SEED), Tier::P1);
    let mut b = [0u8; ENV_LEN];
    encode_env(&env, &mut b).expect("encodes");
    assert_eq!(decode_env(&b), Some(env));
}

fn tag(a: &Action) -> u8 {
    match a {
        Action::OpenSession { .. } => 1,
        Action::Sign => 2,
        Action::StartLease { .. } => 3,
        Action::EndLease { .. } => 4,
        Action::Send => 5,
        Action::RunTool(_) => 6,
        Action::Ledger(_) => 7,
        Action::Finished(_) => 8,
        Action::CloseSession { .. } => 9,
        Action::Propose(_) => 10,
    }
}

fn host_tag(a: &HostAction) -> u8 {
    match a {
        HostAction::OpenSession { .. } => 1,
        HostAction::Sign => 2,
        HostAction::StartLease { .. } => 3,
        HostAction::EndLease { .. } => 4,
        HostAction::Send => 5,
        HostAction::RunTool(_) => 6,
        HostAction::Ledger(_) => 7,
        HostAction::Finished { .. } => 8,
        HostAction::CloseSession { .. } => 9,
        HostAction::Propose(_) => 10,
    }
}

/// One step through the bytes only: host encodes the event, the harness decodes and handles it, the harness encodes
/// its actions, the host decodes them. The host must read back exactly what the harness emitted.
fn step(h: &mut Harness, now: u64, ev: Event) -> (Vec<u8>, Vec<u8>) {
    let inb = reencode_event(now, &ev);
    let (t, e) = decode_event(&inb).unwrap();
    let mut acts = Actions::default();
    h.handle(t, e, &mut acts);
    let mut out = vec![0u8; OUT_MAX];
    let n = encode_output(&acts, h, &mut out).expect("the harness encodes its actions");
    out.truncate(n);
    let host = decode_output(&out).expect("the host decodes them");
    assert_eq!(host.n, acts.len());
    let want: Vec<u8> = acts.iter().map(tag).collect();
    let got: Vec<u8> = host.actions[..host.n].iter().map(|a| host_tag(a.as_ref().unwrap())).collect();
    assert_eq!(got, want);
    for (a, ha) in acts.iter().zip(host.actions.iter().flatten()) {
        match (a, ha) {
            (Action::OpenSession { tier }, HostAction::OpenSession { tier: t2 }) => assert_eq!(*tier as u8, *t2),
            (Action::StartLease { tier, until_ms, egress_policy_id }, HostAction::StartLease { tier: t2, until_ms: u2, egress_policy_id: e2 }) => {
                assert_eq!((*tier as u8, *until_ms, *egress_policy_id), (*t2, *u2, *e2))
            }
            (Action::Ledger(rec), HostAction::Ledger(b)) => {
                let mut e = [0u8; conductor_core::ledger::RECORD_LEN];
                rec.encode(&mut e);
                assert_eq!(&e[..], *b)
            }
            _ => {}
        }
    }
    (want, host.payload.to_vec())
}

#[test]
fn a_harness_driven_through_the_bytes_reads_back_exactly() {
    let env = env_with(policy_p1(), public_key(&WORKER_SEED), Tier::P1);
    let mut eb = [0u8; ENV_LEN];
    encode_env(&env, &mut eb).unwrap();
    let mut h = Box::new(Harness::new());
    h.load(&JobBuilder::default().encode(), decode_env(&eb).unwrap()).expect("job loads");
    let (a1, p1) = step(&mut h, 10, Event::Start);
    assert!(a1.contains(&1), "Start opens a session: {a1:?}");
    assert!(p1.is_empty());
    let (a2, p2) = step(&mut h, 20, Event::SessionOpened { tier: Tier::P1 as u8, binding: [5; 32] });
    assert!(a2.contains(&2), "an opened session asks for a signature: {a2:?}");
    assert_eq!(p2.len(), conductor_core::cap::BODY_LEN, "the sign request rides as an HP-EXEC body");
    let (a3, _) = step(&mut h, 30, Event::Cancel);
    assert!(a3.contains(&8), "cancel finishes the job: {a3:?}");
}

#[test]
fn malformed_output_is_refused() {
    // Unknown tag, too many actions, a short field, trailing bytes, a payload longer than what is there.
    for bad in [&[1u8, 0xEE, 0, 0][..], &[7, 1, 1, 1, 1, 1, 1, 1, 0, 0], &[1, 3, 1, 0], &[0, 0, 0, 9], &[0, 9, 0, 1, 2]] {
        assert!(decode_output(bad).is_none(), "{bad:?}");
    }
    assert!(decode_output(&[0, 0, 0]).is_some_and(|o| o.n == 0 && o.payload.is_empty()));
}

/// The Conductor's review (2026-11-30): the tool-call and Finished forms, written here byte by byte as
/// `encode_output` and `put_call` document them, read back field by field.
#[test]
fn tool_calls_and_finished_read_back_field_by_field() {
    let out = [
        5u8, // five actions
        6, 1, 0x34, 0x12, 0, // RunTool evidence.get ev 0x1234, pad
        6, 2, 0x02, 0x00, 24, // RunTool flows.count ev 2, 24 hours
        6, 3, 4, 0x3C, 0x00, 1, 2, b'R', b'1', // RunTool investigation: tool 4, 60 minutes, policy 1, alias "R1"
        10, 3, 5, 0x0A, 0x00, 0, 0, // Propose: tool 5, 10 minutes, policy 0, empty alias
        8, 5, 0x07, 0x00, 1, 2, 1, 3, // Finished kind 5, code 7, status 1, shown 2, l0 1, model 3
        0, 0, // no payload
    ];
    let o = decode_output(&out).expect("decodes");
    assert_eq!(o.n, 5);
    assert_eq!(o.actions[0], Some(HostAction::RunTool(HostCall::EvidenceGet { ev: 0x1234 })));
    assert_eq!(o.actions[1], Some(HostAction::RunTool(HostCall::FlowCount { ev: 2, hours: 24 })));
    assert_eq!(o.actions[2], Some(HostAction::RunTool(HostCall::Investigate { tool: 4, minutes: 60, policy: 1, alias: b"R1" })));
    assert_eq!(o.actions[3], Some(HostAction::Propose(HostCall::Investigate { tool: 5, minutes: 10, policy: 0, alias: b"" })));
    assert_eq!(o.actions[4], Some(HostAction::Finished { kind: 5, code: 7, status: 1, shown: 2, l0: 1, model: 3 }));
    assert!(o.actions[5..].iter().all(Option::is_none) && o.payload.is_empty());
    // An alias cut short, and an unknown call kind, refuse the whole output.
    assert!(decode_output(&[1, 6, 3, 4, 0x3C, 0, 1, 2, b'R', 0, 0]).is_none());
    assert!(decode_output(&[1, 6, 9, 0, 0, 0, 0, 0]).is_none());
}

/// The mock kernel hands every event to the harness through the IO page's bytes and reads every step's actions
/// back as the device's host would (`conductor_mock::Kernel::run_multi`). A whole verified job goes that way:
/// no event is too large for the page, and the job ends as it did before.
#[test]
fn a_whole_job_runs_through_the_bytes() {
    let (r, _) = run_simple(&JobBuilder::default(), &[r#"{"verdict":"insufficient_evidence","severity":"medium","summary":"ok","evidence":["F1"],"entities":[],"next_step":"investigate","confidence":50}"#], Tamper::None);
    assert!(matches!(r.outcome, Some(conductor_core::harness::Outcome::Verified(_))), "{:?}", r.outcome);
    assert!(r.sends >= 1 && r.sign_requests.len() == 1);
    assert!(r.events_through_bytes >= 4, "{}", r.events_through_bytes);
    assert_eq!(r.events_too_large, 0);
}

/// `CMD_LOAD2`'s environment (KR-11): the 189 bytes of `CMD_LOAD`, then this device's own worker core. It
/// round-trips; the old environment is its prefix, unchanged; a local worker with a way out of the device, a
/// flag that is not 0 or 1, an absent slot that is not empty and a wrong length are refused.
#[test]
fn the_second_environment_carries_the_devices_own_worker() {
    assert_eq!((ENV_LEN, ENV2_LEN, CMD_LOAD, CMD_EVENT, CMD_LOAD2), (189, 240, 1, 2, 3));
    let pk = public_key(&WORKER_SEED);
    let mut env = env_with(policy_p1(), pk, Tier::P1);
    env.workers[0] = env_with(Default::default(), pk, Tier::P0).workers[0];
    let mut b = [0u8; ENV2_LEN];
    encode_env2(&env, &mut b).expect("encodes");
    assert_eq!(decode_env2(&b), Some(env));
    // The first 189 bytes are CMD_LOAD's environment: a harness loaded that way sees no local worker.
    let mut old = [0u8; ENV_LEN];
    encode_env(&env, &mut old).unwrap();
    assert_eq!(&b[..ENV_LEN], &old[..]);
    assert!(decode_env(&old).is_some_and(|e| !e.workers[0].present && e.workers[1..] == env.workers[1..]));
    // No local worker: the slot is all zero.
    let none = env_with(policy_p1(), pk, Tier::P1);
    let mut z = [0u8; ENV2_LEN];
    encode_env2(&none, &mut z).unwrap();
    assert!(z[ENV_LEN..].iter().all(|&x| x == 0));
    assert_eq!(decode_env2(&z), Some(none));
    // Refusals.
    let bad = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut v = b.to_vec();
        f(&mut v);
        assert!(decode_env2(&v).is_none(), "{:?}", &v[ENV_LEN..]);
    };
    bad(&|v| v[ENV_LEN + 33] = 1); // an egress policy for the local worker
    bad(&|v| v[ENV_LEN] = 2); // present is not a flag
    bad(&|v| v[ENV2_LEN - 1] = 7); // idle is not a flag
    bad(&|v| v[ENV_LEN] = 0); // absent, but a key and flags are there
    bad(&|v| v.push(0));
    bad(&|v| v.truncate(ENV2_LEN - 1));
    bad(&|v| v.truncate(ENV_LEN));
    bad(&|v| v[32] = 2); // the remote part is still checked
}

/// A standalone device's whole job with the environment taken through `CMD_LOAD2`'s bytes: remote execution
/// off, the device's own worker, a verified answer and no lease.
#[test]
fn a_standalone_job_runs_from_the_second_environment() {
    let policy = conductor_core::class::OwnerPolicy::default();
    let mut b = [0u8; ENV2_LEN];
    encode_env2(&env_with(policy, public_key(&WORKER_SEED), Tier::P0), &mut b).unwrap();
    let env = decode_env2(&b).expect("the harness decodes what the host wrote");
    let mut k = Kernel::new(policy, Tier::P0);
    let mut w = MockWorker::new(Tier::P0, vec![r#"{"verdict":"insufficient_evidence","severity":"medium","summary":"ok","evidence":["F1"],"entities":[],"next_step":"investigate","confidence":50}"#.to_string()]);
    let mut h = Box::new(Harness::new());
    let r = k.run(&mut h, &JobBuilder::default().encode(), env, &mut w);
    assert!(matches!(r.outcome, Some(conductor_core::harness::Outcome::Verified(_))), "{:?}", r.outcome);
    assert_eq!((w.calls, r.leases_started, r.sessions_opened.as_slice()), (1, 0, &[Tier::P0][..]));
    // The same job loaded through CMD_LOAD's environment has no provider: remote execution is off.
    let mut old = [0u8; ENV_LEN];
    old.copy_from_slice(&b[..ENV_LEN]);
    let mut h = Box::new(Harness::new());
    let r = k.run(&mut h, &JobBuilder::default().encode(), decode_env(&old).unwrap(), &mut w);
    assert_eq!(r.outcome, Some(conductor_core::harness::Outcome::Refused(conductor_core::place::PlaceRefusal::RemoteDisabled)));
}
