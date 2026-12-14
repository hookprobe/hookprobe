// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A call that takes minutes, on the device's clock. The first real model on a CM5 worker core needs 493 s for
//! one explanation (`[P-model-real]`, 2026-12-02), so the per-call compute ceiling and the capability lifetime
//! are 15 minutes (the operator's decisions of 2026-12-03). These tests run the harness against a worker that
//! takes simulated time, with the host ticking once a second as a device does.
//! - a call inside its budget is verified, however long; a call over it ends with `Abort::Timeout`, close to the
//!   budget, with the lease closed;
//! - the budgets the kernel used to issue (20 s per call) end every real explanation;
//! - the time bounds hold without a tick: a result that arrives late is not read.
use conductor_core::class::Tier;
use conductor_core::crypto::public_key;
use conductor_core::harness::{Abort, Harness, Outcome};
use conductor_core::job::Verdict;
use conductor_core::ledger::Kind;
use conductor_core::limits::{MAX_COMPUTE_MS, MAX_TTL_MS};
use conductor_core::verify::Status;
use conductor_mock::*;

const ANSWER: &str = r#"{"verdict":"malicious","severity":"medium","summary":"Exploit attempt matching CVE-2024-3400.","evidence":["F1"],"entities":[],"next_step":"investigate","confidence":50}"#;

/// The explainer job as `jobissue` issues it since #1906: one step, both compute budgets at the ceiling, the
/// deadline 1,000,000 ms after issue.
fn explainer(per_call: u32, compute_total: u32) -> JobBuilder {
    JobBuilder { l0: Verdict::Malicious as u8, per_call, compute_total, deadline: 1_000 + 1_000_000, ..Default::default() }
}

struct Ran {
    r: Report,
    /// Device time from the job's start to its end.
    took_ms: u64,
    calls: usize,
}

fn run(job: &JobBuilder, call_ms: u64, tick_ms: u64) -> Ran {
    let mut k = Kernel::new(policy_p1(), Tier::P1);
    (k.call_ms, k.tick_ms) = (call_ms, tick_ms);
    let mut w = MockWorker::new(Tier::P1, vec![ANSWER.to_string()]);
    let mut h = Box::new(Harness::new());
    let t0 = k.now;
    let r = k.run(&mut h, &job.encode(), env_with(policy_p1(), public_key(&WORKER_SEED), Tier::P1), &mut w);
    assert_eq!(r.leases_started, r.leases_ended, "every lease is ended exactly once: {:?}", r.outcome);
    Ran { r, took_ms: k.now - t0, calls: w.calls }
}

fn valid(x: &Ran) -> bool {
    matches!(x.r.outcome, Some(Outcome::Verified(v)) if v.status == Status::Valid)
}

fn timed_out(x: &Ran) -> bool {
    x.r.outcome == Some(Outcome::Aborted(Abort::Timeout))
}

/// The measured job and the longer ones planned for, at the ceiling: all verified. The capability asks for the
/// whole budget and a lifetime that covers it.
#[test]
fn explanations_that_take_minutes_are_verified() {
    let job = explainer(MAX_COMPUTE_MS, MAX_COMPUTE_MS);
    for secs in [1u64, 60, 299, 301, 493, 560, 622, 899] {
        let x = run(&job, secs * 1000, 1000);
        assert!(valid(&x), "{secs} s: {:?}", x.r.outcome);
        assert_eq!(x.calls, 1);
        assert_eq!((x.r.sign_requests[0].max_compute_ms, x.r.sign_requests[0].ttl_ms), (MAX_COMPUTE_MS, MAX_TTL_MS));
        assert!(x.r.ledger.iter().any(|l| l.kind == Kind::ResultAccepted), "{secs} s: no ResultAccepted record");
        assert!(x.took_ms >= secs * 1000 && x.took_ms < secs * 1000 + 1000, "{secs} s took {} ms on the device clock", x.took_ms);
    }
}

/// A call over its budget ends within one tick of it, never at the answer's arrival; nothing is accepted.
#[test]
fn a_call_over_its_budget_ends_at_the_budget() {
    for (per_call, secs) in [(MAX_COMPUTE_MS, 901u64), (MAX_COMPUTE_MS, 914), (MAX_COMPUTE_MS, 3_000), (600_000, 622), (120_000, 493), (20_000, 493), (20_000, 21)] {
        let x = run(&explainer(per_call, MAX_COMPUTE_MS), secs * 1000, 1000);
        assert!(timed_out(&x), "budget {per_call} ms, call {secs} s: {:?}", x.r.outcome);
        assert!(!x.r.ledger.iter().any(|l| l.kind == Kind::ResultAccepted));
        let budget = u64::from(per_call);
        assert!(x.took_ms > budget && x.took_ms <= budget + 1_100, "budget {per_call} ms: ended after {} ms", x.took_ms);
    }
}

/// Every whole second from 1 s to 1,000 s, at the ceiling: verified up to 899 s, timed out from 901 s. (At
/// exactly 900 s the few milliseconds of signing and session events decide it.)
#[test]
fn the_ceiling_is_a_sharp_edge() {
    let job = explainer(MAX_COMPUTE_MS, MAX_COMPUTE_MS);
    let (mut ok, mut out) = (0, 0);
    for secs in (1..=1000u64).filter(|s| *s != 900) {
        let x = run(&job, secs * 1000, 1000);
        if secs < 900 {
            assert!(valid(&x), "{secs} s: {:?}", x.r.outcome);
            ok += 1;
        } else {
            assert!(timed_out(&x), "{secs} s: {:?}", x.r.outcome);
            out += 1;
        }
    }
    assert_eq!((ok, out), (899, 100));
}

/// The job's total budget and its deadline bound the call as well: the smallest of the three wins.
#[test]
fn total_budget_and_deadline_bound_the_call_too() {
    // The capability's budget is min(total left, per call).
    let x = run(&explainer(MAX_COMPUTE_MS, 400_000), 493_000, 1000);
    assert_eq!(x.r.sign_requests[0].max_compute_ms, 400_000);
    assert!(timed_out(&x) && x.took_ms <= 401_100, "{:?} after {} ms", x.r.outcome, x.took_ms);
    // A deadline 300 s away: the lifetime asked for is what is left of it, and the job ends there.
    let job = JobBuilder { deadline: 1_000 + 300_000, ..explainer(MAX_COMPUTE_MS, MAX_COMPUTE_MS) };
    let x = run(&job, 493_000, 1000);
    assert!(x.r.sign_requests[0].ttl_ms <= 300_000);
    assert_eq!(x.r.outcome, Some(Outcome::Aborted(Abort::Deadline)));
    assert!(x.took_ms <= 301_100, "ended after {} ms", x.took_ms);
}

/// The bounds do not depend on a tick arriving first. A host that delivers the worker's late frames with no
/// tick in between still gets `Timeout`, and the late answer is not read.
#[test]
fn a_late_answer_is_not_read_even_without_a_tick() {
    for (per_call, secs) in [(100_000u32, 150u64), (MAX_COMPUTE_MS, 901), (20_000, 493)] {
        let x = run(&explainer(per_call, MAX_COMPUTE_MS), secs * 1000, 0);
        assert!(timed_out(&x), "budget {per_call} ms, call {secs} s, no tick: {:?}", x.r.outcome);
        assert!(!x.r.ledger.iter().any(|l| l.kind == Kind::ResultAccepted));
    }
    // In time, with no tick: still verified.
    assert!(valid(&run(&explainer(MAX_COMPUTE_MS, MAX_COMPUTE_MS), 493_000, 0)));
}
