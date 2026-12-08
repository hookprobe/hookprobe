// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Bench `apjoin` (CM5, never shipped, never commits its slot): KR-11 on the device, first step. ONE Conductor job
//! is joined from the access point loop, a step per pass (`p0node::Join`), so core 0 keeps serving while the job
//! runs. The parts are the product's: the job issuer's job, el0-harness admitted from the artifact store (ADR 0074
//! kind 1; this image carries none), the kernel signer with the device's own keys, and the node's call on a worker
//! core (`p0node::RingNode`, the Conductor's `Worker::begin` / `finish`).
//!
//! What this step is NOT (said plainly):
//! - **No model.** No model is loaded in this image, so the worker core refuses the call and the harness ends the job
//!   with its own outcome. A verified answer on the device needs the model step.
//! - **The job is the issuer's fixture** (`jobissue::sample_job_for`), not a detection of this boot. Building it
//!   resets the RAM pair baseline (the fixture's own behaviour); this image reboots to the previous slot anyway.
//! - **The node's replay record is in the DataVolume's `P0Replay` region** (`p0node::EmmcReplay`, its own eMMC handle,
//!   Gate 2 armed over those four sectors only), so it survives the reboot: a capability the node accepted is refused
//!   by every later boot. Its result key is made from the hardware TRNG for this boot and forgotten at the reboot.
//! - **One job per boot.** The join allocates from the kernel's bump heap; a dispatcher that runs job after job needs
//!   a fixed workspace first.
//!
//! The signature inside the job is real: it spends one token and one counter step, and leaves a ledger record in the
//! evidence ring (as `condmetal`'s check does).

use crate::p0node::{EmmcReplay, Join, RingNode, SeedKey};
use crate::slot::Slot;

macro_rules! kprint { ($($t:tt)*) => { arch_aarch64::_print(format_args!($($t)*)) }; }

/// The digest the fixture job names. No model with this digest exists; the node "serves" it so the call reaches the
/// worker core, which has no model and refuses.
const NO_MODEL: [u8; 32] = [0x4e; 32];
/// How long the job may take before the host cuts it (the harness has its own deadline; this is the host's bound).
const JOB_MAX_MS: u64 = 600_000;
/// Blocking steps `before_reboot` may take.
const STEP_MAX: u32 = 200_000;

struct Run {
    s: crate::harness::Server,
    node: RingNode<'static, EmmcReplay, SeedKey>,
    /// The replay record's high-water mark when the node booted (read from `P0Replay`).
    hw0: u64,
    jn: Option<Join>,
    t0_ms: u64,
    steps: u32,
    waits: u32,
    /// The longest single step, in counter ticks (core 0 is away from the loop for this long).
    worst: u64,
}

const NOT_ARMED: u8 = 0;
const ARMED: u8 = 1;
const RUNNING: u8 = 2;
const OVER: u8 = 3;

// SAFETY (all three): core 0 only, from the access point loop.
static mut PHASE: u8 = NOT_ARMED;
static mut SEED: [u8; 32] = [0; 32];
static mut RUN: Slot<Run> = Slot::empty();

/// At boot, when the signer's keys are installed (`condsign::metal_check`): make the node's result key for this boot
/// and let the loop start the job. The key is 256 bits from the hardware TRNG, not derived from the device key: the
/// node's replay record is in RAM here, so nothing of this node outlives the boot. No TRNG, no node (fail closed).
pub fn arm() {
    let mut k = [0u8; 32];
    for c in k.chunks_exact_mut(8) {
        let Some(w) = arch_aarch64::rng200::next_word_strict() else {
            kprint!(" [AP-JOIN] SKIP the hardware TRNG gave no word: no result key, no node, no job\n");
            return;
        };
        c.copy_from_slice(&w.to_le_bytes());
    }
    unsafe {
        SEED = k;
        PHASE = ARMED;
    }
}

/// Is there nothing left to wait for (the job ended, or never started)?
pub fn over() -> bool {
    unsafe { PHASE == OVER || PHASE == NOT_ARMED }
}

/// One pass of the access point loop.
pub fn tick(now_ms: u64) {
    held_reboot(now_ms);
    // bench `apgolden`: the golden window's job after the joined one; the image may reboot when it has ended
    #[cfg(feature = "apgolden")]
    if crate::apgolden::tick() {
        unsafe { HOLD_END = 1 };
    }
    match unsafe { PHASE } {
        ARMED => {
            // bench `apmodel`: the job waits for the model; no model in this boot, no job
            #[cfg(feature = "apmodel")]
            {
                crate::apmodel::tick();
                if crate::apmodel::ready().is_none() {
                    if crate::apmodel::failed() && unsafe { HOLD_END } != 0 {
                        kprint!(" [AP-JOIN] SKIP no model in this boot (see [AP-MODEL]): no job\n");
                        unsafe {
                            PHASE = OVER;
                            HOLD_END = 1;
                        }
                    }
                    return;
                }
            }
            start(now_ms)
        }
        RUNNING => step(now_ms),
        _ => {}
    }
}

fn start(now_ms: u64) {
    use conductor_core::class::OwnerPolicy;
    use conductor_core::place::{Env, WorkerInfo};
    // whatever happens below, the job is not tried twice
    unsafe { PHASE = OVER };
    let seed = unsafe { SEED };
    let Some(dpk) = crate::condsign::delegation_public_key() else {
        kprint!(" [AP-JOIN] FAIL no delegation key: the signer is not set up\n");
        return;
    };
    let Some(port) = crate::smpship::first_port() else {
        kprint!(" [AP-JOIN] SKIP no worker core is serving: no node, no job\n");
        return;
    };
    let mut s = match crate::harness::load_admitted() {
        Ok(s) => s,
        Err(why) => {
            kprint!(" [AP-JOIN] SKIP el0-harness: {}\n", why);
            return;
        }
    };
    #[cfg(feature = "apmodel")]
    let model = crate::apmodel::ready().unwrap_or(NO_MODEL);
    #[cfg(not(feature = "apmodel"))]
    let model = NO_MODEL;
    // bench `apgoldjob`: the golden window is the job's context (the harness builds the explainer prompt from it)
    #[cfg(feature = "apgoldjob")]
    let job = {
        let mut ctx = crate::model_real::WINDOW;
        while let [rest @ .., b'\n'] = ctx {
            ctx = rest;
        }
        crate::jobissue::context_job_for(&model, ctx, now_ms)
    };
    #[cfg(not(feature = "apgoldjob"))]
    let job = crate::jobissue::sample_job_for(&model);
    let Some(job) = job else {
        kprint!(" [AP-JOIN] FAIL the job issuer gave no job\n");
        return;
    };
    let pk = conductor_core::crypto::public_key(&seed);
    let dev = match EmmcReplay::open() {
        Ok(d) => d,
        Err(why) => {
            kprint!(" [AP-JOIN] SKIP the node's replay record: {}: no node, no job\n", why);
            return;
        }
    };
    let (rlo, rhi) = dev.region();
    let Some(node) = crate::p0node::device_node(port, model, seed, dpk, dev) else {
        kprint!(" [AP-JOIN] FAIL the node did not boot (its replay record in P0Replay could not be read)\n");
        return;
    };
    let hw0 = node.w.high_water();
    kprint!(" [AP-JOIN] the node's replay record: P0Replay at eMMC LBA {}..{} (Gate 2 armed over it only), high-water at boot {}, revocation epoch {}\n", rlo, rhi, hw0, node.w.min_epoch());
    let local = WorkerInfo { present: true, public_key: pk, egress_policy_id: [0; 16], available: true, idle: true };
    let env = Env { device_pk: dpk, policy: OwnerPolicy::default(), workers: [local, WorkerInfo::EMPTY, WorkerInfo::EMPTY, WorkerInfo::EMPTY] };
    // the kernel states its own node's key for the time of the job; `finish` withdraws it
    crate::condsign::set_local(Some(pk));
    let jn = Join::start(&mut s, &env, job, &model, [0x76; 32]);
    kprint!(" [AP-JOIN] one job is joined from the access point loop: el0-harness loaded from the store, job {} B ({}), node on worker core {}\n", job.len(), if cfg!(feature = "apgoldjob") { "the golden window" } else { "the issuer's fixture" }, node.ring.port.idx);
    unsafe {
        (*core::ptr::addr_of_mut!(RUN)).put(Run { s, node, hw0, jn: Some(jn), t0_ms: now_ms, steps: 0, waits: 0, worst: 0 });
        PHASE = RUNNING;
    }
}

fn step(now_ms: u64) {
    let Some(r) = (unsafe { (*core::ptr::addr_of_mut!(RUN)).as_mut() }) else {
        unsafe { PHASE = OVER };
        return;
    };
    let Some(jn) = r.jn.as_mut() else {
        unsafe { PHASE = OVER };
        return;
    };
    let t = crate::clock::ticks();
    let done = jn.step(&mut r.s, &mut r.node, now_ms);
    r.worst = r.worst.max(crate::clock::ticks().wrapping_sub(t));
    r.steps += 1;
    r.waits += u32::from(jn.waiting());
    if done || now_ms.saturating_sub(r.t0_ms) > JOB_MAX_MS {
        finish(now_ms, done);
    }
}

/// The job is over (or cut): withdraw the node's key and say what happened.
fn finish(now_ms: u64, done: bool) {
    crate::condsign::set_local(None);
    unsafe {
        PHASE = OVER;
        // bench `apmodel`: the image stayed up for this job; it may reboot to the previous slot now
        if HOLD_END != 0 {
            HOLD_END = 1;
        }
    }
    let Some(r) = (unsafe { (*core::ptr::addr_of_mut!(RUN)).as_mut() }) else { return golden_next(now_ms) };
    let Some(jn) = r.jn.take() else { return golden_next(now_ms) };
    let j = jn.end();
    let us = u128::from(r.worst) * 1_000_000 / u128::from(crate::clock::freq().max(1));
    // the whole path ran: the harness opened the tier-6 session, the signer signed once, the node was asked once and
    // answered, the harness ended the job itself. Which end it is depends on the node's answer (no model: not verified)
    let whole = done && !j.lost && j.opened == Some(6) && j.signed == 1 && j.sign_refused.is_none() && j.sends == 1 && j.node_done + j.node_other == 1 && j.finished.is_some() && r.node.w.pending().is_none();
    kprint!(
        " [AP-JOIN] {} one job the whole way on this device, stepped from the access point loop: OpenSession({:?}) -> signed {} (refused {:?}) -> {} call to the node on a worker core (ran to a signed FINAL {}, any other end {}), {} frames back -> the harness: Finished {:?} (kind 1 verified, 2 rejected: the harness's own judgement of a model's answer; with no model loaded neither) after {} events, {} ledger records, session closed {:?}; {} loop passes ({} of them found the call still running), longest pass {} us, {} ms in all; engine jobs {}, harness calls {} faults {} restarts {}; owner object {} B\n",
        if whole { "PASS" } else { "FAIL" }, j.opened, j.signed, j.sign_refused, j.sends, j.node_done, j.node_other, j.frames.len(), j.finished, j.events, j.ledger, j.closed,
        r.steps, r.waits, us, now_ms.saturating_sub(r.t0_ms), r.node.ring.jobs, r.s.calls, r.s.faults, r.s.restarts, j.view.len()
    );
    if !j.view.is_empty() {
        kprint!("   [AP-JOIN] owner object: {}\n", core::str::from_utf8(&j.view).unwrap_or("(not UTF-8)"));
    }
    #[cfg(feature = "apgoldjob")]
    golden_job_row(&j, whole);
    // the record as the next boot will read it (the Worker raised it before it answered the accepted call)
    let mut probe = [0u8; 512];
    let reread = conductor_core::durable::BlockDev::read_block(r.node.w.device(), 0, &mut probe).is_ok();
    let hw = r.node.w.high_water();
    kprint!(
        " [AP-JOIN] the node's replay record: high-water {} at boot, {} after the job ({}), P0Replay re-read {}; every later boot refuses a capability at or below it\n",
        r.hw0, hw, if hw > r.hw0 { "raised and written" } else { "unchanged" }, if reread { "ok" } else { "FAILED" }
    );
    golden_next(now_ms);
}

/// Bench `apgoldjob`: the joined job carried the golden window. The answer the node streamed to the harness (the
/// chunks of its frames, the FINAL checked against the node's result key) against the build host's bytes, and the
/// harness's own verdict on it.
#[cfg(feature = "apgoldjob")]
fn golden_job_row(j: &crate::p0node::Joined, whole: bool) {
    let pk = conductor_core::crypto::public_key(unsafe { &*core::ptr::addr_of!(SEED) });
    let (text, final_ok, err) = crate::p0node::read_frames(&j.frames, &j.tx, &pk);
    let golden = crate::model_real::ANSWER;
    let same = text.as_slice() == golden;
    let first_diff = text.iter().zip(golden.iter()).position(|(a, b)| a != b).unwrap_or(text.len().min(golden.len()));
    let verified = matches!(j.finished, Some((1, ..)));
    let pass = whole && same && final_ok && err.is_none() && verified && j.shown;
    kprint!(
        " [AP-GOLDJOB] {} the golden window as a Conductor job: the harness built the explainer prompt from the job's context, one signed call to the node on a worker core, answer {} B streamed with a FINAL that checks {} (error {:?}), byte-identical to the build host's {} B: {} (first difference at {}); the harness: Finished {:?}, shown answer decoded {}; cache hint {}\n",
        if pass { "PASS" } else { "FAIL" }, text.len(), final_ok, err, golden.len(), same, first_diff, j.finished, j.shown,
        if crate::p0node::hint_dropped() { "dropped (the stored engine is older than the hint: the job ran again without it)" } else { "1,024 B" }
    );
}

/// Bench `apgolden`: after the joined job, the golden window's job; the image stays up until it has ended (within
/// the model hold). Without the feature, or when no golden job starts, nothing changes. With `apgoldjob` the joined
/// job was the golden window's, so no direct job follows.
fn golden_next(now_ms: u64) {
    #[cfg(any(not(feature = "apgolden"), feature = "apgoldjob"))]
    let _ = now_ms;
    #[cfg(all(feature = "apgolden", not(feature = "apgoldjob")))]
    unsafe {
        if HOLD_END == 1 && crate::apgolden::start() {
            HOLD_END = now_ms.saturating_add(GOLDEN_HOLD_MS);
        }
    }
}

/// The store has no usable el0-harness package: this boot is the one in which it is uploaded. The reboot to the
/// previous slot is put off by [`HOLD_MS`] (once), and `tick` does it when the time is up.
const HOLD_MS: u64 = 300_000;
/// Bench `apmodel`: how long the image may stay up for the model load and the job.
#[cfg(feature = "apmodel")]
const MODEL_HOLD_MS: u64 = 900_000;
static mut HOLD_END: u64 = 0;
/// Bench `apgolden`: how long the image stays up for the golden job (core 0 asks it to stop after 600 s).
#[cfg(feature = "apgolden")]
const GOLDEN_HOLD_MS: u64 = 780_000;

/// At the point where this bench image would reboot to the previous slot. True = not now (see [`HOLD_MS`]).
pub fn defer_reboot(now_ms: u64) -> bool {
    if unsafe { HOLD_END } != 0 {
        return true;
    }
    let d = crate::wlboot::decision(crate::artstore::Ty::WlHarness);
    if d.decided && d.src == crate::wlboot::Src::Store {
        // bench `apmodel`: the trial is healthy, so the model load may begin (as the gates image loads after its
        // commit). The image stays up until the job is over, at most MODEL_HOLD_MS, then reboots.
        #[cfg(feature = "apmodel")]
        if !over() {
            crate::apmodel::begin();
            unsafe { HOLD_END = now_ms + MODEL_HOLD_MS };
            kprint!(" [AP-JOIN] the trial is healthy: the model load begins; this image stays up until the job is over (at most {} s), then reboots to the previous slot; it never commits\n", MODEL_HOLD_MS / 1000);
            return true;
        }
        return false;
    }
    unsafe { HOLD_END = now_ms + HOLD_MS };
    kprint!(" [AP-JOIN] no el0-harness package was admitted from the store: this image stays up {} s more so one can be uploaded (wl_harness), then reboots to the previous slot; it never commits\n", HOLD_MS / 1000);
    true
}

fn held_reboot(now_ms: u64) {
    let end = unsafe { HOLD_END };
    if end == 0 || now_ms < end {
        return;
    }
    kprint!(" [OTA] this bench image never commits (bench-nocommit): its hold is over, rebooting to the previous slot\n");
    arch_aarch64::crashrec::write_planned(hal::superv::PLANNED_OTA_REVERT);
    unsafe { core::arch::asm!("hvc #0") };
}

/// Before the bench image reboots to the previous slot: a job that is still running is stepped to its end here
/// (bounded), so the row above is always printed. Not the product's path: the product never waits.
pub fn before_reboot(now_ms: u64) {
    if over() {
        return;
    }
    kprint!(" [AP-JOIN] the job had not ended when the trial was healthy: stepped to its end before the reboot (bounded)\n");
    let mut n = 0u32;
    while !over() && n < STEP_MAX {
        tick(now_ms);
        n += 1;
    }
    if !over() {
        finish(now_ms, false);
    }
}
