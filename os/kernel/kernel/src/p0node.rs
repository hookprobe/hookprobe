// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0071 P0 on the device, P5 step 2 (`docs/roadmap/heqk-worker-cores-and-model-plan.md`): the device's local node
//! is the Conductor's unchanged `conductor_worker::Worker` on core 0 (capability gate, durable replay record, signed
//! results), and its compute is a [`RingExecutor`] that runs each call on a worker core: `cap::op::INFER` as
//! `ENGINE_INFER`, `cap::op::INVESTIGATE` as `ENGINE_INVESTIGATE`. Proposal and open decisions (where the Worker
//! lives for good, which block device holds its record, the harness wiring): `os/conductor/WORKER_CORE_SYNC.md`.
//!
//! Gate `[P-smp-node]` (QEMU, `smpboot`): the bytes the Conductor's own harness + signer sent a node on the build host
//! (tools/build/worker-engine-model, `node_*_tx.bin`) go to this Worker. It must stream the answer the build host's
//! engine gives for that request, end with a FINAL whose output hash and signature check, refuse the same
//! capability a second time, and refuse a model it does not serve without running anything.

use alloc::boxed::Box;
use alloc::vec::Vec;
use arch_aarch64::smp::{worker::job, Port, WINDOW, WINDOW_WORDS};
use conductor_core::cap;
use conductor_core::class::Tier;
use conductor_core::crypto::{public_key, sign, verify, TAG_RESULT};
use conductor_core::durable::{BlockDev, IoError};
use conductor_core::frame::{self, Body, Response};
use conductor_worker::{Begun, Executor, Layout, Outcome, Pending, ResultKey, Run, Worker};

/// The window slot the node's prompts use (below the engine gate's slots at 32 KiB and 56 KiB).
const SLOT: (usize, usize) = (8_192, 32_768);
const RESULT_HEADER: usize = 16;
/// Executor error codes (reported to the device as an ERROR frame). The numbers are `conductor_p0::code`'s, so the
/// harness and Mission Control read one table for the host node and this kernel node (Conductor, 2026-11-29).
/// `0x03xx` (the worker core's own status) is this node's range; the Conductor names it in `conductor_p0::code`.
pub mod code {
    /// Not a model this node serves (`conductor_p0::code` 0x0201: not this op, or not this model).
    pub const MODEL: u16 = 0x0201;
    /// Not an operation this node runs (`embed`, `classify`): the same 0x0201 as another model.
    pub const UNSUPPORTED: u16 = 0x0201;
    /// The prompt is refused (it does not fit the window slot): 0x0202.
    pub const PROMPT: u16 = 0x0202;
    /// The worker core refused or failed the job (its status in the low byte).
    pub const WORKER: u16 = 0x0300;
    /// The answer does not fit the output the capability allows: 0x0205.
    pub const OUTPUT: u16 = 0x0205;
    /// The call ran past the compute time its capability allows and the host cut it (the worker core's job was
    /// asked to stop): the Conductor's `DEADLINE` (#2140, `conductor_p0::code::DEADLINE`), 0x0310. The harness ends
    /// the job as `Aborted(Deadline)`.
    pub const CUT: u16 = conductor_core::frame::error::DEADLINE;
}

fn now() -> u64 {
    let c: u64;
    unsafe { core::arch::asm!("isb", "mrs {}, cntpct_el0", out(reg) c, options(nomem, nostack)) };
    c
}

fn freq() -> u64 {
    let f: u64;
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) f, options(nomem, nostack)) };
    f.max(1)
}

/// The node's compute: one worker core with the model loaded (`ENGINE_LOAD` done), serving one model digest.
pub struct RingExecutor<'a> {
    pub port: &'a mut Port,
    pub serves: [u8; 32],
    pub jobs: u32,
    /// Gate only ([P-fleet-exact]): flip one answer byte, standing in for a faulty worker. Never set on a device.
    pub corrupt: bool,
}

/// A call that is running on the worker core (`RingExecutor::start`): when it started and when its first progress
/// was seen.
pub struct Started {
    t0: u64,
    first: u64,
    /// The job as submitted (op, prompt length), for the one resubmission without the cache hint.
    jop: u32,
    len: usize,
}

/// An engine admitted from the store before the cache hint existed (#2152) refuses a hinted job as an unknown op. The
/// node then runs the same job once more without the hint, and sends no hint for the rest of the boot: the hint only
/// changes the time, never the answer. Core 0 only.
static NO_HINT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Has this boot's engine refused the cache hint (so the node sends none)?
#[cfg(feature = "apgoldjob")]
pub fn hint_dropped() -> bool {
    NO_HINT.load(core::sync::atomic::Ordering::Relaxed)
}

/// The cache hint for the node's next job: none once the engine has refused one.
fn hint() -> u32 {
    if NO_HINT.load(core::sync::atomic::Ordering::Relaxed) { 0 } else { job::op::AHEAD_DEFAULT }
}

impl RingExecutor<'_> {
    /// Hand the call to the worker core and return at once. `Err` is the executor's error code.
    pub fn start(&mut self, op: u8, model: &[u8; 32], prompt: &[u8]) -> Result<Started, u16> {
        if *model != self.serves {
            return Err(code::MODEL);
        }
        let jop = match op {
            // the cache hint core 0 sets on every inference job (time only, never the answer)
            cap::op::INFER => job::op::ENGINE_INFER | hint(),
            cap::op::INVESTIGATE => job::op::ENGINE_INVESTIGATE | hint(),
            _ => return Err(code::UNSUPPORTED),
        };
        if prompt.is_empty() || prompt.len() > SLOT.1 - SLOT.0 {
            return Err(code::PROMPT);
        }
        // The window is read-only for workers and written only by core 0, here, between jobs.
        let win = unsafe { &mut *core::ptr::addr_of_mut!(WINDOW) };
        let bytes = unsafe { core::slice::from_raw_parts_mut(win.0.as_mut_ptr() as *mut u8, WINDOW_WORDS * 8) };
        bytes[SLOT.0..SLOT.0 + prompt.len()].copy_from_slice(prompt);
        self.submit(jop, prompt.len())?;
        Ok(Started { t0: now(), first: 0, jop, len: prompt.len() })
    }

    /// The prompt is in the window slot: queue the job and ring the worker core.
    fn submit(&mut self, jop: u32, len: usize) -> Result<(), u16> {
        self.jobs = self.jobs.wrapping_add(1);
        let id = 0x5000 | (self.jobs & 0xfff);
        if !self.port.submit(job::Job { id, op: jop, a: SLOT.0 as u64, b: len as u64 }) {
            return Err(code::WORKER);
        }
        self.port.doorbell();
        Ok(())
    }

    /// One look at the running call, without waiting. None = still running. The 240 s bound is the executor's own.
    pub fn poll(&mut self, st: &mut Started, out: &mut [u8]) -> Option<Result<Run, u16>> {
        let f = freq();
        if st.first == 0 && self.port.progress() >= 1 {
            st.first = now();
        }
        let Some(d) = self.port.poll() else {
            return if now().wrapping_sub(st.t0) > f * 240 { Some(Err(code::WORKER)) } else { None };
        };
        // An engine older than the cache hint: the same job again without it (the prompt is still in the slot)
        if d.status == job::status::UNKNOWN_OP && st.jop & job::op::AHEAD_MASK != 0 {
            NO_HINT.store(true, core::sync::atomic::Ordering::Relaxed);
            st.jop &= !job::op::AHEAD_MASK;
            return match self.submit(st.jop, st.len) {
                Ok(()) => None,
                Err(c) => Some(Err(c)),
            };
        }
        Some((|| {
            if d.status != job::status::OK {
                return Err(code::WORKER | (d.status as u16 & 0xff));
            }
            let r = self.port.result().ok_or(code::WORKER)?;
            let n = d.value as usize;
            let ans = r.get(RESULT_HEADER..RESULT_HEADER + n).ok_or(code::WORKER)?;
            let dst = out.get_mut(..n).ok_or(code::OUTPUT)?;
            dst.copy_from_slice(ans);
            if self.corrupt {
                if let Some(b) = dst.first_mut() {
                    *b ^= 1;
                }
            }
            let ms = |t: u64| (t.wrapping_sub(st.t0).saturating_mul(1000) / f) as u32;
            Ok(Run { len: n, compute_ms: ms(now()), ttft_ms: if st.first == 0 { 0 } else { ms(st.first) } })
        })())
    }
}

impl Executor for RingExecutor<'_> {
    fn run(&mut self, op: u8, model: &[u8; 32], prompt: &[u8], out: &mut [u8]) -> Result<Run, u16> {
        let mut st = self.start(op, model, prompt)?;
        loop {
            if let Some(r) = self.poll(&mut st, out) {
                return r;
            }
        }
    }

    fn quote(&self, _q: &frame::QuoteRequest) -> (bool, u32, u32, u8) {
        (true, 0, 0, 0)
    }
}

/// The replay record's device for the gate: RAM sectors. On a device this is the sealed store's partition or a
/// dedicated region (HomePods' decision, see the sync file).
pub struct RamDev(Box<[[u8; 512]; 4]>);

impl RamDev {
    pub fn new() -> Self {
        RamDev(Box::new([[0u8; 512]; 4]))
    }
}

impl BlockDev for RamDev {
    fn read_block(&self, lba: u64, out: &mut [u8; 512]) -> Result<(), IoError> {
        *out = *self.0.get(lba as usize).ok_or(IoError)?;
        Ok(())
    }
    fn write_block(&mut self, lba: u64, data: &[u8; 512]) -> Result<(), IoError> {
        *self.0.get_mut(lba as usize).ok_or(IoError)? = *data;
        Ok(())
    }
}

/// The node's result key. The gate's is a test seed from the build host; a device's is held by the kernel (never in a
/// library), as `conductor_worker::ResultKey` requires.
pub struct SeedKey(pub [u8; 32]);

impl ResultKey for SeedKey {
    fn public_key(&self) -> [u8; 32] {
        public_key(&self.0)
    }
    fn sign(&self, tag: &[u8], msg: &[u8]) -> Option<[u8; 64]> {
        sign(&self.0, tag, msg)
    }
}

/// The node's two durable records inside its own region (both relative to the region's first sector).
const LAYOUT: Layout = Layout { high_water_lo: 0, epoch_lo: 2 };

/// The node's replay record on a `hal::BlockDev`, confined to ONE region `[lo, lo + len)` (on a device: the DataVolume
/// `P0Replay` region, one eMMC consumer per region). The Worker addresses it from 0; an LBA outside the region is an
/// error, so the node can never read or write another region even if its layout were wrong.
pub struct RegionDev<'a, D: hal::BlockDev> {
    pub dev: &'a mut D,
    pub lo: u64,
    pub len: u64,
}

impl<D: hal::BlockDev> BlockDev for RegionDev<'_, D> {
    fn read_block(&self, lba: u64, out: &mut [u8; 512]) -> Result<(), IoError> {
        if lba >= self.len {
            return Err(IoError);
        }
        self.dev.read_block(self.lo + lba, out).map_err(|_| IoError)
    }
    fn write_block(&mut self, lba: u64, data: &[u8; 512]) -> Result<(), IoError> {
        if lba >= self.len {
            return Err(IoError);
        }
        self.dev.write_block(self.lo + lba, data).map_err(|_| IoError)
    }
}

/// A RAM `hal::BlockDev` standing in for the DataVolume in the gate (QEMU has no 0xDA partition in this run). It
/// holds only the sectors `[base, base + n)` at their absolute LBAs (the kernel heap is a bump allocator: a whole
/// volume would never be given back).
pub struct RamVol {
    base: u64,
    s: Box<[[u8; 512]]>,
}

impl hal::BlockDev for RamVol {
    fn block_count(&self) -> u64 {
        self.base + self.s.len() as u64
    }
    fn read_block(&self, lba: u64, buf: &mut [u8; 512]) -> Result<(), hal::BlockErr> {
        let i = lba.checked_sub(self.base).ok_or(hal::BlockErr::OutOfRange)?;
        *buf = *self.s.get(i as usize).ok_or(hal::BlockErr::OutOfRange)?;
        Ok(())
    }
    fn write_block(&mut self, lba: u64, buf: &[u8; 512]) -> Result<(), hal::BlockErr> {
        let i = lba.checked_sub(self.base).ok_or(hal::BlockErr::OutOfRange)?;
        *self.s.get_mut(i as usize).ok_or(hal::BlockErr::OutOfRange)? = *buf;
        Ok(())
    }
}

/// `[P-smp-node]` part 5: the replay record survives a reboot in its own region. A node boots over the P0Replay
/// region of a DataVolume, accepts the genuine call, and is dropped ("reboot"); a fresh node over the same region
/// refuses the same capability before anything runs; every other sector of the volume is untouched; the adapter
/// refuses an LBA outside the region.
fn replay_survives(port: &mut Port, r: &Recorded<'_>, seed: &[u8; 32]) -> bool {
    let (lo, len) = crate::datavol::P0_REPLAY;
    // The region with 4 guard sectors on each side, at their absolute LBAs.
    let mut vol = RamVol { base: lo - 4, s: alloc::vec![[0u8; 512]; (len + 8) as usize].into_boxed_slice() };
    let mut boot = |vol: &mut RamVol, port: &mut Port| -> (Outcome, u64) {
        let dev = RegionDev { dev: vol, lo, len };
        let exec = RingExecutor { port, serves: r.model, jobs: 0, corrupt: false };
        let Some(mut w) = Worker::boot(dev, LAYOUT, SeedKey(*seed), exec, r.device_pk, Tier::P0) else {
            return (Outcome::NotDurable, 0);
        };
        let o = w.handle(r.tx, &r.session, r.now_ms, &mut |_| {});
        (o, w.executor().jobs as u64)
    };
    let (o1, j1) = boot(&mut vol, &mut *port);
    let (o2, j2) = boot(&mut vol, &mut *port); // after the "reboot"
    let outside_clean = vol.s.iter().enumerate().all(|(i, s)| {
        let lba = vol.base + i as u64;
        (lba >= lo && lba < lo + len) || s.iter().all(|b| *b == 0)
    });
    let mut probe = RegionDev { dev: &mut vol, lo, len };
    let fenced = probe.write_block(len, &[1; 512]).is_err() && probe.read_block(len, &mut [0; 512]).is_err();
    matches!(o1, Outcome::Done { .. }) && j1 == 1 && matches!(o2, Outcome::Refused(_)) && j2 == 0 && outside_clean && fenced
}

/// A recorded call: u64 now_ms | 32 session | 32 device pk | 32 model digest | 1 op | tx (signed capability ‖ request).
struct Recorded<'a> {
    now_ms: u64,
    session: [u8; 32],
    device_pk: [u8; 32],
    model: [u8; 32],
    tx: &'a [u8],
}

fn parse(b: &[u8]) -> Option<Recorded<'_>> {
    let arr = |o: usize| -> Option<[u8; 32]> { b.get(o..o + 32)?.try_into().ok() };
    Some(Recorded {
        now_ms: u64::from_le_bytes(b.get(0..8)?.try_into().ok()?),
        session: arr(8)?,
        device_pk: arr(40)?,
        model: arr(72)?,
        tx: b.get(105..)?,
    })
}

/// What a node's frames said: the streamed answer, and whether the FINAL checked.
pub(crate) fn read_frames(frames: &[Vec<u8>], tx: &[u8], result_pk: &[u8; 32]) -> (Vec<u8>, bool, Option<u16>) {
    let mut text = Vec::new();
    let mut final_ok = false;
    let mut error = None;
    let request_hash = cap::HpExec::decode(tx.get(..cap::BODY_LEN).unwrap_or(&[])).map(|c| c.req.request_hash).ok();
    for f in frames {
        let Some(r) = Response::decode(f) else { continue };
        match r.body {
            Body::Chunk(c) => text.extend_from_slice(c),
            Body::Final { usage, output_hash, sig } => {
                let hash_ok = conductor_core::crypto::sha256(&[&text]) == output_hash;
                let sig_ok = request_hash.is_some_and(|h| {
                    let msg = frame::result_message(&r.capability_id, &h, &output_hash, r.seq, &usage);
                    verify(result_pk, TAG_RESULT, &msg, &sig)
                });
                final_ok = hash_ok && sig_ok;
            }
            Body::Error(c) => error = Some(c),
        }
    }
    (text, final_ok, error)
}

/// `[P-smp-node]`. `port`: a worker with the gate model loaded (after `[P-smp-engine]`). Returns false on failure
/// (the caller prints the row's FAIL and stops).
pub fn gate(port: &mut Port, infer_tx: &[u8], infer_answer: &[u8], inv_tx: &[u8], inv_answer: &[u8], seed: &[u8; 32]) -> bool {
    let (Some(ri), Some(rv)) = (parse(infer_tx), parse(inv_tx)) else {
        kprint!(" [P-smp-node] FAIL the recorded calls could not be read\n");
        return false;
    };
    let pk = public_key(seed);
    let served_before = port.served();
    let t0 = now();
    let ok = {
        let exec = RingExecutor { port: &mut *port, serves: ri.model, jobs: 0, corrupt: false };
        let Some(mut w) = Worker::boot(RamDev::new(), LAYOUT, SeedKey(*seed), exec, ri.device_pk, Tier::P0) else {
            kprint!(" [P-smp-node] FAIL the node's replay record could not be read\n");
            return false;
        };
        let mut call = |w: &mut Worker<RamDev, SeedKey, RingExecutor<'_>>, r: &Recorded<'_>| {
            let mut frames: Vec<Vec<u8>> = Vec::new();
            let o = w.handle(r.tx, &r.session, r.now_ms, &mut |f| frames.push(f.to_vec()));
            (o, frames)
        };
        // 1) The explainer's call: the build host's answer, streamed, with a FINAL that checks.
        let (o1, f1) = call(&mut w, &ri);
        let (t1, final1, e1) = read_frames(&f1, ri.tx, &pk);
        // 2) The same capability again: refused, nothing emitted, nothing run.
        let jobs_after_1 = w.executor().jobs;
        let (o2, f2) = call(&mut w, &ri);
        // 3) The investigation's call on the same node.
        let (o3, f3) = call(&mut w, &rv);
        let (t3, final3, e3) = read_frames(&f3, rv.tx, &pk);
        let jobs = w.executor().jobs;
        let hw = w.high_water();
        let good1 = matches!(o1, Outcome::Done { .. }) && final1 && t1 == infer_answer && e1.is_none();
        let good2 = matches!(o2, Outcome::Refused(_)) && f2.is_empty() && jobs_after_1 == 1;
        let good3 = matches!(o3, Outcome::Done { .. }) && final3 && t3 == inv_answer && e3.is_none() && jobs == 2;
        if !(good1 && good2 && good3) {
            kprint!(
                " [P-smp-node] FAIL explainer {:?} final {} answer {}/{} B err {:?}; replay {:?} frames {}; investigation {:?} final {} answer {}/{} B err {:?}; jobs {}\n",
                o1, final1, t1.len(), infer_answer.len(), e1, o2, f2.len(), o3, final3, t3.len(), inv_answer.len(), e3, jobs
            );
            false
        } else {
            kprint!(
                " [P-smp-node] PASS the Conductor's unchanged Worker on core 0 with a RingExecutor (calls run on worker core {}): the harness's own signed capability + request (recorded on the build host) -> {} B explainer answer (ENGINE_INFER) and {} B investigation answer (ENGINE_INVESTIGATE), byte-identical to the build host's engine, each ending in a FINAL whose output hash and node signature check; the same capability again refused before anything ran (high water {}); ",
                port_idx(&w), t1.len(), t3.len(), hw
            );
            true
        }
    };
    if !ok {
        return false;
    }
    // 4) A node that serves another model: an ERROR frame, and the worker core is not asked anything.
    let served_mid = port.served();
    let exec = RingExecutor { port: &mut *port, serves: [0x99; 32], jobs: 0, corrupt: false };
    let Some(mut w2) = Worker::boot(RamDev::new(), LAYOUT, SeedKey(*seed), exec, ri.device_pk, Tier::P0) else {
        kprint!("\n [P-smp-node] FAIL second node\n");
        return false;
    };
    let mut frames: Vec<Vec<u8>> = Vec::new();
    let o = w2.handle(ri.tx, &ri.session, ri.now_ms, &mut |f| frames.push(f.to_vec()));
    let (_, _, err) = read_frames(&frames, ri.tx, &pk);
    drop(w2);
    let untouched = port.served() == served_mid;
    if !(matches!(o, Outcome::Failed { code: code::MODEL, .. }) && err == Some(code::MODEL) && untouched) {
        kprint!("\n [P-smp-node] FAIL another model: {:?} err {:?} worker untouched {}\n", o, err, untouched);
        return false;
    }
    // 5) The replay record survives a reboot, in its own DataVolume region.
    if !replay_survives(&mut *port, &ri, seed) {
        kprint!("\n [P-smp-node] FAIL the replay record did not survive a reboot in its own region (P0Replay)\n");
        return false;
    }
    let ms = now().wrapping_sub(t0) * 1000 / freq();
    kprint!(
        "a node serving another model answered an ERROR frame without asking the worker core; the replay record survives a reboot in its own DataVolume region (P0Replay, {} sectors; the same capability refused by the next boot, nothing else written, an LBA outside refused); {} worker jobs, {} ms (TCG, not a metal figure)\n",
        crate::datavol::P0_REPLAY.1, port.served() - served_before, ms
    );
    true
}

fn port_idx(w: &Worker<RamDev, SeedKey, RingExecutor<'_>>) -> usize {
    w.executor().port.idx
}

/// The FINAL of a node's frames as a quorum vote (its worker key and signature, unverified here: `Quorum` checks it).
fn vote_of(frames: &[Vec<u8>], worker_pk: [u8; 32]) -> Option<conductor_core::quorum::Vote> {
    frames.iter().filter_map(|f| Response::decode(f)).find_map(|r| match r.body {
        Body::Final { usage, output_hash, sig } => {
            Some(conductor_core::quorum::Vote { worker_pk, cap_id: r.capability_id, output_hash, seq: r.seq, usage, sig })
        }
        _ => None,
    })
}

/// `[P-fleet-exact]`, local form (ADR 0071 A3, P5): two P0 nodes, one per worker core, each with its own result key,
/// answer the SAME request under two capabilities the device issued (one per worker key). The Conductor's
/// `conductor_core::quorum` must find their signed output hashes identical (k = 2: Agreed). Then a faulty node (its
/// executor flips one answer byte) signs a different hash: the quorum reports a Conflict whose evidence re-verifies,
/// and checking against the honest node's result names the faulty one.
pub fn quorum_gate(a: &mut Port, b: &mut Port, tx_a: &[u8], tx_b: &[u8], seed_a: &[u8; 32], seed_b: &[u8; 32]) -> bool {
    use conductor_core::quorum::{Outcome as Q, Quorum};
    let (Some(ra), Some(rb)) = (parse(tx_a), parse(tx_b)) else {
        kprint!(" [P-fleet-exact] FAIL the recorded calls could not be read\n");
        return false;
    };
    let Ok(cap) = cap::HpExec::decode(ra.tx.get(..cap::BODY_LEN).unwrap_or(&[])) else {
        kprint!(" [P-fleet-exact] FAIL the capability does not decode\n");
        return false;
    };
    let request_hash = cap.req.request_hash;
    let (pk_a, pk_b) = (public_key(seed_a), public_key(seed_b));
    let ask = |port: &mut Port, r: &Recorded<'_>, seed: &[u8; 32], corrupt: bool| -> (Outcome, Vec<Vec<u8>>) {
        let exec = RingExecutor { port, serves: r.model, jobs: 0, corrupt };
        let Some(mut w) = Worker::boot(RamDev::new(), LAYOUT, SeedKey(*seed), exec, r.device_pk, Tier::P0) else {
            return (Outcome::NotDurable, Vec::new());
        };
        let mut frames: Vec<Vec<u8>> = Vec::new();
        let o = w.handle(r.tx, &r.session, r.now_ms, &mut |f| frames.push(f.to_vec()));
        (o, frames)
    };
    // 1) Two honest nodes on two worker cores.
    let (oa, fa) = ask(&mut *a, &ra, seed_a, false);
    let (ob, fb) = ask(&mut *b, &rb, seed_b, false);
    let (Some(va), Some(vb)) = (vote_of(&fa, pk_a), vote_of(&fb, pk_b)) else {
        kprint!(" [P-fleet-exact] FAIL no FINAL from a node ({:?}, {:?})\n", oa, ob);
        return false;
    };
    let Ok(mut q) = Quorum::new(request_hash, 2) else { return false };
    let first = q.offer(va);
    let agreed = q.offer(vb);
    let dup = q.offer(va);
    let ok_agree = matches!(first, Ok(Q::Pending { votes: 1 })) && matches!(agreed, Ok(Q::Agreed { output_hash }) if output_hash == va.output_hash)
        && dup.is_err() && a.idx != b.idx;
    // 2) A faulty node (core b, its executor flips one answer byte) against the honest node on core a.
    let (oc, fc) = ask(&mut *b, &rb, seed_b, true);
    let Some(vc) = vote_of(&fc, pk_b) else {
        kprint!(" [P-fleet-exact] FAIL no FINAL from the faulty node ({:?})\n", oc);
        return false;
    };
    let Ok(mut q2) = Quorum::new(request_hash, 2) else { return false };
    let _ = q2.offer(va);
    let out = q2.offer(vc);
    let evidence = matches!(out, Ok(Q::Conflict(c)) if c.is_valid_evidence());
    let named: Vec<[u8; 32]> = q2.disagrees_with(&va.output_hash).map(|v| v.worker_pk).collect();
    let ok_conflict = evidence && named == [pk_b];
    if ok_agree && ok_conflict {
        kprint!(
            " [P-fleet-exact] PASS two P0 nodes on worker cores {} and {} (own result keys, one device capability each for the SAME request): signed output hashes identical -> Quorum k=2 Agreed (a repeated vote refused); a faulty node (one answer byte flipped) -> Conflict with self-verifying evidence, and the check against the honest result names the faulty node\n",
            a.idx, b.idx
        );
        true
    } else {
        kprint!(" [P-fleet-exact] FAIL agree {:?} {:?} dup {:?}; conflict {:?} named {}\n", first, agreed, dup.is_err(), out.is_ok(), named.len());
        false
    }
}

// ------------------------------------------------------------------ KR-11 step 5: the join

/// What one joined job did, for the caller (and `[P-join]`).
#[cfg(all(feature = "kr3", feature = "netsvc"))]
#[derive(Default)]
pub struct Joined {
    /// The load or an event was refused or failed (the server was reset): the job is gone.
    pub lost: bool,
    pub opened: Option<u8>,
    pub closed: Option<u8>,
    pub leases: u8,
    pub signed: u8,
    pub sign_refused: Option<u16>,
    pub sends: u8,
    /// Calls the node ran to a signed FINAL / every other outcome.
    pub node_done: u8,
    pub node_other: u8,
    /// The last call sent to the node (capability ‖ request) and the frames it answered with.
    pub tx: Vec<u8>,
    pub frames: Vec<Vec<u8>>,
    pub ledger: u32,
    pub tools: u8,
    pub events: u32,
    /// `Finished { kind, code, status, shown }`.
    pub finished: Option<(u8, u16, u8, u8)>,
    /// What the owner is shown (ADR 0071 C4): the Conductor's `view::render` of the job's end, one JSON object in
    /// Mission Control's planner shape. Empty when the job never finished. The caller keeps it for the incident.
    pub view: Vec<u8>,
    /// The verified job's shown-answer payload decoded (the model's summary is in `view` only then).
    pub shown: bool,
}

/// KR-11 step 5 (`os/conductor/KERNEL_REQUESTS.md`): one job the whole way on this device. The harness (EL0) decides
/// every step; the host does what it asks and answers with the event the table names: `OpenSession { 6 }` -> the
/// caller's `binding`; `Sign` -> `condsign::conductor_sign`; `Send` -> the node's `Worker::handle` (its executor runs
/// the call on a worker core), each frame back in order; `RunTool` -> `ToolFailed` (no tools are built); a session
/// with any other tier -> `SessionFailed` (no transport is built). `Ledger` records are counted, not stored: the
/// signer already records every signature and refusal (KR-3 (6)); the harness's own records have no store yet.
/// `clock`: the device's monotonic milliseconds, read before every event.
#[cfg(all(feature = "kr3", feature = "netsvc"))]
pub fn join<D: BlockDev, K: ResultKey, X: Executor>(s: &mut crate::harness::Server, w: &mut Worker<D, K, X>, env: &conductor_core::place::Env, job: &[u8], model: &[u8; 32], binding: [u8; 32], clock: &mut dyn FnMut() -> u64) -> Joined {
    let mut jn = Join::start(s, env, job, model, binding);
    while !jn.step(s, w, clock()) {}
    jn.end()
}

/// What a node answered to one `Send`: its frames and whether the call ran to a signed FINAL or a quote.
#[cfg(all(feature = "kr3", feature = "netsvc"))]
pub type Answer = (Vec<Vec<u8>>, bool);

/// The node as the join sees it. `send` may answer at once, or keep the call and answer through `poll`: on a device
/// the model runs for tens of seconds on the worker cores, and core 0 (the access point loop) must not wait for it.
#[cfg(all(feature = "kr3", feature = "netsvc"))]
pub trait Node {
    /// One `Send` from the harness (capability ‖ request). None = the call is running; ask `poll`.
    fn send(&mut self, tx: &[u8], session: &[u8; 32], now: u64) -> Option<Answer>;
    /// The running call. None = still running.
    fn poll(&mut self, now: u64) -> Option<Answer>;
}

/// The Conductor's `Worker` as it is today: `handle` returns when the call is over.
#[cfg(all(feature = "kr3", feature = "netsvc"))]
impl<D: BlockDev, K: ResultKey, X: Executor> Node for Worker<D, K, X> {
    fn send(&mut self, tx: &[u8], session: &[u8; 32], now: u64) -> Option<Answer> {
        let mut got: Vec<Vec<u8>> = Vec::new();
        let ok = matches!(self.handle(tx, session, now, &mut |f| got.push(f.to_vec())), Outcome::Done { .. } | Outcome::Quoted);
        Some((got, ok))
    }
    fn poll(&mut self, _now: u64) -> Option<Answer> {
        None
    }
}

/// The Worker's executor on a device node: it only answers quotes. The compute is started and polled by
/// [`RingNode`] between `Worker::begin` and `Worker::finish`, so `run` is never reached (it refuses if it is).
#[cfg(all(feature = "kr3", feature = "netsvc"))]
pub struct QuoteOnly;
#[cfg(all(feature = "kr3", feature = "netsvc"))]
impl Executor for QuoteOnly {
    fn run(&mut self, _op: u8, _model: &[u8; 32], _prompt: &[u8], _out: &mut [u8]) -> Result<Run, u16> {
        Err(code::WORKER)
    }
    fn quote(&self, _q: &frame::QuoteRequest) -> (bool, u32, u32, u8) {
        (true, 0, 0, 0)
    }
}

/// The device's node for the dispatcher: the Conductor's Worker with its call in two parts (`begin` / `finish`,
/// `os/conductor/KERNEL_REQUESTS.md`), and the compute on a worker core in between. `send` returns as soon as the
/// worker core has the job; `poll` looks once. Core 0 never waits for the model.
#[cfg(all(feature = "kr3", feature = "netsvc"))]
pub struct RingNode<'a, D: BlockDev, K: ResultKey> {
    pub w: Worker<D, K, QuoteOnly>,
    pub ring: RingExecutor<'a>,
    /// The running call: what `begin` returned, the worker core's job, the output buffer, and the compute time the
    /// capability allows (ms).
    run: Option<(Pending, Started, Vec<u8>, u32)>,
    /// A cut call's job has not reported back yet: the worker core is not given another until it does.
    draining: bool,
    /// Gate only: cut every call after this many ms instead of the capability's bound.
    pub cut_after_ms: Option<u32>,
    /// Calls cut at their compute bound (for the caller's report).
    pub cuts: u32,
}
#[cfg(all(feature = "kr3", feature = "netsvc"))]
impl<'a, D: BlockDev, K: ResultKey> RingNode<'a, D, K> {
    pub fn new(w: Worker<D, K, QuoteOnly>, ring: RingExecutor<'a>) -> Self {
        RingNode { w, ring, run: None, draining: false, cut_after_ms: None, cuts: 0 }
    }
}
#[cfg(all(feature = "kr3", feature = "netsvc"))]
impl<D: BlockDev, K: ResultKey> Node for RingNode<'_, D, K> {
    fn send(&mut self, tx: &[u8], session: &[u8; 32], now: u64) -> Option<Answer> {
        let mut got: Vec<Vec<u8>> = Vec::new();
        let done = |o: Outcome| matches!(o, Outcome::Done { .. } | Outcome::Quoted);
        let p = match self.w.begin(tx, session, now, &mut |f| got.push(f.to_vec())) {
            Begun::Finished(o) => return Some((got, done(o))),
            Begun::Run(p) => p,
        };
        // `begin` verified the capability; its compute bound is read from the same signed body
        let limit = cap::HpExec::decode(tx.get(..cap::BODY_LEN).unwrap_or(&[])).map(|c| c.req.max_compute_ms).unwrap_or(0);
        // the prompt goes to the worker's window now: `begin` keeps no copy of `tx`
        let started = if self.draining && !self.drain() {
            Err(code::WORKER)
        } else {
            match p.prompt(tx) {
                Some(prompt) => self.ring.start(p.op, &p.model, prompt),
                None => Err(code::PROMPT),
            }
        };
        match started {
            Ok(st) => {
                self.run = Some((p, st, alloc::vec![0u8; p.out_limit], self.cut_after_ms.unwrap_or(limit)));
                None
            }
            Err(c) => {
                let o = self.w.finish(p, Err(c), &[], &mut |f| got.push(f.to_vec()));
                Some((got, done(o)))
            }
        }
    }
    fn poll(&mut self, _now: u64) -> Option<Answer> {
        let (p, st, out, limit) = self.run.as_mut()?;
        // Past the compute time the capability allows: ask the worker core's job to stop and end the call now with
        // the cut's code (the harness then ends the job itself); the job's report is drained later. The bound is
        // checked first: an answer that arrives after it would be over budget anyway (the harness refuses usage
        // above the capability's `max_compute_ms`).
        let ran_ms = now().wrapping_sub(st.t0).saturating_mul(1000) / freq();
        let r = if ran_ms >= u64::from(*limit) {
            self.ring.port.set_cancel(true);
            self.draining = true;
            self.cuts += 1;
            Err(code::CUT)
        } else {
            self.ring.poll(st, out)?
        };
        let (p, out) = (*p, core::mem::take(out));
        let mut got: Vec<Vec<u8>> = Vec::new();
        let o = self.w.finish(p, r, &out, &mut |f| got.push(f.to_vec()));
        self.run = None;
        Some((got, matches!(o, Outcome::Done { .. } | Outcome::Quoted)))
    }
}

/// Bench `apjoin` on the CM5: the node's replay record in the DataVolume's `P0Replay` region, on an eMMC handle of
/// its own (one consumer per region) whose Gate 2 window is armed over those sectors only, so the record survives
/// a reboot and the node can write nothing else. The Worker addresses it from 0; an LBA outside is an error.
#[cfg(all(feature = "apjoin", feature = "cm5", feature = "p15-write"))]
pub struct EmmcReplay {
    d: arch_aarch64::emmc::Emmc,
    lo: u64,
    len: u64,
}

#[cfg(all(feature = "apjoin", feature = "cm5", feature = "p15-write"))]
impl EmmcReplay {
    /// Probe the eMMC, find the DataVolume from the MBR, register it and arm the write window over `P0Replay`.
    pub fn open() -> Result<Self, &'static str> {
        use hal::BlockDev as _;
        let mut d = arch_aarch64::emmc::Emmc::probe().map_err(|_| "the eMMC did not probe")?;
        let mut mbr = [0u8; 512];
        d.read_block(0, &mut mbr).map_err(|_| "the MBR could not be read")?;
        let dv = crate::datavol::DataVol::from_mbr(&mbr).ok_or("no DataVolume on this eMMC")?;
        let (lo, hi) = dv.region(crate::datavol::Region::P0Replay);
        let (blo, bhi) = dv.bounds();
        d.set_data_volume(blo, bhi);
        if hi <= lo || d.arm_write_window(lo, hi) != (lo, hi) {
            return Err("the eMMC refused the write window over P0Replay");
        }
        Ok(EmmcReplay { d, lo, len: hi - lo })
    }
    /// The region's absolute sectors `[lo, hi)`.
    pub fn region(&self) -> (u64, u64) {
        (self.lo, self.lo + self.len)
    }
}

#[cfg(all(feature = "apjoin", feature = "cm5", feature = "p15-write"))]
impl BlockDev for EmmcReplay {
    fn read_block(&self, lba: u64, out: &mut [u8; 512]) -> Result<(), IoError> {
        use hal::BlockDev as _;
        if lba >= self.len {
            return Err(IoError);
        }
        self.d.read_block(self.lo + lba, out).map_err(|_| IoError)
    }
    fn write_block(&mut self, lba: u64, data: &[u8; 512]) -> Result<(), IoError> {
        use hal::BlockDev as _;
        if lba >= self.len {
            return Err(IoError);
        }
        self.d.write_block(self.lo + lba, data).map_err(|_| IoError)
    }
}

/// Bench `apjoin`: the device's node over the replay record `dev` (on the CM5 the DataVolume's `P0Replay` region,
/// [`EmmcReplay`]). None = the record could not be read.
#[cfg(feature = "apjoin")]
pub fn device_node<D: BlockDev>(port: &'static mut Port, serves: [u8; 32], seed: [u8; 32], device_pk: [u8; 32], dev: D) -> Option<RingNode<'static, D, SeedKey>> {
    let ring = RingExecutor { port, serves, jobs: 0, corrupt: false };
    Some(RingNode::new(Worker::boot(dev, LAYOUT, SeedKey(seed), QuoteOnly, device_pk, Tier::P0)?, ring))
}

#[cfg(all(feature = "kr3", feature = "netsvc"))]
impl<D: BlockDev, K: ResultKey> RingNode<'_, D, K> {
    /// A cut call's job: has the worker core reported back? Then the cancel request is withdrawn and the core may
    /// take the next call. One look, no waiting.
    pub fn drain(&mut self) -> bool {
        if !self.draining {
            return true;
        }
        if self.ring.port.poll().is_none() {
            return false;
        }
        self.ring.port.set_cancel(false);
        self.draining = false;
        true
    }
}

#[cfg(all(feature = "kr3", feature = "netsvc"))]
enum Q {
    Start,
    Opened(u8),
    Failed,
    Signed([u8; cap::SIGNED_LEN]),
    Refused(u16),
    Frame(usize),
    ToolFailed,
    Tick,
}

/// One job being joined, a step at a time (the dispatcher's unit: one `step` is one harness event and what it asks
/// for, or one look at a call the node is still running). `join` is `start`, `step` until done, `end`.
#[cfg(all(feature = "kr3", feature = "netsvc"))]
pub struct Join {
    j: Joined,
    q: alloc::collections::VecDeque<Q>,
    session: Option<[u8; 32]>,
    binding: [u8; 32],
    model: [u8; 32],
    /// Events left: a harness that never finishes is cut (it has its own deadline; this is the host's bound).
    left: u32,
    /// The node is running a call: no event goes to the harness until it answers.
    waiting: bool,
}

#[cfg(all(feature = "kr3", feature = "netsvc"))]
impl Join {
    pub fn start(s: &mut crate::harness::Server, env: &conductor_core::place::Env, job: &[u8], model: &[u8; 32], binding: [u8; 32]) -> Join {
        let mut jn = Join { j: Joined::default(), q: alloc::collections::VecDeque::new(), session: None, binding, model: *model, left: 512, waiting: false };
        if s.load_job2(env, job) {
            jn.q.push_back(Q::Start);
        } else {
            jn.j.lost = true;
        }
        jn
    }
    pub fn done(&self) -> bool {
        self.j.lost || self.j.finished.is_some() || self.left == 0
    }
    /// Is the node running a call (the model is working; nothing for core 0 to do but look again later)?
    pub fn waiting(&self) -> bool {
        self.waiting
    }
    pub fn end(self) -> Joined {
        self.j
    }
    fn answered(&mut self, (got, ok): Answer) {
        if ok {
            self.j.node_done += 1;
        } else {
            self.j.node_other += 1;
        }
        if got.is_empty() {
            self.q.push_back(Q::Failed);
        }
        for i in 0..got.len() {
            self.q.push_back(Q::Frame(i));
        }
        self.j.frames = got;
    }
    /// One step. True = the job is over (`end` has the result).
    pub fn step<N: Node>(&mut self, s: &mut crate::harness::Server, node: &mut N, now: u64) -> bool {
        use conductor_core::abi::{HostAction, OUT_MAX};
        use conductor_core::harness::Event;
        if self.done() {
            return true;
        }
        if self.waiting {
            match node.poll(now) {
                Some(a) => {
                    self.waiting = false;
                    self.answered(a);
                }
                None => return false,
            }
        }
        self.left -= 1;
        let binding = self.binding;
        let mut out = [0u8; OUT_MAX];
        let ev = self.q.pop_front().unwrap_or(Q::Tick);
        let frames = core::mem::take(&mut self.j.frames);
        let event = match &ev {
            Q::Start => Event::Start,
            Q::Opened(t) => Event::SessionOpened { tier: *t, binding },
            Q::Failed => Event::SessionFailed,
            Q::Signed(b) => Event::Signed(b),
            Q::Refused(c) => Event::SignRefused(*c),
            Q::Frame(i) => match frames.get(*i) {
                Some(f) => Event::Frame(f),
                None => Event::SessionFailed,
            },
            Q::ToolFailed => Event::ToolFailed,
            Q::Tick => Event::Tick,
        };
        let o = s.event(now, &event, &mut out);
        self.j.frames = frames;
        let Some(o) = o else {
            self.j.lost = true;
            return true;
        };
        self.j.events += 1;
        for a in o.actions[..o.n].iter().flatten() {
            match a {
                HostAction::OpenSession { tier } => {
                    self.j.opened = Some(*tier);
                    if *tier == Tier::P0 as u8 {
                        self.session = Some(binding);
                        self.q.push_back(Q::Opened(*tier));
                    } else {
                        self.q.push_back(Q::Failed);
                    }
                }
                HostAction::CloseSession { tier } => {
                    self.j.closed = Some(*tier);
                    self.session = None;
                }
                HostAction::Sign => match crate::condsign::conductor_sign(o.payload, now) {
                    Ok(b) => {
                        self.j.signed += 1;
                        self.q.push_back(Q::Signed(b));
                    }
                    Err(c) => {
                        self.j.sign_refused = Some(c);
                        self.q.push_back(Q::Refused(c));
                    }
                },
                HostAction::Send => match self.session {
                    Some(b) => {
                        self.j.sends += 1;
                        self.j.tx = o.payload.to_vec();
                        self.j.frames.clear();
                        match node.send(o.payload, &b, now) {
                            Some(a) => self.answered(a),
                            None => self.waiting = true,
                        }
                    }
                    None => self.q.push_back(Q::Failed),
                },
                HostAction::RunTool(_) => {
                    self.j.tools += 1;
                    self.q.push_back(Q::ToolFailed);
                }
                HostAction::Propose(c) => crate::harness::stage(now, c),
                HostAction::Ledger(_) => self.j.ledger += 1,
                HostAction::StartLease { .. } | HostAction::EndLease { .. } => self.j.leases += 1,
                HostAction::Finished { kind, code, status, shown, l0, model: mv } => {
                    self.j.finished = Some((*kind, *code, *status, *shown));
                    // the payload after a Finished: a verified job's shown answer, an investigation's steps
                    let fin = conductor_core::view::Fin { kind: *kind, code: *code, status: *status, shown: *shown, l0: *l0, model: *mv };
                    let sh = if *kind == 1 { conductor_core::abi::decode_shown(o.payload) } else { None };
                    let steps = if *kind == 5 { conductor_core::abi::decode_steps(o.payload) } else { None };
                    self.j.shown = sh.is_some();
                    let mut buf = alloc::vec![0u8; conductor_core::view::RENDER_MAX];
                    if let Some(n) = conductor_core::view::render(&fin, sh.as_ref(), steps, &self.model, &mut buf) {
                        buf.truncate(n);
                        self.j.view = buf;
                    }
                }
            }
        }
        self.done()
    }
}

/// Gate only: a node that keeps every call and answers `wait` looks later, as a device's node will while the model
/// runs on the worker cores.
#[cfg(all(feature = "smpboot", feature = "netsvc"))]
struct Held<'a, N: Node> {
    inner: &'a mut N,
    kept: Option<Answer>,
    looks: u32,
    wait: u32,
}
#[cfg(all(feature = "smpboot", feature = "netsvc"))]
impl<N: Node> Node for Held<'_, N> {
    fn send(&mut self, tx: &[u8], session: &[u8; 32], now: u64) -> Option<Answer> {
        self.kept = self.inner.send(tx, session, now);
        self.wait = 5;
        None
    }
    fn poll(&mut self, _now: u64) -> Option<Answer> {
        self.looks += 1;
        if self.wait > 1 {
            self.wait -= 1;
            return None;
        }
        self.kept.take()
    }
}

/// Gate only: the summary of [`Scripted`]'s answer.
#[cfg(all(feature = "smpboot", feature = "netsvc"))]
const SCRIPT_SUMMARY: &[u8] = b"A new destination pattern on one device.";

/// Gate only: compute that answers every call with one fixed answer in the explainer's schema (the tiny gate model
/// cannot). It stands in for the real model so the verified end of a job is exercised in QEMU.
#[cfg(all(feature = "smpboot", feature = "netsvc"))]
struct Scripted;

#[cfg(all(feature = "smpboot", feature = "netsvc"))]
impl Executor for Scripted {
    fn run(&mut self, _op: u8, _model: &[u8; 32], _prompt: &[u8], out: &mut [u8]) -> Result<Run, u16> {
        let t: &[u8] = br#"{"verdict":"insufficient_evidence","severity":"medium","summary":"A new destination pattern on one device.","evidence":["F1"],"entities":[],"next_step":"investigate","confidence":50}"#;
        out.get_mut(..t.len()).ok_or(code::OUTPUT)?.copy_from_slice(t);
        Ok(Run { len: t.len(), compute_ms: 1, ttft_ms: 1 })
    }
    fn quote(&self, _q: &frame::QuoteRequest) -> (bool, u32, u32, u8) {
        (true, 0, 0, 0)
    }
}

/// `[P-join]` (QEMU): KR-11 steps 5 and 6. A standalone device (remote execution off, no pairing) explains its own
/// alert through the authority path: the kernel's job issuer -> the real el0-harness loaded with `CMD_LOAD2` -> a
/// session with tier 6 -> the kernel signer (the local key stated with `set_local`) -> this node's Worker on core 0,
/// the call on a worker core -> the frames back -> the harness's own verdict. Then the same job with no key stated
/// (the signer refuses, nothing runs) and through `CMD_LOAD`'s environment (no provider: remote execution is off).
/// `recorded`: a recorded call, for the model digest the worker serves.
#[cfg(all(feature = "smpboot", feature = "netsvc"))]
pub fn join_gate(port: &mut Port, recorded: &[u8], seed: &[u8; 32]) -> bool {
    use conductor_core::class::OwnerPolicy;
    use conductor_core::place::{Env, WorkerInfo};
    let Some(model) = parse(recorded).map(|r| r.model) else {
        kprint!(" [P-join] FAIL the recorded call could not be read\n");
        return false;
    };
    let Some(job) = crate::jobissue::sample_job_for(&model) else {
        kprint!(" [P-join] FAIL the job issuer gave no job\n");
        return false;
    };
    #[cfg(feature = "kr2")]
    let loaded = crate::harness::load_admitted();
    #[cfg(not(feature = "kr2"))]
    let loaded = crate::harness::load();
    let Ok(mut s) = loaded else {
        kprint!(" [P-join] FAIL el0-harness did not load\n");
        return false;
    };
    let pk = public_key(seed);
    let served0 = port.served();
    let t0 = now();
    let r = crate::condsign::with_gate_signer(|dpk| {
        let local = WorkerInfo { present: true, public_key: pk, egress_policy_id: [0; 16], available: true, idle: true };
        let env = Env { device_pk: dpk, policy: OwnerPolicy::default(), workers: [local, WorkerInfo::EMPTY, WorkerInfo::EMPTY, WorkerInfo::EMPTY] };
        let mut ms = 50_000u64;
        let mut clock = || {
            ms += 10;
            ms
        };
        let exec = RingExecutor { port: &mut *port, serves: model, jobs: 0, corrupt: false };
        let mut w = Worker::boot(RamDev::new(), LAYOUT, SeedKey(*seed), exec, dpk, Tier::P0)?;
        // 1. no key stated: the harness asks, the signer refuses, the node is never asked
        let a = join(&mut s, &mut w, &env, job, &model, [0x71; 32], &mut clock);
        // 2. the key stated: the whole way
        crate::condsign::set_local(Some(pk));
        let b = join(&mut s, &mut w, &env, job, &model, [0x72; 32], &mut clock);
        crate::condsign::set_local(None);
        let jobs = w.executor().jobs;
        drop(w);
        // 2d. the device's form of the node: Worker::begin, the call started on the worker core, the join stepped
        //     while it runs, Worker::finish. The same job as 2: the same verdict and object, one more engine job,
        //     and core 0 came back from every step while the worker core was computing
        let ring = RingExecutor { port: &mut *port, serves: model, jobs: 0, corrupt: false };
        let mut rn = RingNode::new(Worker::boot(RamDev::new(), LAYOUT, SeedKey(*seed), QuoteOnly, dpk, Tier::P0)?, ring);
        crate::condsign::set_local(Some(pk));
        let mut jn = Join::start(&mut s, &env, job, &model, [0x75; 32]);
        let (mut rsteps, mut ridle) = (0u32, 0u32);
        // the gate's clock moves 10 ms per reading; a look at the running call must not age the job (on a device
        // the clock is the real one), so it is read only for a step that delivers an event
        let mut t = clock();
        loop {
            if !jn.waiting() {
                t = clock();
            }
            if jn.step(&mut s, &mut rn, t) {
                break;
            }
            rsteps += 1;
            ridle += u32::from(jn.waiting());
            if rsteps > 400_000_000 {
                break;
            }
        }
        crate::condsign::set_local(None);
        let ringed = (jn.end(), rsteps, ridle, rn.ring.jobs, rn.w.pending().is_none());
        // 2e. the same job, but the node cuts the call at once (as it does when a call runs past the compute time
        //     its capability allows): the call ends with the cut's ERROR code, the harness ends the job aborted, the
        //     worker core's job is asked to stop and drained, and the core then serves again
        rn.cut_after_ms = Some(0);
        crate::condsign::set_local(Some(pk));
        let mut jn = Join::start(&mut s, &env, job, &model, [0x77; 32]);
        let mut csteps = 0u32;
        loop {
            if !jn.waiting() {
                t = clock();
            }
            if jn.step(&mut s, &mut rn, t) || csteps > 4096 {
                break;
            }
            csteps += 1;
        }
        crate::condsign::set_local(None);
        let cut = jn.end();
        let t_drain = now();
        while !rn.drain() && now().wrapping_sub(t_drain) < freq() * 60 {}
        let drained = rn.drain();
        let cut_view = (cut, rn.cuts, drained, rn.w.pending().is_none());
        drop(rn);
        // 2b. a node whose compute answers as an explainer does (a scripted answer in the contract's schema, citing
        //     the window's first flow): the harness verifies it and the owner's object carries the model's summary
        let mut w3 = Worker::boot(RamDev::new(), LAYOUT, SeedKey(*seed), Scripted, dpk, Tier::P0)?;
        crate::condsign::set_local(Some(pk));
        let v = join(&mut s, &mut w3, &env, job, &model, [0x73; 32], &mut clock);
        // 2c. the same node, but it keeps the call and answers 5 looks later (as a device's node will while the
        //     model runs): the join is stepped, no event reaches the harness while the call runs, and the job ends
        //     as 2b did
        let mut held = Held { inner: &mut w3, kept: None, looks: 0, wait: 5 };
        let mut jn = Join::start(&mut s, &env, job, &model, [0x74; 32]);
        let (mut steps, mut idle) = (0u32, 0u32);
        while !jn.step(&mut s, &mut held, clock()) {
            steps += 1;
            idle += u32::from(jn.waiting());
            if steps > 4096 {
                break;
            }
        }
        let looks = held.looks;
        let d = jn.end();
        let stepped = (d, steps, idle, looks);
        // 2f. job after job (the dispatcher's form): the scripted job twice more, each inside a job scope. The
        //     second leaves the bump heap where it was, and after each the job arena holds nothing and started again
        let one = |s: &mut crate::harness::Server, w: &mut Worker<RamDev, SeedKey, Scripted>, b: u8, clock: &mut dyn FnMut() -> u64| {
            crate::heap::job_scope(|| {
                let j = join(s, w, &env, job, &model, [b; 32], clock);
                (j.finished, j.view.len(), j.shown)
            })
        };
        let r1 = one(&mut s, &mut w3, 0x78, &mut clock);
        let (h1, st1) = (crate::heap::used(), crate::heap::arena_stats());
        let r2 = one(&mut s, &mut w3, 0x79, &mut clock);
        let (h2, st2) = (crate::heap::used(), crate::heap::arena_stats());
        let reuse = (r1, r2, h1, h2, st1, st2);
        crate::condsign::set_local(None);
        // 3. the same job through CMD_LOAD's environment: no local worker in it, remote execution off
        let c = s.load_job(&env, job).then(|| {
            let mut out = [0u8; conductor_core::abi::OUT_MAX];
            s.event(clock(), &conductor_core::harness::Event::Start, &mut out).map(|o| crate::harness::absorb(0, &o))
        });
        Some((a, b, c.flatten(), jobs, dpk, v, stepped, ringed, cut_view, reuse))
    });
    let Some(Some((a, b, c, jobs, dpk, v, (d, steps, idle, looks), (e, rsteps, ridle, rjobs, rfree), (k, kcuts, kdrained, kfree), (r1, r2, h1, h2, st1, st2)))) = r else {
        kprint!(" [P-join] FAIL the gate's signer or node could not be set up\n");
        return false;
    };
    let cap_ok = cap::open(b.tx.get(..cap::SIGNED_LEN).unwrap_or(&[]), &dpk).is_ok_and(|c| c.req.tier == Tier::P0 as u8 && c.req.worker_public_key == pk && c.req.egress_policy_id == [0; 16] && c.req.model_digest == model);
    let (text, final_ok, err) = read_frames(&b.frames, &b.tx, &pk);
    let refused = !a.lost && a.opened == Some(6) && a.signed == 0 && a.sign_refused == Some(2) && a.sends == 0 && a.finished.is_some_and(|f| f.0 != 1);
    let whole = !b.lost && b.opened == Some(6) && b.leases == 0 && b.signed == 1 && b.sign_refused.is_none() && b.sends >= 1 && b.node_other == 0 && cap_ok && final_ok && err.is_none() && !text.is_empty() && jobs == 1 && b.tools == 0;
    // the harness judged the model's answer itself: verified (1) or rejected (2), never refused / aborted
    let judged = b.finished.is_some_and(|f| f.0 == 1 || f.0 == 2);
    let old_env = c.is_some_and(|st| st.open_session.is_none() && st.finished.is_some_and(|f| f.0 == 3));
    // the owner's object (view::render): the tiny model's says what Finished said; the scripted node's
    // is verified and carries the summary and the model's digest
    let has = |h: &[u8], n: &[u8]| h.windows(n.len()).any(|w| w == n);
    // the tiny model's job is judged by the harness (verified or rejected, whichever its answer earns: #2109 changed
    // which); the object must say the same outcome as `Finished`, and carry no model text unless the job is verified
    let view_rejected = match b.finished {
        Some((1, ..)) => has(&b.view, b"\"outcome\":\"verified\""),
        Some((2, ..)) => has(&b.view, b"\"outcome\":\"rejected\"") && !b.shown,
        _ => false,
    } && !has(&b.view, SCRIPT_SUMMARY) && b.view.first() == Some(&b'{') && b.view.last() == Some(&b'}');
    let view_verified = v.finished.is_some_and(|f| f.0 == 1) && v.shown && has(&v.view, SCRIPT_SUMMARY) && has(&v.view, conductor_core::view::MODEL_PREFIX.as_bytes()) && has(&v.view, b"\"outcome\":\"verified\"") && v.view.first() == Some(&b'{') && v.view.last() == Some(&b'}');
    // the stepped join with a node that holds its call: the same end and the same object as the blocking one, the
    // same number of harness events, and the looks at the node were steps in which no event was delivered
    // (steps that returned "not over": every event but the last, plus the 4 looks that found the call running)
    let stepped = !d.lost && d.finished == v.finished && d.finished.is_some() && d.view == v.view && d.events == v.events && d.signed == v.signed && d.sends == v.sends && d.node_done == v.node_done && d.sends == 1 && looks == 5 && idle == looks && steps + 2 == d.events + looks;
    // the two-part node on a real worker core: the same end and object as the blocking run of the same job, one
    // engine job, nothing left pending, and steps that found the model still running (core 0 was free meanwhile)
    let ringed = !e.lost && e.finished == b.finished && e.finished.is_some() && e.view == b.view && e.events == b.events && e.signed == 1 && e.sends == b.sends && e.node_done == b.node_done && e.node_other == 0 && rjobs == 1 && rfree && ridle >= 1;
    // the cut: one call, cut once, its only frame an ERROR with the cut's code, the harness's end is not verified
    // and the object says aborted; nothing pending; the worker core's job reported back and the cancel is withdrawn
    let (_, kfinal, kerr) = read_frames(&k.frames, &k.tx, &pk);
    let cut_ok = !k.lost && k.sends == 1 && k.signed == 1 && k.node_other == 1 && kcuts == 1 && !kfinal && kerr == Some(code::CUT) && k.finished.is_some_and(|f| f.0 != 1 && f.0 != 2) && has(&k.view, b"\"outcome\":\"aborted\"") && has(&k.view, b"reached its deadline") && kdrained && kfree;
    // job after job: both verified like 2b, the bump heap unmoved by the second, the arena empty after each
    let reuse_ok = r1.0 == v.finished && r1 == r2 && r1.2 && h2 == h1 && st1.0 == 0 && st1.1 == 0 && st2.0 == 0 && st2.1 == 0 && st2.3 > st1.3 && st2.2 > 0;
    let pass = refused && whole && judged && old_env && view_rejected && view_verified && stepped && ringed && cut_ok && reuse_ok;
    let ms = now().wrapping_sub(t0) * 1000 / freq();
    kprint!(
        " [P-join] {} KR-11 steps 5+6: a standalone device (remote execution off, no pairing record) runs one job the whole way: job issuer -> el0-harness (CMD_LOAD2, the device's own worker in slot 0) -> OpenSession(6) -> conductor_sign (tier 6, the stated local key, all-zero egress; verifies under the delegation key={}) -> the node's Worker on core 0, the call on a worker core ({} job) -> {} frames back, FINAL hash + signature check={} ({} B answer) -> the harness's verdict Finished kind {:?} (1 verified, 2 rejected: the gate's tiny model is not an explainer, either is the harness's own judgement) after {} events, {} ledger records, session closed={:?}, no lease={} | no key stated: Sign refused {:?}, nothing sent, the job ends={} | the same job through CMD_LOAD's environment has no provider (Finished kind 3, no session)={} | the owner's object (view::render) for that job: {} B, the same outcome as Finished={}; a node answering in the contract's schema -> Finished {:?}, verified, {} B with the model's summary and digest={} | {} ms, {} worker jobs\n",
        if pass { "PASS" } else { "FAIL" }, cap_ok, jobs, b.frames.len(), final_ok, text.len(), b.finished, b.events, b.ledger, b.closed, b.leases == 0, a.sign_refused, refused, old_env, b.view.len(), view_rejected, v.finished, v.view.len(), view_verified, ms, port.served() - served0
    );
    kprint!("   stepped (the dispatcher's form: Join::start / step / end, the node keeps each call for 5 looks): {} steps, {} of them waiting on the node with no harness event, {} events, Finished={:?}, the owner's object identical to the blocking join's={} -> {}\n", steps, idle, d.events, d.finished, d.view == v.view, stepped);
    kprint!("   two-part node (Worker::begin -> the call on a worker core, the join stepped meanwhile -> Worker::finish): {} steps, {} of them found the model still running, {} engine job, Finished={:?}, the same object as the blocking run={}, nothing pending={} -> {}\n", rsteps, ridle, rjobs, e.finished, e.view == b.view, rfree, ringed);
    kprint!("   cut at the compute bound (the node's bound set to 0 ms): ERROR code {:?} (want {:#x}), Finished={:?}, the object says aborted={} and the deadline={} (#2140), cuts {}, the worker core's job drained={}, nothing pending={} -> {}\n", kerr, code::CUT, k.finished, has(&k.view, b"\"outcome\":\"aborted\""), has(&k.view, b"reached its deadline"), kcuts, kdrained, kfree, cut_ok);
    kprint!("   job after job in the job arena (heap::job_scope): two more scripted jobs, Finished {:?} / {:?}, the bump heap {} -> {} B, the arena after each: in use {} / {} B, live {} / {}, started again {} -> {} times, the most it held {} B -> {}\n", r1.0, r2.0, h1, h2, st1.0, st2.0, st1.1, st2.1, st1.3, st2.3, st2.2, reuse_ok);
    if !pass {
        kprint!("   [P-join] scripted run: lost {} opened {:?} signed {} refused {:?} sends {} node {}/{} finished {:?} shown {} view {}\n", v.lost, v.opened, v.signed, v.sign_refused, v.sends, v.node_done, v.node_other, v.finished, v.shown, core::str::from_utf8(&v.view).unwrap_or("?"));
        kprint!("   [P-join] no-key run: lost {} opened {:?} signed {} sends {} finished {:?} | key run: lost {} opened {:?} signed {} refused {:?} sends {} node done/other {}/{} err {:?} tools {} | old env {:?}\n", a.lost, a.opened, a.signed, a.sends, a.finished, b.lost, b.opened, b.signed, b.sign_refused, b.sends, b.node_done, b.node_other, err, b.tools, c);
    }
    pass
}
