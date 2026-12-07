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
use conductor_worker::{Executor, Layout, Outcome, ResultKey, Run, Worker};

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

impl Executor for RingExecutor<'_> {
    fn run(&mut self, op: u8, model: &[u8; 32], prompt: &[u8], out: &mut [u8]) -> Result<Run, u16> {
        if *model != self.serves {
            return Err(code::MODEL);
        }
        let jop = match op {
            cap::op::INFER => job::op::ENGINE_INFER,
            cap::op::INVESTIGATE => job::op::ENGINE_INVESTIGATE,
            _ => return Err(code::UNSUPPORTED),
        };
        if prompt.is_empty() || prompt.len() > SLOT.1 - SLOT.0 {
            return Err(code::PROMPT);
        }
        // The window is read-only for workers and written only by core 0, here, between jobs.
        let win = unsafe { &mut *core::ptr::addr_of_mut!(WINDOW) };
        let bytes = unsafe { core::slice::from_raw_parts_mut(win.0.as_mut_ptr() as *mut u8, WINDOW_WORDS * 8) };
        bytes[SLOT.0..SLOT.0 + prompt.len()].copy_from_slice(prompt);
        self.jobs = self.jobs.wrapping_add(1);
        let id = 0x5000 | (self.jobs & 0xfff);
        if !self.port.submit(job::Job { id, op: jop, a: SLOT.0 as u64, b: prompt.len() as u64 }) {
            return Err(code::WORKER);
        }
        self.port.doorbell();
        let (t0, f) = (now(), freq());
        let mut first = 0u64;
        let d = loop {
            if first == 0 && self.port.progress() >= 1 {
                first = now();
            }
            if let Some(d) = self.port.poll() {
                break d;
            }
            if now().wrapping_sub(t0) > f * 240 {
                return Err(code::WORKER);
            }
        };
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
        let ms = |t: u64| (t.wrapping_sub(t0).saturating_mul(1000) / f) as u32;
        Ok(Run { len: n, compute_ms: ms(now()), ttft_ms: if first == 0 { 0 } else { ms(first) } })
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
fn read_frames(frames: &[Vec<u8>], tx: &[u8], result_pk: &[u8; 32]) -> (Vec<u8>, bool, Option<u16>) {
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
