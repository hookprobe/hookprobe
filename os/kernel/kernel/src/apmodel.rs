// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Bench `apmodel` (CM5, never shipped, never commits its slot): a model for the worker cores in an access point
//! image, loaded while the access point serves. The steps are the gates image's (`p_model_window`, `p_model_arenas`,
//! `p_model_emmc`), in a form that never stops the boot (any failure is a `[AP-MODEL]` line and no model) and that
//! reads the model a small run per pass of the access point loop:
//!
//! 1. before the first worker starts: the model window is reserved (read-only in every worker's tables) and one
//!    context-4096 arena is granted to the node's worker ([`reserve`]);
//! 2. when the trial is healthy ([`begin`]): the active half of the model volume (eMMC p3, its own handle,
//!    read-only) is read into the window, [`RUN`] sectors per pass;
//! 3. the bytes are verified in RAM (HNX signature and every Merkle segment), published, core 0's own mapping made
//!    read-only, and the worker admits the model in place (`ENGINE_LOAD`).
//!
//! The verify runs on core 0 in steps (`crate::StepVerify`): the signature at once, then the segments for a fixed
//! time budget per loop pass, so the access point loop keeps running while the 1.1 GB model is checked. The trust key is the build's test key (`model.pk`, as in the gates image).

use arch_aarch64::smp::{self, worker::job, Port, WINDOW, WINDOW_WORDS};
use hal::modelplan as plan;
use hal::BlockDev as _;

macro_rules! kprint { ($($t:tt)*) => { arch_aarch64::_print(format_args!($($t)*)) }; }

/// The worker core the node's calls run on (the first one the access point image starts).
pub const NODE_CORE: usize = 1;
/// Where the window may lie, and the kernel's own ranges it must stay clear of (the gates image's lists).
const WINDOW_RANGE: (u64, u64) = (0x4000_0000, 0xA000_0000);
const KEEP: [(u64, u64); 4] = [(0x0100_0000, 0x0400_0000), (0x0800_0000, 0x0900_0000), (0x3000_0000, 0x3820_0000), (0x3FFA_0000, 0x4000_0000)];
/// Sectors read per pass of the loop (256 KiB: a few milliseconds on the bench's eMMC).
const RUN: u64 = 512;
/// Where the load request sits in the job window (above the node's prompt slot).
const LOAD_OFF: usize = WINDOW_WORDS * 8 - 512;

const OFF: u8 = 0;
const RESERVED: u8 = 1;
const READING: u8 = 2;
const VERIFY: u8 = 3;
const LOADING: u8 = 4;
const READY: u8 = 5;
const FAILED: u8 = 6;
/// The segments are being checked, a time budget per loop pass ([`VERIFY_BUDGET_US`]).
const VSTEP: u8 = 7;
/// Time spent checking segments per pass of the access point loop.
const VERIFY_BUDGET_US: u64 = 3_000;

struct Load {
    dev: arch_aarch64::emmc::Emmc,
    lba: u64,
    len: u64,
    gen: u64,
    done: u64,
    t0: u64,
    /// The longest single pass of the read, in counter ticks.
    worst: u64,
    passes: u32,
    t_load: u64,
    /// The stepped verify ([`crate::StepVerify`]) and the container's offsets, while the segments are checked.
    sv: Option<crate::StepVerify>,
    offs: (usize, usize, usize, usize),
    t_verify: u64,
    /// Verify passes, and the longest one, in counter ticks.
    vpasses: u32,
    vworst: u64,
}

// SAFETY (all): core 0 only, from the boot path and the access point loop.
static mut PHASE: u8 = OFF;
static mut LOAD: crate::slot::Slot<Load> = crate::slot::Slot::empty();
static mut DIGEST: [u8; 32] = [0; 32];

fn ticks() -> u64 {
    crate::clock::ticks()
}
fn ms(t: u64) -> u64 {
    (u128::from(t) * 1000 / u128::from(crate::clock::freq().max(1))) as u64
}
fn fail(why: &str) {
    kprint!(" [AP-MODEL] no model: {}\n", why);
    unsafe {
        PHASE = FAILED;
        (*core::ptr::addr_of_mut!(LOAD)).clear();
    }
}

/// The model is admitted by the node's worker: its name in a job (the signed header digest).
pub fn ready() -> Option<[u8; 32]> {
    unsafe { (PHASE == READY).then_some(DIGEST) }
}
/// No model will come in this boot.
pub fn failed() -> bool {
    unsafe { PHASE == FAILED || PHASE == OFF }
}

/// Before the first worker starts: the window and the node worker's arena.
pub fn reserve(inv: &boot_abi::fdt::Inventory) {
    let (pa, len) = match boot_abi::modelregion::choose(inv, WINDOW_RANGE.1 - WINDOW_RANGE.0, &[WINDOW_RANGE], &KEEP) {
        Ok(w) => w,
        Err(why) => {
            kprint!(" [AP-MODEL] no model window: {:?} (the device's memory map)\n", why);
            return;
        }
    };
    if !smp::reserve_model_window(pa, len) {
        kprint!(" [AP-MODEL] no model window: the reservation was refused\n");
        return;
    }
    // one context-4096 arena (the Conductor's figure + the header page) in GB3, clear of the window and the engine VA
    let Some(min) = plan::arena_bytes(496_608_051) else {
        kprint!(" [AP-MODEL] no arena size\n");
        return;
    };
    let keep = [KEEP[0], KEEP[1], KEEP[2], KEEP[3], (pa, pa + len), (0xB000_0000, 0xB020_0000)];
    let arena = match boot_abi::modelregion::choose(inv, min, &[plan::GB3], &keep) {
        Ok(a) => a,
        Err(why) => {
            kprint!(" [AP-MODEL] window reserved, but no {} MiB arena in GB3: {:?}\n", min >> 20, why);
            return;
        }
    };
    if let Err(e) = smp::grant_worker_arena(NODE_CORE, arena.0, arena.1) {
        kprint!(" [AP-MODEL] window reserved, but the arena grant for core {} was refused: {:?}\n", NODE_CORE, e);
        return;
    }
    kprint!(
        " [AP-MODEL] reserved before the workers start: model window {:#x}..{:#x} ({} MiB, read-only in every worker's tables), arena {:#x}+{} MiB for worker core {}\n",
        pa, pa + len, len >> 20, arena.0, arena.1 >> 20, NODE_CORE
    );
    unsafe { PHASE = RESERVED };
}

/// When the trial is healthy: find the model on the eMMC and start reading it.
pub fn begin() {
    if unsafe { PHASE } != RESERVED {
        return;
    }
    let Some((_, wlen)) = smp::model_window() else { return fail("no window") };
    let _ = arch_aarch64::mailbox::set_clock_rate(arch_aarch64::mailbox::CLK_EMMC2, 100_000_000);
    let dev = match arch_aarch64::emmc::Emmc::probe() {
        Ok(d) => d,
        Err((st, _)) => {
            kprint!(" [AP-MODEL] eMMC probe status {}\n", st);
            return fail("the eMMC did not probe");
        }
    };
    let mut mbr = [0u8; 512];
    if dev.read_block(0, &mut mbr).is_err() {
        return fail("the MBR could not be read");
    }
    let Ok(vol) = boot_abi::modelvol::find(&mbr, dev.block_count()) else { return fail("no model volume (p3) on this eMMC") };
    let (mut m0, mut m1) = ([0u8; 512], [0u8; 512]);
    if dev.read_block(vol.0, &mut m0).is_err() || dev.read_block(vol.0 + 1, &mut m1).is_err() {
        return fail("the model volume's manifest could not be read");
    }
    let Ok((lba, len, gen)) = boot_abi::modelvol::active(vol, &m0, &m1) else { return fail("the model volume names no usable half") };
    if len < 64 || len > wlen {
        return fail("the active container does not fit the model window");
    }
    kprint!(" [AP-MODEL] reading the model from the eMMC while the access point serves: p3 half at LBA {}, generation {}, {} B, {} KiB per loop pass\n", lba, gen, len, RUN / 2);
    unsafe {
        (*core::ptr::addr_of_mut!(LOAD)).put(Load { dev, lba, len, gen, done: 0, t0: ticks(), worst: 0, passes: 0, t_load: 0, sv: None, offs: (0, 0, 0, 0), t_verify: 0, vpasses: 0, vworst: 0 });
        PHASE = READING;
    }
}

/// One pass of the access point loop.
pub fn tick() {
    match unsafe { PHASE } {
        READING => read(),
        VERIFY => verify(),
        VSTEP => vstep(),
        LOADING => loading(),
        _ => {}
    }
}

fn read() {
    let Some(l) = (unsafe { (*core::ptr::addr_of_mut!(LOAD)).as_mut() }) else { return fail("no load state") };
    let Some((wpa, _)) = smp::model_window() else { return fail("no window") };
    let sectors = l.len.div_ceil(512);
    let n = (sectors - l.done).min(RUN);
    // SAFETY: core 0's identity map of the reserved window; the workers are told nothing until publish.
    let dst = unsafe { core::slice::from_raw_parts_mut((wpa + l.done * 512) as *mut u8, (n * 512) as usize) };
    let t = ticks();
    if l.dev.read_blocks(l.lba + l.done, dst).is_err() {
        return fail("eMMC read error while loading the model");
    }
    l.worst = l.worst.max(ticks().wrapping_sub(t));
    l.done += n;
    l.passes += 1;
    if l.done == sectors {
        unsafe { PHASE = VERIFY };
    }
}

/// The read is complete: check the container header, then open the stepped verify (the signature over the header
/// now; the segments over the next loop passes, [`vstep`]).
fn verify() {
    let Some(l) = (unsafe { (*core::ptr::addr_of_mut!(LOAD)).as_mut() }) else { return fail("no load state") };
    let Some((wpa, _)) = smp::model_window() else { return fail("no window") };
    let len = l.len;
    // SAFETY: core 0's identity map of the reserved window, read-only from here on for core 0 too (nothing writes
    // it until the region is published read-only); the workers are told nothing until publish.
    let window: &'static [u8] = unsafe { core::slice::from_raw_parts(wpa as *const u8, len as usize) };
    let w = |o: usize| u64::from_le_bytes(window[o..o + 8].try_into().unwrap_or([0; 8]));
    if &window[..8] != b"HQMODEL1" || w(40) != len {
        return fail("the active half is not an HQMODEL1 container of the manifest's length");
    }
    let (p_off, p_len, b_off, b_len) = (w(8) as usize, w(16) as usize, w(24) as usize, w(32) as usize);
    let inside = |o: usize, n: usize| o.checked_add(n).is_some_and(|e| e <= len as usize);
    if p_off < 64 || !inside(p_off, p_len) || !inside(b_off, b_len) || p_len == 0 || b_len == 0 {
        return fail("a malformed container header");
    }
    let t = ticks();
    let Some(sv) = crate::StepVerify::open(&window[p_off..p_off + p_len], &window[b_off..b_off + b_len], neuro_hnx::feature::TURN_EXPLAIN) else {
        return fail("the model's header was refused (signature, target, features, licence or geometry)");
    };
    l.vworst = ticks().wrapping_sub(t);
    l.vpasses = 1;
    l.sv = Some(sv);
    l.offs = (p_off, p_len, b_off, b_len);
    l.t_verify = t;
    unsafe { PHASE = VSTEP };
}

/// One loop pass of the verify: segments for [`VERIFY_BUDGET_US`]; when all are accepted, the region is sealed with
/// the verify's token, published read-only, and the worker is asked to admit the model in place.
fn vstep() {
    let Some(l) = (unsafe { (*core::ptr::addr_of_mut!(LOAD)).as_mut() }) else { return fail("no load state") };
    let Some(sv) = l.sv.as_mut() else { return fail("no verify state") };
    let budget = crate::clock::freq() * VERIFY_BUDGET_US / 1_000_000;
    let t = ticks();
    let r = sv.step(budget);
    l.vworst = l.vworst.max(ticks().wrapping_sub(t));
    l.vpasses += 1;
    match r {
        None => return,
        Some(false) => {
            let (at, n) = sv.progress();
            kprint!(" [AP-MODEL] segment {} of {} did not verify\n", at, n);
            l.sv = None;
            return fail("the model's signature or a segment did not verify: NOT published");
        }
        Some(true) => {}
    }
    let Some(sv) = l.sv.take() else { return fail("no verify state") };
    let digest = sv.digest();
    let n_seg = sv.progress().1;
    let Some(token) = sv.finish() else { return fail("the verify did not finish") };
    let Some((wpa, _)) = smp::model_window() else { return fail("no window") };
    let len = l.len;
    let (p_off, p_len, b_off, b_len) = l.offs;
    let read_ms = ms(l.t_verify.wrapping_sub(l.t0));
    let verify_ms = ms(ticks().wrapping_sub(l.t_verify));
    // SAFETY: as in `verify`; the verify's borrows ended with `finish`. This is core 0's last use of the window as
    // its own memory before it is published read-only.
    let window = unsafe { core::slice::from_raw_parts_mut(wpa as *mut u8, len as usize) };
    let mut region = crate::ModelRegion::new(window);
    if !region.accept_verified(token, p_off, p_len, b_off, b_len) {
        return fail("the verify's token does not cover this region: NOT published");
    }
    if let Err(why) = region.publish(wpa) {
        return fail(why);
    }
    drop(region);
    let pub_len = len.div_ceil(2 << 20) * (2 << 20);
    if !arch_aarch64::mmu_cm5::set_model_ro(wpa, pub_len, true) {
        smp::clear_model_region();
        return fail("core 0's mapping of the window could not be made read-only");
    }
    let Some(port) = crate::smpship::first_port() else { return fail("no worker core is serving") };
    if port.idx != NODE_CORE {
        return fail("the node's worker core did not start");
    }
    let (_, isar0) = port.cpacr_isar0();
    let load = job::EngineLoad {
        prefix: wpa + p_off as u64,
        prefix_len: p_len as u64,
        bundle: wpa + b_off as u64,
        bundle_len: b_len as u64,
        pk: *crate::engine_gate::PK,
        model: [0; 32],
        simd: u32::from((isar0 >> 44) & 0xF >= 1),
        max_answer: plan::EXPLAIN_MAX_ANSWER,
        in_place: 1,
        slot: 0,
    };
    // SAFETY: core 0 only; the job window is written by core 0 between jobs.
    let base = unsafe { (*core::ptr::addr_of_mut!(WINDOW)).0.as_ptr() as usize };
    unsafe { core::ptr::write_volatile((base + LOAD_OFF) as *mut job::EngineLoad, load) };
    if !port.submit(job::Job { id: 0x4D4C_0001, op: job::op::ENGINE_LOAD, a: (base + LOAD_OFF) as u64, b: 0 }) {
        return fail("the worker's job ring is full");
    }
    port.doorbell();
    kprint!(
        " [AP-MODEL] {} B read in {} ms over {} loop passes (longest pass {} us); verified on core 0 in {} ms over {} loop passes ({} segments, {} us per pass budget, longest verify pass {} us: the loop kept running), published read-only; ENGINE_LOAD sent to worker core {}\n",
        len, read_ms, l.passes, ms(l.worst * 1000), verify_ms, l.vpasses, n_seg, VERIFY_BUDGET_US, ms(l.vworst * 1000), NODE_CORE
    );
    l.t_load = ticks();
    unsafe {
        DIGEST = digest;
        PHASE = LOADING;
    }
}

fn loading() {
    let Some(l) = (unsafe { (*core::ptr::addr_of_mut!(LOAD)).as_mut() }) else { return fail("no load state") };
    let Some(port) = crate::smpship::first_port() else { return fail("no worker core is serving") };
    let Some(d) = port.poll() else {
        if ms(ticks().wrapping_sub(l.t_load)) > 240_000 {
            fail("the worker did not answer ENGINE_LOAD in 240 s");
        }
        return;
    };
    if d.status != job::status::OK {
        kprint!(" [AP-MODEL] ENGINE_LOAD on core {} -> status {:#x}, value {}\n", NODE_CORE, d.status, d.value);
        return fail("the worker did not admit the model in place");
    }
    let (gen, took) = (l.gen, ms(ticks().wrapping_sub(l.t_load)));
    let dg = unsafe { DIGEST };
    kprint!(
        " [AP-MODEL] PASS the model (generation {}) is admitted in place on worker core {} in {} ms (arena need {} B), {} s after the load began; name in a job {:02x}{:02x}{:02x}{:02x}..\n",
        gen, NODE_CORE, took, d.value, ms(ticks().wrapping_sub(l.t0)) / 1000, dg[0], dg[1], dg[2], dg[3]
    );
    unsafe {
        (*core::ptr::addr_of_mut!(LOAD)).clear();
        PHASE = READY;
    }
}
