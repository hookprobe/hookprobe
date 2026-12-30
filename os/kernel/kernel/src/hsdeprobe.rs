// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! KR-13 (bench `hsdeprobe`): the Conductor's speed test of the event store's packing. Six widths, three runs, on a worker core
//! with vector instructions and on core 0 without, the second being what an isolated program gets today. No disk, no network.
//!
//! It runs after the start is confirmed and before the access point serves; core 0 waits for it. A worker that does not
//! answer costs its rows, nothing else.

use hsde_store::probe::{row, Row, Work, WIDTHS};

const RUNS: u32 = 3;

fn ticks() -> u64 {
    let t: u64;
    // SAFETY: the generic timer's counter, read after everything before it.
    unsafe { core::arch::asm!("isb", "mrs {}, cntvct_el0", out(reg) t, options(nomem, nostack)) };
    t
}
fn rate() -> u64 {
    let f: u64;
    // SAFETY: a constant register.
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) f, options(nomem, nostack)) };
    f.max(1)
}

/// One printed row: millions of numbers a second for every step.
fn say(place: &str, run: u32, r: &Row, hz: u64) {
    let m = |t: u64| r.numbers * hz / t.max(1) / 1_000_000;
    kprint!(" [HSDE] {} run {} width {} numbers {}: pack {} interleaved {} plain {} filter {} group {} M/s, ticks {}/{}/{}/{}/{}, wrong {}\n",
        place, run, r.width, r.numbers, m(r.pack), m(r.interleaved), m(r.plain), m(r.filter), m(r.group), r.pack, r.interleaved, r.plain, r.filter, r.group, r.wrong);
}

/// Every width on this core, in `area`. How many rows came out without a wrong answer.
fn here(area: &mut [u64], runs: u32, pause: fn()) -> u32 {
    let own = core::mem::size_of::<Work>() / 8;
    let Some((work, memory)) = area.split_at_mut_checked(own) else { return 0 };
    // SAFETY: `Work` is plain numbers with an alignment of at most 8, any bytes are valid, and the slice has its size.
    let work = unsafe { &mut *work.as_mut_ptr().cast::<Work>() };
    // SAFETY: bytes of the same exclusive slice.
    let memory = unsafe { core::slice::from_raw_parts_mut(memory.as_mut_ptr().cast::<u8>(), memory.len() * 8) };
    let mut good = 0;
    for run in 1..=runs {
        for w in WIDTHS {
            pause();
            if let Some(r) = row(w, memory, work, &mut ticks) {
                good += u32::from(r.wrong == 0 && r.numbers > 0);
                say("core 0 without vectors", run, &r, rate());
            }
        }
    }
    good
}

/// `[P-hsdeprobe]`: the test itself, small, on one core: every answer right. The speed in the emulator means nothing.
#[cfg(not(feature = "cm5"))]
pub fn selftest() -> bool {
    static mut AREA: [u64; 8192] = [0; 8192];
    // SAFETY: one core, one call.
    let good = here(unsafe { &mut *core::ptr::addr_of_mut!(AREA) }, 1, || {});
    let ok = good == WIDTHS.len() as u32;
    kprint!(" [P-hsdeprobe] {} — {} of {} widths packed, unpacked in both layouts, filtered and grouped without a wrong answer\n", if ok { "PASS" } else { "FAIL" }, good, WIDTHS.len());
    ok
}

#[cfg(all(feature = "smp", feature = "cm5", not(feature = "smp-gates")))]
mod metal {
    use super::*;
    use arch_aarch64::smp::{self, worker::job::{op, status, Job}, EngineSeg, ENGINE_MAX, ENGINE_VA};
    use crate::rtwdog::long_step_pet;

    static ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/worker_hsde.elf"));

    /// Before the first worker starts: the test in the place of an engine, in the workers' tables only.
    pub fn load() {
        let done = (|| {
            let p = crate::elf::parse_in(ELF, ENGINE_VA, ENGINE_VA + ENGINE_MAX).map_err(|_| "the loader refused it")?;
            let mut list: [EngineSeg<'_>; crate::elf::MAX_SEGMENTS] = core::array::from_fn(|_| EngineSeg { vaddr: 0, bytes: &[], memsz: 0, exec: false, write: false });
            for (to, g) in list.iter_mut().zip(p.segs.iter().take(p.nsegs)) {
                let bytes = ELF.get(g.offset..g.offset + g.filesz).ok_or("a segment past the file")?;
                *to = EngineSeg { vaddr: g.vaddr, bytes, memsz: g.memsz, exec: g.executable(), write: g.writable() };
            }
            // SAFETY: core 0, before any worker is started.
            unsafe { smp::engine_load(&list[..p.nsegs], p.entry) }
        })();
        match done {
            Ok(n) => kprint!(" [HSDE] {} B in the workers' tables\n", n),
            Err(why) => kprint!(" [HSDE] no worker rows: {}\n", why),
        }
    }

    pub fn run() {
        let (t0, hz) = (ticks(), rate());
        kprint!(" [HSDE] clock cntvct_el0 at {} Hz; {} B for the numbers\n", hz, smp::ARENA_BYTES - core::mem::size_of::<Work>());
        let (mut there, mut idx) = (0, 0);
        if let Some(p) = crate::smpship::first_port() {
            idx = p.idx;
            'all: for run in 1..=RUNS {
                for w in WIDTHS {
                    long_step_pet();
                    let id = 0x4813_0000 | run << 8 | w;
                    if !p.submit(Job { id, op: op::ENGINE_INFER, a: u64::from(w), b: 0 }) {
                        break 'all;
                    }
                    p.doorbell();
                    let t = ticks();
                    let d = loop {
                        if let Some(d) = p.poll() {
                            break Some(d);
                        }
                        if ticks().wrapping_sub(t) > 5 * hz {
                            break None;
                        }
                        core::hint::spin_loop();
                    };
                    let v = |i: usize| p.result().and_then(|r| r.get(i * 8..i * 8 + 8)?.try_into().ok()).map_or(0, u64::from_le_bytes);
                    match d {
                        Some(d) if d.id == id && d.status == status::OK => {
                            let r = Row { width: v(0) as u32, numbers: v(1), pack: v(2), interleaved: v(3), plain: v(4), filter: v(5), group: v(6), wrong: v(7) as u32 };
                            there += u32::from(r.wrong == 0 && r.numbers > 0);
                            say("worker with vectors", run, &r, hz);
                        }
                        d => {
                            kprint!(" [HSDE] worker {} gave no row for width {}: {:?}\n", idx, w, d.map(|d| d.status));
                            break 'all;
                        }
                    }
                }
            }
        }
        // core 0 in the memory of a core that has no job now: the last one, not the one that just ran
        let (at, len) = smp::worker_arena(3);
        // SAFETY: a worker's own memory in .bss, mapped for core 0; that worker touches it only during a job, and it has none.
        let area = unsafe { core::slice::from_raw_parts_mut(at as *mut u64, len as usize / 8) };
        let good = here(area, RUNS, long_step_pet);
        let all = RUNS * WIDTHS.len() as u32;
        kprint!(" [HSDE] {} worker {}: {} of {} rows, core 0: {} of {} rows, none with a wrong answer, {} ms\n",
            if there == all && good == all { "PASS" } else { "FAIL" }, idx, there, all, good, all, ticks().wrapping_sub(t0) * 1000 / hz);
    }
}
#[cfg(all(feature = "smp", feature = "cm5", not(feature = "smp-gates")))]
pub use metal::{load, run};
