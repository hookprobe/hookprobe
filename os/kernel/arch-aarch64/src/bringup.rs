// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! How long each stage of the start takes, from the boot confirm to the packet loop, and the longest time in it
//! between two `point`s. A `point` is a place where a wait of a driver goes round: what a watchdog over the start
//! would be fed from. This module only measures: nothing is armed and nothing is stopped.
use core::sync::atomic::{AtomicU64, AtomicU8, Ordering::Relaxed};

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Stage {
    /// Not measured: before the confirm, and from the packet loop on.
    Off = 0,
    Storage,
    Wired,
    Radio,
    Scan,
    ConfigWan,
    AccessPoint,
    Services,
}
const NAMES: [&str; 8] = ["", "storage", "wired ports", "radio", "scan", "configuration and WAN", "access point", "services"];

static STAGE: AtomicU8 = AtomicU8::new(0);
static BEGAN: AtomicU64 = AtomicU64::new(0);
static LAST: AtomicU64 = AtomicU64::new(0);
static GAP: AtomicU64 = AtomicU64::new(0);

fn now() -> u64 {
    let t: u64;
    // SAFETY: reads the counter.
    unsafe { core::arch::asm!("mrs {}, cntpct_el0", out(reg) t, options(nomem, nostack)) };
    t
}
fn ms(ticks: u64) -> u64 {
    let f: u64;
    // SAFETY: reads the counter's rate.
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) f, options(nomem, nostack)) };
    ticks.saturating_mul(1000) / f.max(1)
}

/// A wait goes round (or a long step begins or ends). Outside the start: one load.
#[inline]
pub fn point() {
    if STAGE.load(Relaxed) != 0 {
        gap(now());
    }
}

#[cold]
fn gap(t: u64) {
    GAP.fetch_max(t.wrapping_sub(LAST.swap(t, Relaxed)), Relaxed);
}

/// The stage that ran is over (one line on the console), and `next` begins.
pub fn enter(next: Stage) {
    let t = now();
    let was = STAGE.swap(next as u8, Relaxed);
    if was != 0 {
        gap(t);
        let began = BEGAN.load(Relaxed);
        crate::_print(format_args!(" [BOOT-STAGE] {}: {} -> {} ms = {} ms, longest time between two points {} ms\n",
            NAMES[was as usize & 7], ms(began), ms(t), ms(t.wrapping_sub(began)), ms(GAP.load(Relaxed))));
    }
    // the line above belongs to neither stage
    let t = now();
    BEGAN.store(t, Relaxed);
    LAST.store(t, Relaxed);
    GAP.store(0, Relaxed);
}
