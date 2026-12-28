// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Restart backoff after repeated crashes (security finding F-07).
//!
//! A panic (crash kind 1) or a kernel fault (kind 2) restarts the unit at once. A fault that can be triggered again
//! and again would make that a restart loop. So the crashes in a row are counted, and from the fourth on the NEXT
//! boot waits before it goes on:
//!
//! | crashes in a row | before this boot goes on |
//! |---|---|
//! | 1 to 3 | no wait |
//! | 4 | 1 minute |
//! | 5 | 5 minutes |
//! | 6 or more | 15 minutes each |
//!
//! * The crash path is untouched: the count and the wait happen at the next boot ([`at_boot`]).
//! * The count is a checksummed record of its own beside the crash record (`crashrec::write_backoff`), with the slot
//!   letter of the kernel that wrote it. A boot counts a crash only when that letter is its own running slot, so a
//!   crash of an update on trial never counts against the committed slot.
//! * A planned reset clears the count; a self-heal reset (kind 3, its own rule in `rtwdog`) and a reset with no crash
//!   record leave it alone. After [`STABLE_S`] of running the kernel clears it ([`stable_tick`]): "in a row" means
//!   "each within 15 minutes of its boot", with no uptime in the crash record.
//! * A boot on trial never waits (the trial has its own deadline). Any doubt (no valid record, the slot not known,
//!   no clock, no watchdog pet) means no wait. One wait is at most [`MAX_WAIT_S`]; the unit never stays down.
//! * The record is in DRAM: a power cycle loses it, which is the owner's way to retry at once.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering::Relaxed};

/// Running this long clears the count.
pub const STABLE_S: u64 = 15 * 60;
/// The longest wait of one boot.
pub const MAX_WAIT_S: u32 = 15 * 60;
/// The console says how long is left this often.
const SAY_S: u64 = 60;

/// The counter record: `count` crashes in a row of the kernel in `slot` (b'a' / b'b').
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Counter {
    pub slot: u8,
    pub count: u32,
}

/// The wait before the boot that follows crash number `count` in a row.
pub const fn wait_for(count: u32) -> u32 {
    match count {
        0..=3 => 0,
        4 => 60,
        5 => 5 * 60,
        _ => MAX_WAIT_S,
    }
}

/// The policy, pure. `prev` = the counter record as read (None: none, damaged or power-on memory); `crash_kind` = the
/// crash record the previous boot left (1 panic, 2 kernel fault, 3 self-heal reset); `planned` = the previous boot
/// wrote a planned-reset reason; `own` = this boot's slot letter (None: not known); `trial` = this boot is an update
/// on trial. Returns the record to write (None: forget it) and the seconds to wait before the boot goes on.
pub fn decide(prev: Option<Counter>, crash_kind: Option<u32>, planned: bool, own: Option<u8>, trial: bool) -> (Option<Counter>, u32) {
    let Some(slot) = own.filter(|l| *l == b'a' || *l == b'b') else { return (None, 0) };
    // a record of the other slot (or none) is no count for this one
    let mine = prev.filter(|r| r.slot == slot).map(|r| r.count);
    if planned {
        return (Some(Counter { slot, count: 0 }), 0);
    }
    match (crash_kind, mine) {
        (Some(1 | 2), Some(n)) => {
            let count = n.saturating_add(1);
            (Some(Counter { slot, count }), if trial { 0 } else { wait_for(count).min(MAX_WAIT_S) })
        }
        (_, n) => (Some(Counter { slot, count: n.unwrap_or(0) }), 0),
    }
}

/// The record after `up_s` seconds of running: [`STABLE_S`] clear the count.
pub fn stable_clear(rec: Counter, up_s: u64) -> Counter {
    if up_s >= STABLE_S {
        Counter { slot: rec.slot, count: 0 }
    } else {
        rec
    }
}

/// The wait itself, with the clock, the watchdog pet and the console line passed in. Ends when `secs` (at most
/// [`MAX_WAIT_S`]) have passed on the clock; a clock with no frequency or one that runs backwards ends it at once.
/// The watchdog is petted once at the start and then once for every second the clock moves: a clock that stands
/// still gets no pet, so the watchdog ends the wait. `say(left)` is called every [`SAY_S`]. Returns the pets.
pub fn wait(secs: u32, freq: u64, mut now: impl FnMut() -> u64, mut pet: impl FnMut(), mut say: impl FnMut(u32)) -> u32 {
    let secs = secs.min(MAX_WAIT_S) as u64;
    if secs == 0 || freq == 0 {
        return 0;
    }
    let t0 = now();
    pet();
    let (mut seen, mut next_say, mut pets) = (0u64, SAY_S, 1u32);
    loop {
        let el = now().wrapping_sub(t0) / freq;
        if el >= secs {
            return pets;
        }
        if el > seen {
            seen = el;
            pet();
            pets += 1;
            if el >= next_say {
                next_say = el + SAY_S;
                say((secs - el) as u32);
            }
        }
        core::hint::spin_loop();
    }
}

// What this boot decided (for `/api/health` and the stable-time clearing).
static SLOT: AtomicU8 = AtomicU8::new(0);
static COUNT: AtomicU32 = AtomicU32::new(0);
static WAITED: AtomicU32 = AtomicU32::new(0);
static GO: AtomicU64 = AtomicU64::new(0);
static CLEARED: AtomicBool = AtomicBool::new(false);

/// (crashes in a row counted at this boot, seconds this boot waited before it went on)
pub fn status() -> (u32, u32) {
    (COUNT.load(Relaxed), WAITED.load(Relaxed))
}

/// From the AP loop: once the kernel has run [`STABLE_S`] since its boot went on (after the wait, if there was
/// one), clear the count in the record. Once per boot; nothing happens when the slot was not known.
pub fn stable_tick(now: u64, freq: u64) {
    let slot = SLOT.load(Relaxed);
    if slot == 0 || CLEARED.load(Relaxed) {
        return;
    }
    let up_s = now.wrapping_sub(GO.load(Relaxed)) / freq.max(1);
    if up_s < STABLE_S {
        return;
    }
    CLEARED.store(true, Relaxed);
    let rec = Counter { slot, count: COUNT.load(Relaxed) };
    let after = stable_clear(rec, up_s);
    arch_aarch64::crashrec::write_backoff(after.slot, after.count);
    if rec.count != 0 {
        arch_aarch64::_print(format_args!(" [RESTART-BACKOFF] {} min without a crash: the count of crashes in a row (it was {}) is cleared
", STABLE_S / 60, rec.count));
    }
}

/// Early at boot (CM5 AP image, after the boot confirm, before the network and Wi-Fi start): read the counter, find
/// this boot's slot, count the previous boot's crash, write the record with this boot's slot letter, and wait if the
/// policy says so. The watchdog is petted during the wait and disarmed again after it.
#[cfg(all(feature = "hboot", feature = "p15-write", feature = "netsvc", feature = "apmode"))]
pub fn at_boot() {
    use crate::otaimg::Boot;
    use arch_aarch64::crashrec;
    let clock = || -> (u64, u64) {
        let (c, f): (u64, u64);
        unsafe {
            core::arch::asm!("isb", "mrs {}, cntpct_el0", out(reg) c, options(nomem, nostack));
            core::arch::asm!("mrs {}, cntfrq_el0", out(reg) f, options(nomem, nostack));
        }
        (c, f)
    };
    let freq = clock().1;
    let prev = crashrec::read_backoff().map(|(slot, count)| Counter { slot, count });
    // This boot's slot: HBoot's measurement of the running kernel against the two slot headers on the eMMC (as the
    // AP loop classifies it later). The eMMC is probed here for the first time in this boot: a few tries.
    let bi = unsafe { &*(boot_abi::BOOTINFO_ADDR as *const boot_abi::BootInfo) };
    let mut boot = Boot::Unknown;
    if bi.magic == boot_abi::BOOTINFO_MAGIC && freq != 0 {
        for _ in 0..5 {
            if let Ok(dev) = arch_aarch64::emmc::Emmc::probe() {
                boot = crate::otaimg::classify(&dev, bi.kernel_hash);
                break;
            }
            let t0 = clock().0;
            while clock().0.wrapping_sub(t0) < freq / 10 {
                core::hint::spin_loop();
            }
        }
    }
    let (own, trial) = match boot {
        Boot::Cold => (Some(crate::otaimg::running() & 0x7f), false),
        Boot::Trial(l) => (Some(l), true),
        Boot::Unknown => (None, false),
    };
    let crash = crate::rtwdog::last_crash();
    let (rec, mut wait_s) = decide(prev, crash.map(|c| c.kind), crate::rtwdog::last_planned().is_some(), own, trial);
    match rec {
        Some(r) => crashrec::write_backoff(r.slot, r.count),
        None => crashrec::clear_backoff(),
    }
    let count = rec.map_or(0, |r| r.count);
    SLOT.store(rec.map_or(0, |r| r.slot), Relaxed);
    COUNT.store(count, Relaxed);
    if wait_s > 0 && !crate::rtwdog::boot_wait_can_pet() {
        arch_aarch64::_print(format_args!(" [RESTART-BACKOFF] crash {} in a row: a wait of {} s is due, but the watchdog cannot be petted in this boot — no wait\n", count, wait_s));
        wait_s = 0;
    }
    match (own, rec) {
        (None, _) | (_, None) => arch_aarch64::_print(format_args!(" [RESTART-BACKOFF] this boot's slot is not known: crashes are not counted, no wait\n")),
        (Some(l), Some(_)) if count > 0 || prev.is_some_and(|p| p.slot != l) => {
            arch_aarch64::_print(format_args!(" [RESTART-BACKOFF] slot {}{}: {} crash(es) in a row; the record before this boot: ", l as char, if trial { " (update on trial: never waits)" } else { "" }, count));
            match prev {
                Some(p) => arch_aarch64::_print(format_args!("slot {} count {}", p.slot as char, p.count)),
                None => arch_aarch64::_print(format_args!("none")),
            }
            arch_aarch64::_print(format_args!("; wait before this boot goes on: {} s\n", wait_s));
        }
        _ => {}
    }
    if wait_s > 0 {
        let why = crash.map_or("crash", |c| c.kind_name());
        let line = |left: u32| {
            arch_aarch64::_print(format_args!(
                " [RESTART-BACKOFF] waiting {} s of {} s before starting: crash {} in a row, the previous boot ended in a {}. The network and Wi-Fi are DOWN until then. A power cycle skips the wait.\n",
                left, wait_s, count, why))
        };
        line(wait_s);
        let pets = wait(wait_s, freq, || clock().0, crate::rtwdog::boot_wait_pet, line);
        crate::rtwdog::boot_wait_end();
        WAITED.store(wait_s, Relaxed);
        arch_aarch64::_print(format_args!(" [RESTART-BACKOFF] the wait of {} s is over ({} watchdog pets): the boot goes on\n", wait_s, pets));
    }
    GO.store(clock().0, Relaxed);
}

/// `[P-restart-backoff]`: the policy over every input, the record, and the wait loop on an injected clock.
pub fn selftest() -> bool {
    let c = |slot: u8, count: u32| Some(Counter { slot, count });
    // crashes 1..=8 of slot a in a row (alternating panic / kernel fault): no wait three times, then 60, 300, 900, 900, 900
    let mut rec = c(b'a', 0);
    let mut ladder = true;
    for (i, want) in [0u32, 0, 0, 60, 300, 900, 900, 900].into_iter().enumerate() {
        let (r, w) = decide(rec, Some(1 + (i as u32 & 1)), false, Some(b'a'), false);
        ladder &= r == c(b'a', i as u32 + 1) && w == want;
        rec = r;
    }
    // 15 stable minutes clear the count (one second less does not): the next crash is number one again
    let kept = stable_clear(Counter { slot: b'a', count: 5 }, STABLE_S - 1) == Counter { slot: b'a', count: 5 };
    let cleared = stable_clear(Counter { slot: b'a', count: 5 }, STABLE_S);
    let stable = kept && cleared == Counter { slot: b'a', count: 0 } && decide(Some(cleared), Some(1), false, Some(b'a'), false) == (c(b'a', 1), 0);
    // a self-heal reset (kind 3) and a reset with no crash record leave the count and never wait; the next crash goes on from it
    let kind3 = decide(c(b'a', 4), Some(3), false, Some(b'a'), false) == (c(b'a', 4), 0)
        && decide(c(b'a', 7), None, false, Some(b'a'), false) == (c(b'a', 7), 0)
        && decide(c(b'a', 4), Some(1), false, Some(b'a'), false) == (c(b'a', 5), 300);
    // a planned reset clears it (also with a crash record beside it)
    let planned = decide(c(b'a', 5), None, true, Some(b'a'), false) == (c(b'a', 0), 0)
        && decide(c(b'a', 5), Some(1), true, Some(b'a'), false) == (c(b'a', 0), 0);
    // a record with the other slot's letter is not counted (the crash of an update on trial, seen by the committed slot)
    let other = decide(c(b'b', 5), Some(1), false, Some(b'a'), false) == (c(b'a', 0), 0)
        && decide(c(b'a', 9), Some(2), false, Some(b'b'), false) == (c(b'b', 0), 0);
    // a boot on trial never waits (its own crashes are still counted for its slot)
    let trial = decide(c(b'b', 5), Some(1), false, Some(b'b'), true) == (c(b'b', 6), 0)
        && decide(c(b'b', u32::MAX), Some(2), false, Some(b'b'), true).1 == 0;
    // no valid record (damaged, power-on memory) counts as none; a slot that is not known forgets the record
    let none = decide(None, Some(1), false, Some(b'a'), false) == (c(b'a', 0), 0)
        && decide(c(b'a', 9), Some(1), false, None, false) == (None, 0)
        && decide(c(b'a', 9), Some(1), false, Some(b'c'), false) == (None, 0);
    // every input: a wait only for an own-slot crash of a committed boot from the fourth on, never above the limit;
    // the count never wraps
    let mut all = true;
    for count in (0..=10u32).chain([u32::MAX - 1, u32::MAX]) {
        for ps in [None, Some(b'a'), Some(b'b')] {
            for kind in [None, Some(1u32), Some(2), Some(3), Some(4)] {
                for own in [None, Some(b'a'), Some(b'b')] {
                    for flags in 0..4u8 {
                        let (pl, tr) = (flags & 1 != 0, flags & 2 != 0);
                        let prev = ps.map(|slot| Counter { slot, count });
                        let (r, w) = decide(prev, kind, pl, own, tr);
                        let counted = !pl && matches!(kind, Some(1 | 2)) && own.is_some() && ps == own;
                        let n = r.map_or(0, |r| r.count);
                        all &= matches!(w, 0 | 60 | 300 | 900)
                            && r.map(|r| r.slot) == own
                            && (w == 0 || (counted && !tr && n >= 4))
                            && (!counted || (n == count.saturating_add(1) && (tr || w == wait_for(n))))
                            && (counted || pl || n == if own.is_some() && ps == own { count } else { 0 })
                            && (!pl || n == 0);
                    }
                }
            }
        }
    }
    // the wait loop on an injected clock (1000 ticks a second, 250 ticks a look): it ends after the time, pets the
    // watchdog about once a second and says the time left once a minute; more than the limit is cut to the limit
    let run = |secs: u32, freq: u64, step: i64| {
        let (mut t, mut pets, mut says, mut last) = (1u64 << 40, 0u32, 0u32, 0u32);
        let t0 = t;
        let ret = wait(secs, freq, || { t = t.wrapping_add(step as u64); t }, || pets += 1, |left| { says += 1; last = left; });
        (ret, pets, says, last, t.wrapping_sub(t0))
    };
    let (r60, p60, s60, _, t60) = run(60, 1000, 250);
    let (r300, p300, s300, l300, _) = run(300, 1000, 250);
    let (rmax, pmax, smax, lmax, tmax) = run(5000, 1000, 250);
    let wloop = r60 == p60 && p60 == 60 && s60 == 0 && (60_000..61_000).contains(&t60)
        && r300 == p300 && p300 == 300 && s300 == 4 && l300 == 60
        && rmax == pmax && pmax == 900 && smax == 14 && lmax == 60 && (900_000..901_000).contains(&tmax);
    // nothing to wait, no clock frequency, a clock that runs backwards: over at once (no pet without a clock)
    let doubt = run(0, 1000, 250).4 == 0 && run(900, 0, 250) == (0, 0, 0, 0, 0) && { let b = run(900, 1000, -250); b.0 == 1 && b.4 == (-500i64) as u64 };
    let record = arch_aarch64::crashrec::backoff_selftest();
    let table = wait_for(0) == 0 && wait_for(3) == 0 && wait_for(4) == 60 && wait_for(5) == 300 && wait_for(6) == 900 && wait_for(u32::MAX) == 900;
    ladder && stable && kind3 && planned && other && trial && none && all && wloop && doubt && record && table
}
