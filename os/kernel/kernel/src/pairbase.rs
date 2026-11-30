// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The (device, destination) pair baseline: which pairs are NORMAL for this site, the `baseline_pairs` input of Neuro's
//! card contract (`neuro_contract::cards::Window`). A pair the device has used before the learning horizon is normal;
//! a pair first seen inside it is new (the cards call it `novel`). Fed from the same point as the per-device service
//! baseline (`apcore::client4`: outbound TCP SYNs and UDP to non-internal destinations), observe-only.
//!
//! Bounded and allocation-free: `SLOTS` open-addressed entries in .bss; when full, the least recently used pair in the
//! probe window is replaced. RAM only: a reboot (or a factory reset, which reboots) forgets it, so a fresh device
//! relearns for a day before anything counts as normal again. It never feeds a verdict: it only shapes the evidence a
//! model is shown.

// The readers serve the job issuer (smpboot builds today); the feed (`observe`) is always live.
#![cfg_attr(not(feature = "smpboot"), allow(dead_code))]

/// Pairs kept (16 bytes each: 64 KiB).
pub const SLOTS: usize = 4096;
/// A pair first seen at least this long ago is part of the baseline.
pub const HORIZON_S: u32 = 24 * 3600;
const PROBE: usize = 8;

#[derive(Clone, Copy)]
struct Pair {
    src: u32,
    dst: u32,
    /// Seconds (the caller's clock) when first and last seen; 0 = empty slot.
    first: u32,
    last: u32,
}

const EMPTY: Pair = Pair { src: 0, dst: 0, first: 0, last: 0 };
static mut T: [Pair; SLOTS] = [EMPTY; SLOTS];

fn slot(src: u32, dst: u32) -> usize {
    // FNV-1a over the 8 bytes: cheap and spreads sequential addresses.
    let mut h: u32 = 0x811c_9dc5;
    for b in src.to_le_bytes().into_iter().chain(dst.to_le_bytes()) {
        h = (h ^ u32::from(b)).wrapping_mul(0x0100_0193);
    }
    h as usize % SLOTS
}

/// Record that `src` sent to `dst` at `now_s` (seconds; 0 is treated as 1).
pub fn observe(src: u32, dst: u32, now_s: u64) {
    let now = (now_s as u32).max(1);
    let t = unsafe { &mut *core::ptr::addr_of_mut!(T) };
    let h = slot(src, dst);
    let mut victim = h;
    for k in 0..PROBE {
        let i = (h + k) % SLOTS;
        let p = &mut t[i];
        if p.first != 0 && p.src == src && p.dst == dst {
            p.last = now;
            return;
        }
        if p.first == 0 {
            victim = i;
            break;
        }
        if p.last < t[victim].last {
            victim = i;
        }
    }
    t[victim] = Pair { src, dst, first: now, last: now };
}

/// Is (`src`, `dst`) part of the baseline at `now_s` (first seen at least `HORIZON_S` ago)?
pub fn is_baseline(src: u32, dst: u32, now_s: u64) -> bool {
    let now = now_s as u32;
    let t = unsafe { &*core::ptr::addr_of!(T) };
    let h = slot(src, dst);
    (0..PROBE).map(|k| t[(h + k) % SLOTS]).any(|p| p.first != 0 && p.src == src && p.dst == dst && now.saturating_sub(p.first) >= HORIZON_S)
}

/// Every baseline destination of `src` at `now_s`.
pub fn for_baseline_of(src: u32, now_s: u64, f: &mut dyn FnMut(u32)) {
    let now = now_s as u32;
    let t = unsafe { &*core::ptr::addr_of!(T) };
    for p in t.iter().filter(|p| p.first != 0 && p.src == src && now.saturating_sub(p.first) >= HORIZON_S) {
        f(p.dst);
    }
}

/// Forget everything (factory reset path and tests).
pub fn reset() {
    unsafe { *core::ptr::addr_of_mut!(T) = [EMPTY; SLOTS] };
}

/// Pure checks for `[P-jobissue]`: a pair is new until the horizon passes, then baseline; another device's pair stays
/// separate; the table stays bounded under a flood of distinct pairs (no panic, older pairs may be replaced).
pub fn selftest() -> bool {
    reset();
    let (a, b, c) = (0xC0A8_32DCu32, 0xC633_6411u32, 0xC0A8_3207u32);
    observe(a, b, 1_000);
    let new_at_first = !is_baseline(a, b, 1_000 + 60);
    let base_later = is_baseline(a, b, 1_000 + u64::from(HORIZON_S));
    let other_dev = !is_baseline(c, b, 1_000 + u64::from(HORIZON_S));
    let mut n = 0;
    for_baseline_of(a, 1_000 + u64::from(HORIZON_S), &mut |d| n += u32::from(d == b));
    for i in 0..(SLOTS as u32 * 2) {
        observe(0x0A00_0000 + i, 0x0808_0808, 2_000);
    }
    let pass = new_at_first && base_later && other_dev && n == 1;
    reset();
    pass
}
