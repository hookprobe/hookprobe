// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0061 M9: the memory-pressure signal. heqk is its own allocator, so like the CPU signal
//! (`ratelimit::cpu_pressure_pct`, the PSI equivalent) it EXPOSES its own: the occupancy of the kernel heap (a bump
//! allocator, never freed) and of the frame pool (QEMU: bump + free list; CM5: bump-only runtime pool). The
//! pressure is the fuller of the two, in percent; at or above `PRESSURE_PCT` (the conntrack-saturation wall's 80 %)
//! the device is under memory pressure.
//!
//! **A signal, not yet an action.** It is published in `/api/health` (`memory`) for the operator and the gates.
//! Whether the ADR 0023 resource shed should key on it as well (the CPU signal's comment says "folds in
//! allocator/frame-pool occupancy": not claimed there) is a decision for the enforcement-separation owner: shedding
//! changes what passes the wire, and memory pressure in a never-freeing heap does not recover by shedding traffic.

/// At or above this occupancy (percent) the device is under memory pressure.
pub const PRESSURE_PCT: u64 = 80;

/// One reading.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mem {
    pub heap_used: u64,
    pub heap_cap: u64,
    pub frames_used: u64,
    pub frames_cap: u64,
    /// The fuller of heap and frame pool, 0..=100.
    pub pct: u64,
    pub under: bool,
}

fn pct(used: u64, cap: u64) -> u64 {
    used.saturating_mul(100).checked_div(cap).unwrap_or(0).min(100)
}

/// Pure: the reading from the four counts.
pub fn assess(heap: (u64, u64), frames: (u64, u64)) -> Mem {
    let p = pct(heap.0, heap.1).max(pct(frames.0, frames.1));
    Mem { heap_used: heap.0, heap_cap: heap.1, frames_used: frames.0, frames_cap: frames.1, pct: p, under: p >= PRESSURE_PCT }
}

fn frames() -> (u64, u64) {
    #[cfg(feature = "cm5")]
    {
        arch_aarch64::mmu_cm5::frame_stats()
    }
    #[cfg(not(feature = "cm5"))]
    {
        arch_aarch64::mmu::frame_stats()
    }
}

/// The current reading.
pub fn sample() -> Mem {
    assess((crate::heap::used() as u64, crate::heap::capacity() as u64), frames())
}

/// `[P-mempressure]` (QEMU): the decision on fixed counts (the fuller pool decides; 80 % is pressure; an empty
/// capacity reads 0), and the counters on real allocations: a frame allocated raises the pool's in-use bytes by one
/// page and freeing it lowers them again; the heap never goes down.
#[cfg(not(feature = "cm5"))]
pub fn selftest() -> bool {
    use hal::Mmu as _;
    let pure = assess((100, 1000), (790, 1000)) == Mem { heap_used: 100, heap_cap: 1000, frames_used: 790, frames_cap: 1000, pct: 79, under: false }
        && assess((800, 1000), (10, 1000)).under
        && assess((0, 0), (0, 0)).pct == 0
        && assess((5_000, 1000), (0, 1000)).pct == 100;
    let mmu = arch_aarch64::Mmu;
    let before = sample();
    let f = mmu.alloc_frame();
    let during = sample();
    mmu.free_frame(f);
    let after = sample();
    let tracks = f != 0 && during.frames_used == before.frames_used + 4096 && after.frames_used == before.frames_used && after.heap_used >= before.heap_used;
    let pass = pure && tracks && before.frames_cap > 0 && before.heap_cap > 0;
    kprint!(
        " [P-mempressure] {} ADR 0061 M9 memory-pressure signal: heap {}/{} KiB, frame pool {}/{} KiB -> {} % (pressure at {} %: {}); decision on fixed counts={}; a frame allocated +4 KiB and freed -4 KiB={}; published in /api/health (signal only: not an input to the ADR 0023 shed)\n",
        if pass { "PASS" } else { "FAIL" },
        before.heap_used / 1024, before.heap_cap / 1024, before.frames_used / 1024, before.frames_cap / 1024, before.pct, PRESSURE_PCT, before.under, pure, tracks
    );
    pass
}
