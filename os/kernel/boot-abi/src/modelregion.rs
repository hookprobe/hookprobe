// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0061 / P4: where the worker cores' model region may go, decided from the firmware device tree (pure).
//!
//! The platform gives an ordered list of candidate windows (QEMU: RAM above 4 GiB first, then a window below
//! 4 GiB; CM5 before M1: only the window below 4 GiB, because RAM above 4 GiB is mapped Device until HBoot's
//! stage-2 and `mmu_cm5` change). The first window that fits wins. A fit means:
//! - the region is 2 MiB-aligned, as `smp::set_model_region` and the worker tables' block mappings need;
//! - it lies inside ONE `/memory` range;
//! - it is disjoint from every reserved range (`/reserved-memory` and the header's reservation block);
//! - it is disjoint from every range the platform must keep (kernel image, frame pool, BootInfo pages, ...).
//!
//! A truncated inventory (some table was full) refuses: an incomplete map cannot prove a range is free.

use crate::fdt::Inventory;

/// The model region's alignment (one L2 block).
pub const ALIGN: u64 = 2 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The device tree inventory is incomplete.
    Truncated,
    /// A zero-length region was asked for.
    Empty,
    /// No candidate window holds a region of this size that is RAM, unreserved and outside the kept ranges.
    NoFit,
}

fn overlaps(a: (u64, u64), b: (u64, u64)) -> bool {
    a.0 < b.1 && b.0 < a.1
}

/// The first `[base, base + len)` (2 MiB-aligned base, `len` rounded up to 2 MiB) inside a candidate window that
/// satisfies the module's rules. `windows` and `keep` are `[lo, hi)` pairs.
pub fn choose(inv: &Inventory, need: u64, windows: &[(u64, u64)], keep: &[(u64, u64)]) -> Result<(u64, u64), Refusal> {
    if inv.truncated {
        return Err(Refusal::Truncated);
    }
    if need == 0 {
        return Err(Refusal::Empty);
    }
    let len = need.checked_add(ALIGN - 1).ok_or(Refusal::NoFit)? & !(ALIGN - 1);
    let resv = &inv.resv[..inv.nresv];
    for &(lo, hi) in windows {
        for m in &inv.mem[..inv.nmem] {
            let (mlo, mhi) = (m.base, m.base.saturating_add(m.size));
            // Try every aligned start in the intersection of this window and this RAM range, skipping past
            // whatever blocks it (a reserved or kept range), so the first free fit is found, not just the lowest.
            let (mut base, top) = (lo.max(mlo), hi.min(mhi));
            loop {
                base = match base.checked_add(ALIGN - 1) {
                    Some(b) => b & !(ALIGN - 1),
                    None => break,
                };
                let Some(end) = base.checked_add(len) else { break };
                if end > top {
                    break;
                }
                let blocker = resv
                    .iter()
                    .map(|r| (r.base, r.base.saturating_add(r.size)))
                    .chain(keep.iter().copied())
                    .filter(|&k| overlaps((base, end), k))
                    .map(|k| k.1)
                    .max();
                match blocker {
                    None => return Ok((base, len)),
                    Some(past) => base = past,
                }
            }
        }
    }
    Err(Refusal::NoFit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fdt::{Inventory, Range};

    const GIB: u64 = 1 << 30;
    const MIB: u64 = 1 << 20;

    fn inv(mem: &[(u64, u64)], resv: &[(u64, u64)]) -> Inventory {
        let mut i = Inventory::default();
        for (k, &(b, s)) in mem.iter().enumerate() {
            i.mem[k] = Range { base: b, size: s };
        }
        i.nmem = mem.len();
        for (k, &(b, s)) in resv.iter().enumerate() {
            i.resv[k] = Range { base: b, size: s };
        }
        i.nresv = resv.len();
        i
    }

    // CM5 4 GiB before M1: RAM 0..0x3f80_0000 + 0x4000_0000..4 GiB (the firmware's two ranges), window below 4 GiB.
    const CM5_WINDOWS: [(u64, u64); 1] = [(0x4000_0000, 0xA000_0000)];
    const CM5_KEEP: [(u64, u64); 2] = [(0x0100_0000, 0x2A3_0000), (0x3000_0000, 0x3820_0000)];

    #[test]
    fn cm5_low_window_is_chosen() {
        let i = inv(&[(0, 0x3f80_0000), (0x4000_0000, 3 * GIB)], &[]);
        assert_eq!(choose(&i, 1536 * MIB, &CM5_WINDOWS, &CM5_KEEP), Ok((0x4000_0000, 1536 * MIB)));
    }

    #[test]
    fn a_reserved_range_is_skipped_not_overlapped() {
        // A firmware reservation at the window's start: the region moves past it, still inside the window.
        let i = inv(&[(0, 0x3f80_0000), (0x4000_0000, 3 * GIB)], &[(0x4000_0000, 4 * MIB)]);
        let (b, l) = choose(&i, 64 * MIB, &CM5_WINDOWS, &CM5_KEEP).unwrap();
        assert_eq!(b, 0x4040_0000);
        assert!(b >= 0x4000_0000 + 4 * MIB && b + l <= 0xA000_0000);
    }

    #[test]
    fn too_big_for_the_window_is_refused() {
        let i = inv(&[(0, 0x3f80_0000), (0x4000_0000, 3 * GIB)], &[]);
        assert_eq!(choose(&i, 1537 * MIB, &CM5_WINDOWS, &CM5_KEEP), Err(Refusal::NoFit));
    }

    #[test]
    fn a_window_without_ram_is_refused() {
        // A 1 GiB part: no RAM at 0x4000_0000 at all.
        let i = inv(&[(0, 0x3f80_0000)], &[]);
        assert_eq!(choose(&i, 2 * MIB, &CM5_WINDOWS, &CM5_KEEP), Err(Refusal::NoFit));
    }

    #[test]
    fn a_region_spanning_two_ram_ranges_is_refused() {
        // RAM with a hole in the middle of the window: no single range holds 1 GiB.
        let i = inv(&[(0x4000_0000, 512 * MIB), (0x6100_0000, 2 * GIB)], &[]);
        let r = choose(&i, 1024 * MIB, &[(0x4000_0000, 0x6000_0000)], &[]);
        assert_eq!(r, Err(Refusal::NoFit));
    }

    #[test]
    fn kept_ranges_are_never_covered() {
        // QEMU-like: one range from 1 GiB; the kernel and its pools occupy the first 512 MiB of it.
        let i = inv(&[(0x4000_0000, 6 * GIB)], &[]);
        let keep = [(0x4000_0000, 0x6000_0000)];
        // Low window that starts inside the kept range.
        let (b, _) = choose(&i, 256 * MIB, &[(0x4000_0000, 0xB000_0000)], &keep).unwrap();
        assert_eq!(b, 0x6000_0000);
    }

    #[test]
    fn the_first_window_that_fits_wins() {
        // QEMU -m 6G: RAM above 4 GiB exists, so the high window is chosen (the M1 row stays as it is).
        let i = inv(&[(0x4000_0000, 6 * GIB)], &[]);
        let windows = [(0x1_0000_0000, u64::MAX), (0x8000_0000, 0xB000_0000)];
        assert_eq!(choose(&i, 4 * MIB, &windows, &[(0x4000_0000, 0x6000_0000)]), Ok((0x1_0000_0000, 4 * MIB)));
        // QEMU -m 3G: no RAM above 4 GiB, so the low window.
        let i = inv(&[(0x4000_0000, 3 * GIB)], &[]);
        assert_eq!(choose(&i, 4 * MIB, &windows, &[(0x4000_0000, 0x6000_0000)]), Ok((0x8000_0000, 4 * MIB)));
    }

    #[test]
    fn truncated_or_empty_refuses() {
        let mut i = inv(&[(0x4000_0000, 3 * GIB)], &[]);
        assert_eq!(choose(&i, 0, &CM5_WINDOWS, &[]), Err(Refusal::Empty));
        i.truncated = true;
        assert_eq!(choose(&i, 2 * MIB, &CM5_WINDOWS, &[]), Err(Refusal::Truncated));
    }

    #[test]
    fn never_overflows_at_the_top_of_the_address_space() {
        let i = inv(&[(u64::MAX - 4 * MIB, 4 * MIB)], &[]);
        let w = [(u64::MAX - 4 * MIB, u64::MAX)];
        // 2 MiB fits at the last aligned block; 4 MiB would run past the end of the address space: refused, no panic.
        assert_eq!(choose(&i, 2 * MIB, &w, &[]), Ok((0xFFFF_FFFF_FFC0_0000, 2 * MIB)));
        assert_eq!(choose(&i, 4 * MIB, &w, &[]), Err(Refusal::NoFit));
        assert_eq!(choose(&i, u64::MAX, &w, &[]), Err(Refusal::NoFit));
    }

    #[test]
    fn length_is_rounded_to_two_mib() {
        let i = inv(&[(0x4000_0000, 3 * GIB)], &[]);
        assert_eq!(choose(&i, 1, &CM5_WINDOWS, &[]), Ok((0x4000_0000, 2 * MIB)));
    }
}
