// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! P4 model phase 2 (PR #1838, items 1 and 2), pure: the size checks a real model needs before a byte of its payload
//! is read, and where its worker arenas go.
//!
//! - [`segments`]: an HNX bundle's segment size comes from its signed header (`neuro_hnx::Header::segment_size`),
//!   never from a constant. The gate model is packed in 64 KiB segments; `hnx-lm pack` writes 2 MiB ones (one L2
//!   block each). `neuro_hnx::MAX_SEGMENTS` (16,384) at 64 KiB would cap a payload at 1 GiB; ftFg is 1.08 GiB.
//! - [`arena_bytes`], [`place`] and [`split`]: a context-4096 model's worker arena is the Conductor's `reserve()`
//!   arena plus the engine's header page, whole 2 MiB blocks (worker tables map it with L2 blocks), in GB3
//!   (0xC000_0000..4 GiB). Two ftFg arenas (473.6 MiB each) fit the 1 GiB; a third is refused, never truncated.

/// The smallest segment a bundle may use (4 KiB, `neuro_hnx::MIN_SEGMENT_LOG2`).
pub const MIN_SEGMENT: u64 = 4 << 10;
/// The largest segment a bundle may use (2 MiB, one AArch64 L2 block, `neuro_hnx::MAX_SEGMENT_LOG2`).
pub const MAX_SEGMENT: u64 = 2 << 20;
/// The most segments a bundle's Merkle table may list (`neuro_hnx::MAX_SEGMENTS`).
pub const MAX_SEGMENTS: u64 = 16 * 1024;
/// The worker engine's header page at the start of its arena (`worker-engine` `HDR`).
pub const HDR_PAGE: u64 = 4096;
/// Arena alignment and granule (one L2 block).
pub const ARENA_ALIGN: u64 = 2 << 20;
/// The GB3 arena budget on a 4 GiB part: `[0xC000_0000, 0x1_0000_0000)`.
pub const GB3: (u64, u64) = (0xC000_0000, 0x1_0000_0000);
/// The worker context a model is admitted at (worker-engine `MAX_CTX`).
pub const MAX_CTX: u32 = 4096;
/// The on-device explainer's answer bound, in tokens (`EngineLoad::max_answer`, the engine-entry `Limits::max_answer`).
/// Operator decision 2026-12-03 (Neuro doc 67 §8, #1908): 320. No measured triage or injection answer is longer
/// (triage max 260, injection 204); the worst case at 767 ms per token on the A76 is ~622 s per job, inside the 900 s
/// per-call ceiling. It was 1600 here (the gate model's figure); the contract default (`max_answer: 0`) is 700.
pub const EXPLAIN_MAX_ANSWER: u32 = 320;

/// Why a segment geometry is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SegRefusal {
    /// The segment size is 0 or not a power of two.
    NotPowerOfTwo,
    /// Below 4 KiB.
    TooSmall,
    /// Above 2 MiB.
    TooLarge,
    /// The payload is empty.
    NoPayload,
    /// `count * size` does not cover the payload.
    Short,
    /// More segments than the payload needs (an empty trailing segment), or more than the table may hold.
    TooMany,
}

/// Check a bundle's segment geometry: `size` a power of two in [4 KiB, 2 MiB], `count` at most `MAX_SEGMENTS`,
/// `count * size` covers the payload and the last segment is not empty. Returns the segment size.
pub fn segments(size: u64, count: u64, payload: u64) -> Result<u64, SegRefusal> {
    if size == 0 || !size.is_power_of_two() {
        return Err(SegRefusal::NotPowerOfTwo);
    }
    if size < MIN_SEGMENT {
        return Err(SegRefusal::TooSmall);
    }
    if size > MAX_SEGMENT {
        return Err(SegRefusal::TooLarge);
    }
    if payload == 0 {
        return Err(SegRefusal::NoPayload);
    }
    if count > MAX_SEGMENTS {
        return Err(SegRefusal::TooMany);
    }
    // No overflow: count <= 2^14 and size <= 2^21.
    if count * size < payload {
        return Err(SegRefusal::Short);
    }
    if count != payload.div_ceil(size) {
        return Err(SegRefusal::TooMany);
    }
    Ok(size)
}

/// One worker's arena for a model whose `reserve()` arena is `reserve_arena`: that figure plus the engine's header
/// page, rounded up to whole 2 MiB blocks. `None` for a zero figure or on overflow.
pub fn arena_bytes(reserve_arena: u64) -> Option<u64> {
    if reserve_arena == 0 {
        return None;
    }
    Some(reserve_arena.checked_add(HDR_PAGE)?.checked_add(ARENA_ALIGN - 1)? & !(ARENA_ALIGN - 1))
}

/// Why arenas could not be placed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArenaRefusal {
    /// The window is empty, inverted or not 2 MiB-aligned.
    Window,
    /// A zero or unaligned arena size, no workers, or more workers than the caller's table holds.
    Request,
    /// `workers` arenas of this size need `need` bytes; the window has `have`.
    NoFit { need: u64, have: u64 },
}

fn window_ok(window: (u64, u64)) -> Result<u64, ArenaRefusal> {
    let (lo, hi) = window;
    if lo >= hi || lo % ARENA_ALIGN != 0 || hi % ARENA_ALIGN != 0 {
        return Err(ArenaRefusal::Window);
    }
    Ok(hi - lo)
}

/// Place `workers` arenas of `arena` bytes (2 MiB-aligned) back to back from the window's base. Writes `(base, len)`
/// for each into `out[..workers]` and returns the bytes used. Refuses, and writes nothing, if they do not all fit:
/// a worker is never given a short arena.
pub fn place(window: (u64, u64), arena: u64, workers: usize, out: &mut [(u64, u64)]) -> Result<u64, ArenaRefusal> {
    let have = window_ok(window)?;
    if arena == 0 || arena % ARENA_ALIGN != 0 || workers == 0 || workers > out.len() {
        return Err(ArenaRefusal::Request);
    }
    let need = arena.checked_mul(workers as u64).ok_or(ArenaRefusal::NoFit { need: u64::MAX, have })?;
    if need > have {
        return Err(ArenaRefusal::NoFit { need, have });
    }
    for (k, slot) in out[..workers].iter_mut().enumerate() {
        *slot = (window.0 + arena * k as u64, arena);
    }
    Ok(need)
}

/// Split the window into `workers` equal arenas of whole 2 MiB blocks (the grant before the model is known: on CM5
/// the workers start before the model volume is read). Refuses a window too small for `min` bytes each.
pub fn split(window: (u64, u64), workers: usize, min: u64, out: &mut [(u64, u64)]) -> Result<u64, ArenaRefusal> {
    let have = window_ok(window)?;
    if workers == 0 || workers > out.len() {
        return Err(ArenaRefusal::Request);
    }
    let each = (have / workers as u64) & !(ARENA_ALIGN - 1);
    if each == 0 || each < min {
        let need = min.max(ARENA_ALIGN).saturating_mul(workers as u64);
        return Err(ArenaRefusal::NoFit { need, have });
    }
    place(window, each, workers, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1 << 20;
    /// ftFg Q4_K_M, context 4096 (the Conductor's 2026-12-01 note): payload and segments.
    const FTFG_PAYLOAD: u64 = 1_155_217_664;
    const FTFG_SEGMENTS: u64 = 551;

    #[test]
    fn the_gate_models_64k_segments_pass() {
        assert_eq!(segments(64 << 10, 3, 150_000), Ok(64 << 10));
        assert_eq!(segments(64 << 10, 1, 65_536), Ok(64 << 10));
    }

    #[test]
    fn ftfg_2m_segments_pass_over_1_gib() {
        assert!(FTFG_PAYLOAD > 1 << 30);
        assert_eq!(segments(2 * MIB, FTFG_SEGMENTS, FTFG_PAYLOAD), Ok(2 * MIB));
        // At 64 KiB it would need more segments than the table holds.
        assert_eq!(segments(64 << 10, FTFG_PAYLOAD.div_ceil(64 << 10), FTFG_PAYLOAD), Err(SegRefusal::TooMany));
    }

    #[test]
    fn bad_sizes_are_refused() {
        assert_eq!(segments(0, 551, FTFG_PAYLOAD), Err(SegRefusal::NotPowerOfTwo));
        assert_eq!(segments(3 * MIB, 386, FTFG_PAYLOAD), Err(SegRefusal::NotPowerOfTwo));
        assert_eq!(segments(65_000, 3, 150_000), Err(SegRefusal::NotPowerOfTwo));
        assert_eq!(segments(2048, 74, 150_000), Err(SegRefusal::TooSmall));
        assert_eq!(segments(4 * MIB, 276, FTFG_PAYLOAD), Err(SegRefusal::TooLarge));
        assert_eq!(segments(2 * MIB, 550, FTFG_PAYLOAD), Err(SegRefusal::Short));
        assert_eq!(segments(2 * MIB, 552, FTFG_PAYLOAD), Err(SegRefusal::TooMany));
        assert_eq!(segments(2 * MIB, 0, FTFG_PAYLOAD), Err(SegRefusal::Short));
        assert_eq!(segments(2 * MIB, u64::MAX, FTFG_PAYLOAD), Err(SegRefusal::TooMany));
        assert_eq!(segments(2 * MIB, 1, 0), Err(SegRefusal::NoPayload));
        assert_eq!(segments(u64::MAX, 1, 1), Err(SegRefusal::NotPowerOfTwo));
        assert_eq!(segments(1 << 63, 1, 1), Err(SegRefusal::TooLarge));
    }

    #[test]
    fn two_ftfg_arenas_fit_gb3_and_three_do_not() {
        // reserve() for ftFg at context 4096: 473.6 MiB.
        let r = 496_608_051u64;
        let a = arena_bytes(r).unwrap();
        assert_eq!(a, 474 * MIB);
        let mut out = [(0, 0); 4];
        assert_eq!(place(GB3, a, 2, &mut out), Ok(948 * MIB));
        assert_eq!(out[0], (0xC000_0000, 474 * MIB));
        assert_eq!(out[1], (0xC000_0000 + 474 * MIB, 474 * MIB));
        assert!(out[1].0 + out[1].1 <= GB3.1);
        let mut out3 = [(0, 0); 4];
        assert_eq!(place(GB3, a, 3, &mut out3), Err(ArenaRefusal::NoFit { need: 1422 * MIB, have: 1024 * MIB }));
        assert_eq!(out3, [(0, 0); 4]);
    }

    #[test]
    fn the_header_page_can_cost_a_block() {
        assert_eq!(arena_bytes(2 * MIB), Some(4 * MIB));
        assert_eq!(arena_bytes(2 * MIB - HDR_PAGE), Some(2 * MIB));
        assert_eq!(arena_bytes(0), None);
        assert_eq!(arena_bytes(u64::MAX), None);
    }

    #[test]
    fn split_grants_two_halves_and_refuses_small_windows() {
        let mut out = [(0, 0); 3];
        assert_eq!(split(GB3, 2, 474 * MIB, &mut out), Ok(1024 * MIB));
        assert_eq!(out[..2], [(0xC000_0000, 512 * MIB), (0xE000_0000, 512 * MIB)]);
        // A 2 MiB-short window still splits into whole blocks.
        assert_eq!(split((0xC000_0000, 0xFFE0_0000), 2, 474 * MIB, &mut out), Ok(1020 * MIB));
        assert_eq!(out[0].1, 510 * MIB);
        // Three ctx-4096 arenas do not fit GB3.
        let mut out3 = [(0, 0); 3];
        assert!(matches!(split(GB3, 3, 474 * MIB, &mut out3), Err(ArenaRefusal::NoFit { .. })));
        assert_eq!(out3, [(0, 0); 3]);
        assert_eq!(split(GB3, 4, 0, &mut out3), Err(ArenaRefusal::Request));
    }

    #[test]
    fn bad_requests_are_refused() {
        let mut out = [(0, 0); 2];
        assert_eq!(place((0xC000_0001, 0x1_0000_0000), 2 * MIB, 1, &mut out), Err(ArenaRefusal::Window));
        assert_eq!(place((0x1_0000_0000, 0xC000_0000), 2 * MIB, 1, &mut out), Err(ArenaRefusal::Window));
        assert_eq!(place(GB3, 3 * MIB, 1, &mut out), Err(ArenaRefusal::Request));
        assert_eq!(place(GB3, 2 * MIB, 3, &mut out), Err(ArenaRefusal::Request));
        assert_eq!(place(GB3, 0, 1, &mut out), Err(ArenaRefusal::Request));
        assert_eq!(place(GB3, 2 * MIB, 0, &mut out), Err(ArenaRefusal::Request));
    }
}
