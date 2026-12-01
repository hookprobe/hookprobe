// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0061 M3/D3 (gap PS-27): the runtime frame pool's free map — pure, `no_std`, host-tested. Behind the hal
//! feature `framemap` (the kernel's bench feature `framefree`); the host tests always build it.
//!
//! One bitmap bit per 4 KiB frame of a pool `[base, base + nframes * 4096)` (bit set = allocated), plus a second
//! bitmap of PINNED frames (a DMA owner's: GEM / RTL rings, SDHCI ADMA, anything behind the IOMMU fence). `W` is the
//! capacity in 64-bit words (CM5: 512 words = 32,768 frames = the 128 MiB pool, 4 KiB of `.bss` per bitmap).
//!
//! * **alloc**: the bump watermark is the fast path while the pool has no hole below it (no free since the last
//!   reuse); once a frame was freed, the first clear bit from a rolling hint (a word index; at most `W` words
//!   scanned, wrapping once) is reused. The watermark moves only when no hole exists.
//! * **free**: refused and counted (one counter each) for an address outside the pool, an unaligned address, a
//!   frame never handed out or already free (double free), a PINNED frame, and a frame the caller's walker still
//!   finds mapped (use-after-unmap). An accepted free scrubs the frame (the caller's closure, called after every
//!   check and before the bit clears) — the arch layer also keeps zero-on-alloc.
//! * **stats**: exact (in use, free, pinned, every refusal count), for ADR 0061 M9 `frame_stats`.
//!
//! The caller contract (the arch layer, core 0 only, never in IRQ context): free only after every mapping of the
//! frame is gone and its TLB invalidation (`tlbi vae1is` / `aside1is` + `dsb ish`) is complete.

pub const FRAME: usize = 4096;

/// Why a free (or a pin) was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refuse {
    /// Outside `[base, base + nframes * 4096)`.
    OutOfPool,
    /// Not 4 KiB aligned.
    Unaligned,
    /// Never handed out, or already free.
    DoubleFree,
    /// A DMA owner's frame.
    Pinned,
    /// The caller's walker still finds the frame mapped (an EL0 leaf or a live page table).
    StillMapped,
    /// Wrong context (IRQ context / not core 0): counted by the arch layer through `refuse_context`.
    Context,
    /// The walker cannot prove the frame unmapped (an address space it does not know of exists): fail closed.
    Unwalked,
}

/// Exact counters (frames unless named otherwise).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub nframes: u64,
    pub in_use: u64,
    pub free: u64,
    pub pinned: u64,
    /// The bump watermark: frames `[0, watermark)` were handed out at least once.
    pub watermark: u64,
    pub allocs: u64,
    pub frees: u64,
    pub refused_out_of_pool: u64,
    pub refused_unaligned: u64,
    pub refused_double: u64,
    pub refused_pinned: u64,
    pub refused_mapped: u64,
    pub refused_context: u64,
    pub refused_unwalked: u64,
    /// Allocations refused because the pool is exhausted.
    pub exhausted: u64,
}

pub struct FrameMap<const W: usize> {
    used: [u64; W],
    pinned: [u64; W],
    base: usize,
    nframes: usize,
    water: usize,
    holes: usize,
    hint: usize,
    st: Stats,
}

impl<const W: usize> Default for FrameMap<W> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const W: usize> FrameMap<W> {
    /// An empty map (no pool until `init`).
    pub const fn new() -> Self {
        FrameMap {
            used: [0; W],
            pinned: [0; W],
            base: 0,
            nframes: 0,
            water: 0,
            holes: 0,
            hint: 0,
            st: Stats {
                nframes: 0,
                in_use: 0,
                free: 0,
                pinned: 0,
                watermark: 0,
                allocs: 0,
                frees: 0,
                refused_out_of_pool: 0,
                refused_unaligned: 0,
                refused_double: 0,
                refused_pinned: 0,
                refused_mapped: 0,
                refused_context: 0,
                refused_unwalked: 0,
                exhausted: 0,
            },
        }
    }

    /// The pool `[base, base + nframes * 4096)`, every frame free. An unaligned `base` is rounded up to a frame and
    /// the pool keeps its END (so it loses the partial first frame); `nframes` is clamped to the capacity `W * 64`.
    /// Resets every counter.
    pub fn init(&mut self, base: usize, nframes: usize) {
        *self = Self::new();
        let end = base.saturating_add(nframes.saturating_mul(FRAME));
        self.base = (base + FRAME - 1) & !(FRAME - 1);
        self.nframes = (end.saturating_sub(self.base) / FRAME).min(W * 64);
        self.st.nframes = self.nframes as u64;
        self.st.free = self.nframes as u64;
    }

    pub fn base(&self) -> usize {
        self.base
    }
    pub fn end(&self) -> usize {
        self.base + self.nframes * FRAME
    }
    pub fn pa_of(&self, idx: usize) -> usize {
        self.base + idx * FRAME
    }
    /// The physical address of the bump watermark (the next never-handed-out frame).
    pub fn watermark_pa(&self) -> usize {
        self.pa_of(self.water)
    }

    fn bit(v: &[u64; W], i: usize) -> bool {
        v[i / 64] >> (i % 64) & 1 == 1
    }
    fn set(v: &mut [u64; W], i: usize) {
        v[i / 64] |= 1 << (i % 64);
    }
    fn clr(v: &mut [u64; W], i: usize) {
        v[i / 64] &= !(1 << (i % 64));
    }

    /// The frame index of `pa`, or why it is not a pool frame (not counted).
    pub fn index(&self, pa: usize) -> Result<usize, Refuse> {
        if pa < self.base || pa >= self.end() {
            return Err(Refuse::OutOfPool);
        }
        if pa & (FRAME - 1) != 0 {
            return Err(Refuse::Unaligned);
        }
        Ok((pa - self.base) / FRAME)
    }

    pub fn is_allocated(&self, pa: usize) -> bool {
        matches!(self.index(pa), Ok(i) if Self::bit(&self.used, i))
    }
    pub fn is_pinned(&self, pa: usize) -> bool {
        matches!(self.index(pa), Ok(i) if Self::bit(&self.pinned, i))
    }

    fn take(&mut self, i: usize) -> usize {
        Self::set(&mut self.used, i);
        self.st.in_use += 1;
        self.st.free -= 1;
        self.st.allocs += 1;
        self.pa_of(i)
    }

    /// One frame (its physical address; NOT zeroed here), or None when the pool is exhausted.
    pub fn alloc(&mut self) -> Option<usize> {
        if self.holes == 0 {
            if self.water >= self.nframes {
                self.st.exhausted += 1;
                return None;
            }
            let i = self.water;
            self.water += 1;
            self.st.watermark = self.water as u64;
            return Some(self.take(i));
        }
        // A hole exists below the watermark: the first clear bit from the rolling hint, wrapping once.
        let words = self.water.div_ceil(64);
        let mut w = if self.hint < words { self.hint } else { 0 };
        for _ in 0..words {
            // Bits at or above the watermark read as taken (they are the bump path's).
            let lim = self.water - w * 64;
            let valid = if lim >= 64 { !0u64 } else { (1u64 << lim) - 1 };
            let clear = !self.used[w] & valid;
            if clear != 0 {
                let i = w * 64 + clear.trailing_zeros() as usize;
                self.hint = w;
                self.holes -= 1;
                return Some(self.take(i));
            }
            w += 1;
            if w == words {
                w = 0;
            }
        }
        // Unreachable while `holes` is exact; fail closed.
        self.st.exhausted += 1;
        None
    }

    /// `n` CONTIGUOUS frames from the bump watermark (never from a hole), all marked allocated and, with `pin`,
    /// pinned (a DMA ring / a region the caller hands to a device). None when the pool cannot fit them.
    pub fn alloc_contig(&mut self, n: usize, pin: bool) -> Option<usize> {
        if n == 0 {
            return None; // nothing asked: not an exhaustion
        }
        if self.nframes - self.water < n {
            self.st.exhausted += 1;
            return None;
        }
        let first = self.water;
        self.water += n;
        self.st.watermark = self.water as u64;
        for i in first..first + n {
            self.take(i);
            if pin {
                Self::set(&mut self.pinned, i);
                self.st.pinned += 1;
            }
        }
        Some(self.pa_of(first))
    }

    /// Pin an ALLOCATED frame (a DMA owner's): every later free of it is refused and counted.
    pub fn pin(&mut self, pa: usize) -> Result<(), Refuse> {
        let i = self.index(pa)?;
        if !Self::bit(&self.used, i) {
            return Err(Refuse::DoubleFree);
        }
        if !Self::bit(&self.pinned, i) {
            Self::set(&mut self.pinned, i);
            self.st.pinned += 1;
        }
        Ok(())
    }

    /// The DMA owner releases its pin (after the device can no longer reach the frame).
    pub fn unpin(&mut self, pa: usize) -> Result<(), Refuse> {
        let i = self.index(pa)?;
        if Self::bit(&self.pinned, i) {
            Self::clr(&mut self.pinned, i);
            self.st.pinned -= 1;
        }
        Ok(())
    }

    /// Count a refusal the arch layer decided before reaching the map (IRQ context, not core 0).
    pub fn refuse_context(&mut self) {
        self.st.refused_context += 1;
    }
    /// Count a free refused because the walker's view is incomplete (fail closed).
    pub fn refuse_unwalked(&mut self) {
        self.st.refused_unwalked += 1;
    }

    fn count(&mut self, r: Refuse) -> Refuse {
        let c = match r {
            Refuse::OutOfPool => &mut self.st.refused_out_of_pool,
            Refuse::Unaligned => &mut self.st.refused_unaligned,
            Refuse::DoubleFree => &mut self.st.refused_double,
            Refuse::Pinned => &mut self.st.refused_pinned,
            Refuse::StillMapped => &mut self.st.refused_mapped,
            Refuse::Context => &mut self.st.refused_context,
            Refuse::Unwalked => &mut self.st.refused_unwalked,
        };
        *c += 1;
        r
    }

    /// Free `pa`. Every check runs first (each refusal counted); then `still_mapped(pa)` (the caller's walker) may
    /// veto it; then `scrub(pa)` zeroes the frame; only then does the bit clear. Nothing changes on a refusal.
    pub fn free_with(
        &mut self,
        pa: usize,
        still_mapped: impl FnOnce(usize) -> bool,
        scrub: impl FnOnce(usize),
    ) -> Result<(), Refuse> {
        let i = match self.index(pa) {
            Ok(i) => i,
            Err(r) => return Err(self.count(r)),
        };
        if i >= self.water || !Self::bit(&self.used, i) {
            return Err(self.count(Refuse::DoubleFree));
        }
        if Self::bit(&self.pinned, i) {
            return Err(self.count(Refuse::Pinned));
        }
        if still_mapped(pa) {
            return Err(self.count(Refuse::StillMapped));
        }
        scrub(pa);
        Self::clr(&mut self.used, i);
        if self.holes == 0 {
            self.hint = i / 64;
        }
        self.holes += 1;
        self.st.in_use -= 1;
        self.st.free += 1;
        self.st.frees += 1;
        Ok(())
    }

    /// Exact counters.
    pub fn stats(&self) -> Stats {
        self.st
    }

    /// Recount from the bitmaps (the tests' cross-check of `stats`): (in use, pinned).
    pub fn recount(&self) -> (u64, u64) {
        let u = self.used.iter().map(|w| w.count_ones() as u64).sum();
        let p = self.pinned.iter().map(|w| w.count_ones() as u64).sum();
        (u, p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::vec;
    use std::vec::Vec;

    const BASE: usize = 0x3000_0000;

    fn map<const W: usize>(n: usize) -> std::boxed::Box<FrameMap<W>> {
        let mut m = std::boxed::Box::new(FrameMap::<W>::new());
        m.init(BASE, n);
        m
    }
    fn free<const W: usize>(m: &mut FrameMap<W>, pa: usize) -> Result<(), Refuse> {
        m.free_with(pa, |_| false, |_| {})
    }
    fn exact<const W: usize>(m: &FrameMap<W>) {
        let s = m.stats();
        let (u, p) = m.recount();
        assert_eq!(s.in_use, u);
        assert_eq!(s.pinned, p);
        assert_eq!(s.in_use + s.free, s.nframes);
    }

    #[test]
    fn alloc_free_reuse_keeps_the_watermark() {
        let mut m = map::<512>(32_768);
        let a: Vec<usize> = (0..1000).map(|_| m.alloc().unwrap()).collect();
        assert_eq!(a[0], BASE);
        assert_eq!(a[999], BASE + 999 * FRAME);
        let w = m.watermark_pa();
        for &f in &a {
            free(&mut m, f).unwrap();
        }
        assert_eq!(m.stats().in_use, 0);
        let mut b: Vec<usize> = (0..1000).map(|_| m.alloc().unwrap()).collect();
        assert_eq!(m.watermark_pa(), w, "reuse must not move the watermark");
        b.sort();
        assert_eq!(a, b, "the same frames are reused");
        // No hole left: the next one is the bump path again.
        assert_eq!(m.alloc().unwrap(), w);
        let s = m.stats();
        assert_eq!((s.allocs, s.frees, s.in_use), (2001, 1000, 1001));
        exact(&m);
    }

    #[test]
    fn double_free_and_never_allocated_refused() {
        let mut m = map::<4>(256);
        let f = m.alloc().unwrap();
        free(&mut m, f).unwrap();
        assert_eq!(free(&mut m, f), Err(Refuse::DoubleFree));
        // above the watermark: never handed out
        assert_eq!(free(&mut m, BASE + 10 * FRAME), Err(Refuse::DoubleFree));
        assert_eq!(m.stats().refused_double, 2);
        assert_eq!(m.stats().frees, 1);
        exact(&m);
    }

    #[test]
    fn out_of_pool_and_unaligned_refused_separately() {
        let mut m = map::<4>(256);
        let f = m.alloc().unwrap();
        assert_eq!(free(&mut m, BASE - FRAME), Err(Refuse::OutOfPool));
        assert_eq!(free(&mut m, BASE + 256 * FRAME), Err(Refuse::OutOfPool));
        assert_eq!(free(&mut m, f + 8), Err(Refuse::Unaligned));
        let s = m.stats();
        assert_eq!((s.refused_out_of_pool, s.refused_unaligned), (2, 1));
        assert!(m.is_allocated(f));
        exact(&m);
    }

    #[test]
    fn pinned_free_refused_until_unpinned() {
        let mut m = map::<4>(256);
        let f = m.alloc().unwrap();
        m.pin(f).unwrap();
        assert_eq!(free(&mut m, f), Err(Refuse::Pinned));
        assert_eq!(m.stats().refused_pinned, 1);
        assert!(m.is_allocated(f) && m.is_pinned(f));
        exact(&m);
        m.unpin(f).unwrap();
        free(&mut m, f).unwrap();
        // pinning a free frame is refused
        assert_eq!(m.pin(f), Err(Refuse::DoubleFree));
        let r = m.alloc_contig(3, true).unwrap();
        assert_eq!(m.stats().pinned, 3);
        assert_eq!(free(&mut m, r + FRAME), Err(Refuse::Pinned));
        exact(&m);
    }

    #[test]
    fn still_mapped_vetoes_without_side_effects() {
        let mut m = map::<4>(256);
        let f = m.alloc().unwrap();
        let mut scrubbed = false;
        assert_eq!(m.free_with(f, |_| true, |_| scrubbed = true), Err(Refuse::StillMapped));
        assert!(!scrubbed && m.is_allocated(f));
        assert_eq!(m.stats().refused_mapped, 1);
        m.refuse_context();
        assert_eq!(m.stats().refused_context, 1);
        exact(&m);
    }

    #[test]
    fn exhaustion_then_reuse() {
        let mut m = map::<1>(64);
        let all: Vec<usize> = (0..64).map(|_| m.alloc().unwrap()).collect();
        assert_eq!(m.alloc(), None);
        assert_eq!(m.stats().exhausted, 1);
        assert_eq!(m.alloc_contig(1, false), None);
        free(&mut m, all[17]).unwrap();
        assert_eq!(m.alloc(), Some(all[17]));
        assert_eq!(m.alloc(), None);
        exact(&m);
        // capacity clamps nframes
        let mut c = map::<1>(1000);
        assert_eq!(c.stats().nframes, 64);
        assert!((0..64).all(|_| c.alloc().is_some()) && c.alloc().is_none());
    }

    #[test]
    fn unaligned_base_keeps_the_end() {
        let mut m = std::boxed::Box::new(FrameMap::<4>::new());
        m.init(BASE + 8, 10);
        // [BASE+8, BASE+8+10 frames) holds 9 whole frames starting at BASE+4096
        assert_eq!(m.base(), BASE + FRAME);
        assert_eq!(m.stats().nframes, 9);
        assert!(m.end() <= BASE + 8 + 10 * FRAME);
        assert!((0..9).all(|_| m.alloc().is_some()) && m.alloc().is_none());
        let mut a = std::boxed::Box::new(FrameMap::<4>::new());
        a.init(BASE, 10);
        assert_eq!((a.base(), a.stats().nframes), (BASE, 10));
    }

    #[test]
    fn zero_contig_is_not_exhaustion() {
        let mut m = map::<1>(8);
        assert_eq!(m.alloc_contig(0, true), None);
        assert_eq!(m.stats().exhausted, 0);
        m.refuse_unwalked();
        assert_eq!(m.stats().refused_unwalked, 1);
        exact(&m);
    }

    #[test]
    fn hint_wraps_around() {
        let mut m = map::<8>(512);
        let a: Vec<usize> = (0..500).map(|_| m.alloc().unwrap()).collect();
        // A hole high (word 7) sets the hint there; then a hole low (word 0).
        free(&mut m, a[490]).unwrap();
        free(&mut m, a[3]).unwrap();
        assert_eq!(m.alloc(), Some(a[490]));
        // the hint sits at word 7 with no hole left there: the scan wraps to word 0
        assert_eq!(m.alloc(), Some(a[3]));
        assert_eq!(m.alloc(), Some(BASE + 500 * FRAME), "no hole: bump");
        // a partially filled last word: bits at or above the watermark are never handed out from the scan
        free(&mut m, a[0]).unwrap();
        for _ in 0..1 {
            assert_eq!(m.alloc(), Some(a[0]));
        }
        assert_eq!(m.watermark_pa(), BASE + 501 * FRAME);
        exact(&m);
    }

    #[test]
    fn scrub_zeroes_the_freed_frame() {
        // The pool simulated by a byte array: zero on alloc and scrub on free, like the arch layer.
        let mut ram = vec![0u8; 8 * FRAME];
        let mut m = map::<1>(8);
        let off = |pa: usize| pa - BASE;
        let f = m.alloc().unwrap();
        ram[off(f)..off(f) + FRAME].fill(0);
        ram[off(f)..off(f) + FRAME].fill(0xA5);
        let r = &mut ram;
        m.free_with(f, |_| false, |pa| r[off(pa)..off(pa) + FRAME].fill(0)).unwrap();
        assert!(ram[off(f)..off(f) + FRAME].iter().all(|&b| b == 0));
        // a refused free does not scrub
        let g = m.alloc().unwrap();
        ram[off(g)..off(g) + FRAME].fill(0x5A);
        m.pin(g).unwrap();
        let r = &mut ram;
        assert_eq!(m.free_with(g, |_| false, |pa| r[off(pa)..off(pa) + FRAME].fill(0)), Err(Refuse::Pinned));
        assert!(ram[off(g)..off(g) + FRAME].iter().all(|&b| b == 0x5A));
    }

    #[test]
    fn stats_exact_under_a_random_walk() {
        let mut m = map::<16>(1000);
        let mut live: Vec<usize> = Vec::new();
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        for _ in 0..20_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            if x % 3 != 0 || live.is_empty() {
                if let Some(f) = m.alloc() {
                    assert!(!live.contains(&f), "a live frame handed out twice");
                    live.push(f);
                }
            } else {
                let f = live.swap_remove((x as usize / 3) % live.len());
                free(&mut m, f).unwrap();
            }
            assert_eq!(m.stats().in_use, live.len() as u64);
        }
        exact(&m);
    }
}
