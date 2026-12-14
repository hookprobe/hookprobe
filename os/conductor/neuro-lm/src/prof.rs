// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Where a forward pass spends its time, stage by stage (the bench feature `prof`; in no shipping build).
//!
//! [`crate::qwen3::Model::forward`] calls [`Lap::to`] at each stage boundary; the time since the last call
//! is added to that stage, in one of two rows: passes over one column (an answer token) and passes over
//! several (a prompt pass). It is the wall time of the calling core, so with helper cores it is what the
//! job waited, not core seconds. No value of the model depends on it.
//!
//! The table ([`Prof`]) lives in the pass's scratch state ([`crate::qwen3::Work`]), which the caller owns:
//! this crate has no writable data of its own, with the feature or without it (a worker core's engine image
//! may have none). Without the feature [`Prof`] has no fields, the clock is not read and the calls compile
//! to nothing.

/// The stages, in the order a layer runs them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum Stage {
    /// Token rows read from the embedding matrix.
    Embed = 0,
    /// Both RMS norms of a layer, and the final one.
    Norm = 1,
    /// Inputs quantised for a matrix product.
    Quantize = 2,
    /// `Wq`, `Wk`, `Wv`.
    AttnIn = 3,
    /// RoPE, the head norms, the cache write and attention over the cache.
    Attend = 4,
    /// `Wo`.
    AttnOut = 5,
    /// `Wgate`, `Wup`.
    FfnIn = 6,
    Swiglu = 7,
    /// `Wdown`.
    FfnOut = 8,
    /// The output head: its product, pruned or whole.
    Head = 9,
}

pub const STAGES: usize = 10;
pub const NAMES: [&str; STAGES] = ["embed", "norm", "quantize", "Wq Wk Wv", "attention", "Wo", "Wgate Wup", "swiglu", "Wdown", "head"];
/// Bytes of [`Prof::write`]: two rows of a pass count and [`STAGES`] tick counts, then the clock's rate.
pub const BYTES: usize = 8 * (2 * (1 + STAGES) + 1);

/// The totals of the passes run with one [`crate::qwen3::Work`]: row 0 for passes of one column, row 1 for
/// passes of several.
#[derive(Clone, Copy, Debug, Default)]
pub struct Prof {
    #[cfg(feature = "prof")]
    passes: [u64; 2],
    #[cfg(feature = "prof")]
    ticks: [[u64; STAGES]; 2],
}

impl Prof {
    /// `(passes, ticks per stage)` of a row; zeros without the feature.
    /// [`neuro_kernels::tick_hz`] ticks are one second.
    pub fn row(&self, several: bool) -> (u64, [u64; STAGES]) {
        #[cfg(feature = "prof")]
        {
            let r = usize::from(several);
            (self.passes.get(r).copied().unwrap_or(0), self.ticks.get(r).copied().unwrap_or([0; STAGES]))
        }
        #[cfg(not(feature = "prof"))]
        {
            let _ = several;
            (0, [0; STAGES])
        }
    }

    pub fn reset(&mut self) {
        *self = Self::default();
    }

    /// The table as little-endian `u64`s: for each row its pass count and its stages' ticks, then the
    /// clock's ticks per second. Returns false (writing nothing) if `out` is not [`BYTES`] long.
    pub fn write(&self, out: &mut [u8]) -> bool {
        if out.len() != BYTES {
            return false;
        }
        let mut words = [0u64; 2 * (1 + STAGES) + 1];
        let mut at = 0usize;
        let mut put = |v: u64| {
            if let Some(w) = words.get_mut(at) {
                *w = v;
            }
            at += 1;
        };
        for several in [false, true] {
            let (passes, ticks) = self.row(several);
            put(passes);
            for t in ticks {
                put(t);
            }
        }
        put(neuro_kernels::tick_hz());
        for (chunk, w) in out.chunks_exact_mut(8).zip(words) {
            chunk.copy_from_slice(&w.to_le_bytes());
        }
        true
    }
}

/// One forward pass being timed.
pub struct Lap {
    #[cfg(feature = "prof")]
    row: usize,
    #[cfg(feature = "prof")]
    at: u64,
}

impl Lap {
    /// `columns`: how many tokens the pass computes.
    #[inline(always)]
    pub fn start(prof: &mut Prof, columns: usize) -> Self {
        #[cfg(feature = "prof")]
        {
            let row = usize::from(columns > 1);
            if let Some(p) = prof.passes.get_mut(row) {
                *p += 1;
            }
            Self { row, at: neuro_kernels::ticks() }
        }
        #[cfg(not(feature = "prof"))]
        {
            let _ = (prof, columns);
            Self {}
        }
    }

    /// Everything since the last call (or the start) was `stage`.
    #[inline(always)]
    pub fn to(&mut self, prof: &mut Prof, stage: Stage) {
        #[cfg(feature = "prof")]
        {
            let now = neuro_kernels::ticks();
            if let Some(t) = prof.ticks.get_mut(self.row).and_then(|r| r.get_mut(stage as usize)) {
                *t += now.wrapping_sub(self.at);
            }
            self.at = now;
        }
        #[cfg(not(feature = "prof"))]
        {
            let _ = (prof, stage);
        }
    }
}
