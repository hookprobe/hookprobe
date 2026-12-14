// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Repetition count test (NIST SP 800-90B §4.4.1) for a hardware noise source sampled as 32-bit words.
//!
//! Pure and host-tested. The cutoff is `1 + ceil(-log2(alpha) / H)`. With alpha = 2^-20 and H = 8 bits of
//! min-entropy assumed per 32-bit word (deliberately pessimistic for a conditioned FIFO), that gives `1 + ceil(20/8)` = 4.
//! Used by the clean-room rng200 leaf (`arch_aarch64::rng200`, bench `cleanroom-drivers`). `hboot/src/rng_clean.rs`
//! carries an identical copy, because HBoot does not link `hal`.

/// Identical consecutive samples that count as a failure.
pub const CUTOFF: u32 = 4;

/// One step: the run length after `word`, given the previous word and the run so far, or `None` once the run
/// reaches [`CUTOFF`]. The first sample after reset should pass `run = 0`.
pub fn step(prev: u32, run: u32, word: u32) -> Option<u32> {
    let run = if run > 0 && word == prev { run + 1 } else { 1 };
    if run >= CUTOFF {
        None
    } else {
        Some(run)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_sample_always_passes() {
        assert_eq!(step(0, 0, 0), Some(1));
        assert_eq!(step(5, 0, 5), Some(1));
    }

    #[test]
    fn latches_at_the_cutoff() {
        let mut run = step(9, 0, 7).unwrap();
        for _ in 2..CUTOFF {
            run = step(7, run, 7).unwrap();
        }
        assert_eq!(run, CUTOFF - 1);
        assert_eq!(step(7, run, 7), None);
    }

    #[test]
    fn a_change_resets_the_run() {
        let run = step(7, CUTOFF - 1, 8);
        assert_eq!(run, Some(1));
    }

    #[test]
    fn healthy_varying_words_never_trip() {
        let (mut prev, mut run) = (0u32, 0u32);
        let mut x = 0x9E37_79B9u32;
        for _ in 0..10_000 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            run = step(prev, run, x).expect("varying words must pass");
            prev = x;
        }
    }
}
