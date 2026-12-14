// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! M2.4 (ADR 0067 X5): SoC temperature and the worker-core budget.
//!
//! The BCM2712 has one on-die temperature sensor in its AVS monitor block (device tree
//! `avs-monitor@7d542000`, child `thermal`). The status word carries a 10-bit code and two valid flags. The
//! device tree's `cpu-thermal` zone gives the conversion: `coefficients = <-550 450000>`, that is
//! millidegrees C = 450000 - 550 * code.
//!
//! [`Budget`] turns readings into the number of worker cores that may run flat out. It steps down one core per
//! reading at or above the high mark and back up one per reading at or below the low mark, so a hot enclosure
//! sheds load before the SoC's own throttle (85 C) takes clock from every core, core 0 included. A missing or
//! invalid reading changes nothing: the budget holds, and the count of bad readings is reported.
//!
//! Pure and host-tested. The register read is `arch_aarch64::soctemp` (CM5 only).

/// Code field of the status word.
pub const AVS_CODE_MASK: u32 = 0x3ff;
/// Both flags must be set for the code to be a measurement.
pub const AVS_VALID: u32 = (1 << 16) | (1 << 10);
/// Device tree `cpu-thermal` coefficients (slope per code, offset), millidegrees C.
pub const AVS_SLOPE: i32 = -550;
pub const AVS_OFFSET: i32 = 450_000;

/// Shed one worker core per reading at or above this (millidegrees C). Under the SoC's 85 C soft limit.
pub const HIGH_MC: i32 = 80_000;
/// Give one worker core back per reading at or below this.
pub const LOW_MC: i32 = 72_000;

/// Millidegrees C from the AVS status word; `None` when the flags say the code is not a measurement or the result
/// is outside what silicon can report (-40..=150 C).
pub fn avs_millic(status: u32) -> Option<i32> {
    if status & AVS_VALID != AVS_VALID {
        return None;
    }
    let t = AVS_OFFSET + AVS_SLOPE * (status & AVS_CODE_MASK) as i32;
    (-40_000..=150_000).contains(&t).then_some(t)
}

/// How many worker cores may run flat out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    max: u8,
    allowed: u8,
    /// Readings that were missing or invalid.
    pub bad: u32,
    /// Times a core was shed.
    pub sheds: u32,
    /// Highest valid reading seen (millidegrees C); `i32::MIN` before the first.
    pub peak: i32,
}

impl Budget {
    pub const fn new(max_workers: u8) -> Self {
        Budget { max: max_workers, allowed: max_workers, bad: 0, sheds: 0, peak: i32::MIN }
    }

    pub fn allowed(&self) -> u8 {
        self.allowed
    }

    /// Take one reading; returns the budget after it.
    pub fn step(&mut self, reading: Option<i32>) -> u8 {
        let Some(t) = reading else {
            self.bad = self.bad.saturating_add(1);
            return self.allowed;
        };
        self.peak = self.peak.max(t);
        if t >= HIGH_MC && self.allowed > 0 {
            self.allowed -= 1;
            self.sheds = self.sheds.saturating_add(1);
        } else if t <= LOW_MC && self.allowed < self.max {
            self.allowed += 1;
        }
        self.allowed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn word(code: u32) -> u32 {
        AVS_VALID | code
    }

    #[test]
    fn the_code_converts_with_the_device_tree_coefficients() {
        assert_eq!(avs_millic(word(700)), Some(65_000));
        assert_eq!(avs_millic(word(0x2c8)), Some(450_000 - 550 * 0x2c8));
        // other bits of the word do not disturb the code
        assert_eq!(avs_millic(word(700) | 0xfff0_0000), Some(65_000));
    }

    #[test]
    fn a_word_without_both_flags_or_out_of_range_is_no_reading() {
        assert_eq!(avs_millic(700), None);
        assert_eq!(avs_millic(1 << 16 | 700), None);
        assert_eq!(avs_millic(1 << 10 | 700), None);
        assert_eq!(avs_millic(0), None);
        assert_eq!(avs_millic(word(0)), None); // 450 C
        assert_eq!(avs_millic(word(0x3ff)), None); // -112 C
    }

    #[test]
    fn the_budget_sheds_when_hot_returns_when_cool_and_holds_between() {
        let mut b = Budget::new(3);
        assert_eq!(b.step(Some(60_000)), 3);
        assert_eq!(b.step(Some(HIGH_MC)), 2);
        assert_eq!(b.step(Some(76_000)), 2); // between the marks: hold
        assert_eq!(b.step(Some(84_000)), 1);
        assert_eq!(b.step(Some(84_000)), 0);
        assert_eq!(b.step(Some(90_000)), 0); // never below zero
        assert_eq!(b.sheds, 3);
        assert_eq!(b.step(Some(LOW_MC)), 1);
        assert_eq!(b.step(Some(50_000)), 2);
        assert_eq!(b.step(Some(50_000)), 3);
        assert_eq!(b.step(Some(50_000)), 3); // never above the cores there are
        assert_eq!(b.peak, 90_000);
    }

    #[test]
    fn a_missing_reading_holds_the_budget_and_is_counted() {
        let mut b = Budget::new(3);
        b.step(Some(85_000));
        assert_eq!(b.step(None), 2);
        assert_eq!(b.step(None), 2);
        assert_eq!(b.bad, 2);
        assert_eq!(b.peak, 85_000);
    }
}
