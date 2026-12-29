// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! # track-check
//!
//! Whether two position reports of one sender can both be true.
//!
//! Between two reports a vessel or an aircraft covers some distance in some time. This
//! crate gives a distance it covered **at least** and, from the longest the time between
//! them can have been, a speed it made **at least**. A speed no such sender makes is an
//! *implausible track*.
//!
//! That is all it says. The published work on such tracks does not let one infer
//! falsification from a jump: a receiver error, two transmitters configured with one
//! identity, a wrong position source on board and a mistaken pairing of reports all
//! produce one. The wording is fixed: "implausible track", never "spoofing".
//!
//! Every rounding goes toward the smaller distance, so that a track is never called
//! implausible by arithmetic alone:
//!
//! - the earth is taken as a sphere of radius 6300 km, about half a per cent under the
//!   smallest radius of curvature it has anywhere. The figure is chosen low by hand and is
//!   not a geodesy result;
//! - sines and cosines are replaced by sums that are never above them;
//! - the caller's allowance for each position's own error is taken off;
//! - height is left out: two places are at least as far apart as the ground between them.
//!
//! A place is in whatever unit its decoder carries, stated as units to the degree in the
//! type: `Place<600_000>` for ten-thousandths of a minute of arc, `Place<10_000_000>` for
//! degrees × 10⁷. Two places of different units do not meet.
//!
//! `no_std`, no heap, no floating point. [`verdict`] rules on one pair and keeps nothing.
//! [`several::Tracker`] pairs each sender's reports and counts how many senders had an
//! implausible step within a set time. Neither fires a rule.

pub mod several;

#[cfg(test)]
mod tests;

/// The radius used, metres. Low on purpose: see the top of this file.
pub const RADIUS_LOW_M: u64 = 6_300_000;

/// One in the fixed point used here: 30 fractional bits.
const ONE: i128 = 1 << 30;
/// π with 30 fractional bits, rounded down.
const PI_Q30: i128 = 3_373_259_426;

/// A reported place, `PER_DEGREE` units to the degree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place<const PER_DEGREE: i64> {
    /// North positive, at most 90° either way.
    pub lat: i32,
    /// East positive, at most 180° either way.
    pub lon: i32,
}

impl<const PER_DEGREE: i64> Place<PER_DEGREE> {
    /// A unit must be a positive number to the degree, and 180° must fit the field.
    /// Checked when a function below is built for a unit, not when it runs.
    const UNIT_IS_SOUND: () = assert!(PER_DEGREE > 0 && 180 * PER_DEGREE <= i32::MAX as i64);

    /// Whether it is on the globe.
    pub fn is_on_globe(&self) -> bool {
        let () = Self::UNIT_IS_SOUND;
        (self.lat as i64).abs() <= 90 * PER_DEGREE && (self.lon as i64).abs() <= 180 * PER_DEGREE
    }
}

/// An angle in units as radians with 30 fractional bits, rounded down.
fn radians(units: i64, per_degree: i64) -> i128 {
    units as i128 * PI_Q30 / (180 * per_degree as i128)
}

/// A value never above the sine, for an angle from 0 to π/2: x − x³/6.
fn sine_low(x: i128) -> i128 {
    let cube = x * x / ONE * x / ONE;
    (x - cube / 6 - 1).max(0)
}

/// A value never above the cosine, for an angle from 0 to π/2: 1 − x²/2 + x⁴/24 − x⁶/720.
fn cosine_low(x: i128) -> i128 {
    let x2 = x * x / ONE;
    let x4 = x2 * x2 / ONE;
    let x6 = x4 * x2 / ONE;
    // each term rounded the way that lowers the sum
    (ONE - (x2 + 1) / 2 - 1 + x4 / 24 - (x6 / 720 + 1)).max(0)
}

/// A distance, in metres, that two places on the globe are at least apart. `None` when
/// either is off the globe.
pub fn metres_at_least<const PER_DEGREE: i64>(a: Place<PER_DEGREE>, b: Place<PER_DEGREE>) -> Option<u64> {
    if !a.is_on_globe() || !b.is_on_globe() {
        return None;
    }
    let north = (a.lat as i64).abs_diff(b.lat as i64) as i64;
    let around = (a.lon as i64).abs_diff(b.lon as i64) as i64;
    // the short way round
    let east = around.min(360 * PER_DEGREE - around);
    let higher = (a.lat as i64).abs().max((b.lat as i64).abs());
    // the chord: sin²(σ/2) = sin²(Δφ/2) + cos φ₁ cos φ₂ sin²(Δλ/2), and both cosines are
    // at least the cosine of the latitude farther from the equator
    let up = sine_low(radians(north, PER_DEGREE) / 2);
    let along = cosine_low(radians(higher, PER_DEGREE)) * sine_low(radians(east, PER_DEGREE) / 2) / ONE;
    let half = ((up * up + along * along) as u128).isqrt() as i128;
    // the angle is at least twice the sine of its half
    Some((2 * half * RADIUS_LOW_M as i128 / ONE) as u64)
}

/// What two reports of one sender imply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Nothing says the two cannot both be true. `at_least_knots10` is the least speed
    /// that joins them, tenths of a knot.
    Possible { at_least_knots10: u32 },
    /// Joining them needs more than the limit: an implausible track.
    ImplausibleTrack { at_least_knots10: u32 },
    /// No verdict: a place is off the globe, or no time is known to have passed.
    Unknown,
}

/// The limits a pair of reports is held to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// A speed above this, tenths of a knot, is one no sender of interest makes. The
    /// caller's choice; nothing here knows what kind of sender it is.
    pub max_knots10: u32,
    /// How far each reported place may be from the true one, metres. Taken off the
    /// distance twice, once for each report.
    pub place_error_m: u32,
}

/// The verdict on two reports of one sender, `at_most_ms` being the longest the time
/// between them can have been by the receiver's own clock with its bound added.
pub fn verdict<const PER_DEGREE: i64>(a: Place<PER_DEGREE>, b: Place<PER_DEGREE>, at_most_ms: u64, limits: &Limits) -> Verdict {
    let Some(apart) = metres_at_least(a, b) else {
        return Verdict::Unknown;
    };
    if at_most_ms == 0 {
        return Verdict::Unknown;
    }
    let moved_m = apart.saturating_sub(2 * limits.place_error_m as u64);
    // a knot is 1852 m an hour: tenths of a knot = m × 3 600 000 × 10 / (ms × 1852), rounded down
    let knots10 = (moved_m as u128 * 36_000_000 / (at_most_ms as u128 * 1_852)).min(u32::MAX as u128) as u32;
    if knots10 > limits.max_knots10 {
        Verdict::ImplausibleTrack { at_least_knots10: knots10 }
    } else {
        Verdict::Possible { at_least_knots10: knots10 }
    }
}
