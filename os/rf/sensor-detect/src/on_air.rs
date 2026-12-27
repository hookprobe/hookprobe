// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! A span that stays on air, between the detector's figures and the record's.
//!
//! A unit that has spectra runs a [`steady_detector::Detector`] and sends each
//! [`Span`] it reports as an observation of kind 6. The node reads the span back and
//! follows it ([`steady_detector::Follower`]): the unit measures, the node rules. Both
//! directions are here so that they cannot come to differ; [`observation_of`] uses
//! nothing else of this crate and is what a unit's firmware calls.
//!
//! What the record cannot hold is rounded, and always the same way:
//!
//! - Centre and width are in kilohertz. The node sees them cut to a whole kilohertz, so
//!   a span sits up to 1 kHz lower and is up to 1 kHz narrower than the unit measured.
//! - The share of the window on air is in per mille; the detector's whole percent goes
//!   through unchanged.
//! - The level over the floor is in hundredths of a decibel; the detector's tenths go
//!   through unchanged. A span below the floor (the detector reports none) reads as 0.
//! - The unit's own count of windows is not sent. The node counts the windows it was
//!   handed, so a record that never came is a window nothing is known of.

use sensor_ingest::{Detail, Observation, Unit};
use steady_detector::Span;

/// The observation a unit sends for `span`, measured over a window of `window_us` that
/// began at `span.window_start_us` on the unit's monotonic clock (the record's time).
///
/// `level_cdb` is the span's mean level in the unit's calibrated scale; the detector
/// knows it only against the floor. `None` if the layout cannot state the span: a centre
/// or a width under 1 kHz, or a centre past what 32 bits of kilohertz hold.
pub fn observation_of(span: &Span, window_us: u32, level_cdb: i16, unit: Unit, gain: u8, uncertainty_cdb: u16) -> Option<Observation<'static>> {
    let centre_khz = u32::try_from(span.centre_hz / 1_000).ok().filter(|khz| *khz != 0)?;
    let width_khz = Some(span.width_hz / 1_000).filter(|khz| *khz != 0)?;
    let on_air_pm = span.duty_pct.map(|pct| pct.min(100) as u16 * 10);
    Some(Observation {
        gain,
        uncertainty_cdb,
        centre_khz,
        width_khz,
        window_us,
        value_cdb: level_cdb,
        unit,
        detail: Detail::Span {
            above_floor_cdb: (span.level_db10.max(0) as u16).saturating_mul(10),
            on_air_pm,
            clipped: span.clipped,
            // the layout holds starts and a period only beside a measured time on air
            starts: if on_air_pm.is_some() { span.starts } else { 0 },
            period_us: span.period_us.filter(|_| on_air_pm.is_some()),
        },
    })
}

/// The span an observation of kind 6 states, for a record whose time is `mono_us`.
/// `None` for any other kind. Its count of windows is 0: that is the follower's to give.
pub fn span_of(mono_us: u64, o: &Observation<'_>) -> Option<Span> {
    let Detail::Span { above_floor_cdb, on_air_pm, clipped, starts, period_us } = o.detail else { return None };
    Some(Span {
        window_start_us: mono_us,
        centre_hz: o.centre_khz as u64 * 1_000,
        width_hz: o.width_khz.saturating_mul(1_000),
        level_db10: (above_floor_cdb / 10) as i16,
        duty_pct: on_air_pm.map(|pm| (pm / 10) as u8),
        clipped,
        windows: 0,
        starts,
        period_us,
    })
}
