// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! Where an event lies in the band table.
//!
//! The path passes frequencies on as numbers. [`place`] says which published band of
//! [`band_plan`] those numbers lie in, so that a person reading an event sees "alarms,
//! 869.25 to 869.3 MHz" beside 869 275 kHz.
//!
//! # What a place is, and is not
//!
//! - **A label, not evidence.** It is computed from the event's own frequency and from
//!   a table of documents. It raises no confidence, opens nothing, and no rule in this
//!   workspace reads it. Nothing here hands it back to the path: an event is the same
//!   whether or not its place was asked for.
//! - **A band's purpose is what the plan says the band is for, not what was heard.**
//!   Something in the alarms band is not thereby an alarm.
//! - **No band is not a finding.** The table has gaps, and a frequency it does not know
//!   is not thereby unusual.
//! - **A duty-cycle limit in the band found is the plan's figure for one device over an
//!   hour.** It is not set beside a window's share here; `slice-airtime` does that over
//!   the hour and says what it can and cannot tell.
//! - **Only as right as the frequency.** No frequency here has come from hardware.

use band_plan::{Band, Centre};

use crate::Event;

/// The stretch of spectrum an event states, the way `band-plan` takes it: the lower
/// edge is the centre less half the width, rounded down.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    pub centre_hz: u64,
    /// Zero is one frequency.
    pub width_hz: u64,
}

impl Extent {
    /// From a centre and a width in kilohertz, as the records state them.
    pub const fn of_khz(centre_khz: u32, width_khz: u32) -> Extent {
        Extent { centre_hz: centre_khz as u64 * 1_000, width_hz: width_khz as u64 * 1_000 }
    }

    /// From two edges. Edges the wrong way round are taken as the first one alone.
    pub const fn of_edges(low_hz: u64, high_hz: u64) -> Extent {
        let width_hz = high_hz.saturating_sub(low_hz);
        Extent { centre_hz: low_hz + width_hz / 2, width_hz }
    }

    /// Every band that holds the whole of it, the narrowest first.
    pub fn bands(&self) -> impl Iterator<Item = &'static Band> {
        band_plan::containing(self.centre_hz, self.width_hz)
    }

    /// Every band it meets, whole or in part, in the table's order.
    pub fn meets(&self) -> impl Iterator<Item = &'static Band> {
        band_plan::meeting(self.centre_hz, self.width_hz)
    }

    /// Every stated frequency it covers, lowest first.
    pub fn stated(&self) -> impl Iterator<Item = &'static Centre> {
        band_plan::covering(self.centre_hz, self.width_hz)
    }
}

/// The stretch of spectrum an event states. `None` for an event that states none: a
/// window's summary, dropped observations, and a rule firing whose record names no
/// band.
///
/// For a rule that fired on a group of bursts it is the band the record says the
/// emitter occupies, which for a hopping link is the whole plan it hops over. For a
/// broadcast it is the one frequency the unit received it on.
pub fn extent(event: &Event) -> Option<Extent> {
    Some(match event {
        Event::Detection(fired) => {
            let emitter = fired.detection.evidence.emitter?;
            Extent::of_edges(emitter.band_low_hz, emitter.band_high_hz)
        }
        Event::Broadcast(heard) => Extent::of_khz(heard.centre_khz, 0),
        Event::Band(band) => Extent::of_khz(band.centre_khz, band.width_khz),
        Event::Floor(floor) => Extent::of_khz(floor.centre_khz, floor.width_khz),
        Event::Span(on_air) => Extent { centre_hz: on_air.span.centre_hz, width_hz: on_air.span.width_hz as u64 },
        Event::Steady(stays) => Extent { centre_hz: stays.detection.found.centre_hz, width_hz: stays.detection.found.width_hz as u64 },
        Event::Periodic(keeps) => Extent { centre_hz: keeps.detection.found.centre_hz, width_hz: keeps.detection.found.width_hz as u64 },
        Event::Window(_) | Event::Dropped(_) => return None,
    })
}

/// Where a stretch of spectrum lies in the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    pub extent: Extent,
    /// The narrowest band that holds the whole of it. `None` when no band does: it
    /// lies in a gap of the table, or reaches over a band's edge.
    pub within: Option<&'static Band>,
    /// How many bands hold the whole of it, that one included.
    pub holding: u8,
    /// How many bands it meets, whole or in part. More than [`Place::holding`] when it
    /// reaches over an edge.
    pub meeting: u8,
    /// How many of the table's stated frequencies it covers.
    pub stated: u8,
}

impl Place {
    /// The place of a stretch of spectrum.
    pub fn of(extent: Extent) -> Place {
        let count = |n: usize| n.min(u8::MAX as usize) as u8;
        Place {
            extent,
            within: extent.bands().next(),
            holding: count(extent.bands().count()),
            meeting: count(extent.meets().count()),
            stated: count(extent.stated().count()),
        }
    }

    /// Whether it reaches over the edge of a band it meets.
    pub const fn over_an_edge(&self) -> bool {
        self.meeting > self.holding
    }
}

/// Where an event lies in the table. `None` for an event that states no frequency.
pub fn place(event: &Event) -> Option<Place> {
    extent(event).map(Place::of)
}

#[cfg(test)]
#[path = "place_tests.rs"]
mod tests;
