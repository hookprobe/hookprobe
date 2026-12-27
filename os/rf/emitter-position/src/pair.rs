// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! Which arrivals at several receivers can be one burst.
//!
//! [`locate`](crate::locate) takes the times at which several receivers heard *one*
//! burst. Each receiver hears many, and something has to say which belong together.
//! This module says it from the one thing that holds wherever the emitter is: a burst
//! cannot reach two antennas at times further apart than the signal needs to get from
//! one antenna to the other. No searched area is needed for that, and no emitter.
//!
//! Two arrivals at two different receivers **can be one burst** when their time
//! intervals allow a difference no larger than that, and their centre frequencies are
//! no further apart than the caller allows. Arrivals joined by "can be one burst", in
//! one step or through others, are a knot. A knot is given as a [`Group`] only when it
//! leaves no choice: at most one arrival at each receiver, and every two of them can be
//! one burst. Any other knot is counted as unclear and not given, and nothing is guessed.
//!
//! # What is promised, and what is not
//!
//! **If** every arrival's time lies in its interval, every antenna is within its bound
//! of its stated place, every receiver timed the direct path, the signal is no slower
//! than [`Rule::slower_ppm`] allows, and one burst's centres as the receivers state
//! them differ by no more than [`Rule::max_offset_hz`], **then** the arrivals of one
//! burst are never split: a group that holds one of them holds all that were handed in.
//!
//! It is **not** promised that a group is one burst. Two emitters on one channel, each
//! heard by a different receiver at times that fit, make a group like any other, and
//! `locate` then answers "inconsistent" or with a wrong area: it cannot tell either. A
//! reflection that arrives later than the direct path could have breaks the condition,
//! and its arrival may be left alone or tied to the wrong burst.
//!
//! Whole numbers only; no heap. The work grows with the square of the arrivals handed
//! in, so a caller hands in a short stretch of time, not a day.

use crate::{sqrt_ceil, Receiver, LIGHT_M_PER_S, MAX_COORD_MM, MAX_RECEIVERS, MAX_SLOWER_PPM};

/// A receiver's antenna.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Station {
    /// Where it is, millimetres in a flat local frame.
    pub x_mm: i64,
    pub y_mm: i64,
    pub z_mm: i64,
    /// How far it may be from that place, millimetres.
    pub position_bound_mm: u32,
}

/// One burst as one receiver heard it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Arrival {
    /// Which of the stations handed in heard it.
    pub station: u8,
    /// It arrived no earlier than this, nanoseconds of common time.
    pub earliest_ns: u64,
    /// And no later than this.
    pub latest_ns: u64,
    /// Its centre frequency as this receiver states it, Hz.
    pub centre_hz: u64,
}

/// The two allowances of the rule. Both are the caller's; neither is measured here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rule {
    /// How much slower than light the signal may travel, parts per million.
    pub slower_ppm: u32,
    /// How far apart two receivers may state the centre of one burst, Hz: their own
    /// frequency errors and the emitter's motion.
    pub max_offset_hz: u64,
}

/// Arrivals that can be one burst, with no other choice among those handed in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Group {
    /// For each station, the place of its arrival in the list handed in.
    pub members: [Option<u16>; MAX_RECEIVERS],
}

impl Group {
    /// How many stations heard it.
    pub fn stations(&self) -> usize {
        self.members.iter().flatten().count()
    }

    /// The group as [`locate`](crate::locate) takes it, in the order of the stations,
    /// and how many of the entries are filled. The lists must be the ones the group was
    /// made from.
    pub fn receivers(&self, stations: &[Station], arrivals: &[Arrival]) -> ([Receiver; MAX_RECEIVERS], usize) {
        let mut out = [Receiver { x_mm: 0, y_mm: 0, z_mm: 0, position_bound_mm: 0, earliest_ns: 0, latest_ns: 0 }; MAX_RECEIVERS];
        let mut count = 0;
        for (station, member) in stations.iter().zip(&self.members) {
            let Some(arrival) = member.and_then(|at| arrivals.get(at as usize)) else { continue };
            out[count] = Receiver {
                x_mm: station.x_mm,
                y_mm: station.y_mm,
                z_mm: station.z_mm,
                position_bound_mm: station.position_bound_mm,
                earliest_ns: arrival.earliest_ns,
                latest_ns: arrival.latest_ns,
            };
            count += 1;
        }
        (out, count)
    }
}

/// What became of the arrivals handed in. The last three add up to their number.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    pub groups: u32,
    /// Arrivals in the groups given.
    pub grouped: u32,
    /// Arrivals in knots that left a choice, and so were not given.
    pub unclear: u32,
    /// Arrivals that can be one burst with no other.
    pub alone: u32,
}

/// Why the input was refused before any arithmetic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairError {
    /// More than [`MAX_RECEIVERS`] stations.
    TooManyStations,
    /// More arrivals than there is room for, or than 16 bits count.
    TooManyArrivals,
    /// An arrival names a station that was not handed in.
    NoSuchStation,
    /// An arrival's earliest time is after its latest.
    TimesOutOfOrder,
    /// A coordinate is beyond [`MAX_COORD_MM`].
    CoordinateOutOfRange,
    /// `slower_ppm` is beyond [`MAX_SLOWER_PPM`].
    SlowerOutOfRange,
}

/// The longest a signal can take from one antenna to the other, nanoseconds, rounded
/// up: the stated distance and both position bounds, at the slowest speed allowed. An
/// allowance beyond [`MAX_SLOWER_PPM`] is taken as that.
pub fn travel_at_most_ns(a: &Station, b: &Station, slower_ppm: u32) -> u64 {
    let square = |p: i64, q: i64| (p.abs_diff(q) as u128).pow(2);
    let apart_mm = sqrt_ceil(square(a.x_mm, b.x_mm) + square(a.y_mm, b.y_mm) + square(a.z_mm, b.z_mm));
    let at_most_mm = apart_mm + a.position_bound_mm as u128 + b.position_bound_mm as u128;
    // mm over (m/s × (1 − ppm)) in ns: mm × 1e6 × 1e6 / (c × (1e6 − ppm))
    let per = LIGHT_M_PER_S as u128 * (1_000_000 - slower_ppm.min(MAX_SLOWER_PPM) as u128);
    (at_most_mm * 1_000_000_000_000).div_ceil(per) as u64
}

/// Whether two arrivals can be one burst, when a signal takes at most `travel_ns`
/// between their stations.
fn can_be_one(a: &Arrival, b: &Arrival, travel_ns: u64, max_offset_hz: u64) -> bool {
    a.station != b.station
        && a.earliest_ns <= b.latest_ns.saturating_add(travel_ns)
        && b.earliest_ns <= a.latest_ns.saturating_add(travel_ns)
        && a.centre_hz.abs_diff(b.centre_hz) <= max_offset_hz
}

/// The first arrival of the knot `at` is in.
fn first_of(knot: &mut [u16], mut at: usize) -> usize {
    while knot[at] as usize != at {
        // every step points at an earlier arrival, so this ends
        knot[at] = knot[knot[at] as usize];
        at = knot[at] as usize;
    }
    at
}

/// Sort `arrivals` into groups. `sink` is called once for each group, in the order of
/// each group's first arrival; `N` is the room for arrivals.
pub fn pair<const N: usize>(stations: &[Station], arrivals: &[Arrival], rule: &Rule, mut sink: impl FnMut(Group)) -> Result<Summary, PairError> {
    if stations.len() > MAX_RECEIVERS {
        return Err(PairError::TooManyStations);
    }
    if arrivals.len() > N || arrivals.len() > u16::MAX as usize {
        return Err(PairError::TooManyArrivals);
    }
    if rule.slower_ppm > MAX_SLOWER_PPM {
        return Err(PairError::SlowerOutOfRange);
    }
    let in_range = |v: i64| (-MAX_COORD_MM..=MAX_COORD_MM).contains(&v);
    if !stations.iter().all(|s| in_range(s.x_mm) && in_range(s.y_mm) && in_range(s.z_mm)) {
        return Err(PairError::CoordinateOutOfRange);
    }
    if arrivals.iter().any(|a| a.station as usize >= stations.len()) {
        return Err(PairError::NoSuchStation);
    }
    if arrivals.iter().any(|a| a.earliest_ns > a.latest_ns) {
        return Err(PairError::TimesOutOfOrder);
    }

    let mut travel = [[0u64; MAX_RECEIVERS]; MAX_RECEIVERS];
    for (i, a) in stations.iter().enumerate() {
        for (j, b) in stations.iter().enumerate() {
            travel[i][j] = travel_at_most_ns(a, b, rule.slower_ppm);
        }
    }
    let fits = |a: &Arrival, b: &Arrival| can_be_one(a, b, travel[a.station as usize][b.station as usize], rule.max_offset_hz);

    // tie every two arrivals that can be one burst; a knot is named by its first arrival
    let mut knot = [0u16; N];
    for (at, k) in knot.iter_mut().enumerate().take(arrivals.len()) {
        *k = at as u16;
    }
    for i in 0..arrivals.len() {
        for j in i + 1..arrivals.len() {
            if fits(&arrivals[i], &arrivals[j]) {
                let (a, b) = (first_of(&mut knot, i), first_of(&mut knot, j));
                knot[a.max(b)] = a.min(b) as u16;
            }
        }
    }
    for at in 0..arrivals.len() {
        knot[at] = first_of(&mut knot, at) as u16;
    }

    let mut summary = Summary::default();
    for first in 0..arrivals.len() {
        if knot[first] as usize != first {
            continue;
        }
        let mut members = [None; MAX_RECEIVERS];
        let (mut count, mut one_each) = (0u32, true);
        for at in first..arrivals.len() {
            if knot[at] as usize == first {
                count += 1;
                let slot = &mut members[arrivals[at].station as usize];
                one_each &= slot.is_none();
                *slot = Some(at as u16);
            }
        }
        if count == 1 {
            summary.alone += 1;
            continue;
        }
        let every_two_fit = || {
            let held = members.iter().flatten().map(|at| &arrivals[*at as usize]);
            held.clone().all(|a| held.clone().all(|b| a.station == b.station || fits(a, b)))
        };
        if one_each && every_two_fit() {
            summary.groups += 1;
            summary.grouped += count;
            sink(Group { members });
        } else {
            summary.unclear += count;
        }
    }
    Ok(summary)
}

#[cfg(test)]
#[path = "pair_tests.rs"]
mod tests;
