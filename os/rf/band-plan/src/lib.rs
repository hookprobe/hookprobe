// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! The bands of the use-case matrix, as data.
//!
//! [`BANDS`] holds each band of
//! `docs/roadmap/PERIMETER_USE_CASE_MATRIX.md` section 4 with its edges, what it is for,
//! and where the figure was read. [`CENTRES`] holds the services that are one stated
//! frequency. [`containing`] and [`covering`] answer the one question the chain has: this
//! span, or this floor, lies where?
//!
//! A label says where a frequency lies in a published plan. It says nothing about what
//! was transmitting there or why, raises no confidence, and is never a reason for an
//! alert. Bands are shared: a span in an alarm slice is a span in an alarm slice, not an
//! alarm, and not an attack on one.
//!
//! Only figures read at a source are here. A band whose edges were not read is left out
//! and named in the README, so the table has gaps and says so.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

/// What a band is set aside for in the plan it was read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    /// Short-range devices of no stated kind: remote keys, sensors, doorbells, meters.
    ShortRange,
    /// Alarm systems only.
    Alarm,
    /// Social alarms only: a person calling for help.
    SocialAlarm,
    /// Wideband data: wireless networks, and what shares their band.
    WidebandData,
    /// Cordless telephones.
    CordlessTelephone,
    /// Messages between vehicles and the roadside.
    VehicleMessages,
    /// The network-to-handset direction of a mobile network, or both directions where
    /// the band is used in time division (the name says which).
    Cellular,
    /// A distress beacon's uplink.
    DistressBeacon,
    /// Radar.
    Radar,
    /// Light aircraft and gliders reporting their own position.
    LightAircraft,
}

/// Where a figure was read. [`Source::citation`] names the document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// CEPT ERC Recommendation 70-03, Annex 1 (non-specific short-range devices).
    Erc7003Annex1,
    /// The same, Annex 3 (wideband data transmission).
    Erc7003Annex3,
    /// The same, Annex 5 (transport and traffic telematics).
    Erc7003Annex5,
    /// The same, Annex 7 (alarms).
    Erc7003Annex7,
    /// EU Decisions 2022/179 and 2021/1067, read at a third-party mirror, with no
    /// second source.
    EuDecisionsMirror,
    /// ETSI EN 300 175-2, section 4.1.
    EtsiEn3001752,
    /// 3GPP TS 38.104, Table 5.2-1.
    Ts38104,
    /// United States 47 CFR part 80, standing in for the ITU and IMO texts.
    Cfr47Part80,
    /// United States 14 CFR 91.225.
    Cfr14Part91,
    /// ESA Navipedia signal plans, standing in for the interface documents.
    Navipedia,
    /// The makers' and the agency's published answers on the low-power position
    /// broadcasts of light aircraft.
    LightAircraftFaqs,
    /// LoRa Alliance RP002-1.0.3, section 2.4.2.
    LoraRp002,
    /// Commission Implementing Decision (EU) 2020/1426, Article 3, read in the
    /// Publications Office copy of the Official Journal text.
    EuDecision20201426,
    /// United States 47 CFR 15.247.
    Cfr47Part15,
}

impl Source {
    /// The document, as the use-case matrix names it.
    pub const fn citation(self) -> &'static str {
        match self {
            Source::Erc7003Annex1 => "CEPT ERC Recommendation 70-03, Annex 1",
            Source::Erc7003Annex3 => "CEPT ERC Recommendation 70-03, Annex 3",
            Source::Erc7003Annex5 => "CEPT ERC Recommendation 70-03, Annex 5",
            Source::Erc7003Annex7 => "CEPT ERC Recommendation 70-03, Annex 7",
            Source::EuDecisionsMirror => "EU Decisions 2022/179 and 2021/1067 (read at a mirror; no second source)",
            Source::EtsiEn3001752 => "ETSI EN 300 175-2, section 4.1",
            Source::Ts38104 => "3GPP TS 38.104, Table 5.2-1",
            Source::Cfr47Part80 => "47 CFR part 80 (United States; the ITU and IMO texts were not opened)",
            Source::Cfr14Part91 => "14 CFR 91.225 (United States)",
            Source::Navipedia => "ESA Navipedia signal plans (the interface documents were not opened)",
            Source::LightAircraftFaqs => "FLARM frequently asked questions; EASA frequently asked question 141893",
            Source::LoraRp002 => "LoRa Alliance RP002-1.0.3, section 2.4.2",
            Source::EuDecision20201426 => "Commission Implementing Decision (EU) 2020/1426, Article 3",
            Source::Cfr47Part15 => "47 CFR 15.247 (United States)",
        }
    }
}

/// One band of the plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Band {
    /// The lower edge, Hz.
    pub low_hz: u64,
    /// The upper edge, Hz.
    pub high_hz: u64,
    /// 1 for what the matrix needs first, 2 for what waits.
    pub tier: u8,
    pub service: Service,
    /// What the band is for, for a person to read beside its edges. It never names a
    /// product.
    pub name: &'static str,
    /// The most one transmitter may be on air there, per mille, where the source states
    /// a duty-cycle limit that holds whatever the power. It is the plan's figure for one
    /// device over the period the plan measures it by, which is far longer than a
    /// window: a span above it in one window has broken nothing by that alone.
    pub duty_limit_pm: Option<u16>,
    pub source: Source,
}

impl Band {
    /// The band's width, Hz.
    pub const fn width_hz(&self) -> u64 {
        self.high_hz - self.low_hz
    }
}

const fn band(low_khz: u64, high_khz: u64, tier: u8, service: Service, name: &'static str, duty_limit_pm: Option<u16>, source: Source) -> Band {
    Band { low_hz: low_khz * 1_000, high_hz: high_khz * 1_000, tier, service, name, duty_limit_pm, source }
}

use Service::*;
use Source::*;

/// Every band, in order of its lower edge and, where two begin together, the wider first.
pub const BANDS: &[Band] = &[
    band(406_000, 406_100, 2, DistressBeacon, "distress beacons", None, Cfr47Part80),
    band(433_050, 434_790, 1, ShortRange, "short-range devices", None, Erc7003Annex1),
    band(758_000, 803_000, 2, Cellular, "mobile downlink, band 28", None, Ts38104),
    band(791_000, 821_000, 2, Cellular, "mobile downlink, band 20", None, Ts38104),
    band(863_000, 870_000, 1, ShortRange, "short-range devices", None, Erc7003Annex1),
    band(863_000, 865_000, 1, ShortRange, "short-range devices", None, Erc7003Annex1),
    band(865_000, 868_000, 1, ShortRange, "short-range devices", None, Erc7003Annex1),
    band(868_000, 868_600, 1, ShortRange, "short-range devices", None, Erc7003Annex1),
    band(868_200, 868_400, 1, LightAircraft, "light-aircraft position broadcasts", None, LightAircraftFaqs),
    band(868_600, 868_700, 1, Alarm, "alarms", Some(10), Erc7003Annex7),
    band(868_700, 869_200, 1, ShortRange, "short-range devices", None, Erc7003Annex1),
    band(869_200, 869_250, 1, SocialAlarm, "social alarms", Some(1), Erc7003Annex7),
    band(869_250, 869_300, 1, Alarm, "alarms", Some(1), Erc7003Annex7),
    band(869_300, 869_400, 1, Alarm, "alarms", Some(10), Erc7003Annex7),
    band(869_400, 869_650, 1, ShortRange, "short-range devices", None, Erc7003Annex1),
    band(869_650, 869_700, 1, Alarm, "alarms", Some(100), Erc7003Annex7),
    band(869_700, 870_000, 1, ShortRange, "short-range devices", None, Erc7003Annex1),
    band(902_000, 928_000, 2, ShortRange, "short-range devices (United States)", None, Cfr47Part15),
    band(925_000, 960_000, 2, Cellular, "mobile downlink, band 8", None, Ts38104),
    band(1_432_000, 1_517_000, 2, Cellular, "mobile downlink only, band 75", None, Ts38104),
    band(1_805_000, 1_880_000, 2, Cellular, "mobile downlink, band 3", None, Ts38104),
    band(1_880_000, 1_900_000, 2, CordlessTelephone, "cordless telephones", None, EtsiEn3001752),
    band(2_110_000, 2_170_000, 2, Cellular, "mobile downlink, band 1", None, Ts38104),
    band(2_400_000, 2_483_500, 1, WidebandData, "wideband data", None, Erc7003Annex3),
    band(2_570_000, 2_620_000, 2, Cellular, "mobile both directions (time division), band 38", None, Ts38104),
    band(2_620_000, 2_690_000, 2, Cellular, "mobile downlink, band 7", None, Ts38104),
    band(2_900_000, 3_100_000, 2, Radar, "marine radar", None, Cfr47Part80),
    band(3_300_000, 3_800_000, 2, Cellular, "mobile both directions (time division), band 78", None, Ts38104),
    band(5_150_000, 5_350_000, 2, WidebandData, "wideband data", None, EuDecisionsMirror),
    band(5_470_000, 5_725_000, 2, WidebandData, "wideband data", None, EuDecisionsMirror),
    band(5_725_000, 5_875_000, 1, ShortRange, "short-range devices", None, Erc7003Annex1),
    band(5_855_000, 5_875_000, 2, VehicleMessages, "vehicle messages, non-safety", None, Erc7003Annex5),
    band(5_875_000, 5_935_000, 2, VehicleMessages, "vehicle messages, safety", None, EuDecision20201426),
    band(5_945_000, 6_425_000, 2, WidebandData, "wideband data", None, EuDecisionsMirror),
    band(9_300_000, 9_500_000, 2, Radar, "marine radar", None, Cfr47Part80),
];

/// What a stated frequency is used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// Satellite navigation.
    Navigation,
    /// Ships reporting their own position.
    ShipPosition,
    /// Calling and distress between ship stations.
    ShipCalling,
    /// Aircraft reporting their own position.
    AircraftPosition,
    /// A distress beacon's homing signal, and the aeronautical emergency frequency.
    Emergency,
    /// A default channel of a long-range sub-GHz network.
    LongRangeNetwork,
}

/// A service that is one stated frequency. No width is given: none was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Centre {
    pub hz: u64,
    pub tier: u8,
    pub purpose: Purpose,
    pub name: &'static str,
    pub source: Source,
}

const fn centre(hz: u64, tier: u8, purpose: Purpose, name: &'static str, source: Source) -> Centre {
    Centre { hz, tier, purpose, name, source }
}

/// Every stated frequency, lowest first.
pub const CENTRES: &[Centre] = &[
    centre(121_500_000, 2, Purpose::Emergency, "emergency and beacon homing", Cfr47Part80),
    centre(156_525_000, 2, Purpose::ShipCalling, "ship calling and distress, channel 70", Cfr47Part80),
    centre(161_975_000, 1, Purpose::ShipPosition, "ship position broadcasts, channel 1", Cfr47Part80),
    centre(162_025_000, 1, Purpose::ShipPosition, "ship position broadcasts, channel 2", Cfr47Part80),
    centre(868_100_000, 2, Purpose::LongRangeNetwork, "long-range network default channel", LoraRp002),
    centre(868_300_000, 2, Purpose::LongRangeNetwork, "long-range network default channel", LoraRp002),
    centre(868_500_000, 2, Purpose::LongRangeNetwork, "long-range network default channel", LoraRp002),
    centre(978_000_000, 2, Purpose::AircraftPosition, "aircraft position broadcasts (United States)", Cfr14Part91),
    centre(1_090_000_000, 1, Purpose::AircraftPosition, "aircraft position broadcasts", Cfr14Part91),
    centre(1_176_450_000, 2, Purpose::Navigation, "satellite navigation", Navipedia),
    centre(1_207_140_000, 2, Purpose::Navigation, "satellite navigation", Navipedia),
    centre(1_227_600_000, 2, Purpose::Navigation, "satellite navigation", Navipedia),
    centre(1_561_098_000, 2, Purpose::Navigation, "satellite navigation", Navipedia),
    centre(1_575_420_000, 1, Purpose::Navigation, "satellite navigation", Navipedia),
];

/// A frequency in hertz, printed in megahertz with as many decimals as it needs and no
/// more: 868.6, 1575.42, 2483.5, 5725.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mhz(pub u64);

impl core::fmt::Display for Mhz {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let (whole, mut part) = (self.0 / 1_000_000, self.0 % 1_000_000);
        write!(f, "{whole}")?;
        if part == 0 {
            return Ok(());
        }
        let mut digits = 6;
        while part.is_multiple_of(10) {
            part /= 10;
            digits -= 1;
        }
        write!(f, ".{part:0digits$}")
    }
}

/// A band as one row of the reference page's table: edges, what it is for, tier, the plan's
/// duty-cycle limit where it states one, and the source.
impl core::fmt::Display for Band {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "| {} to {} MHz | {} | {} | ", Mhz(self.low_hz), Mhz(self.high_hz), self.name, self.tier)?;
        match self.duty_limit_pm {
            // per mille as a percentage: 1 is 0.1 %, 10 is 1 %
            Some(pm) if pm % 10 == 0 => write!(f, "{} %", pm / 10)?,
            Some(pm) => write!(f, "{}.{} %", pm / 10, pm % 10)?,
            None => write!(f, "—")?,
        }
        write!(f, " | {} |", self.source.citation())
    }
}

/// A stated frequency as one row of the reference page's table.
impl core::fmt::Display for Centre {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "| {} MHz | {} | {} | {} |", Mhz(self.hz), self.name, self.tier, self.source.citation())
    }
}

/// The edges of a span stated by its centre and width: the lower, and the upper.
/// A width of zero is one frequency. The upper edge is taken from the centre and not from
/// the lower one: a span whose lower edge would lie below zero is cut there, and reaches
/// no higher for that.
const fn edges(centre_hz: u64, width_hz: u64) -> (u64, u64) {
    (centre_hz.saturating_sub(width_hz / 2), centre_hz.saturating_add(width_hz.div_ceil(2)))
}

/// Every band that holds the whole span, the narrowest first.
///
/// A span that reaches over a band's edge is not in that band. A span in no band gives
/// nothing: the table has gaps, and a frequency it does not know is not thereby
/// unusual.
pub fn containing(centre_hz: u64, width_hz: u64) -> impl Iterator<Item = &'static Band> {
    containing_in(BANDS, centre_hz, width_hz)
}

/// [`containing`], over a table handed in.
fn containing_in(table: &'static [Band], centre_hz: u64, width_hz: u64) -> Containing {
    let (low, high) = edges(centre_hz, width_hz);
    Containing { table, low, high, narrower_than: None, left: table.len() }
}

struct Containing {
    table: &'static [Band],
    low: u64,
    high: u64,
    /// The band given last: (width, place in the table). The next is the narrowest of
    /// those after it in the order (width, place).
    narrower_than: Option<(u64, usize)>,
    /// Bands it may still give. It starts at the table's length and only falls, so the
    /// search ends after that many answers whatever the order above comes to.
    left: usize,
}

impl Iterator for Containing {
    type Item = &'static Band;

    fn next(&mut self) -> Option<&'static Band> {
        self.left = self.left.checked_sub(1)?;
        let mut best: Option<(u64, usize)> = None;
        for (at, b) in self.table.iter().enumerate() {
            if b.low_hz > self.low || self.high > b.high_hz {
                continue;
            }
            let key = (b.width_hz(), at);
            let after_last = match self.narrower_than {
                None => true,
                Some(last) => key.0 > last.0 || (key.0 == last.0 && key.1 > last.1),
            };
            let before_best = match best {
                None => true,
                Some(found) => key.0 < found.0 || (key.0 == found.0 && key.1 < found.1),
            };
            if after_last && before_best {
                best = Some(key);
            }
        }
        self.narrower_than = best.or(self.narrower_than);
        best.map(|(_, at)| &self.table[at])
    }
}

/// Every band the span meets, whole or in part, in the table's order.
pub fn meeting(centre_hz: u64, width_hz: u64) -> impl Iterator<Item = &'static Band> {
    let (low, high) = edges(centre_hz, width_hz);
    // a span of one frequency meets the band it lies in, edges included
    BANDS.iter().filter(move |b| if low == high { b.low_hz <= low && low <= b.high_hz } else { b.low_hz < high && low < b.high_hz })
}

/// Every stated frequency the span covers, lowest first.
pub fn covering(centre_hz: u64, width_hz: u64) -> impl Iterator<Item = &'static Centre> {
    let (low, high) = edges(centre_hz, width_hz);
    CENTRES.iter().filter(move |c| low <= c.hz && c.hz <= high)
}

#[cfg(test)]
mod tests;
