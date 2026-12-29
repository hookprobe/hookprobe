// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! # navigation-health
//!
//! How well a navigation module receives, from what the module itself reports: its gain
//! control, the carrier to noise of its satellites, whether it has a fix, and its
//! antenna. [`ubx`] reads the reports of a u-blox M8 or F10; [`Health`] says what has changed.
//!
//! # Two figures, side by side
//!
//! A module turns its gain down when more power comes in. What happens to the carrier to
//! noise at the same time tells two cases apart ([`Picture`]):
//!
//! - **Both fell**: more power, and the satellites drown in it.
//! - **The gain fell and the carrier rose**: more power, and it looks like satellites.
//!
//! A roof overhead is neither: the carrier falls and the gain does not. That is
//! [`Picture::Other`], as is every other pair with a figure outside its range.
//!
//! # What this is not
//!
//! - **Not a cause and not an actor.** It says which figures left their range and for how
//!   long. The one condition a radio environment has is worded "reception degraded in
//!   band X" ([`Fact::condition`]); a rise of the carrier has no condition in the closed
//!   list, and none is made up for it here.
//! - **Not the alert.** Raising one, and writing a record, is the kernel's rule path.
//! - **Not a calibration.** The ranges and times are the caller's ([`Setup`]). There is
//!   no default: no module has been measured.
//! - **Not a position.** No message with one is read, and of the satellites only system,
//!   carrier and quality are.

pub mod ubx;

use sensor_ingest::Op;
use ubx::{Antenna, Hardware, Message, Satellite};

/// The band the figures are of: GPS L1 C/A and Galileo E1, 1575.42 MHz.
pub const CENTRE_KHZ: u32 = 1_575_420;
/// The systems counted, by the module's numbers. GLONASS sends beside this band.
pub const SYSTEMS: [u8; 2] = [0, 2];
/// From this quality on a satellite counts: its code is locked and its time known.
pub const LEAST_QUALITY: u8 = 4;

/// What the caller states. There is no default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Setup {
    /// The gain figure's usual range, both ends in it.
    pub gain: (u16, u16),
    /// The usual range of the carrier to noise, hundredths of a dB-Hz, both ends in it.
    pub carrier_cdb: (u16, u16),
    /// The carrier is the mean of this many satellites, the strongest. With fewer it has
    /// no figure, and that counts as fallen.
    pub strongest: u8,
    /// Out of the usual for longer than this, and it is said.
    pub hold_us: u64,
    /// As usual for longer than this, and that is said.
    pub clear_us: u64,
    /// Two reports of a kind further apart than this are not one stretch.
    pub max_gap_us: u64,
    /// A gain older than this is not put beside a satellite list.
    pub pair_us: u64,
}

/// What the two figures show together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Picture {
    /// Both in their range.
    Usual,
    BothFell,
    GainFellCarrierRose,
    /// Any other pair with a figure out of its range.
    Other,
}

/// What is said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fact {
    Reception {
        picture: Picture,
        /// The figures of the report that made the stretch long enough.
        gain: u16,
        /// `None` when fewer satellites counted than the set-up asks for.
        carrier_cdb: Option<u16>,
    },
    /// A fix is there, or one that was there is gone.
    Fix(bool),
    /// The antenna is in order, or shorted or open.
    Antenna(bool),
}

impl Fact {
    /// The condition of the evidence schema's closed list this is the fact behind.
    ///
    /// The schema words the one for reception by the noise floor. A gain that fell with
    /// the carrier is this module's sign of a raised floor, not a measurement of it.
    pub const fn condition(&self) -> Option<Op> {
        match self {
            Fact::Reception { picture: Picture::BothFell, .. } => Some(Op::ReceptionDegraded),
            Fact::Fix(false) | Fact::Antenna(false) => Some(Op::GnssFault),
            _ => None,
        }
    }
}

/// A fact that held for longer than its time and is not what was said before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Change {
    pub fact: Fact,
    /// The first report of the stretch, and the one that made it long enough.
    pub since_us: u64,
    pub at_us: u64,
}

/// Running counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    pub reports: u64,
    /// Reports with a time before the last one's. They change nothing else.
    pub out_of_order: u64,
    /// Satellite lists with no gain beside them.
    pub unpaired: u64,
    pub changes: u64,
}

/// One thing that is followed: what was said last, and the stretch in progress.
#[derive(Debug, Clone, Copy)]
struct Held<T> {
    said: Option<T>,
    /// The value, its first report and its last.
    run: Option<(T, u64, u64)>,
}

impl<T: Copy + PartialEq> Held<T> {
    const NEW: Self = Held { said: None, run: None };

    /// The start of the stretch, when this report makes it long enough to be news.
    fn on(&mut self, value: T, at: u64, longer_than: u64, max_gap: u64) -> Option<u64> {
        let since = match self.run {
            Some((v, since, last)) if v == value && at - last <= max_gap => since,
            _ => at,
        };
        self.run = Some((value, since, at));
        if self.said == Some(value) || at - since <= longer_than {
            return None;
        }
        self.said = Some(value);
        Some(since)
    }
}

/// Follows one module.
#[derive(Debug, Clone)]
pub struct Health {
    setup: Setup,
    last_us: u64,
    hardware: Option<(Hardware, u64)>,
    reception: Held<Picture>,
    fix: Held<bool>,
    antenna: Held<bool>,
    stats: Stats,
}

impl Health {
    /// `None` for a range whose ends are the wrong way round, a gain above the whole, or
    /// a carrier of no satellites.
    pub fn new(setup: Setup) -> Option<Self> {
        if setup.gain.0 > setup.gain.1 || setup.gain.1 > ubx::FULL_GAIN || setup.carrier_cdb.0 > setup.carrier_cdb.1 || setup.strongest == 0 {
            return None;
        }
        Some(Health { setup, last_us: 0, hardware: None, reception: Held::NEW, fix: Held::NEW, antenna: Held::NEW, stats: Stats::default() })
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// What was said last of reception, the fix and the antenna. A fact stands until
    /// another takes its place, through a silence too.
    pub fn said(&self) -> (Option<Picture>, Option<bool>, Option<bool>) {
        (self.reception.said, self.fix.said, self.antenna.said)
    }

    /// One report, and when it arrived, on a clock that does not go back. The module's
    /// own time is not used: it comes from the signals in question.
    pub fn on(&mut self, message: &Message<'_>, at_us: u64) -> Option<Change> {
        self.stats.reports += 1;
        if at_us < self.last_us {
            self.stats.out_of_order += 1;
            return None;
        }
        self.last_us = at_us;
        let s = self.setup;
        let time = |good: bool| if good { s.clear_us } else { s.hold_us };
        let news = match message {
            Message::Hardware(h) => {
                self.hardware = Some((*h, at_us));
                let good = match h.antenna {
                    Antenna::Unknown => return None,
                    Antenna::Fine => true,
                    Antenna::Short | Antenna::Open => false,
                };
                self.antenna.on(good, at_us, time(good), s.max_gap_us).map(|since| (Fact::Antenna(good), since))
            }
            Message::Status(status) => {
                if !status.fix && self.fix.said.is_none() {
                    // none yet is not one lost; a stretch with one begins anew
                    self.fix.run = None;
                    return None;
                }
                self.fix.on(status.fix, at_us, time(status.fix), s.max_gap_us).map(|since| (Fact::Fix(status.fix), since))
            }
            Message::Satellites(list) => {
                let Some((h, _)) = self.hardware.filter(|(_, then)| at_us - then <= s.pair_us) else {
                    self.stats.unpaired += 1;
                    return None;
                };
                let carrier_cdb = carrier(list.iter(), s.strongest);
                let picture = s.picture(h.gain, carrier_cdb);
                self.reception.on(picture, at_us, time(picture == Picture::Usual), s.max_gap_us).map(|since| (Fact::Reception { picture, gain: h.gain, carrier_cdb }, since))
            }
        };
        let (fact, since_us) = news?;
        self.stats.changes += 1;
        Some(Change { fact, since_us, at_us })
    }
}

impl Setup {
    /// What a gain and a carrier show together.
    pub fn picture(&self, gain: u16, carrier_cdb: Option<u16>) -> Picture {
        let carrier_fell = carrier_cdb.is_none_or(|c| c < self.carrier_cdb.0);
        let carrier_rose = carrier_cdb.is_some_and(|c| c > self.carrier_cdb.1);
        let gain_fell = gain < self.gain.0;
        match (gain_fell, carrier_fell, carrier_rose) {
            (true, true, _) => Picture::BothFell,
            (true, _, true) => Picture::GainFellCarrierRose,
            (false, false, false) if gain <= self.gain.1 => Picture::Usual,
            _ => Picture::Other,
        }
    }
}

/// The mean of the `strongest` strongest satellites that count, hundredths of a dB-Hz,
/// cut down. `None` with fewer.
pub fn carrier(satellites: impl Iterator<Item = Satellite>, strongest: u8) -> Option<u16> {
    let mut of = [0u16; 256];
    for s in satellites.filter(|s| SYSTEMS.contains(&s.system) && s.quality >= LEAST_QUALITY) {
        let n = &mut of[s.carrier as usize];
        *n = n.saturating_add(1);
    }
    let (mut left, mut sum) = (strongest as u32, 0u32);
    for (level, &n) in of.iter().enumerate().rev() {
        let take = left.min(n as u32);
        sum += take * level as u32;
        left -= take;
    }
    if left > 0 || strongest == 0 {
        return None;
    }
    Some((sum * 100 / strongest as u32) as u16)
}

#[cfg(test)]
mod tests {
    use super::ubx::{read, tests::framed, Reader};
    use super::*;

    const S: u64 = 1_000_000;
    const SETUP: Setup = Setup { gain: (3_000, 5_000), carrier_cdb: (3_500, 4_500), strongest: 4, hold_us: 5 * S, clear_us: 10 * S, max_gap_us: 3 * S, pair_us: S };

    /// One second of a made-up module, as bytes.
    fn second(gain: u16, carriers: &[u8], fix: bool, antenna: u8) -> Vec<u8> {
        let mut h = [0u8; 60];
        h[18..20].copy_from_slice(&gain.to_le_bytes());
        h[20] = antenna;
        let mut list = vec![0, 0, 0, 0, 1, carriers.len() as u8, 0, 0];
        for (i, &c) in carriers.iter().enumerate() {
            list.extend([(i % 2 * 2) as u8, i as u8 + 1, c, 0, 0, 0, 0, 0, 0x1F, 0, 0, 0]);
        }
        let mut st = [0u8; 16];
        (st[4], st[5]) = if fix { (3, 1) } else { (0, 0) };
        [framed(0x0A, 0x09, &h), framed(1, 0x35, &list), b"$GNRMC,,V*00\r\n".to_vec(), framed(1, 3, &st)].concat()
    }

    /// Seconds of a made-up module through the reader and the rule.
    fn run(health: &mut Health, from_s: u64, seconds: &[Vec<u8>]) -> Vec<Change> {
        let (mut reader, mut said) = (Reader::new(), Vec::new());
        for (i, bytes) in seconds.iter().enumerate() {
            reader.push(bytes, |f| {
                if let Some(m) = read(&f).unwrap() {
                    said.extend(health.on(&m, (from_s + i as u64) * S));
                }
            });
        }
        said
    }

    const GOOD: [u8; 6] = [44, 42, 40, 38, 30, 20]; // the strongest four: 41

    #[test]
    fn the_two_cases_are_told_apart_and_a_roof_is_neither() {
        type Case = (u16, &'static [u8], Picture, Option<u16>, Option<Op>);
        let cases: [Case; 6] = [
            (1_000, &[30, 28, 26, 24], Picture::BothFell, Some(2_700), Some(Op::ReceptionDegraded)),
            (1_000, &[30, 28, 26], Picture::BothFell, None, Some(Op::ReceptionDegraded)),
            (1_000, &[50, 50, 49, 48], Picture::GainFellCarrierRose, Some(4_925), None),
            (4_000, &[30, 28, 26, 24], Picture::Other, Some(2_700), None),
            (1_000, &GOOD, Picture::Other, Some(4_100), None),
            (6_000, &GOOD, Picture::Other, Some(4_100), None),
        ];
        for (gain, carriers, picture, carrier_cdb, condition) in cases {
            let mut h = Health::new(SETUP).unwrap();
            let before = run(&mut h, 0, &vec![second(4_000, &GOOD, true, 1); 12]);
            assert_eq!(before.iter().map(|c| (c.fact, c.since_us / S, c.at_us / S)).collect::<Vec<_>>(), [
                (Fact::Reception { picture: Picture::Usual, gain: 4_000, carrier_cdb: Some(4_100) }, 0, 11),
                (Fact::Fix(true), 0, 11)
            ]);
            let after = run(&mut h, 12, &vec![second(gain, carriers, true, 1); 20]);
            let fact = Fact::Reception { picture, gain, carrier_cdb };
            assert_eq!(after, [Change { fact, since_us: 12 * S, at_us: 18 * S }], "said once, after more than five seconds");
            assert_eq!(fact.condition(), condition);
            assert_eq!(h.said(), (Some(picture), Some(true), None));
        }
    }

    #[test]
    fn a_short_one_a_gap_and_a_change_of_picture_begin_a_new_stretch() {
        let usual = second(4_000, &GOOD, false, 1);
        let bad = second(1_000, &[20; 4], false, 1);
        let roof = second(4_000, &[20; 4], false, 1);
        let mut h = Health::new(SETUP).unwrap();
        assert!(run(&mut h, 0, &vec![bad.clone(); 6]).is_empty(), "five seconds are not more than five");
        assert!(run(&mut h, 6, &[usual]).is_empty());
        assert!(run(&mut h, 7, &vec![bad.clone(); 6]).is_empty());
        assert!(run(&mut h, 13, &[roof]).is_empty());
        assert!(run(&mut h, 14, &vec![bad.clone(); 6]).is_empty());
        // four seconds of silence are more than three
        assert!(run(&mut h, 23, &vec![bad.clone(); 6]).is_empty());
        // three are not
        let said = run(&mut h, 31, &[bad]);
        assert_eq!((said.len(), said[0].since_us), (1, 23 * S));
    }

    #[test]
    fn a_fix_that_never_was_is_not_lost() {
        let with = second(4_000, &GOOD, true, 1);
        let without = second(4_000, &GOOD, false, 1);
        let fixes = |c: Vec<Change>| c.into_iter().filter(|c| matches!(c.fact, Fact::Fix(_))).collect::<Vec<_>>();
        let mut h = Health::new(SETUP).unwrap();
        assert!(fixes(run(&mut h, 0, &vec![without.clone(); 30])).is_empty());
        assert_eq!(fixes(run(&mut h, 30, &vec![with.clone(); 15])), [Change { fact: Fact::Fix(true), since_us: 30 * S, at_us: 41 * S }]);
        // a moment without one, before any was said, begins the stretch anew
        let mut other = Health::new(SETUP).unwrap();
        assert!(fixes(run(&mut other, 0, &[vec![with.clone(); 8], vec![without.clone()], vec![with.clone(); 8]].concat())).is_empty());
        let lost = fixes(run(&mut h, 45, &vec![without; 15]));
        assert_eq!(lost, [Change { fact: Fact::Fix(false), since_us: 45 * S, at_us: 51 * S }]);
        assert_eq!(lost[0].fact.condition(), Some(Op::GnssFault));
    }

    #[test]
    fn an_antenna_is_a_fault_when_shorted_or_open_and_nothing_when_not_known() {
        for (state, says) in [(0, None), (1, None), (2, Some(true)), (3, Some(false)), (4, Some(false)), (9, None)] {
            let mut h = Health::new(SETUP).unwrap();
            let said = run(&mut h, 0, &vec![second(4_000, &GOOD, true, state); 15]);
            assert_eq!(said.iter().find_map(|c| if let Fact::Antenna(a) = c.fact { Some(a) } else { None }), says);
        }
        assert_eq!(Fact::Antenna(false).condition(), Some(Op::GnssFault));
        assert_eq!((Fact::Antenna(true).condition(), Fact::Fix(true).condition()), (None, None));
    }

    #[test]
    fn a_satellite_list_needs_a_gain_of_the_same_moment_and_time_does_not_go_back() {
        let list = framed(1, 0x35, &[&[0, 0, 0, 0, 1, 0, 0, 0][..]].concat());
        let hardware = second(1_000, &[], false, 1)[..68].to_vec();
        let mut h = Health::new(SETUP).unwrap();
        run(&mut h, 0, std::slice::from_ref(&list));
        run(&mut h, 1, &[hardware]);
        run(&mut h, 2, std::slice::from_ref(&list));
        assert_eq!(h.stats().unpaired, 1);
        run(&mut h, 3, std::slice::from_ref(&list));
        assert_eq!((h.stats().unpaired, h.stats().out_of_order), (2, 0));
        run(&mut h, 2, &[list]);
        assert_eq!((h.stats().reports, h.stats().unpaired, h.stats().out_of_order), (5, 2, 1));
    }

    #[test]
    fn only_locked_satellites_of_the_band_count() {
        let one = |system: u8, carrier: u8, quality: u8| [system, 1, carrier, 0, 0, 0, 0, 0, quality, 0, 0, 0];
        let mean = |of: &[[u8; 12]], strongest: u8| {
            let p = [&[0, 0, 0, 0, 1, of.len() as u8, 0, 0], of.concat().as_slice()].concat();
            let f = framed(1, 0x35, &p);
            let mut got = None;
            Reader::new().push(&f, |f| if let Ok(Some(Message::Satellites(s))) = read(&f) { got = Some(carrier(s.iter(), strongest)) });
            got.unwrap()
        };
        let of = [one(0, 40, 4), one(2, 45, 7), one(6, 60, 7), one(1, 60, 7), one(0, 60, 3), one(0, 41, 5)];
        assert_eq!([1, 2, 3, 4].map(|n| mean(&of, n)), [Some(4_500), Some(4_300), Some(4_200), None]);
        assert_eq!(mean(&[one(0, 255, 7); 255], 255), Some(25_500));
        assert_eq!(mean(&of, 0), None);
    }

    #[test]
    fn a_setup_that_cannot_be_is_refused() {
        for bad in [Setup { gain: (2, 1), ..SETUP }, Setup { gain: (0, 8_192), ..SETUP }, Setup { carrier_cdb: (2, 1), ..SETUP }, Setup { strongest: 0, ..SETUP }] {
            assert!(Health::new(bad).is_none());
        }
        // the ends of a range are in it
        for (gain, carrier) in [(3_000, 3_500), (5_000, 4_500)] {
            assert_eq!(SETUP.picture(gain, Some(carrier)), Picture::Usual);
        }
        assert_eq!([(2_999, 3_499), (2_999, 4_501), (5_001, 4_000)].map(|(g, c)| SETUP.picture(g, Some(c))), [Picture::BothFell, Picture::GainFellCarrierRose, Picture::Other]);
    }
}
