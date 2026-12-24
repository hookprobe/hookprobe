// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! # rf-correlate
//!
//! The third stage of the RF evidence schema. The crates below this one produce
//! observations (what was measured) and detections (a rule fired). This one produces
//! **hypotheses**: candidate explanations that connect several of those, each with the
//! alternatives it could not rule out and the records it rests on.
//!
//! | Hypothesis | What it proposes | What it rests on |
//! |---|---|---|
//! | [`Candidate::ContinuingEmitter`] | The firings of one rule with matching settings, window after window, are one transmitter that stayed on air | Those firings |
//! | [`Candidate::BroadcastWithControlLink`] | A location broadcast and an ExpressLRS control link that overlap in time belong to one flight | The link's firings and the broadcast's sightings |
//! | [`Candidate::ControlLinkWithoutBroadcast`] | An ExpressLRS control link has been on air for some time and no location broadcast was received | The link's firings, and the absence of any broadcast |
//!
//! ## What a hypothesis is not
//!
//! - **It is never grounds for an alert.** In the evidence graph a hypothesis is
//!   `Inferred`, and an `Inferred` record opens no incident, raises no alert and feeds no
//!   enforcement decision (ADR 0089 D2 rule 3). [`Hypothesis::may_open_alert`] is `false`
//!   for every value, and nothing in this crate constructs an alert.
//! - **It names no person, organisation or intent**, and it is not a device. Matching
//!   signal settings are used here as a similarity feature inside a hypothesis, which the
//!   schema allows; they must never become a key that creates or merges a device
//!   (schema section 7). Two transmitters with the same settings look identical to this
//!   crate, and every hypothesis says so in its alternatives.
//! - **Its confidence is its own**, separate from the confidence of the detections under
//!   it, and capped low. The numbers are placeholders chosen by hand, not calibrated
//!   against anything.
//! - **"No broadcast was received" is not "no broadcast was sent".** The sensor may not
//!   receive the transport in use (Bluetooth 5 long range and Wi-Fi NAN are not received
//!   today), the aircraft may be out of range of the broadcast but not of the link, or
//!   the transmitter may not be one that broadcasts at all.
//!
//! Only an ExpressLRS detection counts as a control link for the last two hypotheses. An
//! unknown frequency hopper does not: that rule also matches Bluetooth.
//!
//! **Tested on synthetic detections only.** `no_std`, no heap, integer arithmetic only.

use rf_evidence::{RuleRef, Source};
use spectrum_ingest::Detection;

/// The method every hypothesis names, as the schema requires.
pub const METHOD_NAME: &str = "rf-correlate";
pub const METHOD_VERSION: u16 = 1;
/// The class of every record this crate could give rise to (ADR 0089 D2).
pub const EVIDENCE_CLASS: &str = "Inferred";

/// The highest confidence each hypothesis may carry, 0 to 100.
pub const MAX_CONTINUING: u8 = 60;
pub const MAX_WITH_BROADCAST: u8 = 30;
pub const MAX_WITHOUT_BROADCAST: u8 = 25;

/// Thresholds. All are heuristics.
#[derive(Debug, Clone, Copy)]
pub struct Config {
    /// An emitter not seen for this long has stopped, microseconds.
    pub emitter_gap_us: u64,
    /// A broadcast not heard for this long has stopped, microseconds.
    pub broadcast_gap_us: u64,
    /// Windows a rule must fire in before its firings count as one activity.
    pub min_firings: u32,
    /// Frames of a broadcast that must be heard before it counts.
    pub min_broadcasts: u32,
    /// How long a link and a broadcast must overlap, microseconds.
    pub min_overlap_us: u64,
    /// How long a link must be on air with no broadcast heard, microseconds.
    pub no_broadcast_after_us: u64,
    /// How far two packet intervals may differ and still match, microseconds.
    pub interval_tol_us: u32,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            emitter_gap_us: 1_500_000,
            broadcast_gap_us: 5_000_000,
            min_firings: 3,
            min_broadcasts: 2,
            min_overlap_us: 2_000_000,
            no_broadcast_after_us: 10_000_000,
            interval_tol_us: 50,
        }
    }
}

/// What a hypothesis proposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Candidate {
    ContinuingEmitter,
    BroadcastWithControlLink,
    ControlLinkWithoutBroadcast,
}

/// An explanation the hypothesis could not rule out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alternative {
    /// More than one transmitter with the same settings.
    SeveralEmittersWithTheSameSettings,
    /// Something else that matches the rule: its declared false positives.
    AnotherSignalThatMatchesTheRule,
    /// The two were on air at the same time by coincidence.
    UnrelatedTransmitters,
    /// A broadcast was sent on a transport this sensor does not receive, or out of its range.
    BroadcastNotReceivedHere,
    /// The transmitter is not one that broadcasts its location, or is not on an aircraft.
    NoBroadcastToReceive,
}

impl Candidate {
    /// The alternatives recorded with every hypothesis of this kind.
    pub const fn alternatives(self) -> &'static [Alternative] {
        match self {
            Candidate::ContinuingEmitter => &[Alternative::SeveralEmittersWithTheSameSettings, Alternative::AnotherSignalThatMatchesTheRule],
            Candidate::BroadcastWithControlLink => &[Alternative::UnrelatedTransmitters, Alternative::AnotherSignalThatMatchesTheRule],
            Candidate::ControlLinkWithoutBroadcast => {
                &[Alternative::BroadcastNotReceivedHere, Alternative::NoBroadcastToReceive, Alternative::AnotherSignalThatMatchesTheRule]
            }
        }
    }

    /// The highest confidence a hypothesis of this kind may carry.
    pub const fn max_confidence(self) -> u8 {
        match self {
            Candidate::ContinuingEmitter => MAX_CONTINUING,
            Candidate::BroadcastWithControlLink => MAX_WITH_BROADCAST,
            Candidate::ControlLinkWithoutBroadcast => MAX_WITHOUT_BROADCAST,
        }
    }
}

/// One thing a hypothesis rests on: a run of rule firings, or a run of broadcast frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Support {
    pub source: Source,
    /// The rule that fired; `None` for a broadcast.
    pub rule: Option<RuleRef>,
    /// The caller's handle for the broadcasting transmitter; `None` for an emitter.
    pub handle: Option<u16>,
    pub first_seen_us: u64,
    pub last_seen_us: u64,
    /// Windows the rule fired in, or broadcast frames heard.
    pub sightings: u32,
    /// The first and last window the rule fired in (both 0 for a broadcast).
    pub first_window: u32,
    pub last_window: u32,
}

/// A candidate explanation, with what it rests on and what it could not rule out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hypothesis {
    pub candidate: Candidate,
    pub alternatives: &'static [Alternative],
    /// The emitter activity it rests on.
    pub emitter: Support,
    /// The broadcast it rests on, for [`Candidate::BroadcastWithControlLink`].
    pub broadcast: Option<Support>,
    /// The most firings with these settings seen in a single window. Above 1, the
    /// "several emitters" alternative has direct support.
    pub concurrent: u8,
    /// This hypothesis's own confidence, 0 to 100, never above its kind's maximum.
    pub confidence_pct: u8,
    pub method: RuleRef,
    /// When it was formed, microseconds.
    pub at_us: u64,
}

impl Hypothesis {
    /// Always `false`: an `Inferred` record never opens an alert (ADR 0089 D2 rule 3).
    pub const fn may_open_alert(&self) -> bool {
        false
    }

    /// Always `false`: a signal signature identifies no device, person or operator.
    pub const fn establishes_identity(&self) -> bool {
        false
    }
}

#[derive(Clone, Copy)]
enum Kind {
    Emitter { rule: RuleRef, interval_us: u32, hop_interval: u8, low_hz: u64, high_hz: u64 },
    Broadcast { handle: u16 },
}

#[derive(Clone, Copy)]
struct Activity {
    source: Source,
    kind: Kind,
    first_us: u64,
    last_us: u64,
    sightings: u32,
    first_window: u32,
    last_window: u32,
    concurrent_now: u8,
    concurrent_max: u8,
    /// Hypotheses already made about this emitter.
    continuing_reported: bool,
    without_broadcast_reported: bool,
    /// Any broadcast frame at all was heard while it was on air.
    heard_a_broadcast: bool,
    /// Broadcast slots it has been paired with.
    paired: u32,
}

impl Activity {
    fn support(&self) -> Support {
        let (rule, handle) = match self.kind {
            Kind::Emitter { rule, .. } => (Some(rule), None),
            Kind::Broadcast { handle } => (None, Some(handle)),
        };
        Support {
            source: self.source,
            rule,
            handle,
            first_seen_us: self.first_us,
            last_seen_us: self.last_us,
            sightings: self.sightings,
            first_window: self.first_window,
            last_window: self.last_window,
        }
    }

    fn is_broadcast(&self) -> bool {
        matches!(self.kind, Kind::Broadcast { .. })
    }
}

/// The correlator, following at most `A` activities at once (`A` up to 32).
pub struct Correlator<const A: usize> {
    cfg: Config,
    acts: [Option<Activity>; A],
    dropped: u32,
}

impl<const A: usize> Correlator<A> {
    /// `None` if `A` is zero or above 32.
    pub fn new(cfg: Config) -> Option<Self> {
        (A >= 1 && A <= 32).then_some(Correlator { cfg, acts: [None; A], dropped: 0 })
    }

    /// Activities being followed now.
    pub fn live(&self) -> usize {
        self.acts.iter().flatten().count()
    }

    /// Inputs that found no free slot.
    pub fn dropped(&self) -> u32 {
        self.dropped
    }

    /// What is being followed, as the supports a hypothesis would name.
    pub fn activities(&self) -> impl Iterator<Item = Support> + '_ {
        self.acts.iter().flatten().map(Activity::support)
    }

    /// A Layer-3 rule fired on a window. Evidence that describes no emitter is ignored.
    pub fn detection(&mut self, d: &Detection, mut sink: impl FnMut(Hypothesis)) {
        let Some(em) = d.evidence.emitter else { return };
        let end_us = d.window.start_us + d.window.length_us as u64;
        self.expire(d.window.start_us);

        let tol = self.cfg.interval_tol_us;
        let same = |a: &Activity| match a.kind {
            Kind::Emitter { rule, interval_us, hop_interval, low_hz, high_hz } => {
                a.source == d.evidence.source
                    && rule == em.rule
                    && interval_us.abs_diff(em.interval_us) <= tol
                    && hop_interval == em.hop_interval
                    && low_hz <= em.band_high_hz
                    && em.band_low_hz <= high_hz
            }
            Kind::Broadcast { .. } => false,
        };
        let slot = match self.acts.iter().position(|a| a.as_ref().is_some_and(same)) {
            Some(i) => {
                let a = self.acts[i].as_mut().unwrap_or_else(|| unreachable!());
                if a.last_window == d.window.seq && a.sightings > 0 {
                    // a second firing with these settings in the same window
                    a.concurrent_now = a.concurrent_now.saturating_add(1);
                } else {
                    a.sightings += 1;
                    a.last_window = d.window.seq;
                    a.concurrent_now = 1;
                }
                a.concurrent_max = core::cmp::max(a.concurrent_max, a.concurrent_now);
                a.last_us = core::cmp::max(a.last_us, end_us);
                if let Kind::Emitter { low_hz, high_hz, .. } = &mut a.kind {
                    *low_hz = core::cmp::min(*low_hz, em.band_low_hz);
                    *high_hz = core::cmp::max(*high_hz, em.band_high_hz);
                }
                i
            }
            None => {
                let fresh = Activity {
                    source: d.evidence.source,
                    kind: Kind::Emitter {
                        rule: em.rule,
                        interval_us: em.interval_us,
                        hop_interval: em.hop_interval,
                        low_hz: em.band_low_hz,
                        high_hz: em.band_high_hz,
                    },
                    first_us: d.window.start_us,
                    last_us: end_us,
                    sightings: 1,
                    first_window: d.window.seq,
                    last_window: d.window.seq,
                    concurrent_now: 1,
                    concurrent_max: 1,
                    continuing_reported: false,
                    without_broadcast_reported: false,
                    heard_a_broadcast: false,
                    paired: 0,
                };
                match self.insert(fresh) {
                    Some(i) => i,
                    None => return,
                }
            }
        };
        self.judge(slot, end_us, &mut sink);
    }

    /// A location broadcast frame (Remote ID or DJI DroneID) was received at `t_us` from
    /// the transmitter the caller follows under `handle`. The handle is the caller's own
    /// number for it; no identifier or position from the frame comes in here.
    pub fn broadcast(&mut self, source: Source, handle: u16, t_us: u64, mut sink: impl FnMut(Hypothesis)) {
        if !matches!(source, Source::RemoteId | Source::DjiDroneId) {
            return;
        }
        self.expire(t_us);
        let same = |a: &Activity| a.source == source && matches!(a.kind, Kind::Broadcast { handle: h } if h == handle);
        match self.acts.iter_mut().flatten().find(|a| same(a)) {
            Some(a) => {
                a.sightings += 1;
                a.last_us = core::cmp::max(a.last_us, t_us);
            }
            None => {
                let fresh = Activity {
                    source,
                    kind: Kind::Broadcast { handle },
                    first_us: t_us,
                    last_us: t_us,
                    sightings: 1,
                    first_window: 0,
                    last_window: 0,
                    concurrent_now: 0,
                    concurrent_max: 0,
                    continuing_reported: false,
                    without_broadcast_reported: false,
                    heard_a_broadcast: false,
                    paired: 0,
                };
                if self.insert(fresh).is_none() {
                    return;
                }
            }
        }
        for i in 0..A {
            self.judge(i, t_us, &mut sink);
        }
    }

    /// Time has passed with nothing new: drop what has stopped and judge what remains.
    pub fn tick(&mut self, now_us: u64, mut sink: impl FnMut(Hypothesis)) {
        self.expire(now_us);
        for i in 0..A {
            self.judge(i, now_us, &mut sink);
        }
    }

    fn insert(&mut self, a: Activity) -> Option<usize> {
        match self.acts.iter().position(Option::is_none) {
            Some(i) => {
                self.acts[i] = Some(a);
                Some(i)
            }
            None => {
                self.dropped += 1;
                None
            }
        }
    }

    fn expire(&mut self, now_us: u64) {
        for i in 0..A {
            let Some(a) = self.acts[i] else { continue };
            let gap = if a.is_broadcast() { self.cfg.broadcast_gap_us } else { self.cfg.emitter_gap_us };
            if now_us.saturating_sub(a.last_us) > gap {
                self.acts[i] = None;
                for other in self.acts.iter_mut().flatten() {
                    other.paired &= !(1 << i); // the slot may be reused by another broadcast
                }
            }
        }
    }

    /// Form whatever hypotheses the emitter in slot `i` now supports.
    fn judge(&mut self, i: usize, now_us: u64, sink: &mut impl FnMut(Hypothesis)) {
        let Some(mut a) = self.acts[i] else { return };
        if a.is_broadcast() || a.sightings < self.cfg.min_firings {
            return;
        }
        let method = RuleRef { name: METHOD_NAME, version: METHOD_VERSION };
        let hypothesis = |candidate: Candidate, a: &Activity, broadcast: Option<Support>, confidence: u8| Hypothesis {
            candidate,
            alternatives: candidate.alternatives(),
            emitter: a.support(),
            broadcast,
            concurrent: a.concurrent_max,
            confidence_pct: core::cmp::min(confidence, candidate.max_confidence()),
            method,
            at_us: now_us,
        };

        if !a.continuing_reported {
            a.continuing_reported = true;
            // more windows, more confidence; halved when two fired at once
            let extra = core::cmp::min(a.sightings - self.cfg.min_firings, 6) as u8 * 5;
            let confidence = if a.concurrent_max > 1 { (30 + extra) / 2 } else { 30 + extra };
            sink(hypothesis(Candidate::ContinuingEmitter, &a, None, confidence));
        }

        // the remaining two concern a control link, which only ExpressLRS is known to be
        if a.source == Source::ElrsSignature {
            let links = self.acts.iter().flatten().filter(|x| x.source == Source::ElrsSignature && x.sightings >= self.cfg.min_firings).count();
            let broadcasts = self.acts.iter().flatten().filter(|x| x.is_broadcast() && x.sightings >= self.cfg.min_broadcasts).count();
            for (j, b) in self.acts.iter().enumerate() {
                let Some(b) = b else { continue };
                if !b.is_broadcast() {
                    continue;
                }
                let overlap = core::cmp::min(a.last_us, b.last_us).saturating_sub(core::cmp::max(a.first_us, b.first_us));
                if b.last_us >= a.first_us && b.first_us <= a.last_us {
                    a.heard_a_broadcast = true;
                }
                if b.sightings >= self.cfg.min_broadcasts && overlap >= self.cfg.min_overlap_us && a.paired & (1 << j) == 0 {
                    a.paired |= 1 << j;
                    // one link and one broadcast is the clearest case; any more and the pairing is a guess
                    let confidence = if links == 1 && broadcasts == 1 { 20 } else { 10 };
                    sink(hypothesis(Candidate::BroadcastWithControlLink, &a, Some(b.support()), confidence));
                }
            }
            if !a.without_broadcast_reported && !a.heard_a_broadcast && a.last_us - a.first_us >= self.cfg.no_broadcast_after_us {
                a.without_broadcast_reported = true;
                sink(hypothesis(Candidate::ControlLinkWithoutBroadcast, &a, None, 15));
            }
        }
        self.acts[i] = Some(a);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use elrs_detector::{Burst, HopSequence, DOMAINS};
    use hop_detector::Classification;
    use rf_evidence::Provenance;
    use spectrum_ingest::{Group, WindowRef};

    const WINDOW_US: u64 = 400_000;

    fn window(seq: u32) -> WindowRef {
        WindowRef { seq, start_us: seq as u64 * WINDOW_US, length_us: WINDOW_US as u32 }
    }

    /// Classify a burst list with the real detectors and wrap the result as the pipeline would.
    fn detection(seq: u32, bursts: &[Burst]) -> Detection {
        let found = hop_detector::classify(bursts, None, &elrs_detector::Config::default(), &hop_detector::Config::default()).expect("a detection");
        let provenance = Provenance { sensor_id: 7, rx_time_us: bursts[0].t_us, time_uncertainty_us: 84 };
        let group = Group { bursts: bursts.len() as u16, interval_us: 0, fill_pct: 100, low_hz: 0, high_hz: 0 };
        let evidence = rf_evidence::from_classification(&found, provenance);
        assert_eq!(matches!(found, Classification::ExpressLrs(_)), evidence.source == Source::ElrsSignature);
        Detection { window: window(seq), group, evidence }
    }

    /// An ExpressLRS link firing in window `seq`: 100 packets at `interval` µs.
    fn elrs(seq: u32, domain: &str, interval: u64) -> Detection {
        let dom = DOMAINS.iter().find(|d| d.name == domain).unwrap();
        let hops = HopSequence::build(0xABCD, dom);
        let t0 = seq as u64 * WINDOW_US;
        let bursts: Vec<Burst> = (0..100u64).map(|n| Burst { t_us: t0 + n * interval, freq_hz: dom.channel_hz(hops.channel_at((n / 4) as usize)) }).collect();
        let d = detection(seq, &bursts);
        assert_eq!(d.evidence.source, Source::ElrsSignature);
        d
    }

    /// A hopper on no known plan, firing in window `seq`.
    fn unknown(seq: u32) -> Detection {
        let t0 = seq as u64 * WINDOW_US;
        let mut x = 12_345u64;
        let bursts: Vec<Burst> = (0..60u64)
            .map(|n| {
                x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                Burst { t_us: t0 + n * 6_667, freq_hz: 860_165_000 + ((x >> 33) % 40) * 260_000 }
            })
            .collect();
        let d = detection(seq, &bursts);
        assert_eq!(d.evidence.source, Source::UnknownHopper);
        d
    }

    fn run<const A: usize>(c: &mut Correlator<A>, d: &Detection) -> Vec<Hypothesis> {
        let mut out = Vec::new();
        c.detection(d, |h| out.push(h));
        out
    }

    #[test]
    fn a_rule_firing_window_after_window_becomes_one_continuing_emitter() {
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        assert!(run(&mut c, &elrs(0, "ISM2G4", 4_000)).is_empty());
        assert!(run(&mut c, &elrs(1, "ISM2G4", 4_000)).is_empty());
        let got = run(&mut c, &elrs(2, "ISM2G4", 4_000));
        assert_eq!(got.len(), 1);
        let h = got[0];
        assert_eq!((h.candidate, h.confidence_pct, h.concurrent), (Candidate::ContinuingEmitter, 30, 1));
        assert_eq!(h.method, RuleRef { name: "rf-correlate", version: 1 });
        assert!(h.alternatives.contains(&Alternative::SeveralEmittersWithTheSameSettings));
        assert_eq!(
            h.emitter,
            Support {
                source: Source::ElrsSignature,
                rule: Some(RuleRef { name: "expresslrs-fhss", version: 1 }),
                handle: None,
                first_seen_us: 0,
                last_seen_us: 1_200_000,
                sightings: 3,
                first_window: 0,
                last_window: 2,
            }
        );
        assert_eq!((h.broadcast, h.at_us), (None, 1_200_000));
        // said once; later windows extend the activity without repeating it
        assert!(run(&mut c, &elrs(3, "ISM2G4", 4_000)).is_empty());
        assert_eq!((c.live(), c.activities().next().unwrap().sightings), (1, 4));
    }

    #[test]
    fn two_firings_with_the_same_settings_in_one_window_halve_the_confidence() {
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        let mut got = Vec::new();
        for seq in 0..3 {
            got.extend(run(&mut c, &elrs(seq, "ISM2G4", 4_000)));
            got.extend(run(&mut c, &elrs(seq, "ISM2G4", 4_000)));
        }
        assert_eq!(got.len(), 1);
        assert_eq!((got[0].concurrent, got[0].confidence_pct, got[0].emitter.sightings), (2, 15, 3));
    }

    #[test]
    fn different_settings_are_different_activities() {
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        let mut got = Vec::new();
        for seq in 0..3 {
            got.extend(run(&mut c, &elrs(seq, "ISM2G4", 4_000))); // 250 Hz at 2.4 GHz
            got.extend(run(&mut c, &elrs(seq, "ISM2G4", 2_000))); // 500 Hz at 2.4 GHz
            got.extend(run(&mut c, &elrs(seq, "EU868", 20_000))); // another band
            got.extend(run(&mut c, &unknown(seq))); // another rule
        }
        assert_eq!(c.live(), 4);
        assert_eq!(got.len(), 4);
        assert!(got.iter().all(|h| h.candidate == Candidate::ContinuingEmitter && h.concurrent == 1));
    }

    #[test]
    fn an_emitter_that_stops_and_returns_starts_again() {
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        for seq in 0..2 {
            assert!(run(&mut c, &elrs(seq, "ISM2G4", 4_000)).is_empty());
        }
        // windows 2..=6 silent: 2.0 s, longer than the 1.5 s gap
        assert!(run(&mut c, &elrs(7, "ISM2G4", 4_000)).is_empty(), "the count starts again");
        assert!(run(&mut c, &elrs(8, "ISM2G4", 4_000)).is_empty());
        let got = run(&mut c, &elrs(9, "ISM2G4", 4_000));
        assert_eq!((got.len(), got[0].emitter.first_window, got[0].emitter.sightings), (1, 7, 3));
    }

    #[test]
    fn a_broadcast_and_a_link_that_overlap_are_proposed_as_one_flight() {
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        let mut got = Vec::new();
        for seq in 0..8u32 {
            got.extend(run(&mut c, &elrs(seq, "ISM2G4", 4_000)));
            // a Remote ID frame once a second from transmitter 5, starting at 0.5 s
            if seq % 3 == 1 {
                c.broadcast(Source::RemoteId, 5, seq as u64 * WINDOW_US + 100_000, |h| got.push(h));
            }
        }
        let kinds: Vec<Candidate> = got.iter().map(|h| h.candidate).collect();
        assert_eq!(kinds, [Candidate::ContinuingEmitter, Candidate::BroadcastWithControlLink]);
        let h = got[1];
        assert_eq!(h.confidence_pct, 20);
        let b = h.broadcast.unwrap();
        assert_eq!((b.source, b.handle, b.rule, b.sightings), (Source::RemoteId, Some(5), None, 3));
        assert!(core::cmp::min(h.emitter.last_seen_us, b.last_seen_us) - core::cmp::max(h.emitter.first_seen_us, b.first_seen_us) >= 2_000_000);
        assert!(h.alternatives.contains(&Alternative::UnrelatedTransmitters));
    }

    #[test]
    fn with_two_broadcasts_the_pairing_is_a_guess_and_says_so() {
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        let mut got = Vec::new();
        for seq in 0..10u32 {
            got.extend(run(&mut c, &elrs(seq, "ISM2G4", 4_000)));
            c.broadcast(Source::RemoteId, 5, seq as u64 * WINDOW_US + 100_000, |h| got.push(h));
            c.broadcast(Source::DjiDroneId, 9, seq as u64 * WINDOW_US + 200_000, |h| got.push(h));
        }
        let pairs: Vec<&Hypothesis> = got.iter().filter(|h| h.candidate == Candidate::BroadcastWithControlLink).collect();
        assert_eq!(pairs.len(), 2, "one per broadcast, each said once");
        assert!(pairs.iter().all(|h| h.confidence_pct == 10));
        assert_ne!(pairs[0].broadcast.unwrap().handle, pairs[1].broadcast.unwrap().handle);
    }

    #[test]
    fn a_link_on_air_with_no_broadcast_heard_is_proposed_once() {
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        let mut got = Vec::new();
        for seq in 0..40u32 {
            got.extend(run(&mut c, &elrs(seq, "ISM2G4", 4_000)));
        }
        let kinds: Vec<Candidate> = got.iter().map(|h| h.candidate).collect();
        assert_eq!(kinds, [Candidate::ContinuingEmitter, Candidate::ControlLinkWithoutBroadcast]);
        let h = got[1];
        assert_eq!((h.confidence_pct, h.broadcast, h.at_us), (15, None, 10_000_000));
        assert_eq!(h.alternatives, [Alternative::BroadcastNotReceivedHere, Alternative::NoBroadcastToReceive, Alternative::AnotherSignalThatMatchesTheRule]);
    }

    #[test]
    fn a_single_broadcast_frame_is_enough_to_withhold_the_no_broadcast_hypothesis() {
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        let mut got = Vec::new();
        for seq in 0..40u32 {
            got.extend(run(&mut c, &elrs(seq, "ISM2G4", 4_000)));
            if seq == 10 {
                c.broadcast(Source::RemoteId, 1, 4_100_000, |h| got.push(h)); // heard once, never again
            }
        }
        assert_eq!(got.iter().map(|h| h.candidate).collect::<Vec<_>>(), [Candidate::ContinuingEmitter]);
    }

    #[test]
    fn an_unknown_hopper_is_never_treated_as_a_control_link() {
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        let mut got = Vec::new();
        for seq in 0..40u32 {
            got.extend(run(&mut c, &unknown(seq)));
            c.broadcast(Source::RemoteId, 5, seq as u64 * WINDOW_US + 100_000, |h| got.push(h));
        }
        assert_eq!(got.iter().map(|h| h.candidate).collect::<Vec<_>>(), [Candidate::ContinuingEmitter]);
        assert_eq!(got[0].emitter.rule, Some(RuleRef { name: "unknown-frequency-hopper", version: 1 }));
    }

    #[test]
    fn tick_drops_what_has_stopped() {
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        run(&mut c, &elrs(0, "ISM2G4", 4_000));
        c.broadcast(Source::RemoteId, 5, 100_000, |_| {});
        c.broadcast(Source::ElrsSignature, 6, 100_000, |_| panic!("not a broadcast source"));
        assert_eq!(c.live(), 2);
        c.tick(1_800_000, |_| {});
        assert_eq!(c.live(), 2, "1.4 s after the window ended: inside the gap");
        c.tick(2_000_000, |_| {});
        assert_eq!(c.live(), 1, "the emitter has stopped; the broadcast has 5 s");
        c.tick(5_200_000, |_| {});
        assert_eq!(c.live(), 0);
    }

    #[test]
    fn a_full_table_loses_new_activities_and_counts_them() {
        assert!(Correlator::<0>::new(Config::default()).is_none());
        assert!(Correlator::<33>::new(Config::default()).is_none());
        let mut c = Correlator::<2>::new(Config::default()).unwrap();
        run(&mut c, &elrs(0, "ISM2G4", 4_000));
        run(&mut c, &elrs(0, "ISM2G4", 2_000));
        run(&mut c, &elrs(0, "EU868", 20_000));
        c.broadcast(Source::RemoteId, 5, 100_000, |_| {});
        assert_eq!((c.live(), c.dropped()), (2, 2));
    }

    #[test]
    fn no_hypothesis_may_open_an_alert_or_exceeds_its_ceiling() {
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        let mut got = Vec::new();
        for seq in 0..60u32 {
            got.extend(run(&mut c, &elrs(seq, "ISM2G4", 4_000)));
            got.extend(run(&mut c, &elrs(seq, "EU868", 20_000)));
            got.extend(run(&mut c, &unknown(seq)));
            if seq >= 30 {
                c.broadcast(Source::RemoteId, 5, seq as u64 * WINDOW_US + 100_000, |h| got.push(h));
            }
        }
        let has = |k| got.iter().any(|h| h.candidate == k);
        assert!(has(Candidate::ContinuingEmitter) && has(Candidate::BroadcastWithControlLink) && has(Candidate::ControlLinkWithoutBroadcast));
        for h in &got {
            assert!(!h.may_open_alert() && !h.establishes_identity());
            assert!(h.confidence_pct <= h.candidate.max_confidence() && h.confidence_pct <= 60);
            assert!(!h.alternatives.is_empty(), "every hypothesis names what it could not rule out");
            assert_eq!((h.method.name, EVIDENCE_CLASS), ("rf-correlate", "Inferred"));
        }
    }
}
