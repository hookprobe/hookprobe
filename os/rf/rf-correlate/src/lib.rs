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
//! | [`Candidate::ControlLinkWithSteadyEmitter`] | An ExpressLRS control link and a steady emitter that was seen to come on air have been on air together for some time, and are two links of one system | The link's firings and the steady emitter's |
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
//! - **A steady emitter beside a control link is not a video link.** The steady rule
//!   matches every transmitter that never pauses, and two transmitters on air together
//!   are, most of the time, unrelated. Two things keep the fourth hypothesis from pairing
//!   a link with the band's permanent background: the steady emitter must have been seen
//!   to come on air (an emitter that was there when watching began never qualifies), and
//!   the two must overlap for some time. Its confidence is the lowest of the four, and
//!   lower still when the two did not come on air close together or when there is more
//!   than one candidate. Nothing is read from either signal: the pairing rests on times.
//!
//! Only an ExpressLRS detection counts as a control link for the last three hypotheses.
//! An unknown frequency hopper does not: that rule also matches Bluetooth.
//!
//! The correlator learns when watching began from the first thing it is told, so the
//! caller should [`tick`](Correlator::tick) it from the start, not only once something is
//! on air.
//!
//! **Tested on synthetic detections only.** `no_std`, no heap, integer arithmetic only.

use rf_evidence::{RuleRef, Source};
use spectrum_ingest::{Detection, SteadyDetection};

/// The method every hypothesis names, as the schema requires.
pub const METHOD_NAME: &str = "rf-correlate";
pub const METHOD_VERSION: u16 = 2;
/// The class of every record this crate could give rise to (ADR 0089 D2).
pub const EVIDENCE_CLASS: &str = "Inferred";

/// The highest confidence each hypothesis may carry, 0 to 100.
pub const MAX_CONTINUING: u8 = 60;
pub const MAX_WITH_BROADCAST: u8 = 30;
pub const MAX_WITHOUT_BROADCAST: u8 = 25;
pub const MAX_WITH_STEADY: u8 = 20;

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
    /// A steady emitter first seen less than this after watching began may have been on
    /// air before it, so it was not seen to come on air, microseconds. It must be longer
    /// than one window of the steady detector.
    pub onset_guard_us: u64,
    /// A link and a steady emitter that came on air within this of each other came on
    /// air together, microseconds.
    pub onset_tol_us: u64,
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
            onset_guard_us: 1_000_000,
            onset_tol_us: 3_000_000,
        }
    }
}

/// What a hypothesis proposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Candidate {
    ContinuingEmitter,
    BroadcastWithControlLink,
    ControlLinkWithoutBroadcast,
    ControlLinkWithSteadyEmitter,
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
            Candidate::ControlLinkWithSteadyEmitter => &[Alternative::UnrelatedTransmitters, Alternative::AnotherSignalThatMatchesTheRule],
        }
    }

    /// The highest confidence a hypothesis of this kind may carry.
    pub const fn max_confidence(self) -> u8 {
        match self {
            Candidate::ContinuingEmitter => MAX_CONTINUING,
            Candidate::BroadcastWithControlLink => MAX_WITH_BROADCAST,
            Candidate::ControlLinkWithoutBroadcast => MAX_WITHOUT_BROADCAST,
            Candidate::ControlLinkWithSteadyEmitter => MAX_WITH_STEADY,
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
    /// The first and last window the rule fired in (both 0 for a broadcast and for a
    /// steady emitter, whose windows are its detector's own).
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
    /// The steady emitter it rests on, for [`Candidate::ControlLinkWithSteadyEmitter`].
    /// Its `first_seen_us` is when its span was first measured, not when its rule fired.
    pub steady: Option<Support>,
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
    Steady { rule: RuleRef, low_hz: u64, high_hz: u64 },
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
            Kind::Emitter { rule, .. } | Kind::Steady { rule, .. } => (Some(rule), None),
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

    fn is_steady(&self) -> bool {
        matches!(self.kind, Kind::Steady { .. })
    }

    const fn fresh(source: Source, kind: Kind, first_us: u64, last_us: u64) -> Self {
        Activity {
            source,
            kind,
            first_us,
            last_us,
            sightings: 1,
            first_window: 0,
            last_window: 0,
            concurrent_now: 0,
            concurrent_max: 0,
            continuing_reported: false,
            without_broadcast_reported: false,
            heard_a_broadcast: false,
            paired: 0,
        }
    }
}

/// The correlator, following at most `A` activities at once (`A` up to 32).
pub struct Correlator<const A: usize> {
    cfg: Config,
    acts: [Option<Activity>; A],
    dropped: u32,
    /// The earliest time anything told to this correlator spoke of.
    since_us: Option<u64>,
}

impl<const A: usize> Correlator<A> {
    /// `None` if `A` is zero or above 32.
    pub fn new(cfg: Config) -> Option<Self> {
        (A >= 1 && A <= 32).then_some(Correlator { cfg, acts: [None; A], dropped: 0, since_us: None })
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

    /// When watching began, as far as this correlator was told: the earliest time any
    /// input spoke of.
    pub fn watching_since(&self) -> Option<u64> {
        self.since_us
    }

    fn told_of(&mut self, t_us: u64) {
        self.since_us = Some(self.since_us.map_or(t_us, |s| core::cmp::min(s, t_us)));
    }

    /// The steady-emitter rule fired on a span. Evidence that describes no emitter, or
    /// comes from another rule, is ignored. A span that stopped and came back is a new
    /// activity: its detector gives it a new first sighting.
    pub fn steady(&mut self, s: &SteadyDetection, mut sink: impl FnMut(Hypothesis)) {
        let Some(em) = s.evidence.emitter else { return };
        if s.evidence.source != Source::SteadyEmitter {
            return;
        }
        let (first_us, now_us) = (s.found.first_seen_us, s.found.window_start_us);
        self.told_of(first_us);
        self.expire(now_us);
        let same = |a: &Activity| match a.kind {
            Kind::Steady { rule, low_hz, high_hz } => rule == em.rule && a.first_us == first_us && low_hz <= em.band_high_hz && em.band_low_hz <= high_hz,
            _ => false,
        };
        match self.acts.iter_mut().flatten().find(|a| same(a)) {
            Some(a) => {
                a.sightings += 1;
                a.last_us = core::cmp::max(a.last_us, now_us);
                a.kind = Kind::Steady { rule: em.rule, low_hz: em.band_low_hz, high_hz: em.band_high_hz };
            }
            None => {
                let kind = Kind::Steady { rule: em.rule, low_hz: em.band_low_hz, high_hz: em.band_high_hz };
                if self.insert(Activity::fresh(Source::SteadyEmitter, kind, first_us, core::cmp::max(first_us, now_us))).is_none() {
                    return;
                }
            }
        }
        for i in 0..A {
            self.judge(i, now_us, &mut sink);
        }
    }

    /// A Layer-3 rule fired on a window. Evidence that describes no emitter is ignored.
    pub fn detection(&mut self, d: &Detection, mut sink: impl FnMut(Hypothesis)) {
        let Some(em) = d.evidence.emitter else { return };
        let end_us = d.window.start_us + d.window.length_us as u64;
        self.told_of(d.window.start_us);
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
            Kind::Broadcast { .. } | Kind::Steady { .. } => false,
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
        self.told_of(t_us);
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
        self.told_of(now_us);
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
        // a steady emitter is followed by its own detector and judged from the link's side
        if a.is_broadcast() || a.is_steady() || a.sightings < self.cfg.min_firings {
            return;
        }
        let method = RuleRef { name: METHOD_NAME, version: METHOD_VERSION };
        let hypothesis = |candidate: Candidate, a: &Activity, other: Option<Support>, confidence: u8| Hypothesis {
            candidate,
            alternatives: candidate.alternatives(),
            emitter: a.support(),
            broadcast: other.filter(|_| candidate == Candidate::BroadcastWithControlLink),
            steady: other.filter(|_| candidate == Candidate::ControlLinkWithSteadyEmitter),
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

        // the remaining three concern a control link, which only ExpressLRS is known to be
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
            // a steady emitter that was seen to come on air, on air together with the link
            let came_on_air = |x: &Activity| x.is_steady() && self.since_us.is_some_and(|s| x.first_us >= s.saturating_add(self.cfg.onset_guard_us));
            let steadies = self.acts.iter().flatten().filter(|x| came_on_air(x)).count();
            for (j, b) in self.acts.iter().enumerate() {
                let Some(b) = b else { continue };
                let overlap = core::cmp::min(a.last_us, b.last_us).saturating_sub(core::cmp::max(a.first_us, b.first_us));
                if came_on_air(b) && overlap >= self.cfg.min_overlap_us && a.paired & (1 << j) == 0 {
                    a.paired |= 1 << j;
                    // together is more than merely overlapping; more than one candidate and it is a guess
                    let together = a.first_us.abs_diff(b.first_us) <= self.cfg.onset_tol_us;
                    let base = if together { 20 } else { 10 };
                    let confidence = if links == 1 && steadies == 1 { base } else { base / 2 };
                    sink(hypothesis(Candidate::ControlLinkWithSteadyEmitter, &a, Some(b.support()), confidence));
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
    use elrs_detector::{sim, Burst, DOMAINS};
    use hop_detector::Classification;
    use rf_evidence::Provenance;
    use spectrum_ingest::{Group, WindowRef};

    const WINDOW_US: u64 = 400_000;

    fn window(seq: u32) -> WindowRef {
        WindowRef { seq, start_us: seq as u64 * WINDOW_US, length_us: WINDOW_US as u32 }
    }

    /// Classify a burst list with the real detectors and wrap the result as the pipeline would.
    fn detection(seq: u32, bursts: &[Burst]) -> Detection {
        let found = hop_detector::classify(bursts, &elrs_detector::Config::default(), &hop_detector::Config::default()).expect("a detection");
        let provenance = Provenance { sensor_id: 7, rx_time_us: bursts[0].t_us, time_uncertainty_us: 84 };
        let group = Group { bursts: bursts.len() as u16, interval_us: 0, fill_pct: 100, low_hz: 0, high_hz: 0 };
        let evidence = rf_evidence::from_classification(&found, provenance);
        assert_eq!(matches!(found, Classification::ExpressLrs(_)), evidence.source == Source::ElrsSignature);
        Detection { window: window(seq), group, evidence }
    }

    /// An ExpressLRS link firing in window `seq`: 100 packets at `interval` µs.
    fn elrs(seq: u32, domain: &str, interval: u64) -> Detection {
        let dom = DOMAINS.iter().find(|d| d.name == domain).unwrap();
        let t0 = seq as u64 * WINDOW_US;
        let bursts: Vec<Burst> = (0..100u64).map(|n| Burst { t_us: t0 + n * interval, freq_hz: dom.channel_hz(sim::hop_channel(0xABCD, n / 4, dom.channels)) }).collect();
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
        assert_eq!(h.method, RuleRef { name: "rf-correlate", version: 2 });
        assert!(h.alternatives.contains(&Alternative::SeveralEmittersWithTheSameSettings));
        assert_eq!(
            h.emitter,
            Support {
                source: Source::ElrsSignature,
                rule: Some(RuleRef { name: "expresslrs-fhss", version: 2 }),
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

    /// The steady rule firing on a span first measured at `first_seen_us`, for the window
    /// that starts at `window_start_us`.
    fn steady_at(first_seen_us: u64, window_start_us: u64, centre_hz: u64) -> SteadyDetection {
        let found = steady_detector::Steady {
            window_start_us,
            first_seen_us,
            centre_hz,
            width_hz: 6_000_000,
            level_db10: 150,
            duty_pct: 100,
            steady_windows: 3 + ((window_start_us - first_seen_us) / WINDOW_US) as u16,
            confidence: steady_detector::Confidence::Low,
            plan: None,
        };
        let provenance = Provenance { sensor_id: 7, rx_time_us: window_start_us, time_uncertainty_us: 84 };
        SteadyDetection { found, evidence: rf_evidence::from_steady(&found, provenance) }
    }

    /// Watching from 0. A link fires from window `link_from` on; a steady emitter first
    /// measured at `steady_first` fires in every window from `steady_first` + 1.2 s on.
    /// `windows` windows in all.
    fn link_and_steady(c: &mut Correlator<8>, link_from: u32, steady_first: Option<u64>, windows: u32) -> Vec<Hypothesis> {
        let mut got = Vec::new();
        c.tick(0, |h| got.push(h));
        for seq in 0..windows {
            let start = seq as u64 * WINDOW_US;
            if seq >= link_from {
                got.extend(run(c, &elrs(seq, "ISM2G4", 4_000)));
            }
            if let Some(first) = steady_first {
                if start >= first + 3 * WINDOW_US {
                    c.steady(&steady_at(first, start, 5_800_000_000), |h| got.push(h));
                }
            }
        }
        got
    }

    #[test]
    fn a_link_and_a_steady_emitter_that_come_on_air_together_are_proposed_as_one_system() {
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        // the link from 2.0 s, the steady emitter first measured at 2.4 s
        let got = link_and_steady(&mut c, 5, Some(2_400_000), 20);
        assert_eq!(c.watching_since(), Some(0));
        let kinds: Vec<Candidate> = got.iter().map(|h| h.candidate).collect();
        assert_eq!(kinds, [Candidate::ContinuingEmitter, Candidate::ControlLinkWithSteadyEmitter]);
        let h = got[1];
        assert_eq!((h.confidence_pct, h.broadcast, h.concurrent), (20, None, 1));
        assert_eq!(h.emitter.source, Source::ElrsSignature);
        let s = h.steady.unwrap();
        assert_eq!((s.source, s.rule, s.handle), (Source::SteadyEmitter, Some(RuleRef { name: "steady-emitter", version: 1 }), None));
        // it rests on when the span was first measured, not on when its rule fired
        assert_eq!((s.first_seen_us, s.last_seen_us, s.sightings), (2_400_000, 4_400_000, 3));
        // said as soon as the two had been on air together for two seconds, and once
        assert_eq!(h.at_us, 4_400_000);
        assert_eq!(h.alternatives, [Alternative::UnrelatedTransmitters, Alternative::AnotherSignalThatMatchesTheRule]);
        assert!(!h.may_open_alert() && !h.establishes_identity());
    }

    #[test]
    fn a_steady_emitter_that_was_there_when_watching_began_is_never_paired() {
        // first measured in the very first window: it may have been on air for years
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        let got = link_and_steady(&mut c, 5, Some(0), 20);
        assert!(got.iter().all(|h| h.candidate != Candidate::ControlLinkWithSteadyEmitter), "{got:?}");
        assert_eq!(c.live(), 2, "it is followed all the same");

        // inside the guard: one window after watching began is still too soon to tell
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        let got = link_and_steady(&mut c, 5, Some(800_000), 20);
        assert!(got.iter().all(|h| h.candidate != Candidate::ControlLinkWithSteadyEmitter));

        // and a correlator that was told nothing before the emitter cannot know either
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        let mut got = Vec::new();
        for seq in 10..30u32 {
            let start = seq as u64 * WINDOW_US;
            c.steady(&steady_at(4_000_000, start, 5_800_000_000), |h| got.push(h));
            got.extend(run(&mut c, &elrs(seq, "ISM2G4", 4_000)));
        }
        assert_eq!(c.watching_since(), Some(4_000_000));
        assert!(got.iter().all(|h| h.candidate != Candidate::ControlLinkWithSteadyEmitter));
    }

    #[test]
    fn a_steady_emitter_that_comes_on_air_long_after_the_link_is_paired_with_less_confidence() {
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        // the link from 2.0 s, the steady emitter from 8.0 s: six seconds apart
        let got = link_and_steady(&mut c, 5, Some(8_000_000), 30);
        let pairs: Vec<&Hypothesis> = got.iter().filter(|h| h.candidate == Candidate::ControlLinkWithSteadyEmitter).collect();
        assert_eq!(pairs.len(), 1);
        assert_eq!((pairs[0].confidence_pct, pairs[0].at_us), (10, 10_000_000));
    }

    #[test]
    fn with_two_steady_emitters_the_pairing_is_a_guess_and_says_so() {
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        let mut got = Vec::new();
        c.tick(0, |_| {});
        for seq in 5..20u32 {
            let start = seq as u64 * WINDOW_US;
            got.extend(run(&mut c, &elrs(seq, "ISM2G4", 4_000)));
            if seq >= 9 {
                c.steady(&steady_at(2_400_000, start, 5_800_000_000), |h| got.push(h));
                c.steady(&steady_at(2_400_000, start, 5_840_000_000), |h| got.push(h));
            }
        }
        let pairs: Vec<&Hypothesis> = got.iter().filter(|h| h.candidate == Candidate::ControlLinkWithSteadyEmitter).collect();
        assert_eq!(pairs.len(), 2, "one per steady emitter, each said once");
        assert!(pairs.iter().all(|h| h.confidence_pct == 10));
        assert_eq!(c.live(), 3, "two spans in different places are two activities");
    }

    #[test]
    fn a_steady_emitter_alone_or_beside_an_unknown_hopper_forms_no_hypothesis_of_its_own() {
        // alone: its own detector follows it, so there is nothing for this stage to add
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        let mut got = Vec::new();
        c.tick(0, |_| {});
        for seq in 9..40u32 {
            c.steady(&steady_at(2_400_000, seq as u64 * WINDOW_US, 5_800_000_000), |h| got.push(h));
        }
        assert!(got.is_empty(), "{got:?}");
        assert_eq!(c.activities().next().unwrap().sightings, 31);

        // beside a hopper of unknown protocol: that rule also matches Bluetooth
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        let mut got = Vec::new();
        c.tick(0, |_| {});
        for seq in 5..40u32 {
            got.extend(run(&mut c, &unknown(seq)));
            if seq >= 9 {
                c.steady(&steady_at(2_400_000, seq as u64 * WINDOW_US, 5_800_000_000), |h| got.push(h));
            }
        }
        assert_eq!(got.iter().map(|h| h.candidate).collect::<Vec<_>>(), [Candidate::ContinuingEmitter]);
    }

    #[test]
    fn a_steady_emitter_that_stops_and_returns_is_a_new_activity_and_may_be_paired_again() {
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        let mut got = Vec::new();
        c.tick(0, |_| {});
        for seq in 5..60u32 {
            let start = seq as u64 * WINDOW_US;
            got.extend(run(&mut c, &elrs(seq, "ISM2G4", 4_000)));
            // on air from 2.4 s to 8 s, then again from 14 s: its detector starts it afresh
            if (9..20).contains(&seq) {
                c.steady(&steady_at(2_400_000, start, 5_800_000_000), |h| got.push(h));
            }
            if seq >= 38 {
                c.steady(&steady_at(14_000_000, start, 5_800_000_000), |h| got.push(h));
            }
            if seq == 30 {
                assert_eq!(c.live(), 1, "the first run has been dropped");
            }
        }
        let pairs: Vec<&Hypothesis> = got.iter().filter(|h| h.candidate == Candidate::ControlLinkWithSteadyEmitter).collect();
        assert_eq!(pairs.len(), 2);
        assert_eq!((pairs[0].steady.unwrap().first_seen_us, pairs[0].confidence_pct), (2_400_000, 20));
        assert_eq!((pairs[1].steady.unwrap().first_seen_us, pairs[1].confidence_pct), (14_000_000, 10), "twelve seconds after the link");
    }

    #[test]
    fn evidence_that_is_not_a_steady_emitter_is_not_taken_for_one() {
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        let mut s = steady_at(2_400_000, 3_600_000, 5_800_000_000);
        s.evidence.source = Source::UnknownHopper;
        c.steady(&s, |_| panic!("nothing to say"));
        let mut s = steady_at(2_400_000, 3_600_000, 5_800_000_000);
        s.evidence.emitter = None;
        c.steady(&s, |_| panic!("nothing to say"));
        assert_eq!((c.live(), c.watching_since()), (0, None));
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
            if seq >= 13 {
                c.steady(&steady_at(4_000_000, seq as u64 * WINDOW_US, 5_800_000_000), |h| got.push(h));
            }
        }
        let has = |k| got.iter().any(|h| h.candidate == k);
        assert!(has(Candidate::ContinuingEmitter) && has(Candidate::BroadcastWithControlLink) && has(Candidate::ControlLinkWithoutBroadcast));
        assert!(has(Candidate::ControlLinkWithSteadyEmitter));
        for h in &got {
            assert!(!h.may_open_alert() && !h.establishes_identity());
            assert!(h.confidence_pct <= h.candidate.max_confidence() && h.confidence_pct <= 60);
            assert!(!h.alternatives.is_empty(), "every hypothesis names what it could not rule out");
            assert_eq!((h.method.name, EVIDENCE_CLASS), ("rf-correlate", "Inferred"));
        }
    }
}
