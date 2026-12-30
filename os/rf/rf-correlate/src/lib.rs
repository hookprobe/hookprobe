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
//! | [`Candidate::ControlLinkWithPeriodicEmitter`] | The same, for an emitter that switches on and off at a fixed period | The link's firings and the periodic emitter's |
//! | [`Candidate::EmitterAtTwoReceivers`] | The firings of one rule with matching settings at two receivers, on air together for some time, are one transmitter that both heard | Each receiver's firings, apart |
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
//!   the two must overlap for some time. Its confidence is low, and
//!   lower still when the two did not come on air close together or when there is more
//!   than one candidate. Nothing is read from either signal: the pairing rests on times.
//! - **Nor is an emitter that keeps a period.** The periodic rule matches every
//!   transmitter with a fixed frame timing, and there are more of those than of
//!   transmitters that never pause. It is paired on the same two conditions, with the
//!   lowest confidence of all. No frame timing is compared with anything: the
//!   period only tells one such emitter from another where two receivers measured it.
//!   A steady emitter and a periodic one that both came on air beside a link are two
//!   candidates for one place, and each pairing says so by its confidence.
//!
//! - **Two receivers that hear matching settings have not been shown to hear one
//!   transmitter.** The sixth hypothesis proposes it and joins nothing: each receiver's
//!   firings stay an activity of their own, with their own hypotheses, and
//!   [`Hypothesis::elsewhere`] only names the other. Two transmitters with the same
//!   settings, one near each receiver, give the same hypothesis, and it says so first
//!   among its alternatives. It is made once for a pair of activities; three receivers
//!   are three pairs.
//!
//! Only an ExpressLRS detection counts as a control link for the four hypotheses about
//! one. An unknown frequency hopper does not: that rule also matches Bluetooth.
//!
//! The correlator learns when watching began from the first thing it is told, so the
//! caller should [`tick`](Correlator::tick) it from the start, not only once something is
//! on air.
//!
//! ## More than one receiver, more than one clock
//!
//! Every time told to one correlator is on one timeline. A firing or a broadcast that was
//! timed by another clock is handed over with [`Placed`]: which receiver heard it, where
//! it lies on that timeline, and how far that may be from the truth.
//!
//! - **Two things are said to have overlapped only for the time they surely did**, with
//!   both bounds against them. A pairing that needs two seconds of overlap needs two
//!   seconds that no error within the bounds can take away.
//! - **"No broadcast was heard" gives way to a frame that may have been heard** while the
//!   link was on air, within the bounds.
//! - **Nothing is dropped as stopped until it surely has.**
//! - **A rule's firings are followed for each receiver apart.** Two receivers that hear one
//!   link give two activities and two hypotheses, each resting on its own receiver's
//!   firings and each saying in [`Hypothesis::receivers`] how many receivers had a
//!   matching activity then. Nothing joins them: matching settings are a similarity, not
//!   a key. They are counted as one link, not two, where a pairing asks how many links
//!   there are. Once the two have surely been on air together for
//!   [`Config::min_overlap_us`], [`Candidate::EmitterAtTwoReceivers`] proposes that they
//!   are one transmitter, and still joins nothing.
//! - **A bound is the caller's statement.** A clock further off than its bound gives a
//!   wrong pairing, and nothing here can tell.
//! - **Receiver 0 is the correlator's own**: the node that reads spectra itself. When
//!   its watching began is learned from what receiver 0 is told and from
//!   [`tick`](Correlator::tick), never from another receiver's inputs, which say
//!   nothing of when the node began to read spectra.
//! - **A steady emitter another receiver measured** comes in with
//!   [`steady_placed`](Correlator::steady_placed). Whether it was seen to come on air
//!   is then that receiver's matter: the caller states since when the receiver's
//!   reports are known to be whole ([`SteadyPlaced::whole_since_us`]). With no such
//!   statement the emitter is followed and never paired. One steady emitter heard by
//!   two receivers is two activities and may give two pairings, each on its own
//!   receiver's times; it is counted once where a pairing asks how many there are.
//!   The same holds for a periodic emitter and
//!   [`periodic_placed`](Correlator::periodic_placed); there, two receivers measured
//!   one emitter only if their periods agree within [`Config::interval_tol_us`].
//!
//! **Tested on synthetic detections only.** `no_std`, no heap, integer arithmetic only.

use rf_evidence::{RuleRef, Source};
use rf_evidence::RfEvidence;
use spectrum_ingest::{Detection, PeriodicDetection, SteadyDetection};

/// The method every hypothesis names, as the schema requires.
pub const METHOD_NAME: &str = "rf-correlate";
pub const METHOD_VERSION: u16 = 6;
/// The class of every record this crate could give rise to (ADR 0089 D2).
pub const EVIDENCE_CLASS: &str = "Inferred";

/// The highest confidence each hypothesis may carry, 0 to 100.
pub const MAX_CONTINUING: u8 = 60;
pub const MAX_WITH_BROADCAST: u8 = 30;
pub const MAX_WITHOUT_BROADCAST: u8 = 25;
pub const MAX_WITH_STEADY: u8 = 20;
pub const MAX_WITH_PERIODIC: u8 = 16;
pub const MAX_AT_TWO_RECEIVERS: u8 = 20;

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

/// Where a firing or a broadcast frame lies on the one timeline every input of a
/// correlator shares, and which receiver heard it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Placed {
    /// The receiver that heard it: the caller's own number for it.
    pub receiver: u8,
    /// For a firing, the start of its window; for a broadcast frame, its reception.
    /// Microseconds on the shared timeline.
    pub at_us: u64,
    /// How far `at_us` may be from the truth, either way, microseconds.
    pub bound_us: u64,
}

/// Where a span that another receiver measured lies on the shared timeline: a steady
/// emitter, or one that keeps a period.
///
/// The detection's own times are on its receiver's clock and are used only to tell one
/// span from the next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SteadyPlaced {
    /// The receiver that measured the span: the caller's own number for it.
    pub receiver: u8,
    /// Which run of the receiver's clock the detection's own times are on: a sensor
    /// unit's boot number. A span of another run is another span.
    pub clock_run: u32,
    /// The start of the window the span was first seen in, microseconds on the shared
    /// timeline, and how far that may be from the truth, either way.
    pub first_seen_us: u64,
    pub first_bound_us: u64,
    /// The start of the window the rule fired on, and its bound.
    pub at_us: u64,
    pub bound_us: u64,
    /// The moment, on the shared timeline, by which the receiver was surely measuring
    /// and from which every report of it is known to have arrived: no restart, no
    /// report lost on the way, none the receiver says it dropped. `None` if the caller
    /// cannot say. A span first seen less than [`Config::onset_guard_us`] after it,
    /// with its bound against it, was not seen to come on air.
    pub whole_since_us: Option<u64>,
}

/// What a hypothesis proposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Candidate {
    ContinuingEmitter,
    BroadcastWithControlLink,
    ControlLinkWithoutBroadcast,
    ControlLinkWithSteadyEmitter,
    ControlLinkWithPeriodicEmitter,
    EmitterAtTwoReceivers,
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
            Candidate::ControlLinkWithSteadyEmitter | Candidate::ControlLinkWithPeriodicEmitter => {
                &[Alternative::UnrelatedTransmitters, Alternative::AnotherSignalThatMatchesTheRule]
            }
            Candidate::EmitterAtTwoReceivers => &[Alternative::SeveralEmittersWithTheSameSettings, Alternative::AnotherSignalThatMatchesTheRule],
        }
    }

    /// The highest confidence a hypothesis of this kind may carry.
    pub const fn max_confidence(self) -> u8 {
        match self {
            Candidate::ContinuingEmitter => MAX_CONTINUING,
            Candidate::BroadcastWithControlLink => MAX_WITH_BROADCAST,
            Candidate::ControlLinkWithoutBroadcast => MAX_WITHOUT_BROADCAST,
            Candidate::ControlLinkWithSteadyEmitter => MAX_WITH_STEADY,
            Candidate::ControlLinkWithPeriodicEmitter => MAX_WITH_PERIODIC,
            Candidate::EmitterAtTwoReceivers => MAX_AT_TWO_RECEIVERS,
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
    /// The receiver whose firings these are; for a broadcast, the receiver of its first
    /// frame.
    pub receiver: u8,
    pub first_seen_us: u64,
    pub last_seen_us: u64,
    /// How far each of the two times may be from the truth, either way, microseconds.
    pub first_bound_us: u64,
    pub last_bound_us: u64,
    /// Windows the rule fired in, or broadcast frames heard.
    pub sightings: u32,
    /// The first and last window the rule fired in (both 0 for a broadcast and for a
    /// steady or periodic emitter, whose windows are its detector's own).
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
    /// The periodic emitter it rests on, for
    /// [`Candidate::ControlLinkWithPeriodicEmitter`], with the same meaning of its times.
    pub periodic: Option<Support>,
    /// The other receiver's firings it rests on, for
    /// [`Candidate::EmitterAtTwoReceivers`]. They stay that receiver's own activity:
    /// the hypothesis joins nothing.
    pub elsewhere: Option<Support>,
    /// The most firings with these settings seen in a single window. Above 1, the
    /// "several emitters" alternative has direct support.
    pub concurrent: u8,
    /// Receivers that had an activity with these settings which may have been on air at
    /// the same time, this one's included, when the hypothesis was formed. A receiver that
    /// reports later is not in it.
    pub receivers: u8,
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
    /// A span a steady or a periodic rule fired on; the activity's source says which.
    /// `own_first_us` and `clock_run` tell one span from the next on its receiver's own
    /// clock. `came_on_air` is the answer for a span another receiver measured, fixed
    /// when it was first told; `None` for the node's own, which is judged against when
    /// the node's watching began. `period_us` is the period last measured, `None` for a
    /// steady emitter.
    Span { rule: RuleRef, low_hz: u64, high_hz: u64, own_first_us: u64, clock_run: u32, came_on_air: Option<bool>, period_us: Option<u32> },
}

#[derive(Clone, Copy)]
struct Activity {
    source: Source,
    kind: Kind,
    receiver: u8,
    first_us: u64,
    last_us: u64,
    first_bound_us: u64,
    last_bound_us: u64,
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
    /// Slots it has been paired with: a broadcast, a span, or the same settings at
    /// another receiver.
    paired: u32,
}

impl Activity {
    fn support(&self) -> Support {
        let (rule, handle) = match self.kind {
            Kind::Emitter { rule, .. } | Kind::Span { rule, .. } => (Some(rule), None),
            Kind::Broadcast { handle } => (None, Some(handle)),
        };
        Support {
            source: self.source,
            rule,
            handle,
            receiver: self.receiver,
            first_seen_us: self.first_us,
            last_seen_us: self.last_us,
            first_bound_us: self.first_bound_us,
            last_bound_us: self.last_bound_us,
            sightings: self.sightings,
            first_window: self.first_window,
            last_window: self.last_window,
        }
    }

    fn is_broadcast(&self) -> bool {
        matches!(self.kind, Kind::Broadcast { .. })
    }

    fn is_span(&self) -> bool {
        matches!(self.kind, Kind::Span { .. })
    }

    /// The latest it can have begun and the earliest it can have been seen last.
    fn latest_first(&self) -> u64 {
        self.first_us.saturating_add(self.first_bound_us)
    }

    fn earliest_first(&self) -> u64 {
        self.first_us.saturating_sub(self.first_bound_us)
    }

    fn earliest_last(&self) -> u64 {
        self.last_us.saturating_sub(self.last_bound_us)
    }

    fn latest_last(&self) -> u64 {
        self.last_us.saturating_add(self.last_bound_us)
    }

    /// How long it was surely on air.
    fn sure_length_us(&self) -> u64 {
        self.earliest_last().saturating_sub(self.latest_first())
    }

    /// How long the two were surely on air together, whatever the errors within the bounds.
    fn sure_overlap_us(&self, o: &Activity) -> u64 {
        core::cmp::min(self.earliest_last(), o.earliest_last()).saturating_sub(core::cmp::max(self.latest_first(), o.latest_first()))
    }

    /// The two may have been on air at one moment.
    fn may_overlap(&self, o: &Activity) -> bool {
        o.latest_last() >= self.earliest_first() && o.earliest_first() <= self.latest_last()
    }

    /// A new last sighting, with the bound of whichever sighting is now the last.
    fn seen_until(&mut self, t_us: u64, bound_us: u64) {
        if t_us >= self.last_us {
            (self.last_us, self.last_bound_us) = (t_us, bound_us);
        }
    }

    /// The same rule with matching settings at another receiver, possibly at one time:
    /// as far as anything here can tell, one emitter heard twice.
    fn heard_also_as(&self, o: &Activity, tol_us: u32) -> bool {
        match (self.kind, o.kind) {
            (Kind::Emitter { rule, interval_us, hop_interval, low_hz, high_hz }, Kind::Emitter { rule: r, interval_us: i, hop_interval: h, low_hz: l, high_hz: u }) => {
                self.receiver != o.receiver && self.source == o.source && rule == r && interval_us.abs_diff(i) <= tol_us && hop_interval == h && low_hz <= u && l <= high_hz && self.may_overlap(o)
            }
            (Kind::Span { rule, low_hz, high_hz, period_us, .. }, Kind::Span { rule: r, low_hz: l, high_hz: u, period_us: p, .. }) => {
                // two periods that differ are two emitters; a steady emitter has none
                let periods_agree = match (period_us, p) {
                    (Some(mine), Some(theirs)) => mine.abs_diff(theirs) <= tol_us,
                    (mine, theirs) => mine == theirs,
                };
                self.receiver != o.receiver && self.source == o.source && rule == r && periods_agree && low_hz <= u && l <= high_hz && self.may_overlap(o)
            }
            _ => false,
        }
    }

    const fn fresh(source: Source, kind: Kind, receiver: u8, first_us: u64, last_us: u64, bound_us: u64) -> Self {
        Activity {
            source,
            kind,
            receiver,
            first_us,
            last_us,
            first_bound_us: bound_us,
            last_bound_us: bound_us,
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

/// What an entry for a span says of it, whichever rule fired.
struct Told {
    receiver: u8,
    clock_run: u32,
    /// When the span was first seen and when the rule fired, each with its bound.
    first: (u64, u64),
    now: (u64, u64),
    came_on_air: Option<bool>,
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

    /// When watching had surely begun, as far as this correlator was told: the earliest
    /// of the latest moments its inputs can have spoken of.
    pub fn watching_since(&self) -> Option<u64> {
        self.since_us
    }

    /// The node's own watching had surely begun by the latest moment one of its own
    /// inputs can have spoken of. Another receiver's input says nothing of it.
    fn told_of(&mut self, receiver: u8, t_us: u64, bound_us: u64) {
        if receiver != 0 {
            return;
        }
        let t_us = t_us.saturating_add(bound_us);
        self.since_us = Some(self.since_us.map_or(t_us, |s| core::cmp::min(s, t_us)));
    }

    /// The steady-emitter rule fired on a span of spectra the node reads itself.
    /// Evidence that describes no emitter, or comes from another rule, is ignored. A
    /// span that stopped and came back is a new activity: its detector gives it a new
    /// first sighting. Its times are taken as they stand, as receiver 0's.
    pub fn steady(&mut self, s: &SteadyDetection, sink: impl FnMut(Hypothesis)) {
        let (first_us, now_us) = (s.found.first_seen_us, s.found.window_start_us);
        let told = Told { receiver: 0, clock_run: 0, first: (first_us, 0), now: (now_us, 0), came_on_air: None };
        self.span_at(&s.evidence, Source::SteadyEmitter, first_us, None, told, sink)
    }

    /// The periodic-emitter rule fired on a span of spectra the node reads itself. As
    /// [`steady`](Correlator::steady) in every respect; the period measured is kept
    /// with it.
    pub fn periodic(&mut self, p: &PeriodicDetection, sink: impl FnMut(Hypothesis)) {
        let (first_us, now_us) = (p.found.first_seen_us, p.found.window_start_us);
        let told = Told { receiver: 0, clock_run: 0, first: (first_us, 0), now: (now_us, 0), came_on_air: None };
        self.span_at(&p.evidence, Source::PeriodicEmitter, first_us, Some(p.found.period_us), told, sink)
    }

    /// The periodic-emitter rule fired on a span another receiver measured. As
    /// [`steady_placed`](Correlator::steady_placed) in every respect.
    pub fn periodic_placed(&mut self, p: &PeriodicDetection, placed: SteadyPlaced, sink: impl FnMut(Hypothesis)) {
        if let Some(told) = self.told(&placed) {
            self.span_at(&p.evidence, Source::PeriodicEmitter, p.found.first_seen_us, Some(p.found.period_us), told, sink)
        }
    }

    /// The steady-emitter rule fired on a span another receiver measured, which `placed`
    /// puts on the shared timeline. The detection's own times are on that receiver's
    /// clock and tell one span from the next, no more. Receiver 0 is the node's own and
    /// is not taken here: for it, [`steady`](Correlator::steady).
    ///
    /// Whether the span was seen to come on air is settled when it is first told, from
    /// [`SteadyPlaced::whole_since_us`]; a later statement does not change it.
    pub fn steady_placed(&mut self, s: &SteadyDetection, placed: SteadyPlaced, sink: impl FnMut(Hypothesis)) {
        if let Some(told) = self.told(&placed) {
            self.span_at(&s.evidence, Source::SteadyEmitter, s.found.first_seen_us, None, told, sink)
        }
    }

    /// What `placed` says, with whether the span was seen to come on air. `None` for
    /// receiver 0, whose spans do not come in placed.
    fn told(&self, placed: &SteadyPlaced) -> Option<Told> {
        if placed.receiver == 0 {
            return None;
        }
        let guard = self.cfg.onset_guard_us;
        let came_on_air = placed.whole_since_us.is_some_and(|whole| placed.first_seen_us.saturating_sub(placed.first_bound_us) >= whole.saturating_add(guard));
        Some(Told {
            receiver: placed.receiver,
            clock_run: placed.clock_run,
            first: (placed.first_seen_us, placed.first_bound_us),
            now: (placed.at_us, placed.bound_us),
            came_on_air: Some(came_on_air),
        })
    }

    /// One rule for what stays on air fired on a span. `source` is the rule's source:
    /// evidence of another source, or that describes no emitter, is ignored.
    fn span_at(&mut self, evidence: &RfEvidence, source: Source, own_first_us: u64, period_us: Option<u32>, told: Told, mut sink: impl FnMut(Hypothesis)) {
        let Some(em) = evidence.emitter else { return };
        if evidence.source != source {
            return;
        }
        let Told { receiver, clock_run, first: (first_us, first_bound_us), now: (now_us, bound_us), came_on_air } = told;
        self.told_of(receiver, first_us, first_bound_us);
        self.expire(now_us, bound_us);
        let same = |a: &Activity| match a.kind {
            Kind::Span { rule, low_hz, high_hz, own_first_us: f, clock_run: run, .. } => {
                a.source == source && a.receiver == receiver && rule == em.rule && f == own_first_us && run == clock_run && low_hz <= em.band_high_hz && em.band_low_hz <= high_hz
            }
            _ => false,
        };
        match self.acts.iter_mut().flatten().find(|a| same(a)) {
            Some(a) => {
                a.sightings += 1;
                a.seen_until(now_us, bound_us);
                if let Kind::Span { low_hz, high_hz, period_us: held, .. } = &mut a.kind {
                    (*low_hz, *high_hz, *held) = (em.band_low_hz, em.band_high_hz, period_us);
                }
            }
            None => {
                let kind = Kind::Span { rule: em.rule, low_hz: em.band_low_hz, high_hz: em.band_high_hz, own_first_us, clock_run, came_on_air, period_us };
                let mut fresh = Activity::fresh(source, kind, receiver, first_us, first_us, first_bound_us);
                fresh.seen_until(now_us, bound_us);
                if self.insert(fresh).is_none() {
                    return;
                }
            }
        }
        for i in 0..A {
            self.judge(i, now_us, &mut sink);
        }
    }

    /// A Layer-3 rule fired on a window whose times are this correlator's own: receiver
    /// 0, known exactly. Evidence that describes no emitter is ignored.
    pub fn detection(&mut self, d: &Detection, sink: impl FnMut(Hypothesis)) {
        self.detection_placed(d, Placed { receiver: 0, at_us: d.window.start_us, bound_us: 0 }, sink)
    }

    /// A Layer-3 rule fired on a window that `placed` puts on the shared timeline.
    /// The window's own start is not used: it is on its receiver's clock.
    pub fn detection_placed(&mut self, d: &Detection, placed: Placed, mut sink: impl FnMut(Hypothesis)) {
        let Some(em) = d.evidence.emitter else { return };
        let (start_us, bound_us) = (placed.at_us, placed.bound_us);
        let end_us = start_us.saturating_add(d.window.length_us as u64);
        self.told_of(placed.receiver, start_us, bound_us);
        self.expire(start_us, bound_us);

        let tol = self.cfg.interval_tol_us;
        let same = |a: &Activity| match a.kind {
            Kind::Emitter { rule, interval_us, hop_interval, low_hz, high_hz } => {
                a.source == d.evidence.source
                    && a.receiver == placed.receiver
                    && rule == em.rule
                    && interval_us.abs_diff(em.interval_us) <= tol
                    && hop_interval == em.hop_interval
                    && low_hz <= em.band_high_hz
                    && em.band_low_hz <= high_hz
            }
            Kind::Broadcast { .. } | Kind::Span { .. } => false,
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
                a.seen_until(end_us, bound_us);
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
                    receiver: placed.receiver,
                    first_us: start_us,
                    last_us: end_us,
                    first_bound_us: bound_us,
                    last_bound_us: bound_us,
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
    pub fn broadcast(&mut self, source: Source, handle: u16, t_us: u64, sink: impl FnMut(Hypothesis)) {
        self.broadcast_placed(source, handle, Placed { receiver: 0, at_us: t_us, bound_us: 0 }, sink)
    }

    /// A location broadcast frame whose reception `placed` puts on the shared timeline.
    /// A transmitter's frames are followed under its handle whichever receiver heard them.
    pub fn broadcast_placed(&mut self, source: Source, handle: u16, placed: Placed, mut sink: impl FnMut(Hypothesis)) {
        if !matches!(source, Source::RemoteId | Source::DjiDroneId) {
            return;
        }
        let (t_us, bound_us) = (placed.at_us, placed.bound_us);
        self.told_of(placed.receiver, t_us, bound_us);
        self.expire(t_us, bound_us);
        let same = |a: &Activity| a.source == source && matches!(a.kind, Kind::Broadcast { handle: h } if h == handle);
        match self.acts.iter_mut().flatten().find(|a| same(a)) {
            Some(a) => {
                a.sightings += 1;
                a.seen_until(t_us, bound_us);
            }
            None => {
                if self.insert(Activity::fresh(source, Kind::Broadcast { handle }, placed.receiver, t_us, t_us, bound_us)).is_none() {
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
        self.told_of(0, now_us, 0);
        self.expire(now_us, 0);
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

    /// Drop what has surely stopped: not seen for longer than its gap, with the bound of
    /// the moment that says so and of its last sighting both in its favour.
    fn expire(&mut self, now_us: u64, bound_us: u64) {
        for i in 0..A {
            let Some(a) = self.acts[i] else { continue };
            let gap = if a.is_broadcast() { self.cfg.broadcast_gap_us } else { self.cfg.emitter_gap_us };
            if now_us.saturating_sub(bound_us).saturating_sub(a.latest_last()) > gap {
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
        // a steady or periodic emitter is followed by its own detector and judged from
        // the link's side
        if a.is_broadcast() || a.is_span() || a.sightings < self.cfg.min_firings {
            return;
        }
        let method = RuleRef { name: METHOD_NAME, version: METHOD_VERSION };
        let (tol, min_firings) = (self.cfg.interval_tol_us, self.cfg.min_firings);
        let also = self.acts.iter().flatten().filter(|x| x.sightings >= min_firings && a.heard_also_as(x, tol)).count();
        let receivers = core::cmp::min(1 + also, u8::MAX as usize) as u8;
        let hypothesis = |candidate: Candidate, a: &Activity, other: Option<Support>, confidence: u8| Hypothesis {
            candidate,
            alternatives: candidate.alternatives(),
            emitter: a.support(),
            broadcast: other.filter(|_| candidate == Candidate::BroadcastWithControlLink),
            steady: other.filter(|_| candidate == Candidate::ControlLinkWithSteadyEmitter),
            periodic: other.filter(|_| candidate == Candidate::ControlLinkWithPeriodicEmitter),
            elsewhere: other.filter(|_| candidate == Candidate::EmitterAtTwoReceivers),
            concurrent: a.concurrent_max,
            receivers,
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

        // The same settings at another receiver, surely on air together for long enough:
        // proposed as one transmitter heard twice, once for the pair, by whichever of the
        // two is judged first. Both stay activities of their own.
        let mut pairs = 0u32;
        for (j, x) in self.acts.iter().enumerate() {
            let Some(x) = x else { continue };
            if j == i || x.sightings < min_firings || a.paired & (1 << j) != 0 || !a.heard_also_as(x, tol) || a.sure_overlap_us(x) < self.cfg.min_overlap_us {
                continue;
            }
            a.paired |= 1 << j;
            pairs |= 1 << j;
            // a rule that names a protocol says more than one that names none; coming on
            // air together says more than overlapping; and a receiver that had two firings
            // in one window has shown that more than one transmitter has these settings
            let apart = a.first_us.abs_diff(x.first_us).saturating_add(a.first_bound_us).saturating_add(x.first_bound_us);
            let mut confidence = if a.source == Source::ElrsSignature { MAX_AT_TWO_RECEIVERS } else { MAX_AT_TWO_RECEIVERS / 2 };
            if apart > self.cfg.onset_tol_us {
                confidence /= 2;
            }
            if a.concurrent_max > 1 || x.concurrent_max > 1 {
                confidence /= 2;
            }
            sink(hypothesis(Candidate::EmitterAtTwoReceivers, &a, Some(x.support()), confidence));
        }
        for (j, x) in self.acts.iter_mut().enumerate() {
            if let (Some(x), true) = (x, pairs & (1 << j) != 0) {
                x.paired |= 1 << i;
            }
        }

        // the next four concern a control link, which only ExpressLRS is known to be
        if a.source == Source::ElrsSignature {
            // one link heard by two receivers is counted once: by the first of its activities
            let is_link = |x: &Activity| x.source == Source::ElrsSignature && x.sightings >= min_firings;
            let links = (0..A)
                .filter(|&n| self.acts[n].is_some_and(|x| is_link(&x) && !self.acts[..n].iter().flatten().any(|y| is_link(y) && x.heard_also_as(y, tol))))
                .count();
            let broadcasts = self.acts.iter().flatten().filter(|x| x.is_broadcast() && x.sightings >= self.cfg.min_broadcasts).count();
            for (j, b) in self.acts.iter().enumerate() {
                let Some(b) = b else { continue };
                if !b.is_broadcast() {
                    continue;
                }
                let overlap = a.sure_overlap_us(b);
                if a.may_overlap(b) {
                    a.heard_a_broadcast = true;
                }
                if b.sightings >= self.cfg.min_broadcasts && overlap >= self.cfg.min_overlap_us && a.paired & (1 << j) == 0 {
                    a.paired |= 1 << j;
                    // one link and one broadcast is the clearest case; any more and the pairing is a guess
                    let confidence = if links == 1 && broadcasts == 1 { 20 } else { 10 };
                    sink(hypothesis(Candidate::BroadcastWithControlLink, &a, Some(b.support()), confidence));
                }
            }
            // a steady or periodic emitter that was seen to come on air, on air together
            // with the link: the node's own against when its watching began, another
            // receiver's as it was stated; one heard by two receivers is counted once,
            // and the two kinds are counted together, as candidates for one place
            let came_on_air = |x: &Activity| match x.kind {
                Kind::Span { came_on_air: Some(stated), .. } => stated,
                Kind::Span { came_on_air: None, .. } => self.since_us.is_some_and(|s| x.first_us >= s.saturating_add(self.cfg.onset_guard_us)),
                _ => false,
            };
            let beside = (0..A)
                .filter(|&n| self.acts[n].is_some_and(|x| came_on_air(&x) && !self.acts[..n].iter().flatten().any(|y| came_on_air(y) && x.heard_also_as(y, tol))))
                .count();
            for (j, b) in self.acts.iter().enumerate() {
                let Some(b) = b else { continue };
                let overlap = a.sure_overlap_us(b);
                if came_on_air(b) && overlap >= self.cfg.min_overlap_us && a.paired & (1 << j) == 0 {
                    a.paired |= 1 << j;
                    // together is more than merely overlapping; more than one candidate and it is a guess
                    let apart = a.first_us.abs_diff(b.first_us).saturating_add(a.first_bound_us).saturating_add(b.first_bound_us);
                    let together = apart <= self.cfg.onset_tol_us;
                    let candidate = if b.source == Source::PeriodicEmitter { Candidate::ControlLinkWithPeriodicEmitter } else { Candidate::ControlLinkWithSteadyEmitter };
                    let base = if together { candidate.max_confidence() } else { candidate.max_confidence() / 2 };
                    let confidence = if links == 1 && beside == 1 { base } else { base / 2 };
                    sink(hypothesis(candidate, &a, Some(b.support()), confidence));
                }
            }
            if !a.without_broadcast_reported && !a.heard_a_broadcast && a.sure_length_us() >= self.cfg.no_broadcast_after_us {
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
        assert_eq!(h.method, RuleRef { name: "rf-correlate", version: 6 });
        assert!(h.alternatives.contains(&Alternative::SeveralEmittersWithTheSameSettings));
        assert_eq!(
            h.emitter,
            Support {
                source: Source::ElrsSignature,
                rule: Some(RuleRef { name: "expresslrs-fhss", version: 2 }),
                handle: None,
                receiver: 0,
                first_seen_us: 0,
                last_seen_us: 1_200_000,
                first_bound_us: 0,
                last_bound_us: 0,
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
    fn two_transmitters_of_one_kind_and_one_handle_in_two_kinds_are_not_one_broadcast() {
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        for t in 1..=3u64 {
            c.broadcast(Source::RemoteId, 5, t * 100_000, |_| {});
            c.broadcast(Source::RemoteId, 6, t * 100_000, |_| {}); // another handle, the same kind
            c.broadcast(Source::DjiDroneId, 5, t * 100_000, |_| {}); // the same handle, another kind
        }
        assert_eq!(
            c.activities().map(|a| (a.source, a.handle, a.sightings)).collect::<Vec<_>>(),
            [(Source::RemoteId, Some(5), 3), (Source::RemoteId, Some(6), 3), (Source::DjiDroneId, Some(5), 3)]
        );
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
                c.periodic(&periodic_at(4_000_000, seq as u64 * WINDOW_US, 5_840_000_000, 3_200), |h| got.push(h));
            }
        }
        let has = |k| got.iter().any(|h| h.candidate == k);
        assert!(has(Candidate::ContinuingEmitter) && has(Candidate::BroadcastWithControlLink) && has(Candidate::ControlLinkWithoutBroadcast));
        assert!(has(Candidate::ControlLinkWithSteadyEmitter) && has(Candidate::ControlLinkWithPeriodicEmitter));
        for h in &got {
            assert!(!h.may_open_alert() && !h.establishes_identity());
            assert!(h.confidence_pct <= h.candidate.max_confidence() && h.confidence_pct <= 60);
            assert!(!h.alternatives.is_empty(), "every hypothesis names what it could not rule out");
            assert_eq!((h.method.name, EVIDENCE_CLASS), ("rf-correlate", "Inferred"));
        }
    }

    // ---- more than one receiver, more than one clock ----

    const MS: u64 = 1_000;

    /// A firing of the 250 Hz link in window `seq` of `receiver`, whose windows begin
    /// `shift_us` after the shared timeline's and are placed to within `bound_us`.
    fn heard<const A: usize>(c: &mut Correlator<A>, receiver: u8, seq: u32, shift_us: u64, bound_us: u64, interval: u64, got: &mut Vec<Hypothesis>) {
        let placed = Placed { receiver, at_us: seq as u64 * WINDOW_US + shift_us, bound_us };
        c.detection_placed(&elrs(seq, "ISM2G4", interval), placed, |h| got.push(h));
    }

    fn kinds(got: &[Hypothesis]) -> Vec<Candidate> {
        got.iter().map(|h| h.candidate).collect()
    }

    #[test]
    fn a_firing_placed_exactly_at_its_own_time_is_the_firing_as_it_stands() {
        let scene = |placed: bool| {
            let mut c = Correlator::<8>::new(Config::default()).unwrap();
            let mut got = Vec::new();
            for seq in 0..30u32 {
                let (d, t) = (elrs(seq, "ISM2G4", 4_000), seq as u64 * WINDOW_US);
                if placed {
                    c.detection_placed(&d, Placed { receiver: 0, at_us: t, bound_us: 0 }, |h| got.push(h));
                    c.broadcast_placed(Source::DjiDroneId, 9, Placed { receiver: 0, at_us: t + 100 * MS, bound_us: 0 }, |h| got.push(h));
                } else {
                    c.detection(&d, |h| got.push(h));
                    c.broadcast(Source::DjiDroneId, 9, t + 100 * MS, |h| got.push(h));
                }
            }
            got
        };
        assert_eq!(scene(true), scene(false));
        assert_eq!(kinds(&scene(true)), [Candidate::ContinuingEmitter, Candidate::BroadcastWithControlLink]);
        // where the window says it began is not used once a place is given
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        let mut got = Vec::new();
        for seq in 0..3u32 {
            c.detection_placed(&elrs(seq + 100, "ISM2G4", 4_000), Placed { receiver: 4, at_us: 7_000_000 + seq as u64 * WINDOW_US, bound_us: 250 }, |h| got.push(h));
        }
        let e = got[0].emitter;
        assert_eq!((e.receiver, e.first_seen_us, e.last_seen_us, e.first_bound_us, e.last_bound_us), (4, 7_000_000, 8_200_000, 250, 250));
        assert_eq!((e.first_window, e.last_window, got[0].receivers, got[0].at_us), (100, 102, 1, 8_200_000));
        // another receiver's firing says nothing of when the node itself began to watch,
        // and nor does a broadcast frame another receiver heard
        c.broadcast_placed(Source::RemoteId, 5, Placed { receiver: 3, at_us: 1_000, bound_us: 0 }, |_| {});
        assert_eq!(c.watching_since(), None);
        c.detection_placed(&elrs(200, "ISM2G4", 4_000), Placed { receiver: 0, at_us: 9_000_000, bound_us: 250 }, |_| {});
        assert_eq!(c.watching_since(), Some(9_000_250), "the node's watching had surely begun by the latest moment its first input can mean");
    }

    #[test]
    fn a_pairing_needs_overlap_that_no_error_within_the_bounds_can_take_away() {
        // A link heard by a sensor unit, receiver 1, and a broadcast heard by another
        // receiver, 3, every 400 ms from 0.1 s. When is the pairing proposed?
        let paired_at = |link_bound: u64, frame_bound: u64| {
            let mut c = Correlator::<8>::new(Config::default()).unwrap();
            let mut got = Vec::new();
            for seq in 0..20u32 {
                heard(&mut c, 1, seq, 0, link_bound, 4_000, &mut got);
                c.broadcast_placed(Source::RemoteId, 5, Placed { receiver: 3, at_us: seq as u64 * WINDOW_US + 100 * MS, bound_us: frame_bound }, |h| got.push(h));
            }
            assert_eq!(kinds(&got), [Candidate::ContinuingEmitter, Candidate::BroadcastWithControlLink]);
            let h = got[1];
            let b = h.broadcast.unwrap();
            assert_eq!((h.emitter.receiver, h.emitter.first_bound_us, b.receiver, b.first_bound_us, b.last_bound_us), (1, link_bound, 3, frame_bound, frame_bound));
            h.at_us
        };
        // with both known exactly: two seconds after the first frame
        assert_eq!(paired_at(0, 0), 2_100 * MS);
        // each bound counts twice, once at each end of the overlap
        assert_eq!(paired_at(0, 100 * MS), 2_500 * MS);
        assert_eq!(paired_at(2 * MS, 2 * MS), 2_500 * MS);
        assert_eq!(paired_at(300 * MS, 100 * MS), 2_500 * MS);
        // 700 ms on the link: the overlap can begin as late as 0.7 s and has to reach 2.7 s
        // with 700 ms to spare, which the window that ends at 3.6 s is the first to give
        assert_eq!(paired_at(700 * MS, 0), 3_600 * MS);
        // a bound of two seconds on the link: four seconds of doubt, so the window that
        // ends at 6.0 s
        assert_eq!(paired_at(2_000 * MS, 0), 6_000 * MS);
    }

    #[test]
    fn a_frame_that_may_have_been_heard_during_the_link_withholds_the_no_broadcast_hypothesis() {
        // One broadcast frame at 3.9 s; the link's first window begins at 4.0 s.
        let run = |link_bound: u64, frame_bound: u64| {
            let mut c = Correlator::<8>::new(Config::default()).unwrap();
            let mut got = Vec::new();
            c.broadcast_placed(Source::RemoteId, 5, Placed { receiver: 0, at_us: 3_900 * MS, bound_us: frame_bound }, |h| got.push(h));
            for seq in 10..50u32 {
                heard(&mut c, 1, seq, 0, link_bound, 4_000, &mut got);
            }
            assert_eq!(got[0].candidate, Candidate::ContinuingEmitter);
            got.get(1).map(|h| (h.candidate, h.at_us))
        };
        // surely before the link: the link is on air ten seconds with no broadcast heard
        assert_eq!(run(0, 0), Some((Candidate::ControlLinkWithoutBroadcast, 14_000 * MS)));
        assert_eq!(run(0, 99 * MS), Some((Candidate::ControlLinkWithoutBroadcast, 14_000 * MS)));
        // the frame may have been as late as the link's start, or the link as early as the frame
        assert_eq!(run(0, 100 * MS), None);
        assert_eq!(run(100 * MS, 0), None);
        assert_eq!(run(60 * MS, 40 * MS), None);
        // and ten seconds on air means ten seconds for sure: 40 ms of doubt at each end is one window more
        assert_eq!(run(40 * MS, 0), Some((Candidate::ControlLinkWithoutBroadcast, 14_400 * MS)));
    }

    #[test]
    fn the_last_sighting_is_the_latest_one_and_carries_its_own_bound() {
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        let frame = |c: &mut Correlator<8>, at_us: u64, bound_us: u64| c.broadcast_placed(Source::RemoteId, 5, Placed { receiver: 3, at_us, bound_us }, |_| {});
        let seen = |c: &Correlator<8>| {
            let s = c.activities().next().unwrap();
            (s.first_seen_us, s.first_bound_us, s.last_seen_us, s.last_bound_us, s.sightings)
        };
        frame(&mut c, 1_000 * MS, 5 * MS);
        frame(&mut c, 2_000 * MS, 300 * MS);
        // the receiver's clock is worse by now: the last sighting is known less well
        assert_eq!(seen(&c), (1_000 * MS, 5 * MS, 2_000 * MS, 300 * MS, 2));
        // a frame that is placed earlier than the last one is counted and moves nothing
        frame(&mut c, 1_500 * MS, MS);
        assert_eq!(seen(&c), (1_000 * MS, 5 * MS, 2_000 * MS, 300 * MS, 3));
        // one at the same moment is the newer sighting
        frame(&mut c, 2_000 * MS, 7 * MS);
        assert_eq!(seen(&c), (1_000 * MS, 5 * MS, 2_000 * MS, 7 * MS, 4));

        // The same for a rule's firings: a window placed before the last one moves nothing.
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        let mut got = Vec::new();
        heard(&mut c, 1, 5, 0, 2 * MS, 4_000, &mut got);
        heard(&mut c, 1, 6, 0, 90 * MS, 4_000, &mut got);
        c.detection_placed(&elrs(7, "ISM2G4", 4_000), Placed { receiver: 1, at_us: 2_100 * MS, bound_us: MS }, |h| got.push(h));
        let e = got[0].emitter;
        assert_eq!((e.first_seen_us, e.first_bound_us, e.last_seen_us, e.last_bound_us, e.sightings), (2_000 * MS, 2 * MS, 2_800 * MS, 90 * MS, 3));
    }

    #[test]
    fn two_receivers_that_hear_one_link_are_two_activities_and_one_link() {
        // Receivers 1 and 2 hear the same link; their windows lie 137 ms apart. The node
        // hears one transmitter's broadcast.
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        let mut got = Vec::new();
        for seq in 0..12u32 {
            heard(&mut c, 1, seq, 0, 2 * MS, 4_000, &mut got);
            heard(&mut c, 2, seq, 137 * MS, 2 * MS, 4_000, &mut got);
            c.broadcast_placed(Source::RemoteId, 5, Placed { receiver: 0, at_us: seq as u64 * WINDOW_US + 100 * MS, bound_us: 0 }, |h| got.push(h));
        }
        assert_eq!(c.live(), 3);
        assert_eq!(
            kinds(&got),
            [Candidate::ContinuingEmitter, Candidate::ContinuingEmitter, Candidate::EmitterAtTwoReceivers, Candidate::BroadcastWithControlLink, Candidate::BroadcastWithControlLink]
        );
        // Each receiver's firings are its own activity: no two "at once", full confidence.
        // The first to be formed did not yet know of the second.
        assert_eq!(
            got.iter().map(|h| (h.emitter.receiver, h.receivers, h.concurrent, h.confidence_pct)).collect::<Vec<_>>(),
            [(1, 1, 1, 30), (2, 2, 1, 30), (2, 2, 1, 20), (1, 2, 1, 20), (2, 2, 1, 20)]
        );
        // that the two are one transmitter is proposed once, and joins nothing
        assert_eq!(got[2].elsewhere.map(|s| s.receiver), Some(1));
        // one link and one broadcast: the clear case, said for each receiver's firings
        assert!(got[3..].iter().all(|h| h.broadcast.unwrap().handle == Some(5) && h.emitter.sightings >= 3 && h.elsewhere.is_none()));

        // The same firings handed over as one receiver's are two transmitters at once.
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        let mut got = Vec::new();
        for seq in 0..12u32 {
            heard(&mut c, 1, seq, 0, 2 * MS, 4_000, &mut got);
            heard(&mut c, 1, seq, 137 * MS, 2 * MS, 4_000, &mut got);
        }
        assert_eq!((c.live(), got[0].concurrent, got[0].confidence_pct, got[0].receivers), (1, 2, 15, 1));

        // Two receivers that hear links with different settings hear two links: with one
        // broadcast the pairing is a guess, and each stands alone.
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        let mut got = Vec::new();
        for seq in 0..12u32 {
            heard(&mut c, 1, seq, 0, 2 * MS, 4_000, &mut got);
            heard(&mut c, 2, seq, 137 * MS, 2 * MS, 2_000, &mut got);
            c.broadcast_placed(Source::RemoteId, 5, Placed { receiver: 0, at_us: seq as u64 * WINDOW_US + 100 * MS, bound_us: 0 }, |h| got.push(h));
        }
        let pairs: Vec<_> = got.iter().filter(|h| h.candidate == Candidate::BroadcastWithControlLink).map(|h| (h.emitter.receiver, h.receivers, h.confidence_pct)).collect();
        assert_eq!(pairs, [(1, 1, 10), (2, 1, 10)]);
    }

    /// Every hypothesis that two receivers heard one transmitter: (the receiver judged,
    /// the other, confidence, the window of the judged receiver's it was formed in).
    fn at_two(got: &[Hypothesis]) -> Vec<(u8, u8, u8, u32)> {
        got.iter()
            .filter(|h| h.candidate == Candidate::EmitterAtTwoReceivers)
            .map(|h| (h.emitter.receiver, h.elsewhere.expect("the other receiver's firings").receiver, h.confidence_pct, h.emitter.last_window))
            .collect()
    }

    #[test]
    fn matching_settings_at_two_receivers_are_proposed_as_one_transmitter_once_for_the_pair() {
        // Receivers 1 and 2 hear a link with the same settings for twenty windows, 137 ms
        // apart, each time good to 2 ms.
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        let mut got = Vec::new();
        for seq in 0..20u32 {
            heard(&mut c, 1, seq, 0, 2 * MS, 4_000, &mut got);
            heard(&mut c, 2, seq, 137 * MS, 2 * MS, 4_000, &mut got);
        }
        // Once, from the first of the two to be judged when they had surely been on air
        // together for two seconds. They began at 0.137 s for sure by 0.139 s. When
        // receiver 1's sixth window ends at 2.4 s, receiver 2 was last heard at 2.137 s:
        // 1.996 s. Receiver 2's sixth window ends at 2.537 s, and that is when.
        assert_eq!(at_two(&got), [(2, 1, 20, 5)]);
        let h = got.iter().find(|h| h.candidate == Candidate::EmitterAtTwoReceivers).unwrap();
        assert_eq!((h.alternatives, h.receivers, h.concurrent), (&[Alternative::SeveralEmittersWithTheSameSettings, Alternative::AnotherSignalThatMatchesTheRule][..], 2, 1));
        assert!(!h.may_open_alert() && !h.establishes_identity() && h.confidence_pct <= MAX_AT_TWO_RECEIVERS);
        assert!(h.broadcast.is_none() && h.steady.is_none() && h.periodic.is_none());
        let (mine, theirs) = (h.emitter, h.elsewhere.unwrap());
        assert_eq!((mine.source, theirs.source, mine.rule, mine.sightings, theirs.sightings), (Source::ElrsSignature, Source::ElrsSignature, theirs.rule, 6, 6));
        // it joined nothing: two activities, each with its own receiver's firings
        assert_eq!(c.live(), 2);
        assert_eq!(c.activities().map(|a| (a.receiver, a.sightings)).collect::<Vec<_>>(), [(1, 20), (2, 20)]);

        // Times good to no better than a second: the two were on air together for sure
        // only from 1.137 s to a second before the last sighting, which makes two seconds
        // when receiver 1's eleventh window ends at 4.4 s
        let late = |bound: u64, windows: u32| {
            let mut c = Correlator::<8>::new(Config::default()).unwrap();
            let mut got = Vec::new();
            for seq in 0..windows {
                heard(&mut c, 1, seq, 0, bound, 4_000, &mut got);
                heard(&mut c, 2, seq, 137 * MS, bound, 4_000, &mut got);
            }
            at_two(&got)
        };
        assert_eq!(late(1_000 * MS, 20), [(1, 2, 20, 10)]);
        // and with times good to five seconds, never in twenty windows
        assert_eq!(late(5_000 * MS, 20), []);

        // A hopper of unknown protocol at two receivers: half, since its rule names nothing
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        let mut got = Vec::new();
        for seq in 0..12u32 {
            for (receiver, shift) in [(1u8, 0), (2, 137 * MS)] {
                c.detection_placed(&unknown(seq), Placed { receiver, at_us: seq as u64 * WINDOW_US + shift, bound_us: 2 * MS }, |h| got.push(h));
            }
        }
        assert_eq!(at_two(&got), [(2, 1, 10, 5)]);

        // Other settings at the second receiver, or a link beside a hopper: nothing
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        let mut got = Vec::new();
        for seq in 0..12u32 {
            heard(&mut c, 1, seq, 0, 2 * MS, 4_000, &mut got);
            heard(&mut c, 2, seq, 137 * MS, 2 * MS, 2_000, &mut got);
            c.detection_placed(&unknown(seq), Placed { receiver: 3, at_us: seq as u64 * WINDOW_US, bound_us: 2 * MS }, |h| got.push(h));
        }
        assert_eq!((c.live(), at_two(&got)), (3, vec![]));
    }

    #[test]
    fn what_makes_one_transmitter_at_two_receivers_less_likely() {
        // The second receiver begins to hear it four seconds after the first: it may have
        // come into range, or it may be another transmitter that came on air then
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        let mut got = Vec::new();
        for seq in 0..30u32 {
            heard(&mut c, 1, seq, 0, 2 * MS, 4_000, &mut got);
            if seq >= 10 {
                heard(&mut c, 2, seq, 137 * MS, 2 * MS, 4_000, &mut got);
            }
        }
        assert_eq!(at_two(&got), [(2, 1, 10, 15)]);

        // One receiver had two firings with these settings in one window: more than one
        // transmitter has them, and which of them the other receiver hears is not known
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        let mut got = Vec::new();
        for seq in 0..12u32 {
            heard(&mut c, 1, seq, 0, 2 * MS, 4_000, &mut got);
            heard(&mut c, 1, seq, 0, 2 * MS, 4_000, &mut got);
            heard(&mut c, 2, seq, 137 * MS, 2 * MS, 4_000, &mut got);
        }
        assert_eq!(at_two(&got), [(2, 1, 10, 5)]);
        // and the same when it is the other receiver that had them
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        let mut got = Vec::new();
        for seq in 0..12u32 {
            heard(&mut c, 1, seq, 0, 2 * MS, 4_000, &mut got);
            heard(&mut c, 2, seq, 137 * MS, 2 * MS, 4_000, &mut got);
            heard(&mut c, 2, seq, 137 * MS, 2 * MS, 4_000, &mut got);
        }
        assert_eq!(at_two(&got), [(2, 1, 10, 5)]);

        // First heard 2.9 s apart is together, if the times are good enough to say so:
        // with each good to 100 ms, they may have been 3.1 s apart
        let apart = |bound: u64| {
            let mut c = Correlator::<8>::new(Config::default()).unwrap();
            let mut got = Vec::new();
            for seq in 0..30u32 {
                heard(&mut c, 1, seq, 0, bound, 4_000, &mut got);
                if seq >= 7 {
                    heard(&mut c, 2, seq, 100 * MS, bound, 4_000, &mut got);
                }
            }
            at_two(&got).iter().map(|&(.., confidence, _)| confidence).collect::<Vec<_>>()
        };
        assert_eq!((apart(2 * MS), apart(100 * MS)), (vec![20], vec![10]));

        // A receiver's firings count only once the rule has fired there in enough windows,
        // however short the time the two must overlap for
        let mut c = Correlator::<8>::new(Config { min_overlap_us: 300_000, ..Config::default() }).unwrap();
        let mut got = Vec::new();
        for seq in 0..5u32 {
            heard(&mut c, 1, seq, 0, 2 * MS, 4_000, &mut got);
            if seq >= 3 {
                heard(&mut c, 2, seq, 0, 2 * MS, 4_000, &mut got);
            }
        }
        assert_eq!(at_two(&got), [], "two windows at the second receiver, which overlap the first's for long enough");
        heard(&mut c, 2, 5, 0, 2 * MS, 4_000, &mut got);
        assert_eq!(at_two(&got).len(), 1);

        // Three receivers are three pairs, each proposed once
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        let mut got = Vec::new();
        for seq in 0..12u32 {
            for receiver in 1..=3u8 {
                heard(&mut c, receiver, seq, receiver as u64 * 50 * MS, 2 * MS, 4_000, &mut got);
            }
        }
        let mut pairs: Vec<(u8, u8)> = at_two(&got).iter().map(|&(a, b, ..)| (a.min(b), a.max(b))).collect();
        pairs.sort_unstable();
        assert_eq!(pairs, [(1, 2), (1, 3), (2, 3)]);
        assert!(at_two(&got).iter().all(|&(.., confidence, _)| confidence == 20));

        // The second receiver's link stops and is dropped; one with the same settings
        // begins there eight seconds in. That is a new activity and a new pair, of two
        // that did not come on air together
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        let mut got = Vec::new();
        for seq in 0..40u32 {
            heard(&mut c, 1, seq, 0, 2 * MS, 4_000, &mut got);
            if !(10..20).contains(&seq) {
                heard(&mut c, 2, seq, 137 * MS, 2 * MS, 4_000, &mut got);
            }
        }
        assert_eq!(at_two(&got).iter().map(|&(a, b, confidence, _)| (a, b, confidence)).collect::<Vec<_>>(), [(2, 1, 20), (2, 1, 10)]);
    }

    #[test]
    fn two_seconds_together_are_enough_and_three_seconds_apart_are_still_together() {
        // Times known exactly. Receiver 2 hears the link from window `from`, `shift_us` later.
        let run = |from: u32, shift_us: u64| {
            let mut c = Correlator::<8>::new(Config::default()).unwrap();
            let mut got = Vec::new();
            for seq in 0..20u32 {
                heard(&mut c, 1, seq, 0, 0, 4_000, &mut got);
                if seq >= from {
                    heard(&mut c, 2, seq, shift_us, 0, 4_000, &mut got);
                }
            }
            at_two(&got)
        };
        // on air together from 0 s: the fifth window ends at 2.0 s
        assert_eq!(run(0, 0), [(2, 1, 20, 4)]);
        // first heard at 3.0 s, and a microsecond after it
        assert_eq!(run(7, 200 * MS).iter().map(|p| p.2).collect::<Vec<_>>(), [20]);
        assert_eq!(run(7, 200 * MS + 1).iter().map(|p| p.2).collect::<Vec<_>>(), [10]);

        // and three firings at each are enough, if so short a time together were
        let mut c = Correlator::<8>::new(Config { min_overlap_us: 300 * MS, ..Config::default() }).unwrap();
        let mut got = Vec::new();
        for seq in 0..5u32 {
            heard(&mut c, 2, seq, 0, 0, 4_000, &mut got);
            heard(&mut c, 1, seq, 0, 0, 4_000, &mut got);
        }
        assert_eq!(at_two(&got), [(1, 2, 20, 2)]);
    }

    #[test]
    fn matching_settings_at_two_receivers_count_as_one_only_if_the_two_may_have_been_on_air_together() {
        // Receiver 1 hears a link until 3.2 s. Receiver 2 hears one with the same settings
        // from 4.0 s. How many receivers does the second one's hypothesis count?
        let receivers = |first_bound: u64| {
            let mut c = Correlator::<8>::new(Config { emitter_gap_us: 5_000_000, ..Config::default() }).unwrap();
            let mut got = Vec::new();
            for seq in 0..8u32 {
                heard(&mut c, 1, seq, 0, first_bound, 4_000, &mut got);
            }
            for seq in 10..13u32 {
                heard(&mut c, 2, seq, 0, 2 * MS, 4_000, &mut got);
            }
            assert_eq!((c.live(), kinds(&got)), (2, vec![Candidate::ContinuingEmitter; 2]));
            got[1].receivers
        };
        assert_eq!(receivers(2 * MS), 1, "0.8 s apart for sure");
        assert_eq!(receivers(797 * MS), 1);
        // 3.2 s + 798 ms reaches 4.0 s - 2 ms
        assert_eq!(receivers(798 * MS), 2);
    }

    #[test]
    fn nothing_is_dropped_until_it_has_surely_stopped() {
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        let mut got = Vec::new();
        // one window, ending at 0.4 s give or take 300 ms
        heard(&mut c, 1, 0, 0, 300 * MS, 4_000, &mut got);
        c.tick(2_000 * MS, |_| {});
        assert_eq!(c.live(), 1, "1.6 s after 0.4 s, but only 1.3 s after 0.7 s");
        c.tick(2_200 * MS, |_| {});
        assert_eq!(c.live(), 1, "the gap is 1.5 s and it has to be passed");
        // a frame from a clock known to 300 ms says "2.5 s": it may be 2.2 s
        c.broadcast_placed(Source::RemoteId, 5, Placed { receiver: 0, at_us: 2_500 * MS, bound_us: 300 * MS }, |_| {});
        assert_eq!(c.live(), 2);
        c.broadcast_placed(Source::RemoteId, 5, Placed { receiver: 0, at_us: 2_501 * MS, bound_us: 300 * MS }, |_| {});
        assert_eq!(c.live(), 1);
        // the same with everything known exactly: gone at the first tick
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        heard(&mut c, 1, 0, 0, 0, 4_000, &mut got);
        c.tick(2_000 * MS, |_| {});
        assert_eq!(c.live(), 0);
    }

    #[test]
    fn a_link_and_a_steady_emitter_came_on_air_together_only_if_they_surely_did() {
        // The node sees a steady emitter come on air at 2.4 s. A sensor unit, receiver 1,
        // hears a link from 4.0 s, placed to within `bound`.
        let run = |bound: u64, tick_first: bool| {
            let mut c = Correlator::<8>::new(Config::default()).unwrap();
            let mut got = Vec::new();
            if tick_first {
                c.tick(0, |_| {});
            }
            for seq in 10..40u32 {
                heard(&mut c, 1, seq, 0, bound, 4_000, &mut got);
                c.steady(&steady_at(2_400_000, seq as u64 * WINDOW_US, 5_800_000_000), |h| got.push(h));
            }
            got.iter().find(|h| h.candidate == Candidate::ControlLinkWithSteadyEmitter).map(|h| (h.confidence_pct, h.at_us))
        };
        // 1.6 s apart, within the 3 s that count as together; two seconds of overlap at 6.0 s
        assert_eq!(run(0, true), Some((20, 6_000 * MS)));
        assert_eq!(run(1_400 * MS, true), Some((20, 8_800 * MS)));
        // 1.6 s apart give or take 1.401 s may be more than 3 s apart
        assert_eq!(run(1_401 * MS, true), Some((10, 9_200 * MS)));
        // With no tick, watching is known to have begun only at the first input: 2.4 s is
        // the steady emitter's own first report, so it was not seen to come on air.
        assert_eq!(run(0, false), None);
    }

    const BAND_5G8: u64 = 5_800_000_000;

    /// A span a sensor unit measured: first seen at 1.0 s of the unit's own clock, which
    /// the caller places at `first` on the shared timeline, and fired on in the window
    /// that began at `at_us` there.
    fn placed(receiver: u8, first: (u64, u64), at_us: u64, bound_us: u64, whole_since_us: Option<u64>) -> (SteadyDetection, SteadyPlaced) {
        let own = steady_at(1_000_000, 1_000_000 + (at_us - first.0), BAND_5G8);
        (own, SteadyPlaced { receiver, clock_run: 1, first_seen_us: first.0, first_bound_us: first.1, at_us, bound_us, whole_since_us })
    }

    fn pairing(got: &[Hypothesis]) -> Option<(u8, u64)> {
        got.iter().find(|h| h.candidate == Candidate::ControlLinkWithSteadyEmitter).map(|h| (h.confidence_pct, h.at_us))
    }

    #[test]
    fn a_steady_emitter_another_receiver_measured_is_paired_only_if_it_was_seen_to_come_on_air() {
        // The node hears a link from 2.0 s. A sensor unit, receiver 2, measures a span
        // first seen at 2.4 s give or take `bound`; its rule fires in every window from
        // 3.6 s. `whole` is what the caller states of the unit's reports at each firing.
        let run = |bound: u64, whole: &dyn Fn(u32) -> Option<u64>| {
            let mut c = Correlator::<8>::new(Config::default()).unwrap();
            let mut got = Vec::new();
            c.tick(0, |_| {});
            for seq in 5..24u32 {
                got.extend(run(&mut c, &elrs(seq, "ISM2G4", 4_000)));
                if seq >= 9 {
                    let (s, at) = placed(2, (2_400_000, bound), seq as u64 * WINDOW_US, bound, whole(seq));
                    c.steady_placed(&s, at, |h| got.push(h));
                }
            }
            got
        };
        let got = run(500, &|_| Some(0));
        assert_eq!(kinds(&got), [Candidate::ContinuingEmitter, Candidate::ControlLinkWithSteadyEmitter]);
        // two seconds together that 500 µs either way cannot take away: one window later
        // than for a span the node measured itself
        let h = got[1];
        assert_eq!((h.confidence_pct, h.at_us, h.emitter.receiver, h.receivers), (20, 4_800_000, 0, 1));
        let s = h.steady.unwrap();
        assert_eq!((s.source, s.rule, s.receiver), (Source::SteadyEmitter, Some(RuleRef { name: "steady-emitter", version: 1 }), 2));
        // on the shared timeline, with the bounds it was placed with; nothing of the unit's own clock
        assert_eq!((s.first_seen_us, s.first_bound_us, s.last_seen_us, s.last_bound_us, s.sightings), (2_400_000, 500, 4_800_000, 500, 4));
        assert!(!h.may_open_alert() && !h.establishes_identity());

        // wider bounds, later: the overlap must be sure
        assert_eq!(pairing(&run(300 * MS, &|_| Some(0))), Some((20, 5_200_000)));
        assert_eq!(pairing(&run(1_400 * MS, &|_| Some(0))), Some((20, 7_200_000)));
        // 2.4 s give or take 1.401 s may be less than a second after the unit's reports began
        assert_eq!(pairing(&run(1_401 * MS, &|_| Some(0))), None);

        // with nothing said of the unit's reports, the span is followed and never paired
        assert_eq!(pairing(&run(500, &|_| None)), None);
        // reports whole since 1.3995 s: the span was first seen a second after, to the microsecond
        assert_eq!(pairing(&run(500, &|_| Some(1_399_500))), Some((20, 4_800_000)));
        assert_eq!(pairing(&run(500, &|_| Some(1_399_501))), None);
        // a report lost just before the span was first seen: it may have been on air all along
        assert_eq!(pairing(&run(500, &|_| Some(2_000_000))), None);
        // it is settled when the span is first told: a break after that does not undo it,
        // and a better statement later does not grant it
        assert_eq!(pairing(&run(500, &|seq| if seq == 9 { Some(0) } else { None })), Some((20, 4_800_000)));
        assert_eq!(pairing(&run(500, &|seq| if seq == 9 { None } else { Some(0) })), None);
    }

    #[test]
    fn a_placed_span_is_told_from_the_next_by_its_receiver_and_its_own_clock() {
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        let nothing = |_: Hypothesis| panic!("a steady emitter alone says nothing");
        let steadies = |c: &Correlator<8>| c.activities().filter(|a| a.source == Source::SteadyEmitter).map(|a| (a.receiver, a.first_seen_us, a.first_bound_us, a.last_seen_us, a.last_bound_us, a.sightings)).collect::<Vec<_>>();
        let (s, at) = placed(2, (2_400_000, 500), 3_600_000, 500, Some(0));
        c.steady_placed(&s, at, nothing);
        // The next firing on the same span, after the unit's clock was set again: the
        // first sighting is now placed 300 µs later and better known. It is the span
        // already followed, and the place it was first given stands.
        let (s, at) = placed(2, (2_400_300, 100), 4_000_300, 100, Some(0));
        c.steady_placed(&s, at, nothing);
        assert_eq!(steadies(&c), [(2, 2_400_000, 500, 4_000_300, 100, 2)]);
        // the same figures on another run of the unit's clock are another span
        let (s, at) = placed(2, (2_400_000, 500), 4_400_000, 500, Some(0));
        c.steady_placed(&s, SteadyPlaced { clock_run: 2, ..at }, nothing);
        // and so are the same figures from another receiver
        c.steady_placed(&s, SteadyPlaced { receiver: 3, ..at }, nothing);
        assert_eq!(steadies(&c), [(2, 2_400_000, 500, 4_000_300, 100, 2), (2, 2_400_000, 500, 4_400_000, 500, 1), (3, 2_400_000, 500, 4_400_000, 500, 1)]);
        // receiver 0 is the node's own and is not taken here; nor is another rule's evidence
        c.steady_placed(&s, SteadyPlaced { receiver: 0, ..at }, nothing);
        let mut other = s;
        other.evidence.source = Source::UnknownHopper;
        c.steady_placed(&other, SteadyPlaced { receiver: 4, ..at }, nothing);
        other = s;
        other.evidence.emitter = None;
        c.steady_placed(&other, SteadyPlaced { receiver: 4, ..at }, nothing);
        assert_eq!((c.live(), c.watching_since()), (3, None), "and none of it says when the node began to watch");

        // A firing placed at 6.5 s give or take a second may have been made at 5.5 s:
        // it does not say that a span last seen at 4.4 s has stopped.
        let (s, at) = placed(5, (6_000_000, MS), 6_500_000, 1_000 * MS, None);
        c.steady_placed(&s, at, nothing);
        assert_eq!(c.live(), 4);
        // nothing is dropped until it has surely stopped: last seen at 4.4 s give or take 500 µs
        c.tick(5_900_500, |_| {});
        assert_eq!(c.live(), 3, "the first span, last seen at 4.0003 s, has gone");
        c.tick(5_900_501, |_| {});
        assert_eq!(c.live(), 1);
    }

    #[test]
    fn one_steady_emitter_heard_by_two_receivers_is_counted_once() {
        // The node hears a link from 2.0 s. Receiver 2 measures a span first seen at
        // 2.4 s; so does `second`, on `centre`.
        // Receiver 2's reports are whole since `first_whole`, or nothing is said of them.
        let run_stated = |centre: u64, second: u8, first_whole: Option<u64>| {
            let second_first = 2_400_000;
            let mut c = Correlator::<8>::new(Config::default()).unwrap();
            let mut got = Vec::new();
            c.tick(0, |_| {});
            for seq in 5..20u32 {
                got.extend(run(&mut c, &elrs(seq, "ISM2G4", 4_000)));
                let start = seq as u64 * WINDOW_US;
                if seq >= 9 {
                    let (s, at) = placed(2, (2_400_000, 500), start, 500, first_whole);
                    c.steady_placed(&s, at, |h| got.push(h));
                }
                if start >= second_first + 3 * WINDOW_US {
                    // (on its receiver's own clock it was first seen at 1.4 s)
                    let (_, at) = placed(second, (second_first, 500), start, 500, Some(0));
                    c.steady_placed(&steady_at(1_400_000, 1_400_000 + (start - second_first), centre), at, |h| got.push(h));
                }
            }
            got.iter().filter(|h| h.candidate == Candidate::ControlLinkWithSteadyEmitter).map(|h| (h.steady.unwrap().receiver, h.confidence_pct, h.at_us)).collect::<Vec<_>>()
        };
        let run = |centre: u64, second: u8| run_stated(centre, second, Some(0));
        // On one span of the band: two pairings, each on its own receiver's times, and
        // neither called a guess, since as far as anything here can tell it is one emitter.
        assert_eq!(run(BAND_5G8, 3), [(2, 20, 4_800_000), (3, 20, 4_800_000)]);
        // 40 MHz apart they are two, and which of them belongs to the link is a guess
        assert_eq!(run(BAND_5G8 + 40_000_000, 3), [(2, 10, 4_800_000), (3, 10, 4_800_000)]);
        // spans that meet by one hertz are one (each is 6 MHz wide)
        assert_eq!(run(BAND_5G8 + 6_000_000, 3), [(2, 20, 4_800_000), (3, 20, 4_800_000)]);
        assert_eq!(run(BAND_5G8 + 6_000_001, 3), [(2, 10, 4_800_000), (3, 10, 4_800_000)]);
        // Two spans one receiver tells apart are two, wherever they lie: its detector
        // reports one span for one stretch of the band.
        assert_eq!(run(BAND_5G8, 2), [(2, 10, 4_800_000), (2, 10, 4_800_000)]);
        // Receiver 2 did not see it come on air and receiver 3 did: one pairing, on
        // receiver 3's times, and it is the one candidate there is.
        assert_eq!(run_stated(BAND_5G8, 3, None), [(3, 20, 4_800_000)]);
    }

    #[test]
    fn what_another_receiver_heard_does_not_say_when_the_node_began_to_watch() {
        // A sensor unit, receiver 3, has heard a link since 0. The node begins to read
        // spectra at 10 s and finds a span in its very first window.
        let run = |node_watched_from_the_start: bool| {
            let mut c = Correlator::<8>::new(Config::default()).unwrap();
            let mut got = Vec::new();
            if node_watched_from_the_start {
                c.tick(0, |_| {});
            }
            for seq in 0..40u32 {
                heard(&mut c, 3, seq, 0, 200, 4_000, &mut got);
                if seq >= 28 {
                    c.steady(&steady_at(10_000_000, seq as u64 * WINDOW_US, BAND_5G8), |h| got.push(h));
                }
            }
            (pairing(&got), c.watching_since())
        };
        // The span was there when the node began: it was not seen to come on air, and
        // the unit's hour of firings does not make it so.
        assert_eq!(run(false), (None, Some(10_000_000)));
        // had the node watched from 0, it would have seen it come on air, ten seconds after the link
        assert_eq!(run(true), (Some((10, 12_000_000)), Some(0)));
    }

    // ---- an emitter that keeps a period ----

    const PERIODIC_RULE: RuleRef = RuleRef { name: "periodic-emitter", version: 1 };

    /// The periodic rule firing on a span 6 MHz wide that was first seen at `first_seen_us`.
    fn periodic_at(first_seen_us: u64, window_start_us: u64, centre_hz: u64, period_us: u32) -> PeriodicDetection {
        let found = steady_detector::Periodic {
            window_start_us,
            first_seen_us,
            centre_hz,
            width_hz: 6_000_000,
            level_db10: 150,
            duty_pct: 30,
            period_us,
            starts: (WINDOW_US / period_us as u64) as u16,
            periodic_windows: 3,
            confidence: steady_detector::Confidence::Low,
            plan: None,
        };
        let provenance = Provenance { sensor_id: 7, rx_time_us: window_start_us, time_uncertainty_us: 84 };
        PeriodicDetection { found, evidence: rf_evidence::from_periodic(&found, provenance) }
    }

    /// Watching from 0. A link fires from 2.0 s on. Each of `spans` is a span of the
    /// node's own, first measured at the time given on the centre given, whose rule
    /// fires in every window from 1.2 s after that: the periodic rule with the period
    /// given, or the steady rule with none. `windows` windows in all.
    fn spans_beside_a_link(c: &mut Correlator<8>, spans: &[(Option<u32>, u64, u64)], windows: u32) -> Vec<Hypothesis> {
        let mut got = Vec::new();
        c.tick(0, |h| got.push(h));
        for seq in 0..windows {
            let start = seq as u64 * WINDOW_US;
            if seq >= 5 {
                got.extend(run(c, &elrs(seq, "ISM2G4", 4_000)));
            }
            for &(period, first, centre) in spans {
                if start >= first + 3 * WINDOW_US {
                    match period {
                        Some(period) => c.periodic(&periodic_at(first, start, centre, period), |h| got.push(h)),
                        None => c.steady(&steady_at(first, start, centre), |h| got.push(h)),
                    }
                }
            }
        }
        got
    }

    /// The pairings of a link with a span, in the order they were made.
    fn span_pairings(got: &[Hypothesis]) -> Vec<(Candidate, u8, u64)> {
        let with_a_span = |h: &&Hypothesis| matches!(h.candidate, Candidate::ControlLinkWithSteadyEmitter | Candidate::ControlLinkWithPeriodicEmitter);
        got.iter().filter(with_a_span).map(|h| (h.candidate, h.confidence_pct, h.at_us)).collect()
    }

    const WITH_STEADY: Candidate = Candidate::ControlLinkWithSteadyEmitter;
    const WITH_PERIODIC: Candidate = Candidate::ControlLinkWithPeriodicEmitter;

    #[test]
    fn a_link_and_a_periodic_emitter_that_come_on_air_together_are_proposed_as_one_system() {
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        // the link from 2.0 s, the periodic emitter first measured at 2.4 s
        let got = spans_beside_a_link(&mut c, &[(Some(3_200), 2_400_000, BAND_5G8)], 20);
        assert_eq!(kinds(&got), [Candidate::ContinuingEmitter, WITH_PERIODIC]);
        let h = got[1];
        assert_eq!((h.confidence_pct, h.broadcast, h.steady, h.concurrent), (16, None, None, 1));
        assert_eq!((h.emitter.source, h.method), (Source::ElrsSignature, RuleRef { name: "rf-correlate", version: 6 }));
        let p = h.periodic.unwrap();
        assert_eq!((p.source, p.rule, p.handle, p.receiver), (Source::PeriodicEmitter, Some(PERIODIC_RULE), None, 0));
        // it rests on when the span was first measured, and is said once the two had
        // been on air together for two seconds
        assert_eq!((p.first_seen_us, p.last_seen_us, p.sightings, h.at_us), (2_400_000, 4_400_000, 3, 4_400_000));
        assert_eq!(h.alternatives, [Alternative::UnrelatedTransmitters, Alternative::AnotherSignalThatMatchesTheRule]);
        assert!(!h.may_open_alert() && !h.establishes_identity());
        // the lowest ceiling of the five
        assert_eq!((WITH_PERIODIC.max_confidence(), MAX_WITH_PERIODIC), (16, 16));
        assert!([Candidate::ContinuingEmitter, Candidate::BroadcastWithControlLink, Candidate::ControlLinkWithoutBroadcast, WITH_STEADY].iter().all(|k| k.max_confidence() > 16));
        // a steady emitter in its place is the other hypothesis, and names no periodic one
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        let got = spans_beside_a_link(&mut c, &[(None, 2_400_000, BAND_5G8)], 20);
        assert_eq!((kinds(&got), got[1].periodic, got[1].steady.map(|s| s.source)), (vec![Candidate::ContinuingEmitter, WITH_STEADY], None, Some(Source::SteadyEmitter)));
    }

    #[test]
    fn a_periodic_emitter_is_paired_on_the_conditions_a_steady_one_is() {
        let pairs = |first: u64, windows: u32| {
            let mut c = Correlator::<8>::new(Config::default()).unwrap();
            let got = spans_beside_a_link(&mut c, &[(Some(3_200), first, BAND_5G8)], windows);
            (span_pairings(&got), c.live())
        };
        // there when watching began, or within the guard of it: followed and never paired
        assert_eq!(pairs(0, 20), (vec![], 2));
        assert_eq!(pairs(800_000, 20), (vec![], 2));
        assert_eq!(pairs(1_200_000, 20), (vec![(WITH_PERIODIC, 16, 4_000_000)], 2));
        // six seconds after the link: half the confidence
        assert_eq!(pairs(8_000_000, 30), (vec![(WITH_PERIODIC, 8, 10_000_000)], 2));
        // three seconds after it, to the window, is still together
        assert_eq!(pairs(4_800_000, 30).0, [(WITH_PERIODIC, 16, 6_800_000)]);
        assert_eq!(pairs(5_200_000, 30).0, [(WITH_PERIODIC, 8, 7_200_000)]);

        // alone, or beside a hopper of unknown protocol, it forms no hypothesis
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        let mut got = Vec::new();
        c.tick(0, |_| {});
        for seq in 5..40u32 {
            got.extend(run(&mut c, &unknown(seq)));
            if seq >= 9 {
                c.periodic(&periodic_at(2_400_000, seq as u64 * WINDOW_US, BAND_5G8, 3_200), |h| got.push(h));
            }
        }
        assert_eq!(kinds(&got), [Candidate::ContinuingEmitter]);
        assert_eq!(c.activities().find(|a| a.source == Source::PeriodicEmitter).unwrap().sightings, 31);

        // one that stops and returns is a new activity and may be paired again
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        let mut got = Vec::new();
        c.tick(0, |_| {});
        for seq in 5..60u32 {
            let start = seq as u64 * WINDOW_US;
            got.extend(run(&mut c, &elrs(seq, "ISM2G4", 4_000)));
            if (9..20).contains(&seq) {
                c.periodic(&periodic_at(2_400_000, start, BAND_5G8, 3_200), |h| got.push(h));
            }
            if seq >= 38 {
                c.periodic(&periodic_at(14_000_000, start, BAND_5G8, 3_200), |h| got.push(h));
            }
            if seq == 30 {
                assert_eq!(c.live(), 1, "the first run has been dropped");
            }
        }
        let firsts: Vec<_> = got.iter().filter(|h| h.candidate == WITH_PERIODIC).map(|h| (h.periodic.unwrap().first_seen_us, h.confidence_pct)).collect();
        assert_eq!(firsts, [(2_400_000, 16), (14_000_000, 8)]);
    }

    #[test]
    fn a_steady_and_a_periodic_emitter_beside_one_link_are_two_candidates_for_one_place() {
        let run = |spans: &[(Option<u32>, u64, u64)]| {
            let mut c = Correlator::<8>::new(Config::default()).unwrap();
            let got = spans_beside_a_link(&mut c, spans, 20);
            (span_pairings(&got), c.live())
        };
        let (steady, periodic) = ((None, 2_400_000, BAND_5G8), (Some(3_200), 2_400_000, BAND_5G8 + 40_000_000));
        // each alone is the one candidate there is
        assert_eq!(run(&[steady]).0, [(WITH_STEADY, 20, 4_400_000)]);
        assert_eq!(run(&[periodic]).0, [(WITH_PERIODIC, 16, 4_400_000)]);
        // together, each pairing is a guess and says so
        assert_eq!(run(&[steady, periodic]), (vec![(WITH_STEADY, 10, 4_400_000), (WITH_PERIODIC, 8, 4_400_000)], 3));
        // two periodic emitters likewise
        assert_eq!(run(&[periodic, (Some(3_200), 2_400_000, BAND_5G8)]).0, [(WITH_PERIODIC, 8, 4_400_000), (WITH_PERIODIC, 8, 4_400_000)]);
        // The two rules on one stretch of the band, first seen in one window, are two
        // activities: a span is one rule's or the other's.
        assert_eq!(run(&[steady, (Some(3_200), 2_400_000, BAND_5G8)]), (vec![(WITH_STEADY, 10, 4_400_000), (WITH_PERIODIC, 8, 4_400_000)], 3));
        // one that was there when watching began is no candidate, and takes nothing from the other
        assert_eq!(run(&[steady, (Some(3_200), 0, BAND_5G8 + 40_000_000)]), (vec![(WITH_STEADY, 20, 4_400_000)], 3));
        assert_eq!(run(&[(None, 0, BAND_5G8), periodic]), (vec![(WITH_PERIODIC, 16, 4_400_000)], 3));
    }

    #[test]
    fn evidence_of_one_rule_is_not_taken_for_the_other_s() {
        let mut c = Correlator::<8>::new(Config::default()).unwrap();
        let nothing = |_: Hypothesis| panic!("nothing to say");
        // a periodic firing that carries a steady emitter's evidence, and the other way round
        let (p, s) = (periodic_at(2_400_000, 3_600_000, BAND_5G8, 3_200), steady_at(2_400_000, 3_600_000, BAND_5G8));
        c.periodic(&PeriodicDetection { evidence: s.evidence, ..p }, nothing);
        c.steady(&SteadyDetection { evidence: p.evidence, ..s }, nothing);
        let mut none = p;
        none.evidence.emitter = None;
        c.periodic(&none, nothing);
        let at = SteadyPlaced { receiver: 2, clock_run: 1, first_seen_us: 2_400_000, first_bound_us: 0, at_us: 3_600_000, bound_us: 0, whole_since_us: Some(0) };
        c.periodic_placed(&PeriodicDetection { evidence: s.evidence, ..p }, at, nothing);
        c.steady_placed(&SteadyDetection { evidence: p.evidence, ..s }, at, nothing);
        c.periodic_placed(&none, at, nothing);
        // receiver 0 is the node's own and is not taken placed
        c.periodic_placed(&p, SteadyPlaced { receiver: 0, ..at }, nothing);
        assert_eq!((c.live(), c.watching_since()), (0, None));
        // as it stands it is taken, and a placed one says nothing of when the node began to watch
        c.periodic_placed(&p, at, nothing);
        assert_eq!((c.live(), c.watching_since()), (1, None));
        c.periodic(&p, nothing);
        assert_eq!((c.live(), c.watching_since()), (2, Some(2_400_000)));
        // a span is told from the next by when its receiver first saw it, on that
        // receiver's own clock: another first sighting is another span, the same one is not
        let later = periodic_at(2_800_000, 3_600_000, BAND_5G8, 3_200);
        c.periodic_placed(&later, at, nothing);
        assert_eq!(c.live(), 3);
        c.periodic_placed(&later, SteadyPlaced { at_us: 4_000_000, ..at }, nothing);
        c.periodic(&periodic_at(2_400_000, 4_000_000, BAND_5G8, 3_200), nothing);
        assert_eq!(c.live(), 3);
        let seen: Vec<_> = c.activities().map(|a| (a.receiver, a.sightings, a.last_seen_us)).collect();
        assert_eq!(seen, [(2, 1, 3_600_000), (0, 2, 4_000_000), (2, 2, 4_000_000)]);
        // and so for the node's own
        c.periodic(&periodic_at(2_800_000, 4_000_000, BAND_5G8, 3_200), nothing);
        assert_eq!(c.live(), 4);
    }

    #[test]
    fn with_two_links_a_pairing_with_a_span_is_a_guess_and_says_so() {
        // two links from 2.0 s, on different bands with different rates, and one span
        let run = |period: Option<u32>| {
            let mut c = Correlator::<8>::new(Config::default()).unwrap();
            let mut got = Vec::new();
            c.tick(0, |_| {});
            for seq in 5..20u32 {
                got.extend(run(&mut c, &elrs(seq, "ISM2G4", 4_000)));
                got.extend(run(&mut c, &elrs(seq, "EU868", 20_000)));
                if seq >= 9 {
                    match period {
                        Some(period) => c.periodic(&periodic_at(2_400_000, seq as u64 * WINDOW_US, BAND_5G8, period), |h| got.push(h)),
                        None => c.steady(&steady_at(2_400_000, seq as u64 * WINDOW_US, BAND_5G8), |h| got.push(h)),
                    }
                }
            }
            span_pairings(&got)
        };
        assert_eq!(run(Some(3_200)), [(WITH_PERIODIC, 8, 4_400_000); 2], "one for each link");
        assert_eq!(run(None), [(WITH_STEADY, 10, 4_400_000); 2]);
    }

    #[test]
    fn a_periodic_span_told_once_already_has_its_period() {
        // The node hears a link from 2.0 s. Receiver 2's rule fires on a periodic span
        // in every window from 3.6 s; receiver 3's fires once, at 4.4 s, on a span there
        // with the period given. When receiver 2's is paired at 4.8 s, receiver 3's one
        // firing is the same emitter or another candidate, by its period.
        let run = |their_period: u32| {
            let mut c = Correlator::<8>::new(Config::default()).unwrap();
            let mut got = Vec::new();
            c.tick(0, |_| {});
            for seq in 5..14u32 {
                got.extend(run(&mut c, &elrs(seq, "ISM2G4", 4_000)));
                let start = seq as u64 * WINDOW_US;
                if seq >= 9 {
                    let (p, at) = periodic_placed_at(2, (2_400_000, 500), start, 500, Some(0), BAND_5G8, 3_200);
                    c.periodic_placed(&p, at, |h| got.push(h));
                }
                if seq == 11 {
                    let (p, at) = periodic_placed_at(3, (2_400_000, 500), start, 500, Some(0), BAND_5G8, their_period);
                    c.periodic_placed(&p, at, |h| got.push(h));
                }
            }
            span_pairings(&got)
        };
        assert_eq!(run(3_200), [(WITH_PERIODIC, 16, 4_800_000)]);
        assert_eq!(run(3_400), [(WITH_PERIODIC, 8, 4_800_000)]);
    }

    #[test]
    fn the_node_s_own_periodic_span_and_another_receiver_s_are_one_emitter_if_the_periods_agree() {
        // The node hears a link from 2.0 s and measures a periodic span itself, first
        // seen at 2.4 s with a period of 3.2 ms. Receiver 2 measures one there too.
        let run = |their_period: u32| {
            let mut c = Correlator::<8>::new(Config::default()).unwrap();
            let mut got = Vec::new();
            c.tick(0, |_| {});
            for seq in 5..20u32 {
                got.extend(run(&mut c, &elrs(seq, "ISM2G4", 4_000)));
                let start = seq as u64 * WINDOW_US;
                if seq >= 9 {
                    c.periodic(&periodic_at(2_400_000, start, BAND_5G8, 3_200), |h| got.push(h));
                    let (p, at) = periodic_placed_at(2, (2_400_000, 500), start, 500, Some(0), BAND_5G8, their_period);
                    c.periodic_placed(&p, at, |h| got.push(h));
                }
            }
            got.iter().filter(|h| h.candidate == WITH_PERIODIC).map(|h| (h.periodic.unwrap().receiver, h.confidence_pct, h.at_us)).collect::<Vec<_>>()
        };
        // the node's own is paired a window sooner: its times have no bound against them
        assert_eq!(run(3_200), [(0, 16, 4_400_000), (2, 16, 4_800_000)]);
        assert_eq!(run(3_400), [(0, 8, 4_400_000), (2, 8, 4_800_000)]);
    }

    fn periodic_placed_at(receiver: u8, first: (u64, u64), at_us: u64, bound_us: u64, whole_since_us: Option<u64>, centre_hz: u64, period_us: u32) -> (PeriodicDetection, SteadyPlaced) {
        let own = periodic_at(1_000_000, 1_000_000 + (at_us - first.0), centre_hz, period_us);
        (own, SteadyPlaced { receiver, clock_run: 1, first_seen_us: first.0, first_bound_us: first.1, at_us, bound_us, whole_since_us })
    }

    #[test]
    fn a_periodic_emitter_another_receiver_measured_is_paired_only_if_it_was_seen_to_come_on_air() {
        // The node hears a link from 2.0 s. Receiver 2 measures a span first seen at
        // 2.4 s give or take 500 µs; its rule fires in every window from 3.6 s.
        let run = |whole: &dyn Fn(u32) -> Option<u64>, clock_run: &dyn Fn(u32) -> u32| {
            let mut c = Correlator::<8>::new(Config::default()).unwrap();
            let mut got = Vec::new();
            c.tick(0, |_| {});
            for seq in 5..24u32 {
                got.extend(run(&mut c, &elrs(seq, "ISM2G4", 4_000)));
                if seq >= 9 {
                    let (p, at) = periodic_placed_at(2, (2_400_000, 500), seq as u64 * WINDOW_US, 500, whole(seq), BAND_5G8, 3_200);
                    c.periodic_placed(&p, SteadyPlaced { clock_run: clock_run(seq), ..at }, |h| got.push(h));
                }
            }
            got
        };
        let got = run(&|_| Some(0), &|_| 1);
        assert_eq!(kinds(&got), [Candidate::ContinuingEmitter, WITH_PERIODIC]);
        let h = got[1];
        assert_eq!((h.confidence_pct, h.at_us, h.emitter.receiver, h.steady), (16, 4_800_000, 0, None));
        let p = h.periodic.unwrap();
        assert_eq!((p.source, p.rule, p.receiver), (Source::PeriodicEmitter, Some(PERIODIC_RULE), 2));
        assert_eq!((p.first_seen_us, p.first_bound_us, p.last_seen_us, p.last_bound_us, p.sightings), (2_400_000, 500, 4_800_000, 500, 4));
        // nothing said of the unit's reports: followed, never paired
        assert_eq!(span_pairings(&run(&|_| None, &|_| 1)), []);
        // whole since a second before the span was first seen, to the microsecond
        assert_eq!(span_pairings(&run(&|_| Some(1_399_500), &|_| 1)), [(WITH_PERIODIC, 16, 4_800_000)]);
        assert_eq!(span_pairings(&run(&|_| Some(1_399_501), &|_| 1)), []);
        // settled when the span is first told
        assert_eq!(span_pairings(&run(&|seq| (seq == 9).then_some(0), &|_| 1)), [(WITH_PERIODIC, 16, 4_800_000)]);
        assert_eq!(span_pairings(&run(&|seq| (seq != 9).then_some(0), &|_| 1)), []);
        // the same figures on another run of the unit's clock are another span: from
        // 4.4 s on a second one, which is paired when it has overlapped for two seconds
        // itself, and is then one of two candidates
        assert_eq!(span_pairings(&run(&|_| Some(0), &|seq| if seq < 11 { 1 } else { 2 })), [(WITH_PERIODIC, 8, 4_800_000)]);
    }

    #[test]
    fn one_periodic_emitter_heard_by_two_receivers_is_counted_once_if_the_periods_agree() {
        // The node hears a link from 2.0 s. Receiver 2 measures a periodic span on
        // 5.8 GHz first seen at 2.4 s, with the period `first_period` gives for each
        // window. `second` measures a span first seen then too, on the centre given:
        // periodic with the period given, or steady with none.
        let run = |first_period: &dyn Fn(u32) -> u32, second: (u8, u64, Option<u32>)| {
            let mut c = Correlator::<8>::new(Config::default()).unwrap();
            let mut got = Vec::new();
            c.tick(0, |_| {});
            for seq in 5..20u32 {
                got.extend(run(&mut c, &elrs(seq, "ISM2G4", 4_000)));
                let start = seq as u64 * WINDOW_US;
                if seq >= 9 {
                    let (p, at) = periodic_placed_at(2, (2_400_000, 500), start, 500, Some(0), BAND_5G8, first_period(seq));
                    c.periodic_placed(&p, at, |h| got.push(h));
                    let (receiver, centre, period) = second;
                    match period {
                        Some(period) => {
                            let (p, at) = periodic_placed_at(receiver, (2_400_000, 500), start, 500, Some(0), centre, period);
                            c.periodic_placed(&p, at, |h| got.push(h));
                        }
                        None => {
                            let (_, at) = placed(receiver, (2_400_000, 500), start, 500, Some(0));
                            c.steady_placed(&steady_at(1_000_000, 1_000_000 + (start - 2_400_000), centre), at, |h| got.push(h));
                        }
                    }
                }
            }
            got.iter()
                .filter_map(|h| match h.candidate {
                    Candidate::ControlLinkWithPeriodicEmitter => Some(('p', h.periodic.unwrap().receiver, h.confidence_pct, h.at_us)),
                    Candidate::ControlLinkWithSteadyEmitter => Some(('s', h.steady.unwrap().receiver, h.confidence_pct, h.at_us)),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        let both = |confidence: u8| vec![('p', 2, confidence, 4_800_000), ('p', 3, confidence, 4_800_000)];
        // one stretch of the band, one period: as far as anything here can tell, one emitter
        assert_eq!(run(&|_| 3_200, (3, BAND_5G8, Some(3_200))), both(16));
        // periods that differ by the tolerance, either way, and by a microsecond more
        assert_eq!(run(&|_| 3_200, (3, BAND_5G8, Some(3_250))), both(16));
        assert_eq!(run(&|_| 3_200, (3, BAND_5G8, Some(3_150))), both(16));
        assert_eq!(run(&|_| 3_200, (3, BAND_5G8, Some(3_251))), both(8));
        assert_eq!(run(&|_| 3_200, (3, BAND_5G8, Some(3_149))), both(8));
        // 40 MHz apart they are two; spans that meet by one hertz are one
        assert_eq!(run(&|_| 3_200, (3, BAND_5G8 + 40_000_000, Some(3_200))), both(8));
        assert_eq!(run(&|_| 3_200, (3, BAND_5G8 + 6_000_000, Some(3_200))), both(16));
        assert_eq!(run(&|_| 3_200, (3, BAND_5G8 + 6_000_001, Some(3_200))), both(8));
        // two spans one receiver tells apart are two
        assert_eq!(run(&|_| 3_200, (2, BAND_5G8 + 40_000_000, Some(3_200))), [('p', 2, 8, 4_800_000), ('p', 2, 8, 4_800_000)]);
        // a steady emitter there at the other receiver is another rule's: two candidates
        assert_eq!(run(&|_| 3_200, (3, BAND_5G8, None)), [('p', 2, 8, 4_800_000), ('s', 3, 10, 4_800_000)]);
        // the period held is the one last measured: 3.3 ms in its first window, then 3.2 ms
        assert_eq!(run(&|seq| if seq == 9 { 3_300 } else { 3_200 }, (3, BAND_5G8, Some(3_200))), both(16));
        assert_eq!(run(&|seq| if seq == 9 { 3_200 } else { 3_300 }, (3, BAND_5G8, Some(3_200))), both(8));
    }
}
