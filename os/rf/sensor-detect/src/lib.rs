// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What a node does with an observation it has taken from a sensor unit.
//!
//! `sensor-ingest` says whether a record is taken. This crate is the step after it, for
//! one enrolled sensor: the record's observation goes to the code that can judge it, and
//! what comes back carries the time the unit stated and how far off that time may be.
//!
//! ```text
//! record taken ─┬ burst or list → window of bursts → burst-sorter → detectors → Detection
//!               ├ broadcast ────→ Remote ID or DroneID decoder ─────────────→ Broadcast
//!               ├ band aggregate ──────────────────────────────────────────→ Band
//!               └ noise floor ─────────────────────────────────────────────→ Floor
//! ```
//!
//! A [`reception::Watch`] follows the noise floors and reports when one has been outside
//! its calibrated range for longer than a set time.
//!
//! It joins the two halves of this workspace, which until now met nowhere: the crates
//! that decide what a list of bursts is, and the crates that carry a unit's records to
//! its node.
//!
//! # Windows
//!
//! A burst's time is the unit's monotonic time: the record's time plus the burst's
//! offset. A record may carry one burst or a list of them; each burst of a list is put
//! in the window it began in, as if it had come in a record of its own. Time is cut into windows of a fixed length on that clock, window `k` being
//! `k * window_us ..< (k + 1) * window_us`. A window ends when a burst of a later window
//! arrives, when its list is full, when the unit restarts, when [`Path::finish`] is
//! called, or when a heartbeat says the unit holds nothing back and is past the window's
//! end by the linger time. Its bursts then go through `spectrum_ingest::classify_window`,
//! the same step the pipeline that reads spectra takes, so one list of bursts gives one
//! answer whichever way it arrived.
//!
//! A burst that arrives for a window already ended is counted as late and not used.
//! Records leave a unit oldest first, so this happens only when the link reorders them
//! across a window's end, or after an outage (see the README).
//!
//! # Time
//!
//! Every record states the unit's monotonic time, its estimate of common time, a bound
//! and where the clock was set from. A burst inside a window is rarely the record whose
//! time is best known, so each window keeps the record with the smallest bound (the
//! earliest of them, if several share it) and carries its time to the moment asked for: the estimate moves by the monotonic time
//! between the two, and the bound grows by what the unit's oscillator can have
//! mismeasured of that stretch, plus how exactly the unit times a burst at all. A window
//! in which no record had a set clock gives a [`Stamp`] with no estimate and no bound.
//!
//! # What did not arrive
//!
//! A rule judges the bursts it is given. When some never arrived, it can still fire, and
//! state a packet interval that is the thinned list's and not the link's. Two things are
//! known here about what did not arrive, and both are reported; neither changes what a
//! rule says.
//!
//! - **Records missing.** Records are numbered. A number passed over is a record the
//!   link lost or the table refused. It is counted for the window whose bursts lie
//!   either side of it ([`Gaps::records_missing`]), and for both windows when it lies
//!   between two. What kind of record it was is not known, nor how many bursts it
//!   held: a record may carry a list.
//! - **Observations the unit dropped.** A unit that cannot send as fast as it observes
//!   drops its oldest observations and states the running count in its heartbeat. When
//!   the count has risen, [`Event::Dropped`] names the stretch of the unit's clock the
//!   dropped observations were made in: after the newest observation the unit had sent
//!   before an earlier heartbeat, and up to this heartbeat. That rests on the unit handing
//!   over its observations in the order it made them, oldest first, which `sensor-unit`
//!   does. (When that newest observation is a list, the stretch begins at the list's
//!   own time, the start of its first burst.) A window that ends after such a report and overlaps its stretch says so
//!   itself ([`Gaps::unit_dropped`]); a window that ended before the report came does
//!   not, and [`Dropped::covers`] is for whoever holds its firings.
//!
//! What a unit dropped just before it restarted is in no heartbeat and is not known.
//!
//! # What this is not
//!
//! - **Not the service, and not called by the kernel.** No record is written here and
//!   no alert is raised; both belong to the kernel's rule path.
//! - **It follows no transmitter.** A broadcast record names no sender, so two messages
//!   cannot be said to come from one aircraft. Each is decoded alone.
//! - **It names no cause of a reception fault.** [`reception`] states that a band's
//!   floor was outside its range and for how long, and nothing about why. Aggregates and
//!   floors are passed on with their time and nothing more.
//! - **It reads no spectra.** What stays on air on one frequency is not a burst, and the
//!   rules for it (`steady-detector`) need spectra; no record type carries what they need.
//! - **One sensor's.** Each [`Path`] is one sensor's. [`compare`] lays several sensors'
//!   reports of one stretch of time side by side; it finds no position and proposes no
//!   common transmitter.
//!
//! `no_std`, no heap, integer arithmetic only, no `unsafe`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod compare;
pub mod occupancy;
pub mod place;
pub mod reception;

use burst_extract::Window;
use rf_evidence::Provenance;
use sensor_ingest::{Accepted, Body, Detail, Header, Observation, UnitTime};
use spectrum_ingest::{classify_window_wide, Rules};

pub use evidence_time::{Scale, Source, Stamp, UNBOUNDED};
pub use rf_evidence::RfEvidence;
pub use sensor_ingest::Unit;
pub use spectrum_ingest::{Burst, Detection, PeriodicDetection, SteadyDetection, WindowRef};

pub mod on_air;

pub use sensor_ingest::{PROTOCOL_DJI_DRONEID, PROTOCOL_REMOTE_ID};

/// How one sensor's path is set up.
#[derive(Debug, Clone, Copy)]
pub struct Config {
    /// The enrolled sensor. A record that names another is counted and not used.
    pub key_ref: u32,
    /// Length of one window on the unit's monotonic clock, microseconds.
    pub window_us: u32,
    /// How far past a window's end a heartbeat must be to end it, microseconds.
    pub linger_us: u32,
    /// How exactly the unit times a burst or a message, microseconds: one frame of its
    /// spectrum. No record carries it, so it is stated here for the unit's image.
    pub measured_within_us: u32,
    /// How far the unit's oscillator may be off, parts per million. At most
    /// [`evidence_time::MAX_DRIFT_PPM`].
    pub drift_ppm: u32,
    pub sorter: burst_sorter::Config,
    pub elrs: elrs_detector::Config,
    pub hopper: hop_detector::Config,
    /// A burst more than this many times as wide as the middle one of its group is set
    /// aside before the group goes to the rules; 0: none is.
    pub width_outlier: u8,
    /// The two rules for what stays on air, applied to the spans the unit measured: the
    /// node's thresholds, whatever the unit's are. Its frame period is the unit's, and
    /// is how near to the end of one window the next must begin to be the next. The
    /// geometry of the unit's spectra is not read.
    pub steady: steady_detector::Config,
    /// Pass on what a broadcast claimed about a person or one aircraft: identifiers, and
    /// the operator's and the take-off positions. Off unless the site has a legal basis
    /// for it; the aircraft's own position is passed on either way.
    pub keep_identifying: bool,
}

impl Config {
    /// Defaults for everything but the sensor and the two figures of its image: windows
    /// of 400 ms, as the pipeline that reads spectra uses, and a linger of one window.
    pub fn new(key_ref: u32, measured_within_us: u32, drift_ppm: u32) -> Self {
        Config {
            key_ref,
            window_us: 400_000,
            linger_us: 400_000,
            measured_within_us,
            drift_ppm,
            sorter: burst_sorter::Config::default(),
            elrs: elrs_detector::Config::default(),
            hopper: hop_detector::Config::default(),
            width_outlier: spectrum_ingest::DEFAULT_WIDTH_OUTLIER,
            steady: steady_detector::Config::new(0, 1, if measured_within_us == 0 { 1 } else { measured_within_us }),
            keep_identifying: false,
        }
    }
}

/// What was known, when a window ended, of observations that never reached it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Gaps {
    /// Record numbers passed over between the last burst before this window's first and
    /// the record that ended it, and not seen since. A lost record of any kind counts;
    /// one that lies between two windows counts for both.
    pub records_missing: u32,
    /// The unit had said, before this window ended, that it dropped observations made in
    /// a stretch this window overlaps. `false` says only that no such report had come.
    pub unit_dropped: bool,
}

impl Gaps {
    /// Something is known to be missing from the list a rule was given.
    pub const fn any(&self) -> bool {
        self.records_missing > 0 || self.unit_dropped
    }
}

/// A unit's heartbeat said it has dropped observations since its last one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dropped {
    pub boot: u32,
    /// The dropped observations were made in `from_us ..= until_us` of the unit's
    /// monotonic clock: after the newest observation it had sent before an earlier
    /// heartbeat, and up to this one.
    pub from_us: u64,
    pub until_us: u64,
    /// How many, of any kind.
    pub observations: u32,
    /// `until_us` in common time.
    pub stamp: Stamp,
}

impl Dropped {
    /// Whether an observation dropped in this stretch may have belonged to `window` of
    /// the same boot.
    pub const fn covers(&self, boot: u32, window: &WindowRef) -> bool {
        boot == self.boot && overlaps(self.from_us, self.until_us, window.start_us, window.start_us.saturating_add(window.length_us as u64))
    }
}

/// Whether the stretch `from ..= until` and the window `start ..< end` share a moment.
/// A window of no length is taken as its first microsecond.
const fn overlaps(from: u64, until: u64, start: u64, end: u64) -> bool {
    start <= until && (from < end || from == start)
}

/// A rule fired on one group of a window's bursts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fired {
    /// The unit's boot the window belongs to. A window's times are on that boot's clock.
    pub boot: u32,
    /// The window, the group, and the rule's own account, as the pipeline that reads
    /// spectra reports them. Its provenance holds the sensor, the monotonic time of the
    /// group's first burst and that time's bound, all ones when there is none.
    pub detection: Detection,
    /// The group's first burst in common time.
    pub stamp: Stamp,
    /// What was known to be missing from the window's list. With anything missing, the
    /// packet interval the rule states may be the thinned list's and not the link's.
    pub gaps: Gaps,
}

/// A window of bursts ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowSummary {
    pub boot: u32,
    pub window: WindowRef,
    pub bursts: u16,
    /// Per-emitter groups the sorter found.
    pub groups: u8,
    /// Bursts that fitted no group.
    pub unassigned: u16,
    /// Groups a detector recognised; one [`Event::Detection`] was sent for each.
    pub detections: u8,
    /// Bursts of a group that were far wider than the group's others, by the widths the
    /// unit reported, and were not shown to the rules.
    pub set_aside: u16,
    /// The window's start in common time.
    pub stamp: Stamp,
    pub gaps: Gaps,
}

/// A broadcast message a unit received, decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Broadcast {
    pub boot: u32,
    /// What the message claimed, unverified. Without [`Config::keep_identifying`] the
    /// identifiers and the operator's and take-off positions are left out.
    pub evidence: RfEvidence,
    pub stamp: Stamp,
    /// Where the unit received it.
    pub centre_khz: u32,
}

/// A band aggregate, passed on with its time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Band {
    pub boot: u32,
    pub centre_khz: u32,
    pub width_khz: u32,
    /// The stretch the figures are over, microseconds, from the stamp's moment.
    pub window_us: u32,
    pub mean_cdb: i16,
    pub peak_cdb: i16,
    /// Share of the window the band was occupied, per mille.
    pub occupancy_pm: u16,
    pub unit: Unit,
    pub gain: u8,
    pub uncertainty_cdb: u16,
    pub stamp: Stamp,
}

/// A band's noise floor as the unit estimated it, passed on with its time.
/// [`reception::Watch`] follows these.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Floor {
    pub boot: u32,
    pub centre_khz: u32,
    pub width_khz: u32,
    /// The stretch the floor is over, microseconds, from the stamp's moment.
    pub window_us: u32,
    pub floor_cdb: i16,
    /// Share of the window the band was measured in, per mille.
    pub covered_pm: u16,
    pub unit: Unit,
    pub gain: u8,
    pub uncertainty_cdb: u16,
    pub stamp: Stamp,
}

/// One occupied span of a band over one window, as the unit measured it, passed on with
/// its time. Steady or not: a measurement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OnAir {
    pub boot: u32,
    /// Centre, width, level over the floor, share of the window on air, starts and
    /// period, on the unit's monotonic clock. Its count of windows is this path's: the
    /// windows in a row it was handed, which a record that never came cuts short.
    pub span: steady_detector::Span,
    /// The window it was measured over, microseconds, from the stamp's moment.
    pub window_us: u32,
    /// Its mean level.
    pub level_cdb: i16,
    pub unit: Unit,
    pub gain: u8,
    pub uncertainty_cdb: u16,
    /// Whether it is followed from window to window, and so can come to a rule.
    pub followed: bool,
    /// The window's start in common time.
    pub stamp: Stamp,
}

/// The steady-emitter rule fired on spans the unit measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaysOnAir {
    pub boot: u32,
    /// What the rule found and its evidence record, as the pipeline that reads spectra
    /// reports them. Times are on the unit's monotonic clock of that boot.
    pub detection: SteadyDetection,
    /// The start of the window it fired on, in common time.
    pub stamp: Stamp,
    /// The start of the window the span was first followed from, in common time,
    /// carried there from the same record's time as `stamp`.
    pub first_seen: Stamp,
    /// The moment from which this path's knowledge of the unit is whole: since then, on
    /// this boot, no record number was passed over, the unit has said of no
    /// observation that it dropped it, and no span came that could not be followed.
    /// Before it, a span may have been on air and not followed here. A span first seen
    /// well after it was seen to come on air, as far as the unit measured every window,
    /// which no record says.
    pub whole_since: Stamp,
}

/// The periodic-emitter rule fired on spans the unit measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeepsAPeriod {
    pub boot: u32,
    pub detection: PeriodicDetection,
    /// The start of the window it fired on, in common time.
    pub stamp: Stamp,
    /// As [`StaysOnAir::first_seen`] and [`StaysOnAir::whole_since`].
    pub first_seen: Stamp,
    pub whole_since: Stamp,
}

/// What the path reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // a value handed to a sink once, never stored here
pub enum Event {
    /// A rule fired. Sent before the summary of the window it belongs to.
    Detection(Fired),
    Window(WindowSummary),
    Broadcast(Broadcast),
    Band(Band),
    Floor(Floor),
    /// A span of a band that was occupied over a window. Sent before a rule that fires
    /// on it.
    Span(OnAir),
    /// Something has stayed on air, window after window.
    Steady(StaysOnAir),
    /// Something has switched on and off at one period, window after window.
    Periodic(KeepsAPeriod),
    /// The unit dropped observations. Sent before anything else its heartbeat completes.
    Dropped(Dropped),
}

/// Running counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// Bursts put into a window.
    pub bursts: u64,
    /// Records that carried a list of bursts.
    pub lists: u64,
    /// Bursts that arrived for a window already ended.
    pub late: u64,
    pub windows: u64,
    pub detections: u64,
    pub broadcasts: u64,
    /// Broadcast records whose decoder found nothing usable in them.
    pub undecoded: u64,
    /// Broadcast records of a protocol this crate does not read.
    pub unknown_protocol: u64,
    pub aggregates: u64,
    /// Noise-floor readings passed on.
    pub floors: u64,
    /// Spans passed on.
    pub spans: u64,
    /// Spans that arrived for a window before one already taken: counted, not passed on.
    pub late_spans: u64,
    /// Spans passed on that could not be followed: every place held a current span.
    pub unfollowed_spans: u64,
    /// Times the steady-emitter rule fired.
    pub steady: u64,
    /// Times the periodic-emitter rule fired.
    pub periodic: u64,
    /// Records that named another sensor: the caller's mistake, since the table refuses
    /// them for the slot they came through.
    pub other_sensor: u64,
    /// Times the unit's boot changed with this path in use.
    pub restarts: u32,
    /// Record numbers passed over and not seen since. A late record takes one back.
    pub missing: u64,
    /// Observations the unit's heartbeats said it dropped.
    pub unit_dropped: u64,
    /// Windows that ended with something known to be missing ([`Gaps::any`]).
    pub short_windows: u64,
}

/// The record of a window whose time is best known.
#[derive(Debug, Clone, Copy)]
struct Known {
    mono_us: u64,
    wall_us: u64,
    uncertainty_us: u32,
    source: Source,
}

/// The window in progress: its start and end on the unit's monotonic clock.
#[derive(Debug, Clone, Copy)]
struct Open {
    start_us: u64,
    end_us: u64,
}

/// One enrolled sensor's path from records taken to events, with windows of at most `M`
/// bursts.
pub struct Path<const M: usize> {
    cfg: Config,
    window: Window<M>,
    open: Option<Open>,
    /// Nothing before this, on the current boot's clock, goes into a window any more.
    closed_until_us: u64,
    boot: Option<u32>,
    known: Option<Known>,
    /// Which clock the units of this node are told: records on the other have no time.
    scale: Scale,
    seq: u32,
    /// The record number after the highest taken in this boot; `None` before the first
    /// record this path sees, whose number is where its count starts.
    next_record: Option<u64>,
    /// Numbers below this were before this path's time: a late one fills no gap it counted.
    first_record: u64,
    /// Numbers passed over, not yet set against a window: no burst has come since.
    gap_pending: u32,
    /// Numbers passed over, set against the window in progress.
    gap_open: u32,
    /// The highest count of dropped observations a heartbeat of this boot has stated.
    stated_dropped: u32,
    /// The newest observation taken: its record number and the unit's time on it.
    newest_observation: Option<(u64, u64)>,
    /// What the unit drops from its last heartbeat on was observed no earlier than this.
    drops_from_us: u64,
    /// The stretch the unit has said it dropped observations in, reports joined.
    short: Option<(u64, u64)>,
    /// The spans the unit measured, followed from window to window.
    on_air: steady_detector::Follower<{ spectrum_ingest::STEADY_TRACKS }>,
    /// From this moment of the boot's clock on, nothing is known to be missing: see
    /// [`StaysOnAir::whole_since`].
    whole_from_us: u64,
    /// The latest window start a span record of this boot has stated.
    newest_span_us: u64,
    stats: Stats,
}

impl<const M: usize> Path<M> {
    /// `None` if a window would hold no burst or more than the sorter examines
    /// ([`burst_sorter::MAX_BURSTS`]), if the window length is zero, or if the drift is
    /// above [`evidence_time::MAX_DRIFT_PPM`], or if a [`steady_detector::Follower`]
    /// refuses the settings for what stays on air.
    pub fn new(cfg: Config) -> Option<Self> {
        if M == 0 || M > burst_sorter::MAX_BURSTS || cfg.window_us == 0 || cfg.drift_ppm > evidence_time::MAX_DRIFT_PPM {
            return None;
        }
        Some(Path {
            cfg,
            window: Window::default(),
            open: None,
            closed_until_us: 0,
            boot: None,
            known: None,
            scale: Scale::Common,
            seq: 0,
            next_record: None,
            first_record: 0,
            gap_pending: 0,
            gap_open: 0,
            stated_dropped: 0,
            newest_observation: None,
            drops_from_us: 0,
            short: None,
            on_air: steady_detector::Follower::new(cfg.steady).ok()?,
            whole_from_us: 0,
            newest_span_us: 0,
            stats: Stats::default(),
        })
    }

    /// For a node that hands its units its own monotonic clock and not a date (ADR 0101
    /// D6). Every stamp is then on that clock, with [`Source::Node`]; the node puts the
    /// date on with `evidence_time::Clock::date`. [`Config::drift_ppm`] has to be the sum
    /// of what the unit's oscillator and the node's may drift.
    ///
    /// Without this, a record on the node's clock counts as one without a time.
    pub fn on_node_time(mut self) -> Self {
        self.scale = Scale::Node;
        self
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// Bursts in the window in progress.
    pub fn pending(&self) -> usize {
        self.window.len()
    }

    /// One record the table took from this sensor. `sink` is called for every event it
    /// completes. Bounded work: a record with one burst completes at most one window of
    /// `M` bursts, and a list of bursts at most one for each burst it holds.
    pub fn on_accepted(&mut self, accepted: &Accepted<'_>, mut sink: impl FnMut(Event)) {
        let header = accepted.record.header;
        if header.key_ref != self.cfg.key_ref {
            self.stats.other_sensor += 1;
            return;
        }
        if self.boot != Some(header.boot) {
            // the monotonic clock started again: what is held belongs to the boot before
            if self.boot.is_some() {
                self.end_now(&mut sink);
                self.stats.restarts = self.stats.restarts.saturating_add(1);
                // a boot numbers its records from zero, and counts what it drops from zero
                (self.next_record, self.first_record) = (Some(0), 0);
            }
            self.boot = Some(header.boot);
            self.closed_until_us = 0;
            (self.gap_pending, self.gap_open) = (0, 0);
            (self.stated_dropped, self.newest_observation, self.drops_from_us, self.short) = (0, None, 0, None);
            // a span of the boot before is on another clock
            self.on_air.reset();
            // and what the unit measured before this record is not known here
            (self.whole_from_us, self.newest_span_us) = (header.time.mono_us, 0);
        }
        if self.numbered(header.seq) {
            // Records leave a unit oldest first: the one that did not come was made no
            // later than this one.
            self.broken_at(header.time.mono_us);
        }
        match accepted.record.body {
            Body::Observation(o) => {
                if self.newest_observation.is_none_or(|(seq, _)| header.seq > seq) {
                    self.newest_observation = Some((header.seq, header.time.mono_us));
                }
                self.observation(&header, &o, &mut sink)
            }
            Body::Heartbeat(h) => {
                self.stated(&header, h.dropped, &mut sink);
                // with nothing held back, every burst older than this heartbeat has left the unit
                let past = self.open.is_some_and(|w| header.time.mono_us >= w.end_us.saturating_add(self.cfg.linger_us as u64));
                if h.buffered == 0 && past {
                    self.close(None, &mut sink);
                }
            }
            Body::Boot(_) | Body::Health(_) | Body::Update(_) => {}
        }
    }

    /// End the window in progress now, whatever its length: the sensor was withdrawn or
    /// has gone silent. Nothing is reported if no burst is held.
    pub fn finish(&mut self, mut sink: impl FnMut(Event)) {
        self.end_now(&mut sink);
    }

    /// Something is now known to be missing up to `mono_us` of the boot's clock.
    fn broken_at(&mut self, mono_us: u64) {
        self.whole_from_us = self.whole_from_us.max(mono_us);
    }

    /// Keep count of record numbers: one passed over is a record that did not arrive.
    /// Whether this record passed a number over.
    fn numbered(&mut self, seq: u64) -> bool {
        let Some(next) = self.next_record else {
            (self.next_record, self.first_record) = (Some(seq.saturating_add(1)), seq);
            return false;
        };
        if seq >= next {
            let gap = seq - next;
            self.gap_pending = self.gap_pending.saturating_add(u32::try_from(gap).unwrap_or(u32::MAX));
            self.stats.missing = self.stats.missing.saturating_add(gap);
            self.next_record = Some(seq.saturating_add(1));
            return gap > 0;
        } else if seq >= self.first_record {
            // a late record: the table takes a number once, so this one was passed over
            if self.gap_pending > 0 {
                self.gap_pending -= 1;
            } else {
                self.gap_open = self.gap_open.saturating_sub(1);
            }
            self.stats.missing = self.stats.missing.saturating_sub(1);
        }
        false
    }

    /// A heartbeat's count of dropped observations. The count only rises within a boot,
    /// so an older heartbeat that arrives late states no more than is known.
    fn stated(&mut self, header: &Header, dropped: u32, sink: &mut impl FnMut(Event)) {
        let until_us = header.time.mono_us;
        if dropped > self.stated_dropped {
            let observations = dropped - self.stated_dropped;
            let from_us = self.drops_from_us.min(until_us);
            self.short = Some(match self.short {
                Some((from, until)) if from_us <= until => (from.min(from_us), until.max(until_us)),
                _ => (from_us, until_us),
            });
            self.stats.unit_dropped += observations as u64;
            // what it dropped, it had observed before it wrote this heartbeat
            self.broken_at(until_us);
            sink(Event::Dropped(Dropped {
                boot: header.boot,
                from_us,
                until_us,
                observations,
                stamp: self.stamp(known_of(header.time, self.scale), until_us),
            }));
            self.stated_dropped = dropped;
        }
        // The unit sends its oldest observation first and drops its oldest: whatever it
        // drops after this heartbeat, it observed after the newest one it had sent before
        // it. An observation numbered after the heartbeat says nothing of that.
        if let Some((seq, mono_us)) = self.newest_observation {
            if seq < header.seq {
                self.drops_from_us = self.drops_from_us.max(mono_us);
            }
        }
    }

    fn observation(&mut self, header: &Header, o: &Observation<'_>, sink: &mut impl FnMut(Event)) {
        let boot = header.boot;
        match o.detail {
            Detail::Burst { offset_us, .. } => {
                let t_us = header.time.mono_us.saturating_add(offset_us as u64);
                self.burst(header.time, Burst { t_us, freq_hz: o.centre_khz as u64 * 1_000 }, o.width_khz, sink);
            }
            // A list is its bursts, each as if it had come in a record of its own with
            // the list's time: the detectors cannot tell the two apart.
            Detail::Bursts(list) => {
                self.stats.lists += 1;
                for b in list.iter() {
                    let t_us = header.time.mono_us.saturating_add(b.offset_us as u64);
                    self.burst(header.time, Burst { t_us, freq_hz: b.centre_khz as u64 * 1_000 }, b.width_khz as u32, sink);
                }
            }
            Detail::Message { protocol, bytes } => {
                let stamp = self.stamp(known_of(header.time, self.scale), header.time.mono_us);
                let provenance = self.provenance(&stamp);
                let decoded = match protocol {
                    PROTOCOL_REMOTE_ID => rf_evidence::from_remote_id_payload(bytes, provenance),
                    PROTOCOL_DJI_DRONEID => {
                        dji_droneid_decoder::decode(bytes).ok().and_then(|frame| rf_evidence::from_dji_droneid(&frame, provenance))
                    }
                    _ => {
                        self.stats.unknown_protocol += 1;
                        return;
                    }
                };
                let Some(evidence) = decoded else {
                    self.stats.undecoded += 1;
                    return;
                };
                let evidence = if self.cfg.keep_identifying { evidence } else { evidence.minimised() };
                self.stats.broadcasts += 1;
                sink(Event::Broadcast(Broadcast { boot, evidence, stamp, centre_khz: o.centre_khz }));
            }
            Detail::Span { .. } => {
                let Some(span) = on_air::span_of(header.time.mono_us, o) else { return };
                let stamp = self.stamp(known_of(header.time, self.scale), header.time.mono_us);
                let provenance = self.provenance(&stamp);
                let (mut seen, mut fired) = (None, None);
                let taken = self.on_air.span(span, o.window_us, |e| match e {
                    steady_detector::Event::Span(s) => seen = Some(s),
                    steady_detector::Event::Window(_) => {}
                    rule => fired = Some(rule),
                });
                let Some(span) = seen else {
                    // not followed: its span, if it goes on, begins again at a later window
                    self.stats.late_spans += 1;
                    self.broken_at(self.newest_span_us);
                    return;
                };
                self.newest_span_us = self.newest_span_us.max(header.time.mono_us);
                let followed = taken != steady_detector::Taken::NoRoom;
                if !followed {
                    self.broken_at(header.time.mono_us);
                }
                self.stats.spans += 1;
                self.stats.unfollowed_spans += u64::from(!followed);
                sink(Event::Span(OnAir {
                    boot,
                    span,
                    window_us: o.window_us,
                    level_cdb: o.value_cdb,
                    unit: o.unit,
                    gain: o.gain,
                    uncertainty_cdb: o.uncertainty_cdb,
                    followed,
                    stamp,
                }));
                match fired {
                    Some(steady_detector::Event::Detection(found)) => {
                        self.stats.steady += 1;
                        let detection = SteadyDetection { found, evidence: rf_evidence::from_steady(&found, provenance) };
                        let first_seen = self.stamp(known_of(header.time, self.scale), found.first_seen_us);
                        let whole_since = self.stamp(known_of(header.time, self.scale), self.whole_from_us);
                        sink(Event::Steady(StaysOnAir { boot, detection, stamp, first_seen, whole_since }));
                    }
                    Some(steady_detector::Event::Periodic(found)) => {
                        self.stats.periodic += 1;
                        let detection = PeriodicDetection { found, evidence: rf_evidence::from_periodic(&found, provenance) };
                        let first_seen = self.stamp(known_of(header.time, self.scale), found.first_seen_us);
                        let whole_since = self.stamp(known_of(header.time, self.scale), self.whole_from_us);
                        sink(Event::Periodic(KeepsAPeriod { boot, detection, stamp, first_seen, whole_since }));
                    }
                    _ => {}
                }
            }
            Detail::Floor { covered_pm } => {
                self.stats.floors += 1;
                sink(Event::Floor(Floor {
                    boot,
                    centre_khz: o.centre_khz,
                    width_khz: o.width_khz,
                    window_us: o.window_us,
                    floor_cdb: o.value_cdb,
                    covered_pm,
                    unit: o.unit,
                    gain: o.gain,
                    uncertainty_cdb: o.uncertainty_cdb,
                    stamp: self.stamp(known_of(header.time, self.scale), header.time.mono_us),
                }));
            }
            Detail::Aggregate { peak_cdb, occupancy_pm } => {
                self.stats.aggregates += 1;
                sink(Event::Band(Band {
                    boot,
                    centre_khz: o.centre_khz,
                    width_khz: o.width_khz,
                    window_us: o.window_us,
                    mean_cdb: o.value_cdb,
                    peak_cdb,
                    occupancy_pm,
                    unit: o.unit,
                    gain: o.gain,
                    uncertainty_cdb: o.uncertainty_cdb,
                    stamp: self.stamp(known_of(header.time, self.scale), header.time.mono_us),
                }));
            }
        }
    }

    fn burst(&mut self, time: UnitTime, burst: Burst, width_khz: u32, sink: &mut impl FnMut(Event)) {
        if burst.t_us < self.closed_until_us {
            self.stats.late += 1;
            return;
        }
        if self.open.is_some_and(|w| burst.t_us >= w.end_us) {
            self.close(None, sink);
        }
        let window = match self.open {
            Some(w) => w,
            None => {
                let length = self.cfg.window_us as u64;
                let grid_start = burst.t_us / length * length;
                let w = Open { start_us: grid_start.max(self.closed_until_us), end_us: grid_start.saturating_add(length) };
                self.open = Some(w);
                w
            }
        };
        if burst.t_us < window.start_us {
            // an earlier window nothing opened, reached after a later one did
            self.stats.late += 1;
            return;
        }
        self.window.push_wide(burst, width_khz.saturating_mul(1_000));
        self.stats.bursts += 1;
        // a record lost before this burst may have been a burst of this window
        self.gap_open = self.gap_open.saturating_add(core::mem::take(&mut self.gap_pending));
        // the record whose time is best known speaks for the window; of two equally well
        // known the earlier, so that the order of arrival changes nothing
        if let Some(new) = known_of(time, self.scale) {
            if self.known.is_none_or(|held| (new.uncertainty_us, new.mono_us) < (held.uncertainty_us, held.mono_us)) {
                self.known = Some(new);
            }
        }
        if self.window.is_full() {
            let last = self.window.as_slice().last().map_or(burst.t_us, |b| b.t_us);
            self.close(Some(last.saturating_add(1)), sink);
        }
    }

    /// End the window in progress just after its last burst.
    fn end_now(&mut self, sink: &mut impl FnMut(Event)) {
        if let Some(last) = self.window.as_slice().last() {
            let end = last.t_us.saturating_add(1);
            self.close(Some(end), sink);
        }
        self.open = None;
        self.known = None;
    }

    /// Judge the window in progress and start afresh. It ends at `early_end_us`, or at
    /// the end of its place on the grid.
    fn close(&mut self, early_end_us: Option<u64>, sink: &mut impl FnMut(Event)) {
        let Some(open) = self.open.take() else { return };
        let end_us = early_end_us.unwrap_or(open.end_us).clamp(open.start_us, open.end_us);
        let window = WindowRef { seq: self.seq, start_us: open.start_us, length_us: (end_us - open.start_us) as u32 };
        self.seq = self.seq.wrapping_add(1);
        let boot = self.boot.unwrap_or(0);
        let known = self.known.take();
        // A record lost since this window's last burst may have been one of its bursts,
        // or one of the next window's: it stays pending for that one too.
        let gaps = Gaps {
            records_missing: core::mem::take(&mut self.gap_open).saturating_add(self.gap_pending),
            unit_dropped: self.short.is_some_and(|(from, until)| overlaps(from, until, open.start_us, end_us)),
        };
        self.stats.short_windows += gaps.any() as u64;

        let bursts = self.window.as_slice();
        let rules = Rules { sorter: &self.cfg.sorter, elrs: &self.cfg.elrs, hopper: &self.cfg.hopper, width_outlier: self.cfg.width_outlier };
        let this = &*self;
        let classified = classify_window_wide(
            bursts,
            self.window.widths(),
            window,
            &rules,
            |t_us| this.provenance(&this.stamp(known, t_us)),
            |detection| sink(Event::Detection(Fired { boot, detection, stamp: this.stamp(known, detection.evidence.provenance.rx_time_us), gaps })),
        );
        sink(Event::Window(WindowSummary {
            boot,
            window,
            bursts: bursts.len() as u16,
            groups: classified.groups,
            unassigned: classified.unassigned,
            detections: classified.detections,
            set_aside: classified.set_aside,
            stamp: this.stamp(known, open.start_us),
            gaps,
        }));

        self.stats.windows += 1;
        self.stats.detections += classified.detections as u64;
        self.window.clear();
        self.closed_until_us = end_us;
    }

    /// The moment `mono_us` of the unit's clock in common time, carried from the record
    /// whose time is known.
    fn stamp(&self, known: Option<Known>, mono_us: u64) -> Stamp {
        let unknown = Stamp { mono_us, wall_us: None, uncertainty_us: UNBOUNDED, source: Source::None };
        let Some(k) = known else { return unknown };
        let gap = mono_us.abs_diff(k.mono_us);
        let wall = if mono_us >= k.mono_us { k.wall_us.checked_add(gap) } else { k.wall_us.checked_sub(gap) };
        let Some(wall_us) = wall else { return unknown };
        let uncertainty_us =
            (k.uncertainty_us as u64).saturating_add(drift_over(gap, self.cfg.drift_ppm)).saturating_add(self.cfg.measured_within_us as u64);
        Stamp { mono_us, wall_us: Some(wall_us), uncertainty_us, source: k.source }
    }

    /// The same moment as the evidence record carries it: the sensor's own clock, and
    /// the bound in 32 bits with all ones for "none".
    fn provenance(&self, stamp: &Stamp) -> Provenance {
        Provenance {
            sensor_id: self.cfg.key_ref,
            rx_time_us: stamp.mono_us,
            time_uncertainty_us: u32::try_from(stamp.uncertainty_us).unwrap_or(u32::MAX),
        }
    }
}

/// A record's time, if the unit's clock was set and bounded when it wrote it.
fn known_of(time: UnitTime, scale: Scale) -> Option<Known> {
    let source = match time.source {
        sensor_ingest::TimeSource::None => return None,
        sensor_ingest::TimeSource::Rtc => Source::Rtc,
        sensor_ingest::TimeSource::Sntp => Source::Sntp,
        sensor_ingest::TimeSource::Ptp => Source::Ptp,
        sensor_ingest::TimeSource::Gnss => Source::Gnss,
        sensor_ingest::TimeSource::Owner => Source::Owner,
        sensor_ingest::TimeSource::Node => Source::Node,
    };
    if source.scale() != Some(scale) {
        return None;
    }
    Some(Known { mono_us: time.mono_us, wall_us: time.wall_us?, uncertainty_us: time.uncertainty_us?, source })
}

/// How far an oscillator off by at most `ppm` can have mismeasured `elapsed_us`,
/// rounded up: if it runs slow, more time passed than it counted. The same figure
/// `evidence-time` uses.
pub(crate) fn drift_over(elapsed_us: u64, ppm: u32) -> u64 {
    let (ppm, million) = (ppm as u128, 1_000_000u128);
    u64::try_from((elapsed_us as u128 * ppm).div_ceil(million - ppm)).unwrap_or(UNBOUNDED)
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod node_time_tests;
