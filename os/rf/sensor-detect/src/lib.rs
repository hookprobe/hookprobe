// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What a node does with an observation it has taken from a sensor unit.
//!
//! `sensor-ingest` says whether a record is taken. This crate is the step after it, for
//! one enrolled sensor: the record's observation goes to the code that can judge it, and
//! what comes back carries the time the unit stated and how far off that time may be.
//!
//! ```text
//! record taken ─┬ burst ────────→ window of bursts → burst-sorter → detectors → Detection
//!               ├ broadcast ────→ Remote ID or DroneID decoder ─────────────→ Broadcast
//!               └ band aggregate ──────────────────────────────────────────→ Band
//! ```
//!
//! It joins the two halves of this workspace, which until now met nowhere: the crates
//! that decide what a list of bursts is, and the crates that carry a unit's records to
//! its node.
//!
//! # Windows
//!
//! A burst's time is the unit's monotonic time: the record's time plus the burst's
//! offset. Time is cut into windows of a fixed length on that clock, window `k` being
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
//! # What this is not
//!
//! - **Not the service, and not called by the kernel.** No record is written here and
//!   no alert is raised; both belong to the kernel's rule path.
//! - **It follows no transmitter.** A broadcast record names no sender, so two messages
//!   cannot be said to come from one aircraft. Each is decoded alone.
//! - **It finds no reception fault.** A band aggregate carries a mean and a peak, not a
//!   noise floor, so the fact behind OP-12 cannot be read from it. Aggregates are passed
//!   on with their time and nothing more.
//! - **It reads no spectra.** What stays on air on one frequency is not a burst, and the
//!   rules for it (`steady-detector`) need spectra; no record type carries what they need.
//! - **It does not compare two sensors.** Each [`Path`] is one sensor's. Putting two
//!   sensors' events in order is what the stamps are for (`evidence_time::relate`).
//!
//! `no_std`, no heap, integer arithmetic only, no `unsafe`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use burst_extract::Window;
use rf_evidence::Provenance;
use sensor_ingest::{Accepted, Body, Detail, Header, Observation, UnitTime};
use spectrum_ingest::{classify_window, Rules};

pub use evidence_time::{Source, Stamp, UNBOUNDED};
pub use rf_evidence::RfEvidence;
pub use sensor_ingest::Unit;
pub use spectrum_ingest::{Burst, Detection, WindowRef};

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
            keep_identifying: false,
        }
    }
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
    /// The window's start in common time.
    pub stamp: Stamp,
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

/// What the path reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // a value handed to a sink once, never stored here
pub enum Event {
    /// A rule fired. Sent before the summary of the window it belongs to.
    Detection(Fired),
    Window(WindowSummary),
    Broadcast(Broadcast),
    Band(Band),
}

/// Running counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// Bursts put into a window.
    pub bursts: u64,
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
    /// Records that named another sensor: the caller's mistake, since the table refuses
    /// them for the slot they came through.
    pub other_sensor: u64,
    /// Times the unit's boot changed with this path in use.
    pub restarts: u32,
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
    seq: u32,
    stats: Stats,
}

impl<const M: usize> Path<M> {
    /// `None` if a window would hold no burst or more than the sorter examines
    /// ([`burst_sorter::MAX_BURSTS`]), if the window length is zero, or if the drift is
    /// above [`evidence_time::MAX_DRIFT_PPM`].
    pub fn new(cfg: Config) -> Option<Self> {
        if M == 0 || M > burst_sorter::MAX_BURSTS || cfg.window_us == 0 || cfg.drift_ppm > evidence_time::MAX_DRIFT_PPM {
            return None;
        }
        Some(Path { cfg, window: Window::default(), open: None, closed_until_us: 0, boot: None, known: None, seq: 0, stats: Stats::default() })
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
    /// completes. Bounded work: at most one window of `M` bursts is judged per call.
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
            }
            self.boot = Some(header.boot);
            self.closed_until_us = 0;
        }
        match accepted.record.body {
            Body::Observation(o) => self.observation(&header, &o, &mut sink),
            Body::Heartbeat(h) => {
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

    fn observation(&mut self, header: &Header, o: &Observation<'_>, sink: &mut impl FnMut(Event)) {
        let boot = header.boot;
        match o.detail {
            Detail::Burst { offset_us, .. } => {
                let t_us = header.time.mono_us.saturating_add(offset_us as u64);
                self.burst(header.time, Burst { t_us, freq_hz: o.centre_khz as u64 * 1_000 }, sink);
            }
            Detail::Message { protocol, bytes } => {
                let stamp = self.stamp(known_of(header.time), header.time.mono_us);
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
                    stamp: self.stamp(known_of(header.time), header.time.mono_us),
                }));
            }
        }
    }

    fn burst(&mut self, time: UnitTime, burst: Burst, sink: &mut impl FnMut(Event)) {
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
        self.window.push(burst);
        self.stats.bursts += 1;
        // the record whose time is best known speaks for the window; of two equally well
        // known the earlier, so that the order of arrival changes nothing
        if let Some(new) = known_of(time) {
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

        let bursts = self.window.as_slice();
        let rules = Rules { sorter: &self.cfg.sorter, elrs: &self.cfg.elrs, hopper: &self.cfg.hopper };
        let this = &*self;
        let classified = classify_window(
            bursts,
            window,
            &rules,
            |t_us| this.provenance(&this.stamp(known, t_us)),
            |detection| sink(Event::Detection(Fired { boot, detection, stamp: this.stamp(known, detection.evidence.provenance.rx_time_us) })),
        );
        sink(Event::Window(WindowSummary {
            boot,
            window,
            bursts: bursts.len() as u16,
            groups: classified.groups,
            unassigned: classified.unassigned,
            detections: classified.detections,
            stamp: this.stamp(known, open.start_us),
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
fn known_of(time: UnitTime) -> Option<Known> {
    let source = match time.source {
        sensor_ingest::TimeSource::None => return None,
        sensor_ingest::TimeSource::Rtc => Source::Rtc,
        sensor_ingest::TimeSource::Sntp => Source::Sntp,
        sensor_ingest::TimeSource::Ptp => Source::Ptp,
        sensor_ingest::TimeSource::Gnss => Source::Gnss,
    };
    Some(Known { mono_us: time.mono_us, wall_us: time.wall_us?, uncertainty_us: time.uncertainty_us?, source })
}

/// How far an oscillator off by at most `ppm` can have mismeasured `elapsed_us`,
/// rounded up: if it runs slow, more time passed than it counted. The same figure
/// `evidence-time` uses.
fn drift_over(elapsed_us: u64, ppm: u32) -> u64 {
    let (ppm, million) = (ppm as u128, 1_000_000u128);
    u64::try_from((elapsed_us as u128 * ppm).div_ceil(million - ppm)).unwrap_or(UNBOUNDED)
}

#[cfg(test)]
mod tests;
