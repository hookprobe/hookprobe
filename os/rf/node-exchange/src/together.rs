// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What two nodes measured on the same frequencies at the same time.
//!
//! Step M4 of `docs/architecture/DISTRIBUTED_RF_NETWORK_INTELLIGENCE.md`: "cross-node
//! correlation produces Inferred edges with the time uncertainty of both sides".
//! [`Together`] is told the occupied spans this node's receivers measured and those its
//! peers declared. It adds up for how long a span of each was **surely** on air at once,
//! and once that is long enough it gives a [`HeardByBoth`]: the proposal that both heard
//! one transmission.
//!
//! - **It joins nothing and raises nothing.** The proposal is `Inferred`: it opens no alert
//!   and establishes no identity, and half of it rests on a peer's word. Its confidence is
//!   0, which the schema asks of anything not calibrated.
//! - **Two transmitters on the same frequencies, one near each node, look the same.** That is
//!   the first of its [`ALTERNATIVES`].
//! - **Time counts against it.** The two windows overlap for the least their starts allow,
//!   with both nodes' uncertainties against them. In that overlap each span was on air for
//!   the least its share of the window allows: a pause may lie anywhere in the window. A
//!   span whose share was not measured is sure of nothing.
//! - **No time is counted twice**, if the windows of one receiver do not overlap one another
//!   and the spans of one window do not either. Two spans match when what they have in
//!   common is more than half of the wider, so at most one span of a window can match.
//!
//! Every [`Window`] told to one [`Together`] is on one scale: common time as each node
//! estimates it, or this node's steady clock, on which [`PeerClock`](crate::clocks::PeerClock)
//! places a peer's. When a window began, and how far off that may be, is a statement. One
//! further off than it says gives a wrong proposal, and nothing here can tell. The length of
//! a window is taken as stated too: a receiver's oscillator makes it wrong by some
//! millionths, which is not counted.

use crate::{Declared, Detail, Summary};
use sensor_ingest::{TimeSource, Unit};

/// The method a proposal names, as the schema requires.
pub const METHOD_NAME: &str = "node-exchange-together";
pub const METHOD_VERSION: u16 = 1;
/// The class of a record this could give rise to (ADR 0089 D2).
pub const EVIDENCE_CLASS: &str = "Inferred";
/// What a proposal cannot rule out.
pub const ALTERNATIVES: [&str; 2] = ["two transmitters on the same frequencies, one near each node", "the peer states what it did not measure"];

/// When a proposal is made. There is no default: nothing has been measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    /// How long both were surely on air at once, added up, microseconds.
    pub min_together_us: u64,
    /// In how many pairs of windows at least.
    pub min_pairs: u32,
    /// A pair whose window at this node begins later than this after the last one ended
    /// begins a new series.
    pub gap_us: u64,
}

/// The frequencies of a span, kHz.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    /// Twice the centre less the width, and plus it: so that no half is lost.
    low_x2: u64,
    high_x2: u64,
}

impl Extent {
    fn of(s: &Summary) -> Extent {
        let (centre, width) = (2 * s.centre_khz as u64, s.width_khz as u64);
        Extent { low_x2: centre.saturating_sub(width), high_x2: centre + width }
    }

    pub const fn low_khz(&self) -> u64 {
        self.low_x2 / 2
    }

    pub const fn high_khz(&self) -> u64 {
        self.high_x2.div_ceil(2)
    }

    /// Whether what the two have in common is more than half of the wider.
    pub fn matches(&self, other: &Extent) -> bool {
        let common = self.high_x2.min(other.high_x2).saturating_sub(self.low_x2.max(other.low_x2));
        let wider = (self.high_x2 - self.low_x2).max(other.high_x2 - other.low_x2);
        2 * common > wider
    }
}

/// For how long, at least and at most, microseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Bounds {
    pub at_least_us: u64,
    pub at_most_us: u64,
}

/// When a span was measured, on whatever scale the caller compares by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    pub start_us: u64,
    /// How far off the start may be, either way.
    pub within_us: u64,
    pub length_us: u32,
}

impl Window {
    /// In common time, as the node that measured it estimates it. `None` if it has none.
    pub const fn common(s: &Summary) -> Option<Window> {
        match s.source {
            TimeSource::None | TimeSource::Node | TimeSource::Owner => None,
            _ => Some(Window { start_us: s.start_us, within_us: s.uncertainty_us as u64, length_us: s.window_us }),
        }
    }

    /// On the steady clock of the node that measured it: for this node's own.
    pub const fn steady(s: &Summary) -> Window {
        Window { start_us: s.steady_us, within_us: s.steady_within_us as u64, length_us: s.window_us }
    }

    const fn end_us(&self) -> u64 {
        self.start_us.saturating_add(self.length_us as u64)
    }
}

/// How long two windows overlapped. Each starts where it says to within its bound.
pub fn windows_overlap(a: &Window, b: &Window) -> Bounds {
    let (len_a, len_b) = (a.length_us as i128, b.length_us as i128);
    // where b begins, seen from the start of a
    let begins = b.start_us as i128 - a.start_us as i128;
    let off = a.within_us as i128 + b.within_us as i128;
    let at = |begins: i128| (len_a.min(begins + len_b) - begins.max(0)).max(0);
    // The overlap rises, stays at the shorter window's length and falls: the least is at an
    // end of the range. So is the most, unless the range holds all of the level part, which
    // always has the two windows beginning together in it.
    let (first, last) = (begins - off, begins + off);
    let most = if first <= 0 && last >= 0 { len_a.min(len_b) } else { at(first).max(at(last)) };
    Bounds { at_least_us: at(first).min(at(last)) as u64, at_most_us: most as u64 }
}

/// How long two spans were on air at once, within the overlap of their windows. A share in
/// per mille may be off by one either way.
pub fn on_air_together(a: (&Window, &Detail), b: (&Window, &Detail)) -> Bounds {
    let windows = windows_overlap(a.0, b.0);
    // the longest it may have paused in its window, and the longest it was on air
    let of = |(window, detail): (&Window, &Detail)| {
        let window = window.length_us as u64;
        match *detail {
            Detail::Span { on_air_pm: Some(pm), .. } => {
                let (least, most) = (pm.saturating_sub(1) as u64, (pm as u64 + 1).min(1_000));
                ((window * (1_000 - least)).div_ceil(1_000), (window * most).div_ceil(1_000))
            }
            _ => (window, window),
        }
    };
    let ((paused_a, on_a), (paused_b, on_b)) = (of(a), of(b));
    Bounds { at_least_us: windows.at_least_us.saturating_sub(paused_a).saturating_sub(paused_b), at_most_us: windows.at_most_us.min(on_a).min(on_b) }
}

/// Which record of a peer's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Theirs {
    pub peer: u32,
    pub epoch: u32,
    pub number: u64,
}

/// The proposal that two nodes heard one transmission. Made once for a series.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct HeardByBoth {
    pub peer: u32,
    /// Which of this node's receivers, and which of the peer's.
    pub own_receiver: u16,
    pub peer_receiver: u16,
    /// The frequencies each measured in the first pair.
    pub own_extent: Extent,
    pub peer_extent: Extent,
    /// Pairs of windows in which both were surely on air at once, and for how long in all.
    pub pairs: u32,
    pub together: Bounds,
    /// From the first of this node's windows to the end of the last, on the scale they were
    /// told on.
    pub from_us: u64,
    pub to_us: u64,
    /// The records of the pair that completed it, with the levels they state.
    pub own_number: u64,
    pub theirs: Theirs,
    pub own_level: (i16, Unit),
    pub peer_level: (i16, Unit),
}

impl HeardByBoth {
    /// Always `false`: an `Inferred` record never opens an alert (ADR 0089 D2 rule 3).
    pub const fn may_open_alert(&self) -> bool {
        false
    }

    /// Always `false`: two nodes that heard one transmission know no more of its sender.
    pub const fn establishes_identity(&self) -> bool {
        false
    }

    /// Always 0: nothing here is calibrated.
    pub const fn confidence_pct(&self) -> u8 {
        0
    }
}

#[derive(Debug, Clone, Copy)]
struct Kept<I> {
    id: I,
    summary: Summary,
    window: Window,
}

/// The last `K` spans of one side.
#[derive(Debug, Clone)]
struct Ring<I, const K: usize> {
    kept: [Option<Kept<I>>; K],
    at: usize,
    /// The latest end of a window that is no longer kept, its uncertainty included.
    let_go_us: Option<u64>,
}

impl<I: Copy, const K: usize> Ring<I, K> {
    const EMPTY: Self = Ring { kept: [const { None }; K], at: 0, let_go_us: None };

    fn keep(&mut self, new: Kept<I>) {
        if let Some(old) = self.kept[self.at].replace(new) {
            self.let_go_us = self.let_go_us.max(Some(old.window.end_us().saturating_add(old.window.within_us)));
        }
        self.at = (self.at + 1) % K;
    }

    /// Whether a window that is no longer kept may have overlapped this one.
    fn may_have_lost(&self, w: &Window) -> bool {
        self.let_go_us.is_some_and(|end| end > w.start_us.saturating_sub(w.within_us))
    }
}

#[derive(Debug, Clone, Copy)]
struct Series {
    peer: u32,
    receivers: (u16, u16),
    extents: (Extent, Extent),
    pairs: u32,
    together: Bounds,
    from_us: u64,
    to_us: u64,
    given: bool,
    touched: u64,
}

/// Counts. They never go down.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stats {
    /// Spans told, of this node and of its peers.
    pub own: u64,
    pub declared: u64,
    /// Pairs of windows in which both were surely on air at once.
    pub pairs: u64,
    pub proposals: u64,
    /// Spans told so late that one of the other side they may have matched was let go.
    pub late: u64,
    /// Series given up for a newer one.
    pub crowded_out: u64,
}

/// Follows the spans of this node and of its peers: the last `K` of each side, in up to
/// `S` series. Fixed size; each new span is compared once with every one kept of the
/// other side, in whatever order they come.
#[derive(Debug, Clone)]
pub struct Together<const K: usize, const S: usize> {
    cfg: Config,
    own: Ring<u64, K>,
    declared: Ring<Theirs, K>,
    series: [Option<Series>; S],
    clock: u64,
    stats: Stats,
}

impl<const K: usize, const S: usize> Together<K, S> {
    /// `None` without room, or when a proposal would need no time or no pair.
    pub fn new(cfg: Config) -> Option<Self> {
        if K == 0 || S == 0 || cfg.min_together_us == 0 || cfg.min_pairs == 0 {
            return None;
        }
        Some(Together { cfg, own: Ring::EMPTY, declared: Ring::EMPTY, series: [None; S], clock: 0, stats: Stats::default() })
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// A summary of one of this node's receivers, with the node's own number for it and when
    /// it was measured ([`Window::common`] or [`Window::steady`]).
    /// Whatever is no span is passed over, and so is one that cannot be.
    pub fn own(&mut self, number: u64, summary: &Summary, window: &Window, mut sink: impl FnMut(HeardByBoth)) {
        if !matches!(summary.detail, Detail::Span { .. }) || summary.check().is_err() {
            return;
        }
        let new = Kept { id: number, summary: *summary, window: *window };
        self.stats.own += 1;
        self.stats.late += self.declared.may_have_lost(window) as u64;
        for at in 0..K {
            if let Some(theirs) = self.declared.kept[at] {
                self.pair(&new, &theirs, &mut sink);
            }
        }
        self.own.keep(new);
    }

    /// What a peer declared, and when that was: [`Window::common`], or on this node's steady
    /// clock as [`PeerClock::window`](crate::clocks::PeerClock::window) places it.
    pub fn declared(&mut self, d: &Declared, window: &Window, mut sink: impl FnMut(HeardByBoth)) {
        if !matches!(d.summary.detail, Detail::Span { .. }) {
            return;
        }
        let new = Kept { id: Theirs { peer: d.peer, epoch: d.epoch, number: d.number }, summary: d.summary, window: *window };
        self.stats.declared += 1;
        self.stats.late += self.own.may_have_lost(window) as u64;
        for at in 0..K {
            if let Some(own) = self.own.kept[at] {
                self.pair(&own, &new, &mut sink);
            }
        }
        self.declared.keep(new);
    }

    fn pair(&mut self, own: &Kept<u64>, theirs: &Kept<Theirs>, sink: &mut impl FnMut(HeardByBoth)) {
        let extents = (Extent::of(&own.summary), Extent::of(&theirs.summary));
        let together = on_air_together((&own.window, &own.summary.detail), (&theirs.window, &theirs.summary.detail));
        if together.at_least_us == 0 || !extents.0.matches(&extents.1) {
            return;
        }
        self.stats.pairs += 1;
        self.clock += 1;
        let receivers = (own.summary.receiver, theirs.summary.receiver);
        let (from, to) = (own.window.start_us, own.window.end_us());
        let new = Series { peer: theirs.id.peer, receivers, extents, pairs: 0, together: Bounds::default(), from_us: from, to_us: to, given: false, touched: 0 };
        let same = |s: &Series| s.peer == theirs.id.peer && s.receivers == receivers && s.extents.0.matches(&extents.0) && s.extents.1.matches(&extents.1);
        let gap = self.cfg.gap_us;
        // near enough in time, whichever of the two came first
        let near = |s: &Series| from <= s.to_us.saturating_add(gap) && s.from_us <= to.saturating_add(gap);
        let place = match self.series.iter().position(|s| s.as_ref().is_some_and(|s| same(s) && near(s))) {
            Some(at) => at,
            None => {
                let at = (0..S).min_by_key(|at| self.series[*at].map_or(0, |s| s.touched)).unwrap_or(0);
                self.stats.crowded_out += self.series[at].is_some() as u64;
                self.series[at] = Some(new);
                at
            }
        };
        let Some(s) = self.series[place].as_mut() else { return };
        s.touched = self.clock;
        s.pairs = s.pairs.saturating_add(1);
        s.together.at_least_us = s.together.at_least_us.saturating_add(together.at_least_us);
        s.together.at_most_us = s.together.at_most_us.saturating_add(together.at_most_us);
        s.from_us = s.from_us.min(from);
        s.to_us = s.to_us.max(to);
        if s.given || s.pairs < self.cfg.min_pairs || s.together.at_least_us < self.cfg.min_together_us {
            return;
        }
        s.given = true;
        self.stats.proposals += 1;
        sink(HeardByBoth {
            peer: s.peer,
            own_receiver: receivers.0,
            peer_receiver: receivers.1,
            own_extent: s.extents.0,
            peer_extent: s.extents.1,
            pairs: s.pairs,
            together: s.together,
            from_us: s.from_us,
            to_us: s.to_us,
            own_number: own.id,
            theirs: theirs.id,
            own_level: (own.summary.value_cdb, own.summary.unit),
            peer_level: (theirs.summary.value_cdb, theirs.summary.unit),
        });
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    const S: u64 = 1_000_000;
    const CFG: Config = Config { min_together_us: 5 * S, min_pairs: 2, gap_us: 10 * S };

    fn span(start_us: u64, uncertainty_us: u32, window_us: u32, on_air_pm: Option<u16>) -> Summary {
        Summary { receiver: 1, start_us, uncertainty_us, source: TimeSource::Sntp, steady_us: 0, steady_within_us: 0, window_us, centre_khz: 5_800_000, width_khz: 18_000, value_cdb: -6_000, uncertainty_cdb: 200, unit: Unit::CentiDbm, detail: Detail::Span { above_floor_cdb: 2_000, on_air_pm, clipped: false } }
    }

    fn declared(number: u64, summary: Summary) -> Declared {
        Declared { peer: 9, epoch: 1, number, receipt: number, received_us: 0, missing_before: 0, first: false, restarted: false, time_checked: true, summary }
    }

    fn own<const K: usize, const S: usize>(both: &mut Together<K, S>, number: u64, s: &Summary, sink: impl FnMut(HeardByBoth)) {
        both.own(number, s, &Window::common(s).unwrap(), sink);
    }

    fn told<const K: usize, const S: usize>(both: &mut Together<K, S>, d: &Declared, sink: impl FnMut(HeardByBoth)) {
        both.declared(d, &Window::common(&d.summary).unwrap(), sink);
    }

    #[test]
    fn windows_overlap_for_the_least_and_the_most_their_starts_allow() {
        let bounds = |a: (u64, u32, u32), b: (u64, u32, u32)| {
            let (a, b) = (Window::common(&span(a.0, a.1, a.2, None)).unwrap(), Window::common(&span(b.0, b.1, b.2, None)).unwrap());
            let one = windows_overlap(&a, &b);
            assert_eq!(one, windows_overlap(&b, &a));
            (one.at_least_us, one.at_most_us)
        };
        assert_eq!(bounds((1_000, 0, 100), (1_000, 0, 100)), (100, 100));
        assert_eq!(bounds((1_000, 0, 100), (1_060, 0, 100)), (40, 40));
        assert_eq!(bounds((1_000, 5, 100), (1_060, 5, 100)), (30, 50));
        // one inside the other, with room for the error, and without
        assert_eq!(bounds((1_000, 10, 100), (1_040, 10, 20)), (20, 20));
        assert_eq!(bounds((1_000, 10, 100), (1_010, 10, 20)), (10, 20));
        // the errors reach across the whole overlap
        assert_eq!(bounds((1_000, 30, 100), (1_000, 30, 100)), (40, 100));
        assert_eq!(bounds((1_000, 100, 100), (1_050, 0, 100)), (0, 100));
        // apart, touching, and only perhaps
        assert_eq!(bounds((1_000, 0, 100), (1_100, 0, 100)), (0, 0));
        assert_eq!(bounds((1_000, 5, 100), (1_110, 5, 100)), (0, 0));
        assert_eq!(bounds((1_000, 6, 100), (1_110, 5, 100)), (0, 1));
        assert_eq!(bounds((0, u32::MAX, u32::MAX), (u64::MAX - u32::MAX as u64, u32::MAX, u32::MAX)), (0, 0));
    }

    #[test]
    fn no_common_time_is_no_window() {
        assert_eq!(Window::common(&Summary { source: TimeSource::None, ..span(0, 0, 1, None) }), None);
    }

    #[test]
    fn a_pause_may_lie_where_the_two_overlap() {
        let of = |a, b| {
            let (a, b) = (span(0, 0, 1_000_000, a), span(0, 0, 1_000_000, b));
            let t = on_air_together((&Window::common(&a).unwrap(), &a.detail), (&Window::steady(&b), &b.detail));
            (t.at_least_us, t.at_most_us)
        };
        // never pausing, as a share in per mille can say it
        assert_eq!(of(Some(1_000), Some(1_000)), (998_000, 1_000_000));
        assert_eq!(of(Some(900), Some(800)), (698_000, 801_000));
        assert_eq!(of(Some(500), Some(501)), (0, 501_000));
        assert_eq!(of(Some(503), Some(500)), (1_000, 501_000));
        assert_eq!(of(Some(0), Some(1_000)), (0, 1_000));
        // a share not measured is sure of nothing
        assert_eq!(of(None, Some(1_000)), (0, 1_000_000));
    }

    #[test]
    fn two_spans_match_on_more_than_half_of_the_wider() {
        let of = |centre_khz, width_khz| Extent::of(&Summary { centre_khz, width_khz, ..span(0, 0, 1, None) });
        let all = of(1_000, 100);
        assert!(all.matches(&all) && all.matches(&of(1_000, 51)) && !all.matches(&of(1_000, 50)));
        assert!(all.matches(&of(1_049, 100)) && !all.matches(&of(1_050, 100)) && !all.matches(&of(1_100, 100)));
        // the two halves of a band are neither of them the band
        assert!(!all.matches(&of(975, 50)) && !all.matches(&of(1_025, 50)));
        assert_eq!((of(1_000, 25).low_khz(), of(1_000, 25).high_khz()), (987, 1_013));
        assert_eq!((of(5, 100).low_khz(), of(5, 100).high_khz()), (0, 55));
    }

    #[test]
    fn enough_time_surely_together_is_proposed_once_and_joins_nothing() {
        let mut both = Together::<8, 4>::new(CFG).unwrap();
        let mut out = Vec::new();
        // windows of 3 s, 1 s apart in their starts, 50 ms off either way at both nodes:
        // surely 1.9 s together each, less 6 ms for what a share cannot say
        for n in 0..8 {
            own(&mut both, 100 + n, &span(1_000 * S + 3 * S * n, 50_000, 3_000_000, Some(1_000)), |h| out.push(h));
            told(&mut both, &declared(n, Summary { receiver: 4, value_cdb: -7_100, ..span(1_001 * S + 3 * S * n, 50_000, 3_000_000, Some(1_000)) }), |h| out.push(h));
        }
        assert_eq!(out.len(), 1);
        let h = out[0];
        assert_eq!((h.peer, h.own_receiver, h.peer_receiver, h.own_number), (9, 1, 4, 102));
        assert_eq!((h.own_level.0, h.peer_level.0), (-6_000, -7_100));
        // window n of one with n and with n + 1 of the other: 1.9 s, and 0.9 s
        assert_eq!((h.pairs, h.together.at_least_us), (4, 2 * 1_894_000 + 2 * 894_000));
        assert_eq!((h.from_us, h.to_us, h.theirs), (1_000 * S, 1_009 * S, Theirs { peer: 9, epoch: 1, number: 1 }));
        assert!(!h.may_open_alert() && !h.establishes_identity() && h.confidence_pct() == 0);
        assert_eq!(both.stats(), Stats { own: 8, declared: 8, pairs: 15, proposals: 1, late: 0, crowded_out: 0 });
        // after a longer silence than the gap it is another series
        for n in 20..23 {
            told(&mut both, &declared(n, span(1_000 * S + 3 * S * n, 0, 3_000_000, Some(1_000))), |h| out.push(h));
            own(&mut both, 100 + n, &span(1_000 * S + 3 * S * n, 0, 3_000_000, Some(1_000)), |h| out.push(h));
        }
        assert_eq!((out.len(), out[1].from_us, out[1].pairs), (2, 1_060 * S, 2));
    }

    #[test]
    fn nothing_is_proposed_from_what_may_not_have_been_at_once() {
        // proposals, and pairs surely at once
        let run = |ours: Summary, theirs: Summary| {
            let (mut both, mut n) = (Together::<8, 4>::new(CFG).unwrap(), 0);
            for w in 0..8 {
                let at = |s: Summary| Summary { start_us: s.start_us + 3 * S * w, ..s };
                own(&mut both, w, &at(ours), |_| n += 1);
                told(&mut both, &declared(w, at(theirs)), |_| n += 1);
            }
            (n, both.stats().pairs)
        };
        let good = span(1_000 * S, 1_000, 3_000_000, Some(1_000));
        // on for half the time at each: perhaps never at once
        let half = span(1_000 * S, 1_000, 3_000_000, Some(500));
        assert_eq!(run(half, half), (0, 0));
        assert_eq!(run(good, span(1_000 * S, 1_000, 3_000_000, None)), (0, 0));
        // a clock that may be further off than a window is long
        assert_eq!(run(good, Summary { uncertainty_us: 3_000_000, ..good }), (0, 0));
        assert_eq!(run(good, Summary { centre_khz: good.centre_khz + 9_000, ..good }), (0, 0));
        assert_eq!(run(good, Summary { detail: Detail::Floor { covered_pm: 1_000 }, ..good }), (0, 0));
        assert_eq!(run(good, good), (1, 8));
    }

    #[test]
    fn a_record_that_comes_after_its_match_was_let_go_is_counted_as_late() {
        let mut both = Together::<2, 1>::new(CFG).unwrap();
        for n in 0..4 {
            own(&mut both, n, &span(1_000 * S + 3 * S * n, 0, 3_000_000, Some(1_000)), |_| ());
        }
        // windows 0 and 1 were let go; the second ended at 1 006 s
        told(&mut both, &declared(0, span(1_005 * S, 0, 1_000_000, Some(1_000))), |_| ());
        assert_eq!((both.stats().late, both.stats().pairs), (1, 0));
        told(&mut both, &declared(1, span(1_006 * S, 0, 1_000_000, Some(1_000))), |_| ());
        assert_eq!((both.stats().late, both.stats().pairs), (1, 1));
        // one place for a series: another receiver's takes it
        own(&mut both, 4, &Summary { receiver: 2, ..span(1_006 * S, 0, 1_000_000, Some(1_000)) }, |_| ());
        assert_eq!((both.stats().crowded_out, both.stats().pairs), (1, 2));
        assert!(Together::<0, 1>::new(CFG).is_none() && Together::<1, 0>::new(CFG).is_none());
        assert!(Together::<1, 1>::new(Config { min_together_us: 0, ..CFG }).is_none() && Together::<1, 1>::new(Config { min_pairs: 0, ..CFG }).is_none());
    }

    #[test]
    fn the_wider_of_two_spans_may_be_either() {
        let of = |centre_khz, width_khz| Extent::of(&Summary { centre_khz, width_khz, ..span(0, 0, 1, None) });
        for (narrow, matches) in [(50, false), (51, true)] {
            assert_eq!((of(1_000, 100).matches(&of(1_000, narrow)), of(1_000, narrow).matches(&of(1_000, 100))), (matches, matches));
        }
    }

    #[test]
    fn every_place_for_a_span_is_used_and_what_is_no_span_takes_none() {
        let mut both = Together::<3, 2>::new(CFG).unwrap();
        let at = |n: u64| span(1_000 * S + 3 * S * n, 0, 3_000_000, Some(1_000));
        let floor = Summary { detail: Detail::Floor { covered_pm: 1_000 }, ..at(0) };
        let cannot_be = Summary { window_us: 0, ..at(0) };
        assert!(floor.check().is_ok() && cannot_be.check().is_err());
        for n in 0..3 {
            own(&mut both, n, &at(n), |_| ());
            own(&mut both, 9, &floor, |_| ());
            both.own(9, &cannot_be, &Window::common(&at(0)).unwrap(), |_| ());
        }
        for n in 0..3 {
            told(&mut both, &declared(n, at(n)), |_| ());
        }
        assert_eq!((both.stats().own, both.stats().pairs, both.stats().late), (3, 3, 0));
        // a fourth from the peer lets go of its first, and each of ours from then comes late
        told(&mut both, &declared(3, at(3)), |_| ());
        for lates in 1..3 {
            own(&mut both, 9, &at(0), |_| ());
            assert_eq!(both.stats().late, lates);
        }
    }

    #[test]
    fn the_series_not_added_to_for_longest_makes_room() {
        let mut both = Together::<1, 2>::new(CFG).unwrap();
        let now = span(1_000 * S, 0, 3_000_000, Some(1_000));
        told(&mut both, &declared(0, now), |_| ());
        // receivers 1, 2 and 1 again; then 3 takes the place of 2, and 1 is still there
        for (receiver, crowded_out) in [(1, 0), (2, 0), (1, 0), (3, 1), (1, 1), (2, 2)] {
            own(&mut both, 0, &Summary { receiver, ..now }, |_| ());
            assert_eq!(both.stats().crowded_out, crowded_out, "receiver {receiver}");
        }
    }

    #[test]
    fn a_series_ends_after_the_gap_and_is_proposed_at_exactly_the_time_asked_for() {
        // two pairs of 3 s, each surely 2.994 s on air at once
        let run = |min_together_us: u64, apart_us: u64| {
            let (mut both, mut out) = (Together::<4, 4>::new(Config { min_together_us, ..CFG }).unwrap(), 0);
            for start_us in [1_000 * S, 1_003 * S + apart_us] {
                let s = span(start_us, 0, 3_000_000, Some(1_000));
                own(&mut both, 0, &s, |_| ());
                told(&mut both, &declared(0, s), |_| out += 1);
            }
            out
        };
        assert_eq!((run(5_988_000, 0), run(5_988_001, 0)), (1, 0));
        assert_eq!((run(5 * S, 10 * S), run(5 * S, 10 * S + 1)), (1, 0));
    }
}
