// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! How a peer's steady clock lies to this node's, measured over the channel between them.
//!
//! Two nodes need no source of common time to compare what they measured: they need to know
//! how their own clocks lie to each other. This node asks, the peer says when the question
//! came and when its answer left, and four readings bound the difference. [`PeerClock`]
//! keeps that bound and gives the window of a peer's record on this node's clock.
//!
//! - **A delay widens the bound and cannot make it wrong.** The peer's answer left after the
//!   question was sent and before the answer came. Nothing is assumed of how the time on the
//!   way divides between the two directions, so whoever delays, loses or repeats a datagram
//!   gains no more than a wider bound.
//! - **It widens as time passes**, by the most the two oscillators may differ, and narrows
//!   only with another answer.
//! - **A peer that lies misplaces its own records and nothing else.** This node's clock is
//!   never set from a peer's.
//! - **One life at a time.** A steady clock starts anew with its node. A record of another
//!   epoch than the one measured has no place.
//!
//! What the bound rests on, and nothing here can check: that neither oscillator drifts more
//! than [`Drifts`] states, and that the clocks are read when the functions say.
//!
//! # Layout
//!
//! Version 0, a proposal; little-endian. A question, [`QUESTION_LEN`] bytes: version (1),
//! `0xA2` (1), reserved (6), number (8). An answer, [`ANSWER_LEN`] bytes: version (1), `0xA3`
//! (1), reserved (2), origin (4), epoch (4), reserved (4), number of the question (8), when
//! it came (8), when the answer left (8).

use crate::together::Window;
use crate::{get, put, Declared, VERSION};

pub const QUESTION_LEN: usize = 16;
pub const ANSWER_LEN: usize = 40;
const QUESTION_KIND: u8 = 0xA2;
const ANSWER_KIND: u8 = 0xA3;
const MILLION: i128 = 1_000_000;
/// The largest drift that may be stated: one part in ten.
pub const MAX_DRIFT_PPM: u32 = 100_000;

/// The most each oscillator may gain or lose against true time, parts per million. There is
/// no default: neither has been measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Drifts {
    pub own_ppm: u32,
    pub peer_ppm: u32,
}

impl Drifts {
    /// The least and the most the peer's clock advances while this node's does by `own`.
    fn peer_over(&self, own: i128) -> (i128, i128) {
        let (o, p) = (self.own_ppm as i128, self.peer_ppm as i128);
        scaled(own, (MILLION - p, MILLION + o), (MILLION + p, MILLION - o))
    }

    /// The least and the most this node's clock advances while the peer's does by `peer`.
    fn own_over(&self, peer: i128) -> (i128, i128) {
        let (o, p) = (self.own_ppm as i128, self.peer_ppm as i128);
        scaled(peer, (MILLION - o, MILLION + p), (MILLION + o, MILLION - p))
    }
}

/// `span` times the smaller ratio and the larger, rounded apart. Back in time, the larger
/// ratio gives the lesser.
fn scaled(span: i128, slow: (i128, i128), fast: (i128, i128)) -> (i128, i128) {
    let (least, most) = if span < 0 { (fast, slow) } else { (slow, fast) };
    let down = |(n, d): (i128, i128)| (span * n).div_euclid(d);
    (down(least), down(most) + 1)
}

/// The answering side, which keeps nothing: the bytes to send back. `came_us` is read on
/// this node's steady clock once the question is there, `now_us` before the answer leaves;
/// `epoch` is the one its records are sent under. `None` for bytes that are no question.
pub fn answer(origin: u32, epoch: u32, question: &[u8], came_us: u64, now_us: u64) -> Option<[u8; ANSWER_LEN]> {
    if question.len() != QUESTION_LEN || question[..2] != [VERSION, QUESTION_KIND] || question[2..8] != [0; 6] || now_us < came_us {
        return None;
    }
    let mut out = [0; ANSWER_LEN];
    out[0] = VERSION;
    out[1] = ANSWER_KIND;
    put(&mut out, 4, origin.to_le_bytes());
    put(&mut out, 8, epoch.to_le_bytes());
    out[16..24].copy_from_slice(&question[8..]);
    put(&mut out, 24, came_us.to_le_bytes());
    put(&mut out, 32, now_us.to_le_bytes());
    Some(out)
}

/// Why an answer told nothing. What was known stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unusable {
    /// Another length, version or kind, or a reserved byte that is not zero.
    Unreadable,
    /// It names another node than the peer.
    WrongOrigin,
    /// Not to the question last asked, or that one has had its answer.
    NotAsked,
    /// From a life of the peer before the one now known.
    OldEpoch,
    /// It left before the question came, or the peer had the question for longer than this
    /// node waited.
    Impossible,
}

/// An answer that was used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Measured {
    /// How far off the peer's clock may be from where it is now taken to be.
    pub within_us: u64,
    /// The first answer of another life of the peer than the one known.
    pub restarted: bool,
    /// It cannot be true together with what was known. One of the two is wrong, or a drift
    /// is larger than stated; the bound now holds both.
    pub disagreed: bool,
}

/// The last answer used ([`PeerClock::last`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Last {
    pub epoch: u32,
    pub at_us: u64,
    pub within_us: u64,
}

/// Counts. They never go down.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stats {
    pub asked: u64,
    pub measured: u64,
    pub unusable: u64,
    pub restarts: u64,
    pub disagreements: u64,
}

/// When this node's clock stood at `at_us`, the peer's stood between the other two.
#[derive(Debug, Clone, Copy)]
struct Known {
    epoch: u32,
    at_us: u64,
    low: i128,
    high: i128,
}

/// What this node knows of one peer's steady clock.
#[derive(Debug, Clone)]
pub struct PeerClock {
    drifts: Drifts,
    peer: u32,
    /// This node's epoch above, a running number below: no two questions share one.
    next: u64,
    asked: Option<(u64, u64)>,
    known: Option<Known>,
    stats: Stats,
}

impl PeerClock {
    /// For the peer known as `peer`, in this node's own `epoch`. `None` when a drift is zero,
    /// which no oscillator has, or above [`MAX_DRIFT_PPM`].
    pub fn new(drifts: Drifts, peer: u32, epoch: u32) -> Option<Self> {
        let can_be = |ppm| (1..=MAX_DRIFT_PPM).contains(&ppm);
        (can_be(drifts.own_ppm) && can_be(drifts.peer_ppm)).then_some(PeerClock { drifts, peer, next: (epoch as u64) << 32, asked: None, known: None, stats: Stats::default() })
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// The last answer that was used: which life of the peer it measured, when it came, and
    /// how far off the peer's clock may have been then.
    pub fn last(&self) -> Option<Last> {
        self.known.map(|k| Last { epoch: k.epoch, at_us: k.at_us, within_us: ((k.high - k.low + 1) / 2) as u64 })
    }

    /// The question to send, at `now_us` on this node's steady clock, read before it leaves.
    /// It takes the place of one not yet answered. How often to ask is the caller's matter.
    pub fn ask(&mut self, now_us: u64) -> [u8; QUESTION_LEN] {
        let mut out = [0; QUESTION_LEN];
        out[0] = VERSION;
        out[1] = QUESTION_KIND;
        put(&mut out, 8, self.next.to_le_bytes());
        self.asked = Some((self.next, now_us));
        self.next = self.next.wrapping_add(1);
        self.stats.asked += 1;
        out
    }

    /// What came back, with this node's steady clock read once it was there.
    pub fn on_answer(&mut self, bytes: &[u8], now_us: u64) -> Result<Measured, Unusable> {
        let read = self.read(bytes, now_us);
        match read {
            Ok(m) => {
                self.stats.measured += 1;
                self.stats.restarts += m.restarted as u64;
                self.stats.disagreements += m.disagreed as u64;
            }
            Err(_) => self.stats.unusable += 1,
        }
        read
    }

    fn read(&mut self, bytes: &[u8], now_us: u64) -> Result<Measured, Unusable> {
        if bytes.len() != ANSWER_LEN || bytes[..4] != [VERSION, ANSWER_KIND, 0, 0] || bytes[12..16] != [0; 4] {
            return Err(Unusable::Unreadable);
        }
        if u32::from_le_bytes(get(bytes, 4)) != self.peer {
            return Err(Unusable::WrongOrigin);
        }
        let number = u64::from_le_bytes(get(bytes, 16));
        let asked_us = match self.asked {
            Some((asked, at)) if asked == number => at,
            _ => return Err(Unusable::NotAsked),
        };
        self.asked = None;
        let epoch = u32::from_le_bytes(get(bytes, 8));
        if self.known.is_some_and(|k| epoch < k.epoch) {
            return Err(Unusable::OldEpoch);
        }
        let (came, left) = (u64::from_le_bytes(get(bytes, 24)), u64::from_le_bytes(get(bytes, 32)));
        let (Some(held), Some(waited)) = (left.checked_sub(came), now_us.checked_sub(asked_us)) else {
            return Err(Unusable::Impossible);
        };
        // The answer left at `left` or up to one microsecond later, which a reading does not
        // say, and was on its way for no longer than this node waited less the time the peer
        // had it. Every reading adds its microsecond to one side or the other.
        let on_its_way = self.drifts.peer_over(waited as i128 + 1).1 - held as i128;
        if on_its_way < 0 {
            return Err(Unusable::Impossible);
        }
        let (mut low, mut high) = (left as i128 - 2, left as i128 + on_its_way + 2);

        let before = self.known.filter(|k| k.epoch == epoch);
        let restarted = self.known.is_some() && before.is_none();
        let mut disagreed = false;
        if let Some(k) = before {
            let (least, most) = self.drifts.peer_over(now_us as i128 - k.at_us as i128);
            let (was_low, was_high) = (k.low + least, k.high + most);
            disagreed = was_low > high || was_high < low;
            (low, high) = if disagreed { (low.min(was_low), high.max(was_high)) } else { (low.max(was_low), high.min(was_high)) };
        }
        self.known = Some(Known { epoch, at_us: now_us, low, high });
        Ok(Measured { within_us: ((high - low + 1) / 2) as u64, restarted, disagreed })
    }

    /// The window of a record of this peer's on this node's steady clock. That the record's
    /// own time is a reading, up to a microsecond early, is allowed for. `None` when nothing
    /// is known of the clock it was timed by, or when it may have begun before this node's
    /// own clock did.
    pub fn window(&self, d: &Declared) -> Option<Window> {
        let k = self.known.filter(|k| d.peer == self.peer && d.epoch == k.epoch)?;
        let (stated, within) = (d.summary.steady_us as i128, d.summary.steady_within_us as i128);
        let earliest = k.at_us as i128 + self.drifts.own_over(stated - within - k.high).0;
        let latest = k.at_us as i128 + self.drifts.own_over(stated + within + 1 - k.low).1;
        let start_us = u64::try_from(earliest).ok()?;
        let within_us = u64::try_from((latest - earliest + 1) / 2).ok()?;
        Some(Window { start_us: start_us.checked_add(within_us)?, within_us, length_us: d.summary.window_us })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::together::{Config, Together};
    use crate::{encode, Detail, Head, Limits, Peers, Summary, Verdict};
    use sensor_ingest::{TimeSource, Unit};

    const S: u64 = 1_000_000;
    const DRIFTS: Drifts = Drifts { own_ppm: 100, peer_ppm: 100 };
    const PEER: u32 = 9;

    fn clock() -> PeerClock {
        PeerClock::new(DRIFTS, PEER, 3).unwrap()
    }

    fn declared(epoch: u32, summary: &Summary) -> Declared {
        let mut peers = Peers::<1>::new(Limits { rate_per_s: 1, burst: 1, max_uncertainty_us: u32::MAX }).unwrap();
        peers.enroll(0, PEER, None, 0);
        match peers.on_record(0, &encode(&Head { origin: PEER, epoch, number: 0, oldest: 0 }, summary), S, None).verdict {
            Verdict::Taken(d) => d,
            other => panic!("{other:?}"),
        }
    }

    fn span(steady_us: u64) -> Summary {
        // its common time is a year off, and says so little of it
        Summary { receiver: 1, start_us: 40 * S, uncertainty_us: u32::MAX, source: TimeSource::Rtc, steady_us, steady_within_us: 0, window_us: 3_000_000, centre_khz: 5_800_000, width_khz: 18_000, value_cdb: 0, uncertainty_cdb: 0, unit: Unit::CentiDbm, detail: Detail::Span { above_floor_cdb: 0, on_air_pm: Some(1_000), clipped: false } }
    }

    #[test]
    fn four_readings_bound_the_difference() {
        let mut c = clock();
        let q = c.ask(1_000 * S);
        let a = answer(PEER, 1, &q, 50 * S, 50 * S + 700).unwrap();
        // 1 ms from question to answer, 700 us of it at the peer: 300 us on the way, and at
        // the most two more for the drift and the microsecond, and two for each side's
        let m = c.on_answer(&a, 1_000 * S + 1_000).unwrap();
        assert_eq!(m, Measured { within_us: 153, restarted: false, disagreed: false });
        // the peer's clock is 950 s behind
        let w = c.window(&declared(1, &span(50 * S + 700))).unwrap();
        assert!(w.start_us.abs_diff(1_000 * S + 850) <= 3 && w.within_us <= 155, "{w:?}");
        // an hour before, two times 100 ppm more: 720 ms
        assert!(c.window(&declared(1, &Summary { steady_within_us: 50, ..span(0) })).unwrap().within_us.abs_diff(10_000 + 203) < 10);
        assert_eq!(c.window(&declared(2, &span(50 * S))), None);
        assert_eq!(c.window(&Declared { peer: 8, ..declared(1, &span(50 * S)) }), None);
    }

    #[test]
    fn a_window_before_this_nodes_clock_began_has_no_place() {
        let mut c = clock();
        let q = c.ask(10 * S);
        c.on_answer(&answer(PEER, 1, &q, 50 * S, 50 * S).unwrap(), 10 * S).unwrap();
        assert!(c.window(&declared(1, &span(40 * S + 10_000))).is_some());
        assert_eq!(c.window(&declared(1, &span(40 * S))), None);
        assert_eq!(clock().window(&declared(1, &span(50 * S))), None);
    }

    #[test]
    fn a_delay_widens_and_a_second_answer_narrows() {
        let mut c = clock();
        let q = c.ask(0);
        // the answer is held up for a second on its way
        let m = c.on_answer(&answer(PEER, 1, &q, 100, 100).unwrap(), S).unwrap();
        assert!(m.within_us.abs_diff(500_100) < 10, "{m:?}");
        let q = c.ask(2 * S);
        let m = c.on_answer(&answer(PEER, 1, &q, 2 * S + 100, 2 * S + 100).unwrap(), 2 * S + 200).unwrap();
        assert!(m.within_us < 110 && !m.disagreed);
        // a worse answer later takes nothing away but what the drift does
        let q = c.ask(3 * S);
        let m = c.on_answer(&answer(PEER, 1, &q, 3 * S + 100, 3 * S + 100).unwrap(), 4 * S).unwrap();
        assert!(m.within_us < 110 + 2 * 200 + 10, "{m:?}");
        assert_eq!(c.stats(), Stats { asked: 3, measured: 3, ..Stats::default() });
    }

    #[test]
    fn what_cannot_be_used_leaves_what_was_known() {
        let mut c = clock();
        let q = c.ask(S);
        let good = answer(PEER, 5, &q, 100, 200).unwrap();
        for (at, why) in [(0, Unusable::Unreadable), (1, Unusable::Unreadable), (2, Unusable::Unreadable), (15, Unusable::Unreadable), (4, Unusable::WrongOrigin), (16, Unusable::NotAsked)] {
            let mut turned = good;
            turned[at] ^= 1;
            assert_eq!(c.on_answer(&turned, 2 * S), Err(why), "{at}");
        }
        assert_eq!(c.on_answer(&good[..39], 2 * S), Err(Unusable::Unreadable));
        assert!(c.on_answer(&good, 2 * S).is_ok());
        assert_eq!(c.on_answer(&good, 2 * S), Err(Unusable::NotAsked));
        // held for longer than this node waited; left before it came; an earlier life
        let q = c.ask(3 * S);
        assert_eq!(c.on_answer(&answer(PEER, 5, &q, 100, 1_100).unwrap(), 3 * S + 900), Err(Unusable::Impossible));
        let q = c.ask(3 * S);
        let mut back = answer(PEER, 5, &q, 100, 100).unwrap();
        back[24] = 101;
        assert_eq!(c.on_answer(&back, 4 * S), Err(Unusable::Impossible));
        let q = c.ask(3 * S);
        assert_eq!(c.on_answer(&answer(PEER, 4, &q, 100, 100).unwrap(), 4 * S), Err(Unusable::OldEpoch));
        assert!(c.window(&declared(5, &span(200))).is_some());
        // a later life, and then a clock that stepped within one
        let q = c.ask(5 * S);
        assert!(c.on_answer(&answer(PEER, 6, &q, 100, 100).unwrap(), 5 * S).unwrap().restarted);
        assert_eq!(c.window(&declared(5, &span(200))), None);
        let q = c.ask(6 * S);
        let m = c.on_answer(&answer(PEER, 6, &q, 3 * S, 3 * S).unwrap(), 6 * S).unwrap();
        assert!(m.disagreed && m.within_us > S - 1_000);
        assert_eq!(c.stats(), Stats { asked: 6, measured: 3, unusable: 11, restarts: 1, disagreements: 1 });
        assert!(answer(PEER, 1, &q[..15], 0, 0).is_none() && answer(PEER, 1, &q, 1, 0).is_none() && answer(PEER, 1, &good, 0, 0).is_none());
        assert!(PeerClock::new(Drifts { own_ppm: 0, ..DRIFTS }, 0, 0).is_none() && PeerClock::new(Drifts { peer_ppm: MAX_DRIFT_PPM + 1, ..DRIFTS }, 0, 0).is_none());
    }

    #[test]
    fn two_nodes_with_no_useful_common_time_find_what_both_heard() {
        let mut both = Together::<8, 2>::new(Config { min_together_us: 5 * S, min_pairs: 2, gap_us: S }).unwrap();
        let mut c = clock();
        let (mut by_common, mut by_steady) = (0, 0);
        for n in 0..3 {
            // this node's clock is 700 s ahead of the peer's
            let now = 1_000 * S + 3 * S * n;
            let q = c.ask(now);
            c.on_answer(&answer(PEER, 1, &q, now - 700 * S + 100, now - 700 * S + 200).unwrap(), now + 300).unwrap();
            let (own, theirs) = (span(now), declared(1, &span(now - 700 * S)));
            let mut vague = Together::<1, 1>::new(Config { min_together_us: 1, min_pairs: 1, gap_us: 0 }).unwrap();
            vague.own(n, &own, &Window::common(&own).unwrap(), |_| by_common += 1);
            vague.declared(&theirs, &Window::common(&theirs.summary).unwrap(), |_| by_common += 1);
            both.own(n, &own, &Window::steady(&own), |_| by_steady += 1);
            both.declared(&theirs, &c.window(&theirs).unwrap(), |_| by_steady += 1);
        }
        assert_eq!((by_common, by_steady), (0, 1));
    }

    #[test]
    fn each_side_of_a_span_is_rounded_away_from_the_other() {
        // with both clocks off their own way: 98 % over 101 %, and 102 % over 99 %
        let d = Drifts { own_ppm: 10_000, peer_ppm: 20_000 };
        assert_eq!(d.peer_over(1_000_000), (970_297, 1_030_304));
        assert_eq!(d.own_over(1_000_000), (970_588, 1_030_613));
        // back in time the larger share is the lesser
        assert_eq!(d.peer_over(-1_000_000), (-1_030_304, -970_297));
        assert_eq!(d.peer_over(0), (0, 1));
    }

    #[test]
    fn only_a_question_is_answered() {
        let q = clock().ask(5 * S);
        assert!(answer(PEER, 1, &q, 7, 7).is_some());
        assert_eq!(answer(PEER, 1, &q, 7, 6), None);
        assert_eq!(answer(PEER, 1, &q[..15], 7, 7), None);
        for at in 0..8 {
            let mut other = q;
            other[at] ^= 1;
            assert_eq!(answer(PEER, 1, &other, 7, 7), None, "byte {at}");
        }
    }

    #[test]
    fn the_last_answer_used_is_what_it_was_when_it_came() {
        let mut c = clock();
        assert!(c.last().is_none());
        for (at, waited) in [(1_000 * S, 1_000), (1_010 * S, 1_001), (1_020 * S, 90)] {
            let a = answer(PEER, 1, &c.ask(at), at, at).unwrap();
            let m = c.on_answer(&a, at + waited).unwrap();
            let last = c.last().unwrap();
            assert_eq!((last.epoch, last.at_us, last.within_us), (1, at + waited, m.within_us));
        }
    }

    #[test]
    fn a_peer_cannot_have_had_a_question_longer_than_this_node_waited() {
        // 1000 us waited, up to 1001 with the reading's own, are at most 1002 of the peer's
        for (held, can_be) in [(1_002, true), (1_003, false)] {
            let mut c = clock();
            let a = answer(PEER, 1, &c.ask(5 * S), 50 * S, 50 * S + held).unwrap();
            assert_eq!(c.on_answer(&a, 5 * S + 1_000).is_ok(), can_be, "{held}");
        }
    }

    #[test]
    fn two_answers_disagree_only_when_no_reading_of_the_clock_fits_both() {
        // Both come the moment they are asked for, at one time of this node's clock. Each
        // puts the peer's between 2 before its reading and 4 after, and the first may have
        // gained one more since.
        for (second, disagreed) in [(-7i64, true), (-6, false), (0, false), (7, false), (8, true)] {
            let mut c = clock();
            for (left, disagreed) in [(50 * S, false), ((50 * S).saturating_add_signed(second), disagreed)] {
                let a = answer(PEER, 1, &c.ask(5 * S), left, left).unwrap();
                assert_eq!(c.on_answer(&a, 5 * S).unwrap().disagreed, disagreed, "{second}");
            }
        }
    }

    #[test]
    fn half_of_an_odd_width_is_rounded_up() {
        // asked and answered at once: from 2 before the reading to 4 after, half of which is 3;
        // a microsecond later to 5 after, half of which is 4
        for (waited, within_us) in [(0, 3), (1, 4)] {
            let mut c = clock();
            let a = answer(PEER, 1, &c.ask(5 * S), 50 * S, 50 * S).unwrap();
            assert_eq!(c.on_answer(&a, 5 * S + waited).unwrap().within_us, within_us);
        }
        // a window timed at that reading: from 5 before to 4 after, with this clock's drift
        let mut c = clock();
        let a = answer(PEER, 1, &c.ask(5 * S), 50 * S, 50 * S).unwrap();
        c.on_answer(&a, 5 * S).unwrap();
        assert_eq!(c.window(&declared(1, &span(50 * S))), Some(Window { start_us: 5 * S, within_us: 5, length_us: 3_000_000 }));
    }
}
