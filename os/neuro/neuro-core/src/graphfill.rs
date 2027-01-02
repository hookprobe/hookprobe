// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Filling the evidence graph again after a restart, from stored events (ADR 0089 Amendment A6).
//!
//! This decides **what to ask the store, in which order, and what to send to the graph server**. It asks nothing itself: the
//! caller puts [`Refill::question`] to the store when it suits, gives the rows to [`Refill::answer`], and passes on the event
//! records that come out. So a refill can run a little at a time beside live traffic, and works with any store that can answer
//! "the last of each". Live events may arrive before, between and after.
//!
//! - **A flood of rows does not leave the graph empty.** The caller's memory for rows is fixed. When an answer does not fit
//!   ([`TooMany`]), the question is halved, by device first, then by place, then by port, until it does. The halves share no row.
//! - **One device cannot take the refill for itself.** After [`Limits::device_rows`] rows of one device and one kind its rest is
//!   left out and counted. Places are asked for in the order of their numbers. Where the store numbers them as they are
//!   first seen, what a device did before a scan therefore comes before what it scanned.
//! - **A place with very many ports** is one line in the graph anyway ("many ports"), so its rows are not all fetched.
//! - **An erased device does not come back:** a number without a slot, or a place without an id, is left out and counted.
//! - **Connections first,** because the graph keeps a name only for an address that it holds.
//! - **Classes stay as they were:** a name that a connection said and a name that was joined are different questions and
//!   different events. A store that cannot tell them apart must not answer.
//!
//! - **The dates of the store meet the graph's clock here, and only here** (ADR 0101 D6). The graph itself counts seconds since the start, so
//!   no wrong date makes it forget. But a refill places old events by the date, so it has to be one that the store believes
//!   (`hsde_store::keeper`); one that lies before the newest stored event is refused, and after a correction [`Clock::moved`] says that the
//!   graph has to be emptied and filled again. What is in the store stays as it is in each case.
//!
//! Counts are lower than before the restart: an edge gets the first and the last time of its row, not each event.
use crate::graphsrv::{encode_event, EV_ASKED, EV_NAME_JOINED, EV_NAME_SAID, EV_SIZE, EV_TCP, EV_UDP};

/// The graph's window.
pub const WINDOW_S: u32 = 7 * 86_400;
/// What the graph's clock shows at the start of the device, so that events of the window have a time on it.
pub const START_S: u32 = WINDOW_S + 86_400;
/// From so many rows of one place and one protocol on, the rest of its ports is not asked for (the graph keeps 4).
const PORT_ROWS: u32 = 8;
/// Halvings of a device, a place and a second part, and the question itself.
const DEPTH: usize = 97;
const UDP: u32 = 1 << 16;
/// Two readings of the time may differ by so much and still be the same clock: the store's own measure (`hsde_store::keeper::SLIP`).
pub const SLIP_MS: u64 = 3_600_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum What {
    /// Connections. `place` is an address, `second` the port, plus 65,536 for UDP.
    Connected,
    /// Questions for a name. `place` is the name, `second` is 0.
    Asked,
    /// A name that a connection said itself. `place` is the name, `second` the address.
    Said,
    /// A name that was joined to an address from a DNS answer. As `Said`.
    Joined,
}
const ORDER: [What; 4] = [What::Connected, What::Asked, What::Said, What::Joined];

/// "The last of each (device, place, second)" within these bounds, all inclusive, and `from <= time <= to`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Question {
    pub what: What,
    pub device: (u32, u32),
    pub place: (u32, u32),
    pub second: (u32, u32),
    /// Milliseconds since 1970.
    pub from: u64,
    pub to: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Row {
    pub device: u32,
    pub place: u32,
    pub second: u32,
    pub first: u64,
    pub last: u64,
}

/// The answer has more rows than the caller has room for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooMany;

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// The highest number given so far to a device, and to an address or a name. Numbers begin at 1.
    pub devices: u32,
    pub places: u32,
    /// Rows of one device and one kind.
    pub device_rows: u32,
    pub questions: u32,
}

/// What was left out, and why. Everything 0 and [`Refill::question`] is `None`: the refill is whole.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub questions: u32,
    pub rows: u32,
    pub events: u32,
    /// Rows of a device or a place that is not known any more.
    pub unknown: u32,
    /// Rows outside of the time or the bounds that were asked for. The store is at fault.
    pub wrong: u32,
    /// How often a device reached its limit (once for each kind).
    pub devices_cut: u32,
    /// Places of which not all ports were fetched. The graph loses nothing but the number of times.
    pub ports_cut: u32,
    /// Questions that were not asked, because the number of questions was used up or the store failed.
    pub given_up: u32,
}

#[derive(Clone, Copy)]
struct Part {
    device: (u32, u32),
    place: (u32, u32),
    second: (u32, u32),
}

fn one(r: (u32, u32)) -> bool {
    r.0 == r.1
}
fn halves(r: (u32, u32)) -> [(u32, u32); 2] {
    let mid = r.0 + (r.1 - r.0) / 2;
    [(r.0, mid), (mid + 1, r.1)]
}

/// One moment on both clocks: milliseconds since 1970, and the graph's seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Clock {
    pub ms: u64,
    pub s: u32,
}
impl Clock {
    /// `now`, a later moment by a clock that is believed now, does not go on from this one. A graph that was filled by this one
    /// has its old events in the wrong place: empty it and fill it again.
    pub fn moved(&self, now: Clock) -> bool {
        let then = self.ms.saturating_add(u64::from(now.s.saturating_sub(self.s)) * 1000);
        then.abs_diff(now.ms) > SLIP_MS
    }
}

pub struct Refill {
    limits: Limits,
    /// The moment when the refill began.
    now: Clock,
    what: usize,
    /// The parts still to be asked, the next one last.
    parts: [Part; DEPTH],
    len: usize,
    /// Rows so far of the device, and of the place and protocol, that are asked for alone.
    device: (u32, u32),
    ports: (u32, u32, u32),
    report: Report,
}

impl Refill {
    /// `now`: the time since 1970 **as the store believes it**, and the same moment on the graph's clock, which began at [`START_S`] or later.
    /// `newest_ms`: the time of the newest stored event that has one, 0 without any.
    ///
    /// `None` when a limit or the time makes no sense, also when it is before what is stored already: by such a clock events of
    /// weeks ago would come back as those of this week. The graph then stays as it is, and the caller asks again when the clock was set.
    pub fn new(limits: Limits, now: Clock, newest_ms: u64) -> Option<Refill> {
        if now.s < START_S || now.ms / 1000 < u64::from(WINDOW_S) || now.ms.saturating_add(SLIP_MS) < newest_ms || limits.device_rows == 0 {
            return None;
        }
        let none = Part { device: (0, 0), place: (0, 0), second: (0, 0) };
        let mut r = Refill { limits, now, what: 0, parts: [none; DEPTH], len: 0, device: (0, 0), ports: (0, 0, 0), report: Report::default() };
        if limits.devices > 0 && limits.places > 0 {
            r.begin();
        } else {
            r.what = ORDER.len();
        }
        Some(r)
    }

    fn begin(&mut self) {
        let Some(what) = ORDER.get(self.what) else { return };
        let second = match what {
            What::Connected => (0, 2 * UDP - 1),
            What::Asked => (0, 0),
            What::Said | What::Joined => (1, self.limits.places),
        };
        self.parts[0] = Part { device: (1, self.limits.devices), place: (1, self.limits.places), second };
        self.len = 1;
        (self.device, self.ports) = ((0, 0), (0, 0, 0));
    }

    /// The clock that this refill goes by: keep it, for [`Clock::moved`].
    pub fn clock(&self) -> Clock {
        self.now
    }

    pub fn report(&self) -> Report {
        self.report
    }

    /// The question to ask now. The same one until it is answered. `None`: the refill is over.
    pub fn question(&self) -> Option<Question> {
        let p = self.parts[..self.len].last()?;
        let from = self.now.ms - u64::from(WINDOW_S) * 1000;
        Some(Question { what: ORDER[self.what], device: p.device, place: p.place, second: p.second, from, to: self.now.ms })
    }

    /// End the refill: the store failed. What was sent stays right.
    pub fn stop(&mut self) {
        self.report.given_up += (self.len + ORDER.len().saturating_sub(self.what + 1)) as u32;
        (self.len, self.what) = (0, ORDER.len());
    }

    /// The answer to [`Refill::question`]. `slot` gives a device's slot in the graph, `id` the graph's id of an address or a
    /// name; `None` for what is not known (any more). The rows may come in any order and are sorted here. `out` takes the records for `graphsrv::CMD_EVENTS`.
    pub fn answer(&mut self, rows: Result<&mut [Row], TooMany>, slot: impl Fn(u32) -> Option<u8>, id: impl Fn(u32) -> Option<u64>, mut out: impl FnMut([u8; EV_SIZE])) {
        let Some(q) = self.question() else { return };
        self.report.questions += 1;
        self.len -= 1;
        match rows {
            Err(TooMany) => self.split(&q),
            Ok(rows) => {
                // the graph keeps the first 4 ports of a place that it is told of: the ones it had before
                rows.sort_unstable_by_key(|r| r.first);
                for r in rows.iter() {
                    self.report.rows += 1;
                    self.send(&q, r, &slot, &id, &mut out);
                }
                self.limit(&q, rows.len() as u32);
            }
        }
        while self.len == 0 && self.what < ORDER.len() {
            self.what += 1;
            self.begin();
        }
        if self.len > 0 && self.report.questions >= self.limits.questions {
            self.stop();
        }
    }

    fn split(&mut self, q: &Question) {
        let p = Part { device: q.device, place: q.place, second: q.second };
        let two = if !one(p.device) {
            halves(p.device).map(|device| Part { device, ..p })
        } else if !one(p.place) {
            halves(p.place).map(|place| Part { place, ..p })
        } else if !one(p.second) {
            halves(p.second).map(|second| Part { second, ..p })
        } else {
            // one row that does not fit: the caller has no room at all
            self.report.given_up += 1;
            return;
        };
        // each halving leaves one part behind, and a number has 32 of them: `DEPTH` is enough
        for part in [two[1], two[0]] {
            match self.parts.get_mut(self.len) {
                Some(to) => (*to, self.len) = (part, self.len + 1),
                None => self.report.given_up += 1,
            }
        }
    }

    fn limit(&mut self, q: &Question, rows: u32) {
        if !one(q.device) {
            return;
        }
        let device = q.device.0;
        self.device = (device, if self.device.0 == device { self.device.1 } else { 0 } + rows);
        if self.device.1 >= self.limits.device_rows && self.drop_parts(|p| p.device == q.device) {
            self.report.devices_cut += 1;
        }
        if q.what == What::Connected && one(q.place) {
            let of = (q.place.0, q.second.0 / UDP);
            let known = (self.ports.0, self.ports.1) == of;
            self.ports = (of.0, of.1, if known { self.ports.2 } else { 0 } + rows);
            if self.ports.2 >= PORT_ROWS && self.drop_parts(|p| p.device == q.device && p.place == q.place && p.second.0 / UDP == of.1 && p.second.1 / UDP == of.1) {
                self.report.ports_cut += 1;
            }
        }
    }

    /// Leave out the next parts as long as they are of the same thing. Whether there was one.
    fn drop_parts(&mut self, same: impl Fn(&Part) -> bool) -> bool {
        let before = self.len;
        while self.parts[..self.len].last().is_some_and(&same) {
            self.len -= 1;
        }
        self.len < before
    }

    fn send(&mut self, q: &Question, r: &Row, slot: &impl Fn(u32) -> Option<u8>, id: &impl Fn(u32) -> Option<u64>, out: &mut impl FnMut([u8; EV_SIZE])) {
        let within = |v: u32, of: (u32, u32)| (of.0..=of.1).contains(&v);
        if !within(r.device, q.device) || !within(r.place, q.place) || !within(r.second, q.second) || r.first > r.last || r.first < q.from || r.last > q.to {
            self.report.wrong += 1;
            return;
        }
        let other = matches!(q.what, What::Said | What::Joined);
        let (Some(dev), Some(place), Some(second)) = (slot(r.device), id(r.place), if other { id(r.second) } else { Some(0) }) else {
            self.report.unknown += 1;
            return;
        };
        let (kind, port) = match q.what {
            What::Connected if r.second < UDP => (EV_TCP, r.second as u16),
            What::Connected => (EV_UDP, (r.second - UDP) as u16),
            What::Asked => (EV_ASKED, 0),
            What::Said => (EV_NAME_SAID, 0),
            What::Joined => (EV_NAME_JOINED, 0),
        };
        let at = |ms: u64| self.now.s - ((self.now.ms - ms) / 1000) as u32;
        let (first, last) = (at(r.first), at(r.last));
        for ts in [Some(first), (last != first).then_some(last)].into_iter().flatten() {
            if let Some(e) = encode_event(kind, dev, port, ts, place, second) {
                self.report.events += 1;
                out(e);
            }
        }
    }
}
