// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0092 step 1: who used Mission Control, what they did or were refused, from where, when, and how many times.
//!
//! - **Authentication:** signed in, a wrong owner key, slowed down, signed out, a session used from a new address.
//! - **Authorization:** each request that was refused, with the reason.
//! - **Accounting:** each change a session made; what it only read is counted, not listed.
//!
//! The same thing again within a minute is one row with a count. Each of the four kinds of row has a ring of its own,
//! so a guesser or a page left open cannot push out a sign-in or a change. A row never holds a key or a cookie: a
//! session is named by its tag. Bounded, in memory, lost at a restart. Pure logic: the caller owns the clock.
//!
//! Many wrong keys are one finding ([`Log::take_alert`]): [`SOURCE_N`] from one address, or [`SPREAD_N`] from
//! [`SPREAD_SOURCES`] or more together, within [`WINDOW_MS`]. It observes: the limits on sign-ins do not change.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum What {
    SignedIn = 0,
    SignedOut = 1,
    /// A live session was used from another address than before.
    Moved = 2,
    /// A wrong owner key: at the sign-in, or asked again for an action.
    KeyRefused = 3,
    /// Too many sign-ins: the answer was "wait".
    Slowed = 4,
    /// The request was not allowed.
    Denied = 5,
    /// A change was made.
    Changed = 6,
}
pub const WHATS: usize = 7;
pub const WHAT_NAMES: [&str; WHATS] = ["signed_in", "signed_out", "session_moved", "key_refused", "slowed_down", "denied", "changed"];

impl What {
    /// The ring this row belongs to.
    fn ring(self) -> usize {
        match self {
            What::SignedIn | What::SignedOut | What::Moved => 0,
            What::KeyRefused | What::Slowed => 1,
            What::Denied => 2,
            What::Changed => 3,
        }
    }
}

pub const WINDOW_MS: u64 = 600_000;
/// Wrong keys from one address within the window. A person's own mistakes stay below: 5 a minute are let through.
pub const SOURCE_N: u32 = 10;
pub const SPREAD_N: u32 = 20;
pub const SPREAD_SOURCES: usize = 4;
/// One finding per address, and `ALERTS` in all, within this time; none for single addresses after a spread one.
pub const HOLD_MS: u64 = 3_600_000;
const ALERTS: usize = 4;
const FOLD_MS: u64 = 60_000;
const RINGS: usize = 4;
pub const ROWS: usize = 32;
const SOURCES: usize = 16;
/// Sessions followed: as many as can be signed in at once.
pub const SESSIONS: usize = 8;

/// A short text kept with a row, cut at a character boundary.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Text {
    b: [u8; 39],
    n: u8,
}
impl Text {
    pub const EMPTY: Text = Text { b: [0; 39], n: 0 };
    pub fn of(s: &str) -> Text {
        let mut n = s.len().min(39);
        while !s.is_char_boundary(n) {
            n -= 1;
        }
        let mut t = Text::EMPTY;
        t.b[..n].copy_from_slice(&s.as_bytes()[..n]);
        t.n = n as u8;
        t
    }
    pub fn str(&self) -> &str {
        core::str::from_utf8(&self.b[..self.n as usize]).unwrap_or("")
    }
}

/// One request as the row describes it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Act {
    pub what: What,
    /// IPv4, host order; 0 = not known.
    pub peer: u32,
    /// The device that had the address then; all zero = not known.
    pub mac: [u8; 6],
    /// The session's tag; all zero = no session.
    pub session: [u8; 4],
    /// What was asked for (the path).
    pub op: Text,
    /// Why it was refused.
    pub why: Text,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Row {
    pub act: Act,
    pub first_ms: u64,
    pub last_ms: u64,
    /// Times; 0 = the row is empty.
    pub count: u32,
}
const NO_ACT: Act = Act { what: What::SignedIn, peer: 0, mac: [0; 6], session: [0; 4], op: Text::EMPTY, why: Text::EMPTY };
const NO_ROW: Row = Row { act: NO_ACT, first_ms: 0, last_ms: 0, count: 0 };

/// What one session did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Use {
    /// All zero = the slot is free.
    pub session: [u8; 4],
    pub peer: u32,
    pub since_ms: u64,
    pub last_ms: u64,
    pub reads: u32,
    pub changes: u32,
    pub denied: u32,
}
const NO_USE: Use = Use { session: [0; 4], peer: 0, since_ms: 0, last_ms: 0, reads: 0, changes: 0, denied: 0 };

pub struct Log {
    rows: [[Row; ROWS]; RINGS],
    uses: [Use; SESSIONS],
    /// Since boot, by [`What`].
    pub totals: [u32; WHATS],
    pub alerts: u32,
    /// Per address: (address, wrong keys in its window, window start). 0 wrong keys = free.
    src: [(u32, u32, u64); SOURCES],
    /// All addresses together: wrong keys, window start.
    all: (u32, u64),
    /// The latest findings: (address, when + 1, spread). 0 = none.
    raised: [(u32, u64, bool); ALERTS],
    pending: Option<u32>,
}

impl Default for Log {
    fn default() -> Self {
        Self::new()
    }
}

impl Log {
    pub const fn new() -> Self {
        Log { rows: [[NO_ROW; ROWS]; RINGS], uses: [NO_USE; SESSIONS], totals: [0; WHATS], alerts: 0, src: [(0, 0, 0); SOURCES], all: (0, 0), raised: [(0, 0, false); ALERTS], pending: None }
    }

    fn row(&mut self, act: Act, now: u64) {
        let t = &mut self.totals[act.what as usize];
        *t = t.saturating_add(1);
        let rows = &mut self.rows[act.what.ring()];
        if let Some(r) = rows.iter_mut().find(|r| r.count > 0 && r.act == act && now.saturating_sub(r.last_ms) < FOLD_MS) {
            r.count = r.count.saturating_add(1);
            r.last_ms = now;
        } else if let Some(r) = rows.iter_mut().min_by_key(|r| if r.count == 0 { 0 } else { r.last_ms.saturating_add(1) }) {
            *r = Row { act, first_ms: now, last_ms: now, count: 1 };
        }
    }

    /// The counters of this request's session, if it has one: its own, else the slot unused for longest.
    fn session(&mut self, act: &Act, now: u64) -> Option<&mut Use> {
        if act.session == [0; 4] {
            return None;
        }
        let i = self.uses.iter().position(|u| u.session == act.session)
            .or_else(|| (0..SESSIONS).min_by_key(|&k| if self.uses[k].session == [0; 4] { 0 } else { self.uses[k].last_ms.saturating_add(1) }))?;
        if self.uses[i].session != act.session {
            self.uses[i] = Use { session: act.session, peer: act.peer, since_ms: now, last_ms: now, ..NO_USE };
        } else if self.uses[i].peer != act.peer {
            self.uses[i].peer = act.peer;
            self.row(Act { what: What::Moved, op: Text::EMPTY, why: Text::EMPTY, ..*act }, now);
        }
        self.uses[i].last_ms = now;
        Some(&mut self.uses[i])
    }

    /// A signed-in session read something.
    pub fn read(&mut self, act: &Act, now: u64) {
        if let Some(u) = self.session(act, now) {
            u.reads = u.reads.saturating_add(1);
        }
    }

    /// Anything else a request did. A request with a session tag must come from a live session: the caller checks it.
    pub fn note(&mut self, act: Act, now: u64) {
        if let Some(u) = self.session(&act, now) {
            match act.what {
                What::Changed => u.changes = u.changes.saturating_add(1),
                What::Denied | What::KeyRefused | What::Slowed => u.denied = u.denied.saturating_add(1),
                What::SignedOut => *u = NO_USE,
                _ => {}
            }
        }
        self.row(act, now);
        if act.what.ring() == 1 {
            self.wrong_key(act.peer, now);
        }
    }

    fn wrong_key(&mut self, peer: u32, now: u64) {
        let over = |start: u64| now.saturating_sub(start) >= WINDOW_MS;
        if self.all.0 == 0 || over(self.all.1) {
            self.all = (0, now);
        }
        // this address's slot, else a free or expired one, else the one with the fewest wrong keys
        let i = self.src.iter().position(|s| s.1 > 0 && s.0 == peer).unwrap_or_else(|| {
            (0..SOURCES).min_by_key(|&k| if over(self.src[k].2) { 0 } else { self.src[k].1 }).unwrap_or(0)
        });
        let s = &mut self.src[i];
        if s.1 == 0 || s.0 != peer || over(s.2) {
            *s = (peer, 0, now);
        }
        s.1 = s.1.saturating_add(1);
        let from_one = s.1;
        self.all.0 = self.all.0.saturating_add(1);
        let sources = self.src.iter().filter(|s| s.1 > 0 && !over(s.2)).count();
        let spread = self.all.0 >= SPREAD_N && sources >= SPREAD_SOURCES;
        if !spread && from_one < SOURCE_N {
            return;
        }
        let live = |a: &(u32, u64, bool)| a.1 != 0 && (now + 1).saturating_sub(a.1) < HOLD_MS;
        if self.raised.iter().any(|a| live(a) && (a.2 || (!spread && a.0 == peer))) {
            return;
        }
        // a spread finding always has a place: it is the last one for an hour
        let Some(a) = self.raised.iter_mut().find(|a| spread || !live(a)) else { return };
        *a = (peer, now + 1, spread);
        self.alerts = self.alerts.saturating_add(1);
        self.pending = Some(peer);
    }

    /// The address of a finding not raised yet, once.
    pub fn take_alert(&mut self) -> Option<u32> {
        self.pending.take()
    }

    pub fn sessions(&self) -> impl Iterator<Item = &Use> + '_ {
        self.uses.iter().filter(|u| u.session != [0; 4])
    }

    /// The rows kept, newest first.
    pub fn newest_first(&self) -> impl Iterator<Item = &Row> + '_ {
        let mut below = (u64::MAX, usize::MAX);
        core::iter::from_fn(move || {
            let next = self.rows.iter().flatten().enumerate().filter(|(i, r)| r.count > 0 && (r.last_ms, *i) < below).max_by_key(|(i, r)| (r.last_ms, *i))?;
            below = (next.1.last_ms, next.0);
            Some(next.1)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::vec::Vec;
    const MIN: u64 = 60_000;

    fn act(what: What, peer: u32, session: u8, op: &str) -> Act {
        Act { what, peer, mac: [0; 6], session: [session; 4], op: Text::of(op), why: Text::EMPTY }
    }
    fn key(what: What, peer: u32) -> Act {
        act(what, peer, 0, "/api/login")
    }
    fn findings(log: &mut Log, steps: impl Iterator<Item = (u32, What, u64)>) -> u32 {
        let mut n = 0;
        for (p, w, t) in steps {
            log.note(key(w, p), t);
            n += log.take_alert().is_some() as u32;
        }
        n
    }

    #[test]
    fn a_guesser_is_one_finding_and_one_more_an_hour_later() {
        let mut l = Log::new();
        // 5 wrong keys a minute, the rest slowed, for 50 minutes
        let guess = |from: u64| (0..50 * 60).map(move |s| (7, if s % 60 < 5 { What::KeyRefused } else { What::Slowed }, from + s * 1000));
        assert_eq!(findings(&mut l, guess(0)), 1);
        assert_eq!(findings(&mut l, guess(61 * MIN)), 1);
        assert_eq!((l.alerts, l.totals[3], l.totals[4]), (2, 500, 5500));
    }

    #[test]
    fn a_week_of_normal_use_is_none() {
        let mut l = Log::new();
        // every day four people sign in, each after up to three wrong tries, three minutes apart
        let week = (0..7u64).flat_map(|d| (0..4u64).flat_map(move |p| (0..=p).map(move |k| {
            (10 + p as u32, if k == p { What::SignedIn } else { What::KeyRefused }, d * 24 * 60 * MIN + p * 3 * MIN + k * 5000)
        })));
        assert_eq!(findings(&mut l, week), 0);
        assert_eq!((l.totals[0], l.totals[3]), (28, 42));
    }

    #[test]
    fn a_few_each_from_many_addresses_is_one_finding() {
        let mut l = Log::new();
        assert_eq!(findings(&mut l, (0..200u64).map(|k| (100 + (k % 50) as u32, What::KeyRefused, k * 1000))), 1);
        // and no single address adds another within the hour
        assert_eq!(findings(&mut l, (0..60u64).map(|k| (5, What::KeyRefused, 300_000 + k * 1000))), 0);
    }

    #[test]
    fn two_addresses_below_the_mark_are_none_and_three_guessers_are_three() {
        let mut l = Log::new();
        assert_eq!(findings(&mut l, (0..18u64).map(|k| (1 + (k % 2) as u32, What::KeyRefused, k * 1000))), 0);
        let mut l = Log::new();
        assert_eq!(findings(&mut l, (0..60u64).map(|k| (1 + (k % 3) as u32, What::KeyRefused, k * 1000))), 3);
    }

    #[test]
    fn wrong_keys_do_not_add_up_past_the_window_and_refused_requests_are_not_wrong_keys() {
        let mut l = Log::new();
        assert_eq!(findings(&mut l, (0..100u64).map(|k| (1, What::KeyRefused, k * 2 * MIN))), 0);
        assert_eq!(findings(&mut l, (0..5000u64).map(|k| (1, What::Denied, 200 * MIN + k * 100))), 0);
    }

    #[test]
    fn a_flood_of_one_kind_never_pushes_out_another() {
        let mut l = Log::new();
        l.note(act(What::SignedIn, 9, 1, "/api/login"), 5);
        l.note(act(What::Changed, 9, 1, "/api/actions"), 6);
        for k in 0..500u32 {
            l.note(key(What::KeyRefused, 1000 + k), 10 + k as u64);
            l.note(act(What::Denied, 1000 + k, 0, "/api/devices"), 10 + k as u64);
        }
        l.note(act(What::Changed, 9, 1, "/api/actions"), 600);
        let rows: Vec<Row> = l.newest_first().copied().collect();
        assert_eq!(rows.len(), 2 * ROWS + 2);
        assert_eq!((rows[0].act.what, rows[0].first_ms, rows[0].last_ms, rows[0].count), (What::Changed, 6, 600, 2));
        assert_eq!(rows.last().unwrap().act.what, What::SignedIn);
        assert!(rows.windows(2).all(|w| w[0].last_ms >= w[1].last_ms));
    }

    #[test]
    fn a_session_is_accounted_and_a_new_address_is_shown() {
        let mut l = Log::new();
        l.note(act(What::SignedIn, 9, 1, "/api/login"), 1);
        for t in 0..100u64 {
            l.read(&act(What::Changed, 9, 1, "/api/health"), 10 + t);
        }
        l.note(act(What::Changed, 9, 1, "/api/actions"), 200);
        l.note(act(What::Denied, 9, 1, "/api/actions"), 201);
        assert_eq!(l.sessions().copied().collect::<Vec<_>>(), [Use { session: [1; 4], peer: 9, since_ms: 1, last_ms: 201, reads: 100, changes: 1, denied: 1 }]);
        l.read(&act(What::Changed, 77, 1, "/api/health"), 300);
        let moved = *l.newest_first().next().unwrap();
        assert_eq!((moved.act.what, moved.act.peer, moved.act.session, moved.count), (What::Moved, 77, [1; 4], 1));
        l.note(act(What::SignedOut, 77, 1, "/api/logout"), 400);
        assert_eq!(l.sessions().count(), 0);
        // reads without a session are nobody's
        l.read(&act(What::Changed, 9, 0, "/api/health"), 500);
        assert_eq!(l.sessions().count(), 0);
    }

    #[test]
    fn long_text_is_cut_at_a_character() {
        let s = "/api/12345678901234567890123456789012345678é";
        assert_eq!(Text::of(s).str(), &s[..39]);
        let s = "/api/123456789012345678901234567890123é678";
        assert_eq!(Text::of(s).str(), &s[..38]);
    }
}
