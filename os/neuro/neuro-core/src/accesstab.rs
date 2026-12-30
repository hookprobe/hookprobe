// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Who signed in, from where, and what they did (ADR 0089 Amendment A5): 384 records of sessions and 128 of
//! refused sign-ins, 32 bytes each, 16 KiB.
//!
//! **It is a short-lived copy, never the record of what was done.** The append-only record of ADR 0092 D9 is.
//! It observes: nothing here accepts a sign-in or gives a right.
//!
//! Rules:
//! - Only the kernel writes (its own command, `graphsrv::CMD_ACCESS_EVENTS`). The class follows from the kind.
//! - Numbers only. A session is a random number of its own; the kernel must never send a part of the cookie,
//!   and this table cannot tell if it did.
//! - A refused sign-in names no user and no session: the event is refused if it does.
//! - A session begins with its sign-in. Anything else about an unknown session is refused and counted, and a
//!   session never changes its user.
//! - Refused sign-ins have places of their own, so somebody guessing keys pushes out no session.
//! - One session cannot push out the others: it holds at most `USED_MAX` sources and `DID_MAX` actions.
//!   Past the limit a source replaces the session's own least recent one, but never its first (where it signed
//!   in): a cookie used from a new place is always in the answer. An action replaces the session's own least
//!   recent action, a refused one first.
//! - When the places are full, the session that was quiet longest leaves as a whole, so no action is left
//!   without its sign-in.

use crate::graphtab::{CLASS_OBSERVED, CLASS_VERIFIED};

pub const SESSION_RECS: usize = 384;
pub const REFUSED_RECS: usize = 128;
pub const USED_MAX: usize = 8;
pub const DID_MAX: usize = 48;

/// What a record says.
pub const K_SIGNED_IN: u8 = 1; // session -> user. Verified: a signature or the owner key was checked.
pub const K_USED_FROM: u8 = 2; // session -> device or outside address. Observed.
pub const K_REFUSED_AT: u8 = 3; // device or outside address, or `O_NONE` when the kernel does not know it, per hour. Observed.
pub const K_DID: u8 = 4; // session -> what it acted on. Observed.

/// What the target is.
pub const O_NONE: u8 = 0; // the device itself (a setting, an update); of a refused sign-in: source not known
pub const O_USER: u8 = 1;
pub const O_DEVICE: u8 = 2; // a device slot, as in the graph (below 256)
pub const O_OUTSIDE: u8 = 3; // an address outside the local network, as the kernel numbers it
pub const O_DETECTION: u8 = 4;
pub const O_INCIDENT: u8 = 5;

/// What was done: a closed list, proposed.
pub const D_ACK: u8 = 1;
pub const D_BLOCK: u8 = 2;
pub const D_ISOLATE: u8 = 3;
pub const D_ALLOW: u8 = 4;
pub const D_PAUSE: u8 = 5;
pub const D_REVOKE: u8 = 6;
pub const D_RULE: u8 = 7;
pub const D_SETTING: u8 = 8;
pub const D_UPDATE: u8 = 9;
pub const D_USER: u8 = 10;
pub const D_ROLE: u8 = 11;
pub const D_KEY: u8 = 12;
pub const D_END_SESSION: u8 = 13;
pub const D_RESTART: u8 = 14;
pub const D_FACTORY_RESET: u8 = 15;

pub const R_DONE: u8 = 1;
pub const R_NO_RIGHT: u8 = 2;

/// Which records `each` gives.
pub const Q_ALL: u8 = 0;
pub const Q_SESSION: u8 = 1; // one session
pub const Q_USER: u8 = 2; // every session of a user
pub const Q_SOURCE: u8 = 3; // every session used from a device or address, and its refused sign-ins
pub const Q_TARGET: u8 = 4; // every session that acted on something

pub const fn class_of(kind: u8) -> u8 {
    if kind == K_SIGNED_IN { CLASS_VERIFIED } else { CLASS_OBSERVED }
}

/// 32 bytes. `kind == 0` is an empty place, so all-zero bytes are an empty table.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
#[repr(C)]
pub struct Acc {
    /// 0 for a refused sign-in.
    pub session: u64,
    pub target: u64,
    pub first: u32,
    pub last: u32,
    /// Times it was seen, saturating.
    pub count: u16,
    pub kind: u8,
    /// `O_*`
    pub okind: u8,
    /// `D_*` for `K_DID`, otherwise 0.
    pub act: u8,
    /// `R_*` for `K_DID`, otherwise 0.
    pub res: u8,
    pub pad: [u8; 2],
}
const _: () = assert!(core::mem::size_of::<Acc>() == 32);

const EMPTY: Acc = Acc { session: 0, target: 0, first: 0, last: 0, count: 0, kind: 0, okind: 0, act: 0, res: 0, pad: [0; 2] };

/// Totals since the table was made.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AccCounters {
    /// Events outside the lists. Nothing was stored.
    pub bad: u32,
    /// Events about a session the table does not hold. Nothing was stored.
    pub unknown: u32,
    /// Sessions pushed out whole.
    pub sessions_out: u32,
    /// Refused sign-in records pushed out.
    pub refused_out: u32,
    /// Sources and actions a session lost to its own limit.
    pub over: u32,
}

pub struct AccessTab {
    recs: [Acc; SESSION_RECS],
    refused: [Acc; REFUSED_RECS],
    pub c: AccCounters,
}

fn source_ok(okind: u8, target: u64) -> bool {
    (okind == O_DEVICE && target < 256) || (okind == O_OUTSIDE && target != 0)
}

fn target_ok(okind: u8, target: u64) -> bool {
    match okind {
        O_NONE => target == 0,
        O_USER => true, // the owner key is user 0
        O_DEVICE | O_OUTSIDE => source_ok(okind, target),
        O_DETECTION | O_INCIDENT => target != 0,
        _ => false,
    }
}

impl AccessTab {
    pub const fn zeroed() -> Self {
        AccessTab { recs: [EMPTY; SESSION_RECS], refused: [EMPTY; REFUSED_RECS], c: AccCounters { bad: 0, unknown: 0, sessions_out: 0, refused_out: 0, over: 0 } }
    }

    pub fn clear(&mut self) {
        self.recs.fill(EMPTY);
        self.refused.fill(EMPTY);
        self.c = AccCounters::default();
    }

    pub fn iter(&self) -> impl Iterator<Item = &Acc> + '_ {
        self.recs.iter().chain(self.refused.iter()).filter(|r| r.kind != 0)
    }

    pub fn len(&self) -> usize {
        self.iter().count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn head(&self, session: u64) -> Option<&Acc> {
        self.recs.iter().find(|r| r.kind == K_SIGNED_IN && r.session == session)
    }

    /// When a session was last heard of.
    fn active(&self, session: u64) -> u32 {
        self.recs.iter().filter(|r| r.kind != 0 && r.session == session).map(|r| r.last).max().unwrap_or(0)
    }

    fn drop_session(&mut self, session: u64) {
        for r in self.recs.iter_mut().filter(|r| r.kind != 0 && r.session == session) {
            *r = EMPTY;
        }
    }

    /// A free place. If there is none, the session quiet longest leaves (of equals, the lower number), but
    /// never `keep`: one session holds at most 1 + USED_MAX + DID_MAX places, so another is always there.
    fn place(&mut self, keep: u64) -> Option<usize> {
        if let Some(i) = self.recs.iter().position(|r| r.kind == 0) {
            return Some(i);
        }
        let mut out: Option<(u32, u64)> = None;
        for r in self.recs.iter().filter(|r| r.kind == K_SIGNED_IN && r.session != keep) {
            let k = (self.active(r.session), r.session);
            if out.is_none_or(|o| k < o) {
                out = Some(k);
            }
        }
        self.drop_session(out?.1);
        self.c.sessions_out = self.c.sessions_out.wrapping_add(1);
        self.recs.iter().position(|r| r.kind == 0)
    }

    /// One event. `false`: refused and counted, nothing stored.
    pub fn event(&mut self, e: Acc) -> bool {
        let ok = e.pad == [0; 2]
            && match e.kind {
                K_SIGNED_IN => e.session != 0 && e.okind == O_USER && e.act == 0 && e.res == 0,
                K_USED_FROM => e.session != 0 && source_ok(e.okind, e.target) && e.act == 0 && e.res == 0,
                K_REFUSED_AT => e.session == 0 && (source_ok(e.okind, e.target) || (e.okind, e.target) == (O_NONE, 0)) && e.act == 0 && e.res == 0,
                K_DID => e.session != 0 && target_ok(e.okind, e.target) && matches!(e.act, D_ACK..=D_FACTORY_RESET) && matches!(e.res, R_DONE | R_NO_RIGHT),
                _ => false,
            };
        // one session, one user
        if !ok || (e.kind == K_SIGNED_IN && self.head(e.session).is_some_and(|h| h.target != e.target)) {
            self.c.bad = self.c.bad.wrapping_add(1);
            return false;
        }
        let e = Acc { first: e.last, count: 1, ..e };
        if e.kind == K_REFUSED_AT {
            self.refuse(e);
            return true;
        }
        if e.kind != K_SIGNED_IN && self.head(e.session).is_none() {
            self.c.unknown = self.c.unknown.wrapping_add(1);
            return false;
        }
        let same = |r: &Acc| (r.kind, r.session, r.okind, r.target, r.act, r.res) == (e.kind, e.session, e.okind, e.target, e.act, e.res);
        if let Some(r) = self.recs.iter_mut().find(|r| same(r)) {
            r.count = r.count.saturating_add(1);
            r.last = r.last.max(e.last);
            return true;
        }
        let max = match e.kind {
            K_USED_FROM => USED_MAX,
            K_DID => DID_MAX,
            _ => 1,
        };
        let held = |r: &Acc| r.kind == e.kind && r.session == e.session;
        if self.recs.iter().filter(|r| held(r)).count() >= max {
            self.c.over = self.c.over.wrapping_add(1);
            if e.kind == K_USED_FROM {
                // the first source stays: the earliest, of equals the lower place
                let first = (0..SESSION_RECS).filter(|&i| held(&self.recs[i])).min_by_key(|&i| self.recs[i].first);
                if let Some(i) = (0..SESSION_RECS).filter(|&i| held(&self.recs[i]) && Some(i) != first).min_by_key(|&i| self.recs[i].last) {
                    self.recs[i] = e;
                }
            }
            if e.kind == K_DID {
                // a refused action gives way before one that was done, then the least recent
                if let Some(r) = self.recs.iter_mut().filter(|r| held(r)).min_by_key(|r| (r.res == R_DONE, r.last)) {
                    if r.res == R_NO_RIGHT || e.res == R_DONE {
                        *r = e;
                    }
                }
            }
            return true;
        }
        if let Some(i) = self.place(e.session) {
            self.recs[i] = e;
        }
        true
    }

    fn refuse(&mut self, e: Acc) {
        if let Some(r) = self.refused.iter_mut().find(|r| r.kind != 0 && (r.okind, r.target, r.first / 3600) == (e.okind, e.target, e.last / 3600)) {
            r.count = r.count.saturating_add(1);
            r.last = r.last.max(e.last);
            return;
        }
        let i = match self.refused.iter().position(|r| r.kind == 0) {
            Some(i) => i,
            None => {
                self.c.refused_out = self.c.refused_out.wrapping_add(1);
                (0..REFUSED_RECS).min_by_key(|&i| self.refused[i].last).unwrap_or(0)
            }
        };
        self.refused[i] = e;
    }

    /// Forget sessions and refused sign-ins not heard of for `window_s`. A session leaves whole.
    pub fn sweep(&mut self, now: u32, window_s: u32) {
        let old = |t: u32| now.saturating_sub(t) >= window_s;
        for i in 0..SESSION_RECS {
            let r = self.recs[i];
            if r.kind == K_SIGNED_IN && old(self.active(r.session)) {
                self.drop_session(r.session);
            }
        }
        for r in self.refused.iter_mut().filter(|r| r.kind != 0 && old(r.last)) {
            *r = EMPTY;
        }
    }

    /// The records a question asks for, each session whole.
    pub fn each(&self, q: u8, okind: u8, id: u64, mut f: impl FnMut(&Acc)) {
        for r in self.iter() {
            let has = |k: u8| self.recs.iter().any(|u| u.kind == k && u.session == r.session && (u.okind, u.target) == (okind, id));
            let hit = match q {
                Q_ALL => true,
                Q_SESSION => r.kind != K_REFUSED_AT && r.session == id,
                Q_USER => r.kind != K_REFUSED_AT && self.head(r.session).is_some_and(|h| h.target == id),
                Q_SOURCE if r.kind == K_REFUSED_AT => (r.okind, r.target) == (okind, id),
                Q_SOURCE => has(K_USED_FROM),
                Q_TARGET => r.kind != K_REFUSED_AT && has(K_DID),
                _ => false,
            };
            if hit {
                f(r);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::boxed::Box;
    use std::vec::Vec;

    fn ev(kind: u8, session: u64, okind: u8, target: u64, act: u8, res: u8, ts: u32) -> Acc {
        Acc { session, target, last: ts, kind, okind, act, res, ..EMPTY }
    }
    fn signed(s: u64, user: u64, ts: u32) -> Acc {
        ev(K_SIGNED_IN, s, O_USER, user, 0, 0, ts)
    }
    fn used(s: u64, okind: u8, id: u64, ts: u32) -> Acc {
        ev(K_USED_FROM, s, okind, id, 0, 0, ts)
    }
    fn tab() -> Box<AccessTab> {
        Box::new(AccessTab::zeroed())
    }
    fn ask(t: &AccessTab, q: u8, ok: u8, id: u64) -> Vec<Acc> {
        let mut v = Vec::new();
        t.each(q, ok, id, |r| v.push(*r));
        v
    }

    #[test]
    fn a_bad_device_gives_the_sessions_to_end() {
        let mut t = tab();
        for (s, user, dev) in [(11, 0, 5), (12, 3, 5), (13, 3, 6)] {
            assert!(t.event(signed(s, user, 100)) && t.event(used(s, O_DEVICE, dev, 100)));
        }
        assert!(t.event(ev(K_DID, 12, O_DEVICE, 9, D_ISOLATE, R_DONE, 120)));
        assert!(t.event(ev(K_REFUSED_AT, 0, O_DEVICE, 5, 0, 0, 90)) && t.event(ev(K_REFUSED_AT, 0, O_DEVICE, 5, 0, 0, 91)));
        let v = ask(&t, Q_SOURCE, O_DEVICE, 5);
        let heads: Vec<_> = v.iter().filter(|r| r.kind == K_SIGNED_IN).map(|r| (r.session, r.target)).collect();
        assert_eq!(heads, [(11, 0), (12, 3)]);
        assert_eq!(v.iter().filter(|r| r.kind == K_REFUSED_AT).map(|r| (r.count, r.first, r.last)).collect::<Vec<_>>(), [(2, 90, 91)]);
        assert_eq!(v.len(), 6); // two sign-ins, two sources, the action of 12, one refused record
        // a refusal from a source the kernel does not know: kept, and of no device
        assert!(t.event(ev(K_REFUSED_AT, 0, O_NONE, 0, 0, 0, 92)));
        assert_eq!((ask(&t, Q_SOURCE, O_NONE, 0).len(), ask(&t, Q_SOURCE, O_DEVICE, 5).len()), (1, 6));
        // who isolated device 9
        assert!(ask(&t, Q_TARGET, O_DEVICE, 9).iter().all(|r| r.session == 12) && ask(&t, Q_TARGET, O_DEVICE, 9).len() == 3);
        assert_eq!(ask(&t, Q_USER, 0, 3).len(), 5);
        assert_eq!(ask(&t, Q_SESSION, 0, 13).len(), 2);
        // one session, two sources
        assert!(t.event(used(13, O_OUTSIDE, 0xC000_0201, 130)));
        assert_eq!(ask(&t, Q_SESSION, 0, 13).iter().filter(|r| r.kind == K_USED_FROM).count(), 2);
    }

    #[test]
    fn what_is_not_allowed_stores_nothing() {
        let mut t = tab();
        assert!(t.event(signed(1, 4, 10)));
        let bad = [
            signed(0, 4, 10),
            signed(1, 5, 11),                              // the session of one user given to another
            ev(K_SIGNED_IN, 2, O_DEVICE, 4, 0, 0, 10),
            used(1, O_USER, 4, 10),
            used(1, O_DEVICE, 256, 10),
            used(1, O_OUTSIDE, 0, 10),
            ev(K_REFUSED_AT, 7, O_DEVICE, 5, 0, 0, 10),    // a refused sign-in cannot name a session
            ev(K_REFUSED_AT, 0, O_USER, 5, 0, 0, 10),      // ... nor a user
            ev(K_REFUSED_AT, 0, O_DEVICE, 5, 0, R_DONE, 10),
            ev(K_REFUSED_AT, 0, O_NONE, 5, 0, 0, 10),      // "not known" with an id
            ev(K_DID, 1, O_NONE, 1, D_SETTING, R_DONE, 10),
            ev(K_DID, 1, O_DETECTION, 0, D_ACK, R_DONE, 10),
            ev(K_DID, 1, O_NONE, 0, 0, R_DONE, 10),
            ev(K_DID, 1, O_NONE, 0, D_FACTORY_RESET + 1, R_DONE, 10),
            ev(K_DID, 1, O_NONE, 0, D_SETTING, 3, 10),
            ev(5, 1, O_NONE, 0, 0, 0, 10),
            Acc { pad: [1, 0], ..signed(1, 4, 10) },
        ];
        for (i, e) in bad.into_iter().enumerate() {
            assert!(!t.event(e), "event {i}");
        }
        assert!(!t.event(used(99, O_DEVICE, 5, 10)) && !t.event(ev(K_DID, 99, O_NONE, 0, D_SETTING, R_DONE, 10)));
        assert_eq!((t.len(), t.c.bad, t.c.unknown), (1, bad.len() as u32, 2));
    }

    #[test]
    fn a_guesser_pushes_out_no_session() {
        let mut t = tab();
        for s in 1..=100u64 {
            assert!(t.event(signed(s, s % 7, 1000)) && t.event(used(s, O_DEVICE, s, 1000)) && t.event(ev(K_DID, s, O_DETECTION, s, D_ACK, R_DONE, 1001)));
        }
        let before = ask(&t, Q_ALL, 0, 0);
        for i in 0..100_000u64 {
            assert!(t.event(ev(K_REFUSED_AT, 0, O_OUTSIDE, 1 + i % 5_000, 0, 0, 2000 + (i / 100) as u32)));
        }
        let after: Vec<_> = t.iter().filter(|r| r.kind != K_REFUSED_AT).copied().collect();
        assert_eq!(after, before);
        assert_eq!(t.len(), 300 + REFUSED_RECS);
        assert!(t.c.refused_out > 0 && t.c.sessions_out == 0);
    }

    #[test]
    fn one_session_cannot_push_out_another() {
        let mut t = tab();
        assert!(t.event(signed(1, 1, 10)) && t.event(used(1, O_DEVICE, 1, 10)));
        assert!(t.event(signed(2, 2, 20)) && t.event(used(2, O_DEVICE, 2, 20)));
        assert!(t.event(ev(K_DID, 2, O_DEVICE, 1, D_ISOLATE, R_DONE, 21)));
        for i in 0..50_000u64 {
            t.event(ev(K_DID, 2, O_DETECTION, 1 + i, D_ACK, R_NO_RIGHT, 30 + i as u32));
            t.event(used(2, O_OUTSIDE, 1 + i, 30 + i as u32));
        }
        assert_eq!(ask(&t, Q_SESSION, 0, 1).len(), 2);
        let two = ask(&t, Q_SESSION, 0, 2);
        assert_eq!(two.len(), 1 + USED_MAX + DID_MAX);
        // refused tries did not hide what it really did; its first source and its newest are there
        assert!(two.iter().any(|r| r.kind == K_USED_FROM && r.target == 50_000));
        assert!(two.iter().any(|r| r.act == D_ISOLATE) && two.iter().any(|r| r.kind == K_USED_FROM && r.okind == O_DEVICE));
        assert!(t.c.sessions_out == 0 && t.c.over > 90_000);
    }

    #[test]
    fn at_its_limit_a_session_gives_up_refused_actions_first_and_never_a_done_one_for_a_refused_one() {
        let mut t = tab();
        let did = |i: u64, res: u8| ev(K_DID, 1, O_DETECTION, i, D_ACK, res, i as u32);
        let has = |t: &AccessTab, i: u64| t.iter().any(|r| r.kind == K_DID && r.target == i);
        assert!(t.event(signed(1, 1, 1)));
        for i in 1..=DID_MAX as u64 {
            assert!(t.event(did(i, if i == 10 || i == 20 { R_NO_RIGHT } else { R_DONE })));
        }
        t.event(did(100, R_NO_RIGHT)); // the oldest refused one goes, not the older done ones
        assert!(!has(&t, 10) && has(&t, 1) && has(&t, 100));
        t.event(did(101, R_DONE));
        t.event(did(102, R_DONE));
        assert!(!has(&t, 20) && !has(&t, 100) && has(&t, 1)); // only done ones are left
        t.event(did(103, R_NO_RIGHT));
        assert!(!has(&t, 103) && has(&t, 1));
        t.event(did(104, R_DONE));
        assert!(has(&t, 104) && !has(&t, 1));
        assert_eq!(t.c.over, 5);
    }

    #[test]
    fn a_cookie_used_from_a_new_place_is_always_in_the_answer() {
        let mut t = tab();
        let src = |t: &AccessTab| {
            let mut v: Vec<_> = ask(t, Q_SESSION, 0, 1).iter().filter(|r| r.kind == K_USED_FROM).map(|r| r.target).collect();
            v.sort();
            v
        };
        assert!(t.event(signed(1, 1, 10)));
        for i in 1..=8u64 {
            assert!(t.event(used(1, O_OUTSIDE, i, 10 + i as u32)));
        }
        t.event(used(1, O_OUTSIDE, 2, 50)); // 2 is used again: 3 is now the least recent after the first
        t.event(used(1, O_OUTSIDE, 99, 60));
        assert_eq!(src(&t), [1, 2, 4, 5, 6, 7, 8, 99]);
        t.event(used(1, O_OUTSIDE, 100, 61));
        assert_eq!((src(&t), t.c.over), ([1, 2, 5, 6, 7, 8, 99, 100].to_vec(), 2));
    }

    #[test]
    fn a_full_table_and_the_window_drop_whole_sessions() {
        let mut t = tab();
        for s in 1..=192u64 {
            assert!(t.event(signed(s, 0, s as u32)) && t.event(used(s, O_DEVICE, 1, s as u32)));
        }
        assert!(t.event(ev(K_DID, 1, O_NONE, 0, D_SETTING, R_DONE, 500))); // full: 2 is now the quietest
        assert_eq!((t.c.sessions_out, ask(&t, Q_SESSION, 0, 2).len(), ask(&t, Q_SESSION, 0, 1).len()), (1, 0, 3));
        assert!(t.event(signed(1000, 0, 600)));
        t.event(ev(K_REFUSED_AT, 0, O_DEVICE, 1, 0, 0, 100));
        t.sweep(600, 200);
        let mut s: Vec<_> = t.iter().map(|r| (r.kind, r.session)).collect();
        s.sort();
        assert_eq!(s, [(K_SIGNED_IN, 1), (K_SIGNED_IN, 1000), (K_USED_FROM, 1), (K_DID, 1)]);
        t.clear();
        assert!(t.is_empty() && t.c == AccCounters::default());
    }

    /// 100,000 random events against the same rules written the plain way, over lists.
    #[test]
    fn it_equals_a_plain_list() {
        let mut t = tab();
        let (mut m, mut rf, mut c) = (Vec::<Acc>::new(), Vec::<Acc>::new(), AccCounters::default());
        let mut x = 0xA5_u64;
        for i in 0..100_000u32 {
            x = crate::splitmix64(x);
            // times mostly rise, with ties and steps back
            let ts = 10_000 + i / 2 - (x >> 59) as u32;
            let e = ev((x % 6) as u8, (x >> 8) % 60, ((x >> 16) % 7) as u8, (x >> 24) % 40, ((x >> 32) % 17) as u8, ((x >> 40) % 4) as u8, ts);
            // half the events are made well-formed, so sessions fill
            let e = match (x >> 48) % 8 {
                0 => signed(e.session, e.session % 5, ts),
                1 => used(e.session, O_DEVICE, e.target, ts),
                2 | 3 => ev(K_DID, e.session, O_DETECTION, e.target, 1 + e.act % 13, 1 + e.res % 2, ts),
                _ if e.kind == K_REFUSED_AT => ev(K_REFUSED_AT, 0, O_OUTSIDE, (x >> 24) % 200, 0, 0, ts),
                _ => e,
            };
            t.event(e);
            let src = |r: &Acc| (r.okind == 2 && r.target < 256) || (r.okind == 3 && r.target > 0);
            let plain = e.act == 0 && e.res == 0;
            let good = match e.kind {
                1 => e.session > 0 && e.okind == 1 && plain && !m.iter().any(|r| r.kind == 1 && r.session == e.session && r.target != e.target),
                2 => e.session > 0 && src(&e) && plain,
                3 => e.session == 0 && (src(&e) || (e.okind == 0 && e.target == 0)) && plain,
                4 => e.session > 0 && (1..=15).contains(&e.act) && (1..=2).contains(&e.res) && (src(&e) || (e.okind == 0 && e.target == 0) || e.okind == 1 || ((4..=5).contains(&e.okind) && e.target > 0)),
                _ => false,
            };
            if !good {
                c.bad += 1;
                continue;
            }
            let n = Acc { first: ts, count: 1, ..e };
            let key = |r: &Acc| (r.kind, r.session, r.okind, r.target, r.act, r.res);
            if e.kind == 3 {
                if let Some(r) = rf.iter_mut().find(|r| key(r) == key(&e) && r.first / 3600 == ts / 3600) {
                    (r.count, r.last) = (r.count.saturating_add(1), r.last.max(ts));
                } else {
                    if rf.len() == REFUSED_RECS {
                        let old = rf.iter().map(|r| r.last).min().unwrap();
                        // of equals the table gives up the first place; the list keeps the same places
                        let at = rf.iter().position(|r| r.last == old).unwrap();
                        rf[at] = n;
                        c.refused_out += 1;
                    } else {
                        rf.push(n);
                    }
                }
                continue;
            }
            if e.kind != 1 && !m.iter().any(|r| r.kind == 1 && r.session == e.session) {
                c.unknown += 1;
                continue;
            }
            if let Some(r) = m.iter_mut().find(|r| key(r) == key(&e)) {
                (r.count, r.last) = (r.count.saturating_add(1), r.last.max(ts));
                continue;
            }
            let own: Vec<usize> = (0..m.len()).filter(|&k| m[k].kind == e.kind && m[k].session == e.session).collect();
            if e.kind == 2 && own.len() == USED_MAX {
                c.over += 1;
                let begun = own.iter().map(|&k| m[k].first).min().unwrap();
                let left = |k: usize| !t.iter().any(|r| r == &m[k]);
                let gone: Vec<usize> = own.iter().copied().filter(|&k| left(k)).collect();
                assert_eq!(gone.len(), 1);
                // the one that left was the least recent of all but one, and that one is the first
                let g = gone[0];
                assert!(own.iter().any(|&f| f != g && m[f].first == begun && own.iter().all(|&k| k == f || m[k].last >= m[g].last)));
                m[g] = n;
                continue;
            }
            if e.kind == 4 && own.len() == DID_MAX {
                c.over += 1;
                let no: Vec<usize> = own.iter().copied().filter(|&k| m[k].res == R_NO_RIGHT).collect();
                let from = if !no.is_empty() { no } else if e.res == R_DONE { own } else { continue };
                let old = from.iter().map(|&k| m[k].last).min().unwrap();
                // a tie is broken by place, which a list does not know: take the table's choice
                let gone = from.iter().copied().find(|&k| m[k].last == old && !t.iter().any(|r| r == &m[k])).unwrap();
                m[gone] = n;
                continue;
            }
            if m.len() == SESSION_RECS {
                let quiet = |s: u64| m.iter().filter(|r| r.session == s).map(|r| r.last).max().unwrap();
                let out = m.iter().filter(|r| r.session != e.session).map(|r| (quiet(r.session), r.session)).min().unwrap().1;
                m.retain(|r| r.session != out);
                c.sessions_out += 1;
            }
            m.push(n);
        }
        let mut a: Vec<_> = t.iter().copied().collect();
        let mut b: Vec<_> = m.iter().chain(&rf).copied().collect();
        a.sort();
        b.sort();
        assert_eq!(a, b);
        assert_eq!(t.c, c);
        assert!(c.bad > 1000 && c.unknown > 100 && c.sessions_out > 100 && c.refused_out > 100 && c.over > 100, "{c:?}");
    }

    /// A session leaves when all of it is old, with or without other records; refused sign-ins that are not old stay.
    #[test]
    fn the_sweep_takes_what_is_old_and_nothing_else() {
        let mut t = tab();
        assert!(t.is_empty());
        t.event(signed(1, 0, 10)); // old, nothing but the sign-in
        t.event(signed(2, 0, 10)); // old sign-in, used lately
        t.event(used(2, O_DEVICE, 5, 60));
        t.event(ev(K_REFUSED_AT, 0, O_DEVICE, 5, 0, 0, 10));
        t.event(ev(K_REFUSED_AT, 0, O_DEVICE, 6, 0, 0, 60));
        assert!(!t.is_empty() && t.len() == 5);
        t.sweep(110, 100);
        let mut left: Vec<_> = t.iter().map(|r| (r.kind, r.session, r.target)).collect();
        left.sort();
        assert_eq!(left, [(K_SIGNED_IN, 2, 0), (K_USED_FROM, 2, 5), (K_REFUSED_AT, 0, 6)]);
    }
}
