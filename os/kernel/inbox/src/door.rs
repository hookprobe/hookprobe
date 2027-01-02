// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! What a form costs before it is stored: a place to receive it, and a program that reads it. Nobody may use up either for the others.
//!
//! Both know the sender as [`Inbox::accept`](crate::Inbox::accept) does. `None`, because nothing trustworthy says who it is: then only what
//! counts for all together holds, and one sender alone can use it up.

use crate::limits::{sender, NOBODY};
use core::net::IpAddr;

/// Whoever has had a place for so long gives it up if somebody needs it. A form is a few packets long, so it is there at once.
pub const GIVE_WAY_MS: u64 = 2_000;

/// Places for the forms that come in at the same time. `who` is the connection.
pub struct Places<const N: usize>([Option<Place>; N]);

#[derive(Clone, Copy)]
struct Place {
    who: usize,
    from: u128,
    since: u64,
}

impl<const N: usize> Default for Places<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Places<N> {
    pub const fn new() -> Self {
        Self([None; N])
    }

    /// A place for `who`, or none now. If all are taken: a sender who has more than one gives up the oldest of them at once, and if there is no
    /// such sender, the oldest of all goes after [`GIVE_WAY_MS`]. Whoever had it finds out with [`Places::of`].
    pub fn take(&mut self, who: usize, from: Option<IpAddr>, now_ms: u64) -> Option<usize> {
        let from = sender(from);
        let many = |p: &Place| p.from != NOBODY && self.0.iter().flatten().filter(|q| q.from == p.from).count() > 1;
        let oldest = |which: &dyn Fn(&Place) -> bool| {
            let all = self.0.iter().enumerate().filter_map(|(i, p)| p.filter(|p| which(p)).map(|p| (p.since, i)));
            all.min().map(|(_, i)| i)
        };
        let i = self.0.iter().position(Option::is_none).or_else(|| oldest(&many)).or_else(|| oldest(&|p| now_ms.saturating_sub(p.since) > GIVE_WAY_MS))?;
        *self.0.get_mut(i)? = Some(Place { who, from, since: now_ms });
        Some(i)
    }

    /// The place of this connection, if it still has one, and who sends there.
    pub fn of(&self, who: usize) -> Option<usize> {
        self.0.iter().position(|p| p.is_some_and(|p| p.who == who))
    }

    /// Its form is there, or it is gone.
    pub fn free(&mut self, who: usize) -> Option<usize> {
        let i = self.of(who)?;
        *self.0.get_mut(i)? = None;
        Some(i)
    }
}

/// Programs started in a row, for all together; then one a second.
pub const STARTS: u32 = 10;
/// And for one sender, in a minute.
pub const SENDER_STARTS: u32 = 10;
const MINUTE_MS: u64 = 60_000;
const SENDERS: usize = 64;

/// How many programs are started to read forms. Each start counts, whatever comes of the form.
pub struct Starts {
    left: u32,
    filled: u64,
    /// The sender, since when, and how many. More senders than this at a time: then what counts for all holds.
    senders: [(u128, u64, u32); SENDERS],
}

impl Default for Starts {
    fn default() -> Self {
        Self::new()
    }
}

impl Starts {
    pub const fn new() -> Self {
        Self { left: STARTS, filled: 0, senders: [(NOBODY, 0, 0); SENDERS] }
    }

    /// Whether one may start now. The sender is asked first, so whoever has used up theirs takes nothing from the others.
    pub fn one(&mut self, from: Option<IpAddr>, now_ms: u64) -> bool {
        let from = sender(from);
        let over = |since: u64| now_ms.saturating_sub(since) >= MINUTE_MS;
        let theirs = if from == NOBODY {
            None
        } else {
            let known = self.senders.iter().position(|s| s.0 == from);
            // nobody's place, or the one that began first
            let i = known.or_else(|| self.senders.iter().enumerate().min_by_key(|(_, s)| (s.0 != NOBODY, s.1)).map(|(i, _)| i));
            let Some(s) = i.and_then(|i| self.senders.get_mut(i)) else { return false };
            if s.0 != from || over(s.1) {
                *s = (from, now_ms, 0);
            }
            if s.2 >= SENDER_STARTS {
                return false;
            }
            Some(s)
        };
        let seconds = now_ms.saturating_sub(self.filled) / 1000;
        self.left = self.left.saturating_add(u32::try_from(seconds).unwrap_or(u32::MAX)).min(STARTS);
        self.filled = self.filled.saturating_add(seconds.saturating_mul(1000));
        let Some(left) = self.left.checked_sub(1) else { return false };
        self.left = left;
        if let Some(s) = theirs {
            s.2 = s.2.saturating_add(1);
        }
        true
    }
}
