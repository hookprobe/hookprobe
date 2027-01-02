// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Several pages of a chapter, or of the log, with one request to the disk.
//!
//! A question looks at some pages of a chapter and goes from column to column. Asked for one by one, each costs the disk a request of
//! its own, and on a real disk the request takes far longer than the 4 KiB. So whoever misses a page gets the next ones of the
//! same chapter with it, as many as the caller has memory for. Counted on a made-up year of a home (`hsde-query/tests/year.rs`): with
//! 32 pages, 128 KiB, a question needs one request for each chapter.
//!
//! **The log's ring** is read the same way: whoever misses a page gets those under the next keys with it, up to the ring's end. Its head, under
//! key 0, is always read alone. One memory serves both: a question is done with the chapters before it begins with the log.
//!
//! **Under the seal:** [`crate::seal::Sealed`] stands around [`Ahead`]. What is read ahead is sealed still, and only a page that somebody
//! asks for is opened. So a page that nobody asked for costs the disk a little and no cipher, and damage in it is not noticed.
//!
//! **Nothing old is given out:** whatever is changed through it, chapter or log, all that was read ahead is forgotten first. Who changes `under`
//! directly says so with [`Ahead::forget`]. **For the log that is a duty:** an older state of its newest page looks whole and only has fewer
//! entries, so a question would miss events without a word.

use crate::catalogue::Shelf;
use crate::log::{Got, Page, Store};

/// A [`Shelf`] that can read several pages at once.
pub trait Several: Shelf {
    /// The pages of a thing from `first` on, as many as there are and as `out` has room for. How many from the beginning of `out` are
    /// whole: it may stop early for any reason, and whoever needs the page after that asks for it alone. Nobody relies on the rest of `out`.
    fn several(&mut self, thing: u64, first: u64, out: &mut [Page]) -> Result<usize, Self::Error>;
}

/// A [`Store`] that can read several pages at once.
pub trait SeveralKeys: Store {
    /// The pages under `first` and the keys after it, in the order of the keys. Otherwise as [`Several::several`].
    fn several_keys(&mut self, first: u64, out: &mut [Page]) -> Result<usize, Self::Error>;
}

/// Whose pages were read ahead.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Whose {
    Thing(u64),
    Log,
}

/// A shelf that reads ahead into the caller's memory. Without memory it is the shelf under it.
pub struct Ahead<'m, S> {
    pub under: S,
    room: &'m mut [Page],
    /// What is there: whose, from which page or key, how many.
    has: Option<(Whose, u64, usize)>,
}

impl<'m, S> Ahead<'m, S> {
    pub fn new(under: S, room: &'m mut [Page]) -> Ahead<'m, S> {
        Ahead { under, room, has: None }
    }
    /// Somebody else may have changed something on the shelf or in the log.
    pub fn forget(&mut self) {
        self.has = None;
    }
    fn there(&self, whose: Whose, page: u64) -> Option<&Page> {
        let (_, first, n) = self.has.filter(|h| h.0 == whose)?;
        self.room.get(..n)?.get(usize::try_from(page.checked_sub(first)?).ok()?)
    }
    /// The page if it was read ahead, or if `read` brings it now.
    fn or_read<E>(&mut self, whose: Whose, page: u64, read: impl FnOnce(&mut S, &mut [Page]) -> Result<usize, E>) -> Option<&Page> {
        if self.room.len() < 2 {
            return None;
        }
        if self.there(whose, page).is_none() {
            // after an error nothing is there, whatever lies in the memory
            self.has = read(&mut self.under, self.room).ok().map(|n| (whose, page, n));
        }
        self.there(whose, page)
    }
}

impl<S: Several> Shelf for Ahead<'_, S> {
    type Error = S::Error;
    /// An error, or a page that is not there, is only told of the page that was asked for.
    fn get(&mut self, thing: u64, page: u64, tenant: Option<u16>, out: &mut Page) -> Result<Got, S::Error> {
        // the list is read once, at the start
        if tenant.is_some() {
            if let Some(p) = self.or_read(Whose::Thing(thing), page, |s, room| s.several(thing, page, room)) {
                *out = *p;
                return Ok(Got::Page);
            }
        }
        self.under.get(thing, page, tenant, out)
    }
    fn put(&mut self, thing: u64, page: u64, tenant: Option<u16>, from: &Page) -> Result<(), S::Error> {
        self.forget();
        self.under.put(thing, page, tenant, from)
    }
    fn remove(&mut self, thing: u64) -> Result<(), S::Error> {
        self.forget();
        self.under.remove(thing)
    }
    fn after(&mut self, thing: u64) -> Result<Option<u64>, S::Error> {
        self.under.after(thing)
    }
    fn commit(&mut self) -> Result<(), S::Error> {
        self.forget();
        self.under.commit()
    }
}

impl<S: SeveralKeys> Store for Ahead<'_, S> {
    type Error = S::Error;
    fn get(&mut self, key: u64, out: &mut Page) -> Result<Got, S::Error> {
        // the head, which is read once, at the start
        if key > 0 {
            if let Some(p) = self.or_read(Whose::Log, key, |s, room| s.several_keys(key, room)) {
                *out = *p;
                return Ok(Got::Page);
            }
        }
        self.under.get(key, out)
    }
    fn put(&mut self, key: u64, page: &Page) -> Result<(), S::Error> {
        self.forget();
        self.under.put(key, page)
    }
    fn commit(&mut self) -> Result<(), S::Error> {
        self.forget();
        self.under.commit()
    }
}
