// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Several pages of a chapter with one request to the disk.
//!
//! A question looks at some pages of a chapter and goes from column to column. Asked for one by one, each costs the disk a request of
//! its own, and on a real disk the request takes far longer than the 4 KiB. So whoever misses a page gets the next ones of the
//! same chapter with it, as many as the caller has memory for. Counted on a made-up year of a home (`hsde-query/tests/year.rs`): with
//! 32 pages, 128 KiB, a question needs one request for each chapter.
//!
//! **Under the seal:** [`crate::seal::Sealed`] stands around [`Ahead`]. What is read ahead is sealed still, and only a page that somebody
//! asks for is opened. So a page that nobody asked for costs the disk a little and no cipher, and damage in it is not noticed.
//!
//! **Nothing old is given out:** whatever is changed on the shelf through it, what was read ahead is forgotten first. Who changes `under`
//! directly says so with [`Ahead::forget`].

use crate::catalogue::Shelf;
use crate::log::{Got, Page, Store};

/// A [`Shelf`] that can read several pages at once.
pub trait Several: Shelf {
    /// The pages of a thing from `first` on, as many as there are and as `out` has room for. How many from the beginning of `out` are
    /// whole: it may stop early for any reason, and whoever needs the page after that asks for it alone. Nobody relies on the rest of `out`.
    fn several(&mut self, thing: u64, first: u64, out: &mut [Page]) -> Result<usize, Self::Error>;
}

/// A shelf that reads ahead into the caller's memory. Without memory it is the shelf under it.
pub struct Ahead<'m, S> {
    pub under: S,
    room: &'m mut [Page],
    /// What is there: of which thing, from which page, how many.
    has: Option<(u64, u64, usize)>,
}

impl<'m, S> Ahead<'m, S> {
    pub fn new(under: S, room: &'m mut [Page]) -> Ahead<'m, S> {
        Ahead { under, room, has: None }
    }
    /// Somebody else may have changed something on the shelf.
    pub fn forget(&mut self) {
        self.has = None;
    }
    fn there(&self, thing: u64, page: u64) -> Option<&Page> {
        let (_, first, n) = self.has.filter(|h| h.0 == thing)?;
        self.room.get(..n)?.get(usize::try_from(page.checked_sub(first)?).ok()?)
    }
}

impl<S: Several> Shelf for Ahead<'_, S> {
    type Error = S::Error;
    /// An error, or a page that is not there, is only told of the page that was asked for.
    fn get(&mut self, thing: u64, page: u64, tenant: Option<u16>, out: &mut Page) -> Result<Got, S::Error> {
        // the list is read once, at the start
        if tenant.is_some() && self.room.len() > 1 {
            if self.there(thing, page).is_none() {
                // after an error nothing is there, whatever lies in the memory
                self.has = self.under.several(thing, page, self.room).ok().map(|n| (thing, page, n));
            }
            if let Some(p) = self.there(thing, page) {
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

/// The log goes past it: its pages are no chapter's, and the newest are written every second.
impl<S: Store> Store for Ahead<'_, S> {
    type Error = S::Error;
    fn get(&mut self, key: u64, out: &mut Page) -> Result<Got, S::Error> {
        self.under.get(key, out)
    }
    fn put(&mut self, key: u64, page: &Page) -> Result<(), S::Error> {
        self.under.put(key, page)
    }
    fn commit(&mut self) -> Result<(), S::Error> {
        self.under.commit()
    }
}
