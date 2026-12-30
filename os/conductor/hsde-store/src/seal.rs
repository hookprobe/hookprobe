// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Every page sealed under its own name, between HSDE and what holds the pages.
//!
//! **HSDE has no key and does no encryption.** It gives a page and its [`Name`] to a [`Seal`]. On heqk that is the kernel, which holds
//! the keys (agreed 2026-12-29). Nothing here says which cipher it uses.
//!
//! **The last [`TAIL`] bytes of every page are the seal's.** HSDE leaves them zero in all its layouts, so a sealed page is as long as
//! an open one and is written with one write. 24 bytes for a nonce and 16 for a check value leave 24, for the number of a key.
//!
//! **A page that does not open is [`Got::Broken`],** never "nothing there": nobody begins a new log or a new catalogue over it.
//!
//! **What a seal cannot notice:** an older state of the same page under the same name. The log's ring writes one place again and again;
//! there the page's own number tells it. Chapters never use a name again that lasted. Somebody who puts back the whole disk as it was
//! is not noticed; that needs a counter outside of the disk.

use crate::catalogue::Shelf;
use crate::log::{Got, Page, Store, PAGE};

/// Bytes at the end of each page that belong to the seal.
pub const TAIL: usize = 64;
/// Bytes of a page that HSDE uses.
pub const DATA: usize = PAGE - TAIL;

/// What a page is. No two pages that are there at the same time have the same one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Name {
    /// A page of the log, by its key there. All tenants are in it.
    Log(u64),
    /// The catalogue's head and list. All tenants are in it.
    List { thing: u64, page: u64 },
    /// A chapter: of one tenant alone, so its key can be that tenant's.
    Chapter { tenant: u16, thing: u64, page: u64 },
}

impl Name {
    /// The name as bytes that the check value has to cover. No two names give the same.
    pub fn bytes(&self) -> [u8; 19] {
        let (what, tenant, thing, page) = match *self {
            Name::Log(key) => (1, 0, 0, key),
            Name::List { thing, page } => (2, 0, thing, page),
            Name::Chapter { tenant, thing, page } => (3, tenant, thing, page),
        };
        let mut b = [0; 19];
        let from = [what].into_iter().chain(tenant.to_le_bytes()).chain(thing.to_le_bytes()).chain(page.to_le_bytes());
        b.iter_mut().zip(from).for_each(|(to, x)| *to = x);
        b
    }
}

/// Whoever holds the keys.
///
/// **The nonce must not come from the name alone:** a place in the log is written many times, and after a power cut a name can be used
/// again with other bytes. The check value covers [`Name::bytes`], the [`DATA`] bytes, and all of the tail that is not itself.
pub trait Seal {
    type Error;
    /// Encrypt the first [`DATA`] bytes where they are and fill the tail.
    fn seal(&mut self, name: &Name, page: &mut Page) -> Result<(), Self::Error>;
    /// The other way round. `false` when it is not what was sealed under this name, also when its key is gone. An error means that
    /// nobody could tell, for example because the holder of the keys does not answer.
    fn open(&mut self, name: &Name, page: &mut Page) -> Result<bool, Self::Error>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealedError<S, K> {
    Store(S),
    Seal(K),
    /// The page uses bytes that belong to the seal. Nothing was written.
    Tail,
}

/// A [`Store`] or a [`Shelf`] whose pages are sealed by `keys` before `under` gets them.
pub struct Sealed<S, K> {
    pub under: S,
    pub keys: K,
}

impl<S, K: Seal> Sealed<S, K> {
    fn close<E>(&mut self, name: Name, page: &Page) -> Result<Page, SealedError<E, K::Error>> {
        if page.iter().skip(DATA).any(|x| *x != 0) {
            return Err(SealedError::Tail);
        }
        let mut b = *page;
        self.keys.seal(&name, &mut b).map_err(SealedError::Seal)?;
        Ok(b)
    }
    fn open<E>(&mut self, name: Name, got: Got, page: &mut Page) -> Result<Got, SealedError<E, K::Error>> {
        if got != Got::Page {
            return Ok(got);
        }
        let ok = self.keys.open(&name, page).map_err(SealedError::Seal)?;
        page.iter_mut().skip(if ok { DATA } else { 0 }).for_each(|x| *x = 0);
        Ok(if ok { Got::Page } else { Got::Broken })
    }
}

impl<S: Store, K: Seal> Store for Sealed<S, K> {
    type Error = SealedError<S::Error, K::Error>;
    fn get(&mut self, key: u64, out: &mut Page) -> Result<Got, Self::Error> {
        let got = self.under.get(key, out).map_err(SealedError::Store)?;
        self.open(Name::Log(key), got, out)
    }
    fn put(&mut self, key: u64, page: &Page) -> Result<(), Self::Error> {
        let b = self.close(Name::Log(key), page)?;
        self.under.put(key, &b).map_err(SealedError::Store)
    }
    fn commit(&mut self) -> Result<(), Self::Error> {
        self.under.commit().map_err(SealedError::Store)
    }
}

pub(crate) fn name(thing: u64, page: u64, tenant: Option<u16>) -> Name {
    match tenant {
        Some(tenant) => Name::Chapter { tenant, thing, page },
        None => Name::List { thing, page },
    }
}

impl<S: Shelf, K: Seal> Shelf for Sealed<S, K> {
    type Error = SealedError<S::Error, K::Error>;
    fn get(&mut self, thing: u64, page: u64, tenant: Option<u16>, out: &mut Page) -> Result<Got, Self::Error> {
        let got = self.under.get(thing, page, tenant, out).map_err(SealedError::Store)?;
        self.open(name(thing, page, tenant), got, out)
    }
    fn put(&mut self, thing: u64, page: u64, tenant: Option<u16>, from: &Page) -> Result<(), Self::Error> {
        let b = self.close(name(thing, page, tenant), from)?;
        self.under.put(thing, page, tenant, &b).map_err(SealedError::Store)
    }
    fn remove(&mut self, thing: u64) -> Result<(), Self::Error> {
        self.under.remove(thing).map_err(SealedError::Store)
    }
    fn after(&mut self, thing: u64) -> Result<Option<u64>, Self::Error> {
        self.under.after(thing).map_err(SealedError::Store)
    }
    fn commit(&mut self) -> Result<(), Self::Error> {
        self.under.commit().map_err(SealedError::Store)
    }
}
