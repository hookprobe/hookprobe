// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Where each page of the store lies on a volume that knows one number for each block, as the raw block table of HPSF does.
//!
//! **This is a lasting layout:** a device that has a store finds it again by these numbers, so they never change. The two parts do not
//! touch: the log's pages ([`crate::log::Store`]) come first, then a run of [`PAGES`] numbers for each thing ([`crate::catalogue::Shelf`]).
//! One volume, one store: nobody else puts a block there.

/// Pages that one thing can have: 128 MiB. A chapter has far fewer.
pub const PAGES: u64 = 1 << 15;
/// Things that can be named. Names are never used again, so this is how often a chapter or the list can be written.
pub const THINGS: u64 = (1 << 25) - 2;
/// The numbers of this store end here. HPSF's own begin above it.
pub const END: u64 = (THINGS + 1) * PAGES;

/// A page of the log. The ring is far shorter than this allows.
pub const fn log(key: u64) -> Option<u64> {
    if key < PAGES { Some(key) } else { None }
}
/// A page of a thing. `None`: no such page can exist, and it is an error to put one there.
pub const fn page(thing: u64, page: u64) -> Option<u64> {
    if thing < THINGS && page < PAGES { Some((thing + 1) * PAGES + page) } else { None }
}
/// All pages of a thing, from and to.
pub const fn all(thing: u64) -> Option<(u64, u64)> {
    match page(thing, 0) {
        Some(from) => Some((from, from + PAGES)),
        None => None,
    }
}
/// Whose page is at this number? `None`: it is the log's.
pub const fn thing(at: u64) -> Option<u64> {
    (at / PAGES).checked_sub(1)
}
