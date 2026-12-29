// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A chapter: what one tenant has in a stretch of the log, ready to be packed into segments, and **what is missing there.**
//!
//! A loss has no wall clock time of its own. Where it lies is estimated from the tenant's events around it, so it has to be
//! worked out while all of them are read. A [`Sealer`] does that once, with the same code ([`Place`]) that a question over the
//! log uses, and leaves a [`Note`] with the time in it. A question may then skip segments and still tells every loss.
//!
//! **What it does not do:** store anything. The catalogue that keeps chapters on the disk is not built.

use crate::intake::{Clock, Loss, Many, SOURCES};
use crate::log::{Entry, Log, LogError, Page, Store};
use crate::segment::{Numbered, Segment};

/// Something that an answer has to tell, with the first and last time it may lie at, in milliseconds since 1970. `None`: nobody
/// can say when.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Note {
    Loss(Loss, Option<(u64, u64)>),
    Many(Many, Option<(u64, u64)>),
    /// So many starts between two events of the tenant.
    Restarts(u32, (u64, u64)),
    /// A page of the log that could not be read.
    Damaged,
}

/// What is known of the time at one place in the log, for one tenant.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Place {
    /// The tenant's latest time so far.
    last: Option<u64>,
    /// Network or device time minus the time since the start.
    offset: Option<i128>,
    /// Restarts since that latest event.
    open: u32,
}

impl Place {
    /// Go past one entry.
    pub fn pass(&mut self, tenant: u16, e: &Entry) -> Option<Note> {
        match e {
            Entry::Event(s) if s.tenant == tenant && s.event.clock != Clock::Unknown => {
                let note = self.restarts(s.event.occurred);
                self.last = Some(s.event.occurred);
                self.offset = Some(i128::from(s.event.occurred) - i128::from(s.received));
                note
            }
            Entry::Event(_) => None,
            Entry::Loss(l) => Some(Note::Loss(*l, self.span(l.from, l.to))),
            Entry::Many(m) => (m.tenant == tenant).then(|| Note::Many(*m, self.span(m.from, m.to))),
            Entry::Opened(n) => {
                self.offset = None;
                self.open += u32::from(*n > 1);
                None
            }
        }
    }
    /// Go past something that cannot be read. A start may have been marked in it.
    pub fn blind(&mut self) {
        self.offset = None;
    }
    /// The restarts that no event has followed yet: what a question tells at its end.
    pub fn end(mut self) -> Option<Note> {
        self.restarts(u64::MAX)
    }

    fn restarts(&mut self, until: u64) -> Option<Note> {
        let (n, since) = (core::mem::take(&mut self.open), self.last.unwrap_or(0));
        (n > 0).then_some(Note::Restarts(n, (since.min(until), since.max(until))))
    }
    /// Times since the start as wall clock times.
    fn span(&self, from: u64, to: u64) -> Option<(u64, u64)> {
        let o = self.offset?;
        let at = |t: u64| u64::try_from((o + i128::from(t)).max(0)).unwrap_or(u64::MAX);
        Some((at(from), at(to)))
    }
}

/// A sealed stretch of the log, of one tenant.
#[derive(Clone, Copy, Debug)]
pub struct Chapter<'a> {
    pub tenant: u16,
    /// The sources whose losses are in the notes, a bit for each.
    pub sources: u8,
    /// The first page of the log in it, and the first one after it.
    pub from: u64,
    pub to: u64,
    /// The time of its first event that has one.
    pub first: Option<u64>,
    pub segments: &'a [Segment<'a>],
    pub notes: &'a [Note],
    /// How the log goes on after it.
    pub end: Place,
}

/// Goes through the log page by page, once.
pub struct Sealer {
    tenant: u16,
    sources: u8,
    from: u64,
    page: u64,
    first: Option<u64>,
    place: Place,
}

impl Sealer {
    /// Begin at `page`. `before`: the end of the chapter before, and the page it ended at. `sources`: those that write for this
    /// tenant only; losses of others are left out.
    pub fn new(tenant: u16, sources: &[u8], page: u64, before: Option<(u64, Place)>) -> Sealer {
        let sources = sources.iter().filter(|s| usize::from(**s) < SOURCES).fold(0, |all, s| all | 1u8 << s);
        let place = match before {
            Some((to, end)) => {
                let mut p = end;
                if to != page {
                    p.blind();
                }
                p
            }
            None => Place::default(),
        };
        Sealer { tenant, sources, from: page, page, first: None, place }
    }

    /// The next page: its events of the tenant, and what has to be noted. Not the page that is still being filled: that is
    /// [`LogError::Size`]. After an error of the store nothing has happened.
    pub fn page<S: Store>(&mut self, log: &Log, store: &mut S, scratch: &mut Page, mut event: impl FnMut(Numbered), mut note: impl FnMut(Note)) -> Result<(), LogError<S::Error>> {
        if self.page.saturating_add(1) >= log.pages().end || self.page < log.pages().start {
            return Err(LogError::Size);
        }
        match log.read(store, self.page, scratch) {
            Ok(entries) => {
                for (number, e) in entries {
                    let mine = |n: &Note| !matches!(n, Note::Loss(l, _) if self.sources & 1u8.checked_shl(l.source.into()).unwrap_or(0) == 0);
                    self.place.pass(self.tenant, &e).filter(mine).into_iter().for_each(&mut note);
                    match e {
                        Entry::Event(saved) if saved.tenant == self.tenant => {
                            self.first = self.first.or(e.occurred());
                            event(Numbered { number, saved });
                        }
                        _ => {}
                    }
                }
            }
            Err(LogError::Damaged) => {
                self.place.blind();
                note(Note::Damaged);
            }
            Err(e) => return Err(e),
        }
        self.page += 1;
        Ok(())
    }

    /// The chapter, with the segments and notes that the caller made of what it was given.
    pub fn end<'a>(self, segments: &'a [Segment<'a>], notes: &'a [Note]) -> Chapter<'a> {
        Chapter { tenant: self.tenant, sources: self.sources, from: self.from, to: self.page, first: self.first, segments, notes, end: self.place }
    }
}
