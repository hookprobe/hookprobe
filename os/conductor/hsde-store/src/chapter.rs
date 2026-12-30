// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A chapter: what one tenant has in a stretch of the log, ready to be packed into segments, and **what is missing there.**
//!
//! A loss has no wall clock time of its own. Where it lies is estimated from the tenant's events around it, so it has to be
//! worked out while all of them are read. A [`Sealer`] does that once, with the same code ([`Place`]) that a question over the
//! log uses, and leaves a [`Note`] with the time in it. A question may then skip segments and still tells every loss.
//!
//! **As bytes** ([`write_body`], [`Body`]), for [`crate::catalogue`], in a lasting layout (`HSDECHA1`, 2026-12-30; `tests/lasting.rs`):
//!
//! | Bytes | |
//! |---|---|
//! | 8, 4, 4 | name, how many parts, zero |
//! | 8 for each part | its kind (1 a segment, 2 the notes), three zeros, its length (4) |
//! | | the parts, one after another |
//!
//! The segments come first, then the notes, 104 bytes each, if there are any. **A kind of part that this HSDE does not know refuses the
//! whole chapter** as [`SegmentError::Layout`], and an answer then says that something is missing. So later parts, such as the names
//! of numbered places, need no new layout. The encryption tag around it notices damage.

use crate::intake::{Clock, Loss, Many, SOURCES};
use crate::log::{get, named, put, u32_at, u64_at, Entry, Log, LogError, Page, Store, ENTRY};
use crate::segment::{Numbered, Segment, SegmentError, Times};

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

/// In place of a time difference: there is none, and there is no latest time either.
const NO_OFFSET: i128 = i128::MIN;
const NO_TIME: i128 = i128::MIN + 1;
/// Bytes of a [`Place`].
pub(crate) const PLACE: usize = 28;

impl Place {
    pub(crate) const NONE: Place = Place { last: None, offset: None, open: 0 };

    /// | 0..4 | 4..12 | 12..28 |
    /// |---|---|---|
    /// | restarts | last | offset, or why there is none |
    pub(crate) fn write(&self) -> [u8; PLACE] {
        let mut b = [0; PLACE];
        put(&mut b, 0, self.open.to_le_bytes());
        put(&mut b, 4, self.last.unwrap_or(0).to_le_bytes());
        // an offset comes from an event with a time, so there is a last time too
        put(&mut b, 12, self.last.map_or(NO_TIME, |_| self.offset.unwrap_or(NO_OFFSET)).to_le_bytes());
        b
    }
    /// Whoever reads it compares the bytes with what is written for it.
    pub(crate) fn read(b: &[u8; PLACE]) -> Option<Place> {
        let (last, offset) = match i128::from_le_bytes(get(b, 12)) {
            NO_TIME => (None, None),
            NO_OFFSET => (Some(u64_at(b, 4)), None),
            // no difference of two times is larger; a question adds to it
            o if o.unsigned_abs() > u64::MAX.into() => return None,
            o => (Some(u64_at(b, 4)), Some(o)),
        };
        Some(Place { last, offset, open: u32_at(b, 0) })
    }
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

/// A sealed stretch of the log, of one tenant. Its segments and notes are what the caller made of what the [`Sealer`] gave.
#[derive(Clone, Copy, Debug)]
pub struct Chapter {
    pub tenant: u16,
    /// The sources whose losses are in the notes, a bit for each.
    pub sources: u8,
    /// The first page of the log in it, and the first one after it.
    pub from: u64,
    pub to: u64,
    /// The time of its first event that has one.
    pub first: Option<u64>,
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

    pub fn end(self) -> Chapter {
        Chapter { tenant: self.tenant, sources: self.sources, from: self.from, to: self.page, first: self.first, end: self.place }
    }
}

const NAME: &[u8; 8] = b"HSDECHA1";
const HEAD: usize = 16;
/// The kinds of parts.
const SEGMENT: u8 = 1;
const NOTES: u8 = 2;
const NOTE: usize = 24 + ENTRY;

impl Note {
    /// | 0 | 1 | 8, 16 | 24.. |
    /// |---|---|---|---|
    /// | 1 with an entry, 2 damaged | 1 with a time | first and last time | the entry as in the log |
    fn write(&self) -> [u8; NOTE] {
        let (entry, span) = match self {
            Note::Loss(l, span) => (Some(Entry::Loss(*l)), *span),
            Note::Many(m, span) => (Some(Entry::Many(*m)), *span),
            Note::Restarts(n, span) => (Some(Entry::Opened(*n)), Some(*span)),
            Note::Damaged => (None, None),
        };
        let mut b = [0; NOTE];
        put(&mut b, 0, [if entry.is_some() { 1 } else { 2 }, u8::from(span.is_some())]);
        let (from, to) = span.unwrap_or((0, 0));
        put(&mut b, 8, from.to_le_bytes());
        put(&mut b, 16, to.to_le_bytes());
        put(&mut b, 24, entry.map_or([0; ENTRY], |e| e.write()));
        b
    }
    fn read(b: &[u8; NOTE]) -> Option<Note> {
        let [kind, timed] = get(b, 0);
        let span = (timed == 1).then_some((u64_at(b, 8), u64_at(b, 16)));
        let note = match (kind, Entry::read(&get(b, 24)), span) {
            (1, Some(Entry::Loss(l)), _) => Note::Loss(l, span),
            (1, Some(Entry::Many(m)), _) => Note::Many(m, span),
            (1, Some(Entry::Opened(n)), Some(span)) => Note::Restarts(n, span),
            (2, None, None) => Note::Damaged,
            _ => return None,
        };
        (note.write() == *b).then_some(note)
    }
}

/// A chapter's segments and notes as bytes into `out`: how many. `None`: `out` is too small.
pub fn write_body(segments: &[&[u8]], notes: &[Note], out: &mut [u8]) -> Option<usize> {
    let mut used = 0_usize;
    let mut add = |part: &[u8]| -> Option<()> {
        out.get_mut(used..used.checked_add(part.len())?)?.copy_from_slice(part);
        used += part.len();
        Some(())
    };
    add(NAME)?;
    let last = (!notes.is_empty()).then_some((NOTES, notes.len().checked_mul(NOTE)?));
    add(&u32::try_from(segments.len() + usize::from(last.is_some())).ok()?.to_le_bytes())?;
    add(&[0; 4])?;
    for (kind, len) in segments.iter().map(|s| (SEGMENT, s.len())).chain(last) {
        add(&[kind, 0, 0, 0])?;
        add(&u32::try_from(len).ok()?.to_le_bytes())?;
    }
    segments.iter().try_for_each(|s| add(s))?;
    notes.iter().try_for_each(|n| add(&n.write()))?;
    Some(used)
}

fn kind(part: &[u8; 8]) -> u8 {
    let [kind, ..] = *part;
    kind
}

/// The bytes of a chapter, opened.
#[derive(Clone, Copy, Debug)]
pub struct Body<'a> {
    /// What says how long each segment is.
    parts: &'a [[u8; 8]],
    segments: &'a [u8],
    notes: &'a [[u8; NOTE]],
}

impl<'a> Body<'a> {
    /// Exactly what [`write_body`] made.
    pub fn open(bytes: &'a [u8]) -> Result<Body<'a>, SegmentError> {
        if named(bytes, NAME) == Some(false) {
            return Err(SegmentError::Layout);
        }
        let open = || {
            let (head, rest) = bytes.split_first_chunk::<HEAD>()?;
            let (parts, rest) = rest.split_at_checked((u32_at(head, 8) as usize).checked_mul(8)?)?;
            let (parts, _) = parts.as_chunks::<8>();
            (head.starts_with(NAME) && u32_at(head, 12) == 0 && parts.iter().all(|p| get(p, 1) == [0; 3])).then_some((parts, rest))
        };
        let (parts, rest) = open().ok_or(SegmentError::Damaged)?;
        if parts.iter().any(|p| ![SEGMENT, NOTES].contains(&kind(p))) {
            return Err(SegmentError::Layout);
        }
        let open = || {
            let (segments, noted) = parts.split_at_checked(parts.iter().take_while(|p| kind(p) == SEGMENT).count())?;
            let long = |parts: &[[u8; 8]]| usize::try_from(parts.iter().map(|p| u64::from(u32_at(p, 4))).sum::<u64>()).ok();
            let (bytes, rest) = rest.split_at_checked(long(segments)?)?;
            let (notes, left) = rest.as_chunks();
            // the notes stand once, at the end, and only when there are some
            (left.is_empty() && noted.len() == usize::from(!notes.is_empty()) && long(noted)? == rest.len()).then_some(Body { parts: segments, segments: bytes, notes })
        };
        open().ok_or(SegmentError::Damaged)
    }
    pub fn segments(&self) -> impl Iterator<Item = Result<Segment<'a>, SegmentError>> + use<'a> {
        let (body, mut at) = (*self, (0, 0));
        core::iter::from_fn(move || {
            let (segment, next) = body.segment(at)?;
            at = next;
            Some(segment)
        })
    }
    /// The segment at a place, and the next place. The first one is at `(0, 0)`.
    #[allow(clippy::type_complexity)]
    pub fn segment(&self, (i, from): (usize, usize)) -> Option<(Result<Segment<'a>, SegmentError>, (usize, usize))> {
        // `open` has added the lengths up
        let to = from.checked_add(u32_at(self.parts.get(i)?, 4) as usize)?;
        Some((self.segments.get(from..to).ok_or(SegmentError::Damaged).and_then(Segment::open), (i + 1, to)))
    }
    /// The times of everything in it, also of what its notes tell. What cannot be read counts as something without a time.
    pub fn times(&self) -> Times {
        let unknown = Times { undated: 1, ..Times::NONE };
        let segments = self.segments().map(|s| s.map_or(unknown, |s| s.times));
        let notes = self.notes().map(|n| match n {
            Ok(Note::Loss(_, Some(t)) | Note::Many(_, Some(t)) | Note::Restarts(_, t)) => Times { first: t.0.min(t.1), last: t.1.max(t.0), undated: 0 },
            _ => unknown,
        });
        segments.chain(notes).fold(Times::NONE, Times::join)
    }
    pub fn notes(&self) -> impl Iterator<Item = Result<Note, SegmentError>> + use<'a> {
        self.notes.iter().map(|n| Note::read(n).ok_or(SegmentError::Damaged))
    }
}
