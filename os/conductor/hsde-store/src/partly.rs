// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A chapter of which only some pages have been read.
//!
//! A question needs the front of a chapter, and of each segment a few columns. Nobody has to work out beforehand where they lie: whoever
//! looks at bytes that are not there yet gets [`SegmentError::Wanted`], has that part read, and asks again. So nothing that
//! was never read can get into an answer, whatever lay in the memory before.

use crate::seal::DATA;
use crate::segment::SegmentError;
use core::ops::Range;

const WORDS: usize = 16;
/// So many parts can be told apart: each is one page, in chapters of up to 4.1 MB, and several pages in longer ones.
pub const PARTS: u64 = WORDS as u64 * 64;

/// Which parts are there.
#[derive(Clone, Copy, Debug)]
pub struct Partly {
    pages: u64,
    /// Pages of one part.
    each: u64,
    there: [u64; WORDS],
    lost: [u64; WORDS],
}

impl Partly {
    /// Of a chapter with so many pages, nothing yet.
    pub fn new(pages: u64) -> Partly {
        Partly { pages, each: pages.div_ceil(PARTS).max(1), there: [0; WORDS], lost: [0; WORDS] }
    }
    /// The pages of a part.
    pub fn pages(&self, part: u16) -> Range<u64> {
        let from = u64::from(part) * self.each;
        from.min(self.pages)..(from + self.each).min(self.pages)
    }
    /// All pages of the part were read, or one of them cannot be.
    pub fn came(&mut self, part: u16, whole: bool) {
        let to = if whole { &mut self.there } else { &mut self.lost };
        if let Some(w) = to.get_mut(usize::from(part / 64)) {
            *w |= 1 << (part % 64);
        }
    }
    /// Are these bytes of the chapter there? If not, the first part that has to be read, or [`SegmentError::Lost`].
    pub(crate) fn look(&self, bytes: Range<usize>) -> Result<(), SegmentError> {
        if bytes.is_empty() {
            return Ok(());
        }
        let part = |byte: usize| (byte / DATA) as u64 / self.each;
        for p in part(bytes.start)..=part(bytes.end - 1) {
            let has = |w: &[u64; WORDS]| w.get((p / 64) as usize).is_some_and(|w| w >> (p % 64) & 1 == 1);
            if has(&self.lost) {
                return Err(SegmentError::Lost);
            }
            if !has(&self.there) {
                // one that no chapter has: whoever asks for it was led there by wrong numbers
                return Err(u16::try_from(p).ok().filter(|p| !self.pages(*p).is_empty()).map_or(SegmentError::Damaged, SegmentError::Wanted));
            }
        }
        Ok(())
    }
}
