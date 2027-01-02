// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Pieces of an upload that came before their turn. A browser that waits for the answer to each piece needs one way there and back for
//! each of them; over several connections at a time it needs a fraction of that, but then the pieces arrive in another order. What is
//! written goes to the disk in order, so a piece that is early waits here. `N` places of `MAX` bytes, and no more than that ahead.

pub struct Early<const N: usize, const MAX: usize> {
    /// Where the piece begins, and how long it is. 0: nobody is here.
    at: [(u64, usize); N],
    bytes: [[u8; MAX]; N],
}

impl<const N: usize, const MAX: usize> Early<N, MAX> {
    pub const fn new() -> Self {
        Self { at: [(0, 0); N], bytes: [[0; MAX]; N] }
    }

    /// Another upload begins: nothing of the last one may get into it.
    pub fn clear(&mut self) {
        self.at = [(0, 0); N];
    }

    /// `got` bytes are written. `false`: it is not early, too far ahead, no piece at all, or there is no place.
    #[must_use]
    pub fn keep(&mut self, got: u64, off: u64, piece: &[u8]) -> bool {
        let reach = (N as u64).saturating_mul(MAX as u64);
        if piece.is_empty() || piece.len() > MAX || off.checked_sub(got).is_none_or(|ahead| ahead == 0 || ahead >= reach) {
            return false;
        }
        // the same place again, if its answer was lost; else one that is free, or whose turn went by
        let here = self.at.iter().position(|(at, n)| *n > 0 && *at == off).or_else(|| self.at.iter().position(|(at, n)| *n == 0 || *at < got));
        let Some((place, bytes)) = here.and_then(|i| self.at.get_mut(i).zip(self.bytes.get_mut(i))) else { return false };
        let Some(to) = bytes.get_mut(..piece.len()) else { return false };
        to.copy_from_slice(piece);
        *place = (off, piece.len());
        true
    }

    /// The piece whose turn it is now, once.
    pub fn take(&mut self, got: u64) -> Option<&[u8]> {
        let i = self.at.iter().position(|(at, n)| *n > 0 && *at == got)?;
        let n = core::mem::take(&mut self.at.get_mut(i)?.1);
        self.bytes.get(i)?.get(..n)
    }
}

impl<const N: usize, const MAX: usize> Default for Early<N, MAX> {
    fn default() -> Self {
        Self::new()
    }
}
