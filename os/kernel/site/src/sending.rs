// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A page on its way from the disk to one visitor. It was right when the package was proven, and that can be long ago: a disk can
//! lose a bit at any time. So each page is compared with its sum once more while it goes out, and the **last piece goes only if the sum
//! is right**. The head has said how long the page is, so a visitor who gets less knows that it is not the page, and so does a store
//! in front. A page that fits into one piece is never sent wrong at all.
//!
//! [`Sending::new`] also holds the isolated server to whole pages: what it names has to be a page of this package, from its first
//! byte to its last.
use crate::{Kind, Site};
use sha2::{Digest, Sha256};

/// Keep one for each connection, and the connection's hold on the package for as long.
#[derive(Clone)]
pub struct Sending {
    at: usize,
    left: usize,
    want: [u8; 32],
    sum: Sha256,
}

impl Sending {
    /// `from` and `bytes` are those of an answer (`exchange::Taken`), `site` is the package that it names. `None`: no page lies
    /// there; treat the server like one that broke the rules. Not for an answer without bytes.
    pub fn new(site: &Site<'_>, from: usize, bytes: usize) -> Option<Self> {
        let page = (0..site.len()).filter_map(|i| site.page(i)).find(|p| p.kind == Kind::Page && p.at == from && p.len == bytes && p.len > 0)?;
        Some(Self { at: page.at, left: page.len, want: page.sum, sum: Sha256::new() })
    }

    /// What to read next, and at most `room` of it: from which byte of the package, and how many. `None`: all of it is sent.
    pub fn next(&self, room: usize) -> Option<(usize, usize)> {
        (self.left > 0).then_some((self.at, self.left.min(room)))
    }

    /// `piece` is what was read there. `true`: send all of it now. `false`: send nothing more and break the connection off, without
    /// the usual end; the page on the disk is not the one that was signed.
    #[must_use]
    pub fn pass(&mut self, piece: &[u8]) -> bool {
        let Some((at, left)) = self.at.checked_add(piece.len()).zip(self.left.checked_sub(piece.len())) else { return false };
        if piece.is_empty() {
            return self.left > 0;
        }
        self.sum.update(piece);
        if left == 0 && self.sum.clone().finalize().as_slice() != self.want {
            return false; // and `next` goes on asking for this piece: nobody takes the page for finished
        }
        (self.at, self.left) = (at, left);
        true
    }
}
