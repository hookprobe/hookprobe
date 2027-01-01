// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A package with its signatures, as it reaches the machine and as it lies on the disk: [`PLACE`] bytes in front, then the package.
//!
//! | Bytes | What |
//! |---|---|
//! | 0..8 | [`MAGIC`] |
//! | 8..72 | Ed25519, over [`Site::digest`] |
//! | 72..7928 | SLH-DSA-SHA2-128s, over the same, with the context [`CONTEXT`] |
//! | 7928..8192 | zero |
//!
//! Both have to be right. Who checks them is the caller: there is no key and no verifier in this crate.
//!
//! [`Proof`] goes over a whole package in the order that counts: the front, the signatures over it, then every page against its sum
//! in that front. It reads no disk. The caller brings the bytes, so that it can do something else between two pieces.
use crate::{front, Pages, Refusal, Site, HEADER, TAG};
use sha2::{Digest, Sha256};

pub const MAGIC: &[u8; 8] = b"HQPAGES1";
pub const ED25519: usize = 64;
pub const SLHDSA: usize = 7856;
/// The bytes in front of the package: whole sectors.
pub const PLACE: usize = 8192;
/// The context of the SLH-DSA signature. With it a signature for anything else never fits here, and none from here fits there.
pub const CONTEXT: &[u8] = TAG;
/// So many bytes of the file say how much of it [`Proof::begin`] needs.
pub const FIRST: usize = PLACE + HEADER;
const _: () = assert!(MAGIC.len() + ED25519 + SLHDSA <= PLACE);

/// Why a package is not shown to anybody.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bad {
    /// Not this format, or not as long as its front says.
    Shape,
    /// The front is not one.
    Front(Refusal),
    /// Another generation than the one it came in with.
    Generation,
    /// Not signed, or not with the key for pages.
    Signature,
    /// A page is not the one that was signed.
    Pages,
}

impl Site<'_> {
    /// What both signatures are over: SHA-256 of [`Site::message`].
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.message()).into()
    }
}

/// The bytes in front of a package, for whoever signs it.
pub fn place(ed25519: &[u8; ED25519], slhdsa: &[u8; SLHDSA]) -> [u8; PLACE] {
    let mut p = [0; PLACE];
    for (to, from) in p.iter_mut().zip(MAGIC.iter().chain(ed25519).chain(slhdsa)) {
        *to = *from;
    }
    p
}

/// The two signatures. `None`: these bytes are not [`place`].
fn signatures(place: &[u8]) -> Option<(&[u8; ED25519], &[u8; SLHDSA])> {
    let (magic, rest) = place.split_first_chunk()?;
    let (ed25519, rest) = rest.split_first_chunk()?;
    let (slhdsa, rest) = rest.split_first_chunk()?;
    (magic == MAGIC && rest.iter().all(|b| *b == 0)).then_some((ed25519, slhdsa))
}

/// How many bytes [`Proof::begin`] needs, from the first [`FIRST`] of the file.
pub fn begins(file: &[u8]) -> Option<usize> {
    front(file.get(PLACE..)?)?.checked_add(PLACE)
}

/// A package on its way from "it lies there" to "it may be shown".
pub struct Proof<'f> {
    site: Site<'f>,
    pages: Pages<'f>,
}

impl<'f> Proof<'f> {
    /// `first`: the first [`begins`] bytes of the file. `len`: how long all of it is. `generation`: the one it came in with.
    /// `good` says whether both signatures are right, with the key for pages and no other.
    pub fn begin(first: &'f [u8], len: u64, generation: u64, good: impl FnOnce(&[u8; 32], &[u8; ED25519], &[u8; SLHDSA]) -> bool) -> Result<Self, Bad> {
        let (place, front) = first.split_at_checked(PLACE).ok_or(Bad::Shape)?;
        let (ed25519, slhdsa) = signatures(place).ok_or(Bad::Shape)?;
        let site = Site::open(front).map_err(Bad::Front)?;
        if site.whole.checked_add(PLACE).and_then(|n| u64::try_from(n).ok()) != Some(len) {
            return Err(Bad::Shape);
        }
        if site.generation() != generation {
            return Err(Bad::Generation);
        }
        if !good(&site.digest(), ed25519, slhdsa) {
            return Err(Bad::Signature);
        }
        Ok(Self { site, pages: site.pages() })
    }

    /// The bytes behind those of [`Proof::begin`], in order, in pieces of any length.
    pub fn feed(&mut self, piece: &[u8]) -> Result<(), Bad> {
        self.pages.feed(piece).then_some(()).ok_or(Bad::Pages)
    }

    /// After the last byte. Only what comes from here may be shown.
    pub fn done(self) -> Result<Site<'f>, Bad> {
        self.pages.done().then_some(self.site).ok_or(Bad::Pages)
    }
}
