// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What heqk and the identity store's connector say to each other (ADR 0092 D9).
//!
//! heqk keeps nothing of the cloud service's people on its own disk. It hands signed changes to a small program next to
//! the database, the connector (kept in a private repository), and reads them back. Both ends use this crate.
//!
//! The channel is heqk's own (`htp-noise`: X25519 + ML-KEM-768, ChaCha20-Poly1305) over one TCP connection. heqk knows
//! the connector's public key and the connector knows heqk's, so there is no password between them. Every message is a
//! two-byte length and its bytes; the first two are the handshake. After that the ciphers count, so a message that is
//! dropped, repeated, swapped or changed ends the connection.
//!
//! Rule: one open request per connection. A reply carries no number and belongs to the request before it, so the caller
//! waits for the reply, or ends the connection, before it asks again.
//!
//! A customer's changes can be added and read. They can be neither changed nor deleted, so they hold no names. Names have
//! a place of their own, one per person, where they can be replaced and deleted. The record of who did what is a second list: it can be
//! added to and read like the changes, and the database deletes what is older than a year. The connector does not understand the changes: whoever takes it over can hide or damage them, which
//! heqk notices when it reads (`os/kernel/idlog`). It sees numbers, sizes and times, and no content.
//!
//! A third list is for the day on which a machine's data disk is lost (decided by the operator, 2027-01-02): the nightly copy of what the machine cannot make
//! again, in pieces, sealed for a key that only the owner has. Here the connector may also delete, so that what was deleted on the machine goes here too.
//! A copy is a set of its own. The pieces are numbered from 1, and piece 0 is written last and says how many there are: without it a set is not whole.
//!
//! `no_std`, no allocation, no panic.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

mod seal;

pub use seal::{CustomerKey, Kind, SEAL};

use htp_noise::{CipherState, Session};

/// Sent inside the first handshake message: which protocol the caller speaks.
pub const HELLO: &[u8] = b"HQIDST01";
/// Longest record: a change and its proof, sealed ([`CustomerKey`]).
pub const MAX_RECORD: usize = 5248;
/// Longest name (whatever heqk wants to remember a person by), sealed.
pub const MAX_NAME: usize = 512;
/// Longest entry of the record of who did what, sealed.
pub const MAX_ENTRY: usize = 2048;
/// Longest piece of a copy. With its number in front it is as long as a record, so it fits into a page.
pub const MAX_PIECE: usize = MAX_RECORD - 8;
/// So many pieces one [`Request::DropPieces`] deletes at most.
pub const DROPPED: u64 = 200;
/// Longest request, before sealing.
pub const MAX_REQUEST: usize = 1 + 16 + 8 + MAX_RECORD;
/// Longest reply, before sealing. Three records of full length, or some sixty ordinary ones.
pub const MAX_REPLY: usize = 16 * 1024;
/// What sealing adds.
pub const TAG: usize = 16;

const AD: &[u8] = b"heqk identity store v1";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Request<'a> {
    /// Keep this record as the customer's change with this number.
    Add { tenant: [u8; 16], number: u64, record: &'a [u8] },
    /// The customer's changes from this number on, as many as fit.
    Read { tenant: [u8; 16], from: u64 },
    /// Keep this name for this person, in place of the one before.
    SetName { tenant: [u8; 16], person: u64, name: &'a [u8] },
    /// Delete this person's name. Backups of the database keep it until they are deleted.
    DropName { tenant: [u8; 16], person: u64 },
    /// The names of the people from this number on, as many as fit. Each entry of the page is [`named`].
    Names { tenant: [u8; 16], from: u64 },
    /// Keep this entry as number `number` of the customer's record of who did what.
    Log { tenant: [u8; 16], number: u64, entry: &'a [u8] },
    /// The last entry of the record, as a page of one, or an empty page. Each entry of the page is [`numbered`].
    LastLogged { tenant: [u8; 16] },
    /// The entries of the record from this number on, as many as fit. Each entry of the page is [`numbered`]. The first may
    /// have a higher number, because old ones are deleted.
    Logged { tenant: [u8; 16], from: u64 },
    /// Keep this piece of a copy.
    Piece { set: [u8; 16], number: u64, piece: &'a [u8] },
    /// The pieces of a copy from this number on, as many as fit. Each entry of the page is [`piece`].
    Pieces { set: [u8; 16], from: u64 },
    /// Delete the pieces of a copy that have numbers below this one, [`DROPPED`] at most. Above them nothing is touched, so the caller goes up in steps.
    /// Backups of the database keep them until they are deleted.
    DropPieces { set: [u8; 16], below: u64 },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reply<'a> {
    /// It is done. Also the answer when exactly this record was kept before, so heqk may ask again after a lost answer.
    Kept,
    /// Another record has this number.
    Taken,
    /// The change before it is not there.
    Gap,
    /// The database did not answer. The record may be kept or not: ask again.
    Unavailable,
    /// The records, in order and without a gap. None: there are no more.
    Page(Page<'a>),
}

/// Records one after the other, each behind a two-byte length.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Page<'a>(&'a [u8]);

impl<'a> Iterator for Page<'a> {
    type Item = &'a [u8];
    fn next(&mut self) -> Option<&'a [u8]> {
        let (n, rest) = self.0.split_first_chunk::<2>()?;
        let (record, rest) = rest.split_at_checked(usize::from(u16::from_be_bytes(*n)))?;
        self.0 = rest;
        Some(record)
    }
}

/// An entry of a page of names: whose it is, and the name.
pub fn named(entry: &[u8]) -> Option<(u64, &[u8])> {
    let (person, name) = entry.split_first_chunk::<8>()?;
    name_fits(name).then_some((u64::from_be_bytes(*person), name))
}

/// An entry of a page of the record: its number, and the sealed entry.
pub fn numbered(entry: &[u8]) -> Option<(u64, &[u8])> {
    let (number, sealed) = entry.split_first_chunk::<8>()?;
    entry_fits(sealed).then_some((u64::from_be_bytes(*number), sealed))
}

/// An entry of a page of a copy: its number, and the sealed piece.
pub fn piece(entry: &[u8]) -> Option<(u64, &[u8])> {
    let (number, sealed) = entry.split_first_chunk::<8>()?;
    piece_fits(sealed).then_some((u64::from_be_bytes(*number), sealed))
}

fn piece_fits(piece: &[u8]) -> bool {
    (1..=MAX_PIECE).contains(&piece.len())
}

fn entry_fits(entry: &[u8]) -> bool {
    (1..=MAX_ENTRY).contains(&entry.len())
}

fn name_fits(name: &[u8]) -> bool {
    (1..=MAX_NAME).contains(&name.len())
}

fn fits(record: &[u8]) -> bool {
    (1..=MAX_RECORD).contains(&record.len())
}

/// Writes into a buffer that must be large enough.
struct Out<'a> {
    buf: &'a mut [u8],
    len: usize,
}
impl Out<'_> {
    fn put(&mut self, b: &[u8]) -> Option<()> {
        let end = self.len.checked_add(b.len())?;
        self.buf.get_mut(self.len..end)?.copy_from_slice(b);
        self.len = end;
        Some(())
    }
}

impl<'a> Request<'a> {
    pub fn encode(&self, buf: &mut [u8]) -> Option<usize> {
        let (kind, tenant, number, body): (u8, _, u64, &[u8]) = match *self {
            Request::Add { tenant, number, record } => (1, tenant, number, Some(record).filter(|r| fits(r))?),
            Request::Read { tenant, from } => (2, tenant, from, &[]),
            Request::SetName { tenant, person, name } => (3, tenant, person, Some(name).filter(|n| name_fits(n))?),
            Request::DropName { tenant, person } => (4, tenant, person, &[]),
            Request::Names { tenant, from } => (5, tenant, from, &[]),
            Request::Log { tenant, number, entry } => (6, tenant, number, Some(entry).filter(|e| entry_fits(e))?),
            Request::LastLogged { tenant } => (7, tenant, 0, &[]),
            Request::Logged { tenant, from } => (8, tenant, from, &[]),
            Request::Piece { set, number, piece } => (9, set, number, Some(piece).filter(|p| piece_fits(p))?),
            Request::Pieces { set, from } => (10, set, from, &[]),
            Request::DropPieces { set, below } => (11, set, below, &[]),
        };
        let mut o = Out { buf, len: 0 };
        o.put(&[kind])?;
        o.put(&tenant)?;
        o.put(&number.to_be_bytes())?;
        o.put(body)?;
        Some(o.len)
    }

    pub fn decode(b: &'a [u8]) -> Option<Self> {
        let (kind, b) = b.split_first()?;
        let (tenant, b) = b.split_first_chunk::<16>()?;
        let (number, record) = b.split_first_chunk::<8>()?;
        let (tenant, number) = (*tenant, u64::from_be_bytes(*number));
        match kind {
            1 if fits(record) => Some(Request::Add { tenant, number, record }),
            2 if record.is_empty() => Some(Request::Read { tenant, from: number }),
            3 if name_fits(record) => Some(Request::SetName { tenant, person: number, name: record }),
            4 if record.is_empty() => Some(Request::DropName { tenant, person: number }),
            5 if record.is_empty() => Some(Request::Names { tenant, from: number }),
            6 if entry_fits(record) => Some(Request::Log { tenant, number, entry: record }),
            7 if record.is_empty() && number == 0 => Some(Request::LastLogged { tenant }),
            8 if record.is_empty() => Some(Request::Logged { tenant, from: number }),
            9 if piece_fits(record) => Some(Request::Piece { set: tenant, number, piece: record }),
            10 if record.is_empty() => Some(Request::Pieces { set: tenant, from: number }),
            11 if record.is_empty() => Some(Request::DropPieces { set: tenant, below: number }),
            _ => None,
        }
    }
}

impl<'a> Reply<'a> {
    /// The replies without records.
    pub fn encode(&self, buf: &mut [u8]) -> Option<usize> {
        let mut o = Out { buf, len: 0 };
        match self {
            Reply::Kept => o.put(&[1])?,
            Reply::Taken => o.put(&[2])?,
            Reply::Gap => o.put(&[3])?,
            Reply::Unavailable => o.put(&[4])?,
            Reply::Page(p) => {
                o.put(&[5])?;
                o.put(p.0)?;
            }
        }
        Some(o.len)
    }

    /// Everything is checked here, so going through a [`Page`] cannot end early.
    pub fn decode(b: &'a [u8]) -> Option<Self> {
        match b.split_first()? {
            (1, []) => Some(Reply::Kept),
            (2, []) => Some(Reply::Taken),
            (3, []) => Some(Reply::Gap),
            (4, []) => Some(Reply::Unavailable),
            (5, records) => {
                let mut page = Page(records);
                while !page.0.is_empty() {
                    page.next().filter(|r| fits(r))?;
                }
                Some(Reply::Page(Page(records)))
            }
            _ => None,
        }
    }
}

/// Builds a [`Reply::Page`] in a buffer.
pub struct PageBuilder<'a>(Out<'a>);

impl<'a> PageBuilder<'a> {
    pub fn new(buf: &'a mut [u8]) -> Option<Self> {
        let mut o = Out { buf, len: 0 };
        o.put(&[5])?;
        Some(PageBuilder(o))
    }
    /// Goes on with a page that was begun in `buf`, `len` bytes long so far: for whoever has to let go of it between two records.
    /// `None`: that is no page.
    pub fn resume(buf: &'a mut [u8], len: usize) -> Option<Self> {
        matches!(Reply::decode(buf.get(..len)?), Some(Reply::Page(_))).then_some(())?;
        Some(PageBuilder(Out { buf, len }))
    }
    /// `false`: no room, or not a record. The page stays as it was.
    pub fn add(&mut self, record: &[u8]) -> bool {
        let before = self.0.len;
        let done = fits(record) && u16::try_from(record.len()).ok().and_then(|n| self.0.put(&n.to_be_bytes())).and_then(|()| self.0.put(record)).is_some();
        if !done {
            self.0.len = before;
        }
        done
    }
    /// The length of the encoded reply.
    pub fn finish(self) -> usize {
        self.0.len
    }
}

/// One end of the channel after the handshake.
pub struct Link {
    send: CipherState,
    recv: CipherState,
}

impl Link {
    pub fn new(s: Session) -> Self {
        Link { send: s.send, recv: s.recv }
    }
    /// Seal the next message. `out` needs [`TAG`] bytes more than `message`.
    pub fn seal(&mut self, message: &[u8], out: &mut [u8]) -> Option<usize> {
        self.send.encrypt_into(AD, message, out)
    }
    /// Open the next message. `None`: it is not the next one from the other end. End the connection.
    pub fn open(&mut self, sealed: &[u8], out: &mut [u8]) -> Option<usize> {
        self.recv.decrypt_into(AD, sealed, out).ok()
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.send.wipe();
        self.recv.wipe();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn there_and_back() {
        let t = [7; 16];
        let mut b = [0; MAX_REQUEST];
        for q in [Request::Add { tenant: t, number: u64::MAX, record: &[1; MAX_RECORD] }, Request::Add { tenant: t, number: 1, record: &[1] }, Request::Read { tenant: t, from: 9 },
                  Request::SetName { tenant: t, person: 3, name: &[1; MAX_NAME] }, Request::DropName { tenant: t, person: 3 }, Request::Names { tenant: t, from: 1 },
                  Request::Log { tenant: t, number: 4, entry: &[1; MAX_ENTRY] }, Request::LastLogged { tenant: t }, Request::Logged { tenant: t, from: 8 },
                  Request::Piece { set: t, number: 0, piece: &[1; MAX_PIECE] }, Request::Pieces { set: t, from: 7 }, Request::DropPieces { set: t, below: 200 }] {
            let n = q.encode(&mut b).unwrap();
            assert_eq!(Request::decode(&b[..n]), Some(q));
            for cut in 0..25.min(n) {
                assert_eq!(Request::decode(&b[..cut]), None);
            }
        }
        assert_eq!(Request::Add { tenant: t, number: 1, record: &[1; MAX_RECORD + 1] }.encode(&mut [0; 9000]), None);
        assert_eq!(Request::Add { tenant: t, number: 1, record: &[] }.encode(&mut b), None);
        assert_eq!(Request::decode(&[&[1][..], &[0; 24], &[1; MAX_RECORD + 1]].concat()), None);
        for name in [&[][..], &[1; MAX_NAME + 1]] {
            assert_eq!(Request::SetName { tenant: t, person: 3, name }.encode(&mut b), None);
            assert_eq!(Request::decode(&[&[3][..], &[0; 24], name].concat()), None);
            assert_eq!(named(&[&[0; 8], name].concat()), None);
        }
        assert_eq!(named(&[0, 0, 0, 0, 0, 0, 1, 2, 9]), Some((258, &[9][..])));
        assert_eq!(named(&[0; 7]), None);
        for entry in [&[][..], &[1; MAX_ENTRY + 1]] {
            assert_eq!(Request::Log { tenant: t, number: 3, entry }.encode(&mut b), None);
            assert_eq!(Request::decode(&[&[6][..], &[0; 24], entry].concat()), None);
            assert_eq!(numbered(&[&[0; 8], entry].concat()), None);
        }
        assert_eq!(numbered(&[0, 0, 0, 0, 0, 0, 1, 2, 9]), Some((258, &[9][..])));
        assert_eq!(numbered(&[0; 7]), None);
        assert_eq!(Request::decode(&[&[7][..], &[1; 24]].concat()), None);
        for p in [&[][..], &[1; MAX_PIECE + 1]] {
            assert_eq!(Request::Piece { set: t, number: 3, piece: p }.encode(&mut b), None);
            assert_eq!(Request::decode(&[&[9][..], &[0; 24], p].concat()), None);
            assert_eq!(piece(&[&[0; 8], p].concat()), None);
        }
        // the longest one fits into a page, and comes out of it again
        let longest = [&[0, 0, 0, 0, 0, 0, 1, 2][..], &[1; MAX_PIECE]].concat();
        assert_eq!(piece(&longest), Some((258, &[1; MAX_PIECE][..])));
        assert!(PageBuilder::new(&mut b).unwrap().add(&longest));
        for kind in [2, 4, 5, 7, 8, 10, 11] {
            assert_eq!(Request::decode(&[&[kind][..], &[0; 25]].concat()), None);
        }
        for kind in [0, 12] {
            assert_eq!(Request::decode(&[&[kind][..], &[0; 24]].concat()), None);
        }
        for r in [Reply::Kept, Reply::Taken, Reply::Gap, Reply::Unavailable] {
            assert_eq!(r.encode(&mut b), Some(1));
            assert_eq!(Reply::decode(&b[..1]), Some(r));
            assert_eq!(Reply::decode(&b[..2]), None);
        }
    }

    #[test]
    fn pages() {
        let mut b = [0; MAX_REPLY];
        let mut p = PageBuilder::new(&mut b).unwrap();
        let mut n = 0;
        while p.add(&[n as u8; MAX_RECORD]) {
            n += 1;
        }
        assert_eq!(n, 3);
        assert!(p.add(&[9])); // a refused record leaves room for a smaller one
        assert!(!p.add(&[]));
        let len = p.finish();
        let Some(Reply::Page(page)) = Reply::decode(&b[..len]) else { panic!() };
        assert_eq!(page.map(|r| (r.len(), r[0])).collect::<Vec<_>>(), [(MAX_RECORD, 0), (MAX_RECORD, 1), (MAX_RECORD, 2), (1, 9)]);
        assert_eq!(Reply::decode(&b[..len - 1]), None);
        // put down after each record and taken up again: the same page
        let mut again = [0; MAX_REPLY];
        let mut at = PageBuilder::new(&mut again).unwrap().finish();
        for (size, byte) in [(MAX_RECORD, 0), (MAX_RECORD, 1), (MAX_RECORD, 2), (1, 9)] {
            let mut p = PageBuilder::resume(&mut again, at).unwrap();
            assert!(p.add(&vec![byte; size]));
            at = p.finish();
        }
        assert_eq!((at, &again[..at]), (len, &b[..len]));
        for bad in [0, len - 1, len + 1, MAX_REPLY + 1] {
            assert!(PageBuilder::resume(&mut again, bad).is_none(), "{bad}");
        }
        assert_eq!(Reply::decode(&[5, 0, 0]), None); // an empty record
        assert_eq!(Reply::decode(&[5]), Some(Reply::Page(Page(&[]))));
    }

    /// Whatever arrives: no panic, and what can be read is written back byte for byte.
    #[test]
    fn anything() {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut b = [0; MAX_REPLY];
        let (mut requests, mut replies) = (0, 0);
        for round in 0..400_000 {
            let mut v = vec![];
            for _ in 0..x % 9 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                v.extend(x.to_be_bytes().map(|b| if b < 160 { b % [9, 12][round % 2] } else { b }));
            }
            x = x.wrapping_add(1);
            if let Some(q) = Request::decode(&v) {
                let n = q.encode(&mut b).unwrap();
                assert_eq!(b[..n], v);
                requests += 1;
            }
            if let Some(r) = Reply::decode(&v) {
                let n = r.encode(&mut b).unwrap();
                assert_eq!(b[..n], v);
                replies += 1;
            }
        }
        assert!(requests > 1000 && replies > 10, "{requests} {replies}");
    }
}
